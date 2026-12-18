//! Client TCP : quelques connexions sortantes, tampons bornés.

use alloc::vec;
use core::net::Ipv4Addr;

use smoltcp::socket::tcp;
use smoltcp::wire::{IpAddress, IpEndpoint};

use crate::Stack;

/// Connexions TCP ouvertes au plus.
pub const MAX_TCP: usize = 4;
/// Taille des tampons de réception et d'émission de chaque connexion.
pub const TCP_BUFFER: usize = 16 * 1024;
/// Premier port local (plage éphémère de l'IANA).
pub(crate) const FIRST_PORT: u16 = 49_152;

pub(crate) struct Slot {
    serial: u64,
    handle: smoltcp::iface::SocketHandle,
    /// Fermée par l'application : la place se rend une fois la fermeture
    /// finie avec l'autre côté.
    closing: bool,
}

/// Une connexion TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpId {
    slot: usize,
    serial: u64,
}

/// Où en est une connexion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    /// Poignée de main en cours.
    Connecting,
    /// Ouverte : données dans les deux sens.
    Established,
    /// L'autre côté a fermé son sens ; il reste peut-être à lire.
    Closing,
    /// Fermée, refusée, perdue, ou inconnue.
    Closed,
}

/// Pourquoi une opération TCP est refusée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpError {
    /// Pas d'adresse.
    NotConnected,
    /// Déjà [`MAX_TCP`] connexions.
    Busy,
    /// Adresse ou port invalide.
    InvalidAddress,
    /// La connexion est fermée ou inconnue.
    Closed,
}

impl Stack {
    /// Ouvre une connexion vers `address`:`port`.
    ///
    /// # Errors
    /// [`TcpError`] sans adresse, sans place, ou pour un port nul.
    pub fn tcp_connect(&mut self, address: Ipv4Addr, port: u16) -> Result<TcpId, TcpError> {
        if !self.configured {
            return Err(TcpError::NotConnected);
        }
        let iface = self.iface.as_mut().ok_or(TcpError::NotConnected)?;
        let slot = self
            .tcp
            .iter()
            .position(Option::is_none)
            .ok_or(TcpError::Busy)?;
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        );
        let local = self.next_port;
        self.next_port = local.checked_add(1).unwrap_or(FIRST_PORT).max(FIRST_PORT);
        socket
            .connect(
                iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(address), port),
                local,
            )
            .map_err(|_| TcpError::InvalidAddress)?;
        let handle = self.sockets.add(socket);
        self.serial = self.serial.wrapping_add(1);
        let serial = self.serial;
        if let Some(entry) = self.tcp.get_mut(slot) {
            *entry = Some(Slot {
                serial,
                handle,
                closing: false,
            });
        }
        Ok(TcpId { slot, serial })
    }

    fn tcp_socket(&mut self, id: TcpId) -> Option<&mut tcp::Socket<'static>> {
        let handle = match self.tcp.get(id.slot)? {
            Some(slot) if slot.serial == id.serial && !slot.closing => slot.handle,
            _ => return None,
        };
        Some(self.sockets.get_mut::<tcp::Socket>(handle))
    }

    /// Où en est la connexion `id`.
    pub fn tcp_state(&mut self, id: TcpId) -> TcpState {
        let Some(socket) = self.tcp_socket(id) else {
            return TcpState::Closed;
        };
        match socket.state() {
            tcp::State::SynSent | tcp::State::SynReceived => TcpState::Connecting,
            tcp::State::Established => TcpState::Established,
            tcp::State::CloseWait if socket.can_recv() => TcpState::Closing,
            tcp::State::FinWait1 | tcp::State::FinWait2 => TcpState::Closing,
            _ => TcpState::Closed,
        }
    }

    /// Met `data` en file d'envoi ; rend combien d'octets ont trouvé place.
    ///
    /// # Errors
    /// [`TcpError::Closed`] si la connexion ne peut plus envoyer.
    pub fn tcp_send(&mut self, id: TcpId, data: &[u8]) -> Result<usize, TcpError> {
        let socket = self.tcp_socket(id).ok_or(TcpError::Closed)?;
        if !socket.may_send() {
            return if socket.state() == tcp::State::SynSent {
                Ok(0)
            } else {
                Err(TcpError::Closed)
            };
        }
        socket.send_slice(data).map_err(|_| TcpError::Closed)
    }

    /// Lit ce qui est arrivé dans `buffer` ; rend le nombre d'octets lus
    /// (zéro s'il n'y a rien pour l'instant).
    ///
    /// # Errors
    /// [`TcpError::Closed`] si la connexion est fermée et vidée.
    pub fn tcp_recv(&mut self, id: TcpId, buffer: &mut [u8]) -> Result<usize, TcpError> {
        let socket = self.tcp_socket(id).ok_or(TcpError::Closed)?;
        if socket.can_recv() {
            return socket.recv_slice(buffer).map_err(|_| TcpError::Closed);
        }
        if socket.may_recv() || socket.state() == tcp::State::SynSent {
            Ok(0)
        } else {
            Err(TcpError::Closed)
        }
    }

    /// Ferme la connexion `id` (FIN) ; sa place se rend une fois la
    /// fermeture finie.
    pub fn tcp_close(&mut self, id: TcpId) {
        let Some(Some(slot)) = self.tcp.get_mut(id.slot) else {
            return;
        };
        if slot.serial == id.serial && !slot.closing {
            slot.closing = true;
            self.sockets.get_mut::<tcp::Socket>(slot.handle).close();
        }
    }

    /// Rend la place des connexions fermées par l'application dont la
    /// fermeture est finie.
    pub(crate) fn reap_connections(&mut self) {
        for entry in &mut self.tcp {
            let done = entry.as_ref().is_some_and(|slot| {
                slot.closing
                    && matches!(
                        self.sockets.get::<tcp::Socket>(slot.handle).state(),
                        tcp::State::Closed | tcp::State::TimeWait
                    )
            });
            if done && let Some(slot) = entry.take() {
                self.sockets.remove(slot.handle);
            }
        }
    }

    /// Oublie toutes les connexions (adresse perdue, couche arrêtée).
    pub(crate) fn forget_connections(&mut self) {
        for entry in &mut self.tcp {
            if let Some(slot) = entry.take() {
                self.sockets.remove(slot.handle);
            }
        }
    }
}
