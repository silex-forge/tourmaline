//! Client TCP : quelques connexions sortantes, tampons bornés, et aucune
//! qui tienne sa place sans fin.
//!
//! Une place se rend d'elle-même dès que la connexion est finie et n'a plus
//! rien à lire : refusée (RST), perdue ([`TCP_TIMEOUT_MS`] sans un paquet
//! du pair pendant l'ouverture, avec des octets en attente d'accusé, ou
//! simplement ouverte : une sonde part toutes les [`TCP_KEEP_ALIVE_MS`]),
//! fermée des deux côtés, ou fermée par le pair et lue jusqu'au bout (la
//! pile ferme alors notre côté d'elle-même). Fermée par l'application
//! ([`Stack::tcp_close`]),
//! elle est coupée par RST si le pair n'a pas fini la fermeture après
//! [`TCP_CLOSE_GRACE_MS`]. [`Stack::tcp_abort`] la coupe tout de suite.
//! Ce qui reste à l'appelant : ne pas garder ouverte sans fin une
//! connexion dont le pair répond mais ne sert à rien (il a `tcp_abort`).
//!
//! Chaque connexion part d'un port local et d'un numéro de séquence tirés
//! de l'entropie de l'appelant ([`crate::Entropy`]), non du générateur de
//! `smoltcp` (une congruence linéaire que deux numéros de séquence
//! suffisent à retrouver).

use alloc::vec;
use core::net::Ipv4Addr;

use smoltcp::iface::{Config, Interface};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant as SmolInstant};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpEndpoint, IpListenEndpoint};
use tourmaline_link::Instant;

use crate::Stack;

/// Connexions TCP ouvertes au plus.
pub const MAX_TCP: usize = 4;
/// Taille des tampons de réception et d'émission de chaque connexion.
pub const TCP_BUFFER: usize = 16 * 1024;
/// Silence du pair, en millisecondes, après lequel une connexion est
/// tenue pour perdue.
pub const TCP_TIMEOUT_MS: u64 = 30_000;
/// Intervalle, en millisecondes, des sondes d'une connexion ouverte et
/// muette : un pair disparu est vu en [`TCP_TIMEOUT_MS`].
pub const TCP_KEEP_ALIVE_MS: u64 = 10_000;
/// Délai, en millisecondes, laissé au pair pour finir une fermeture
/// demandée par [`Stack::tcp_close`] ; passé ce délai, RST.
pub const TCP_CLOSE_GRACE_MS: u64 = 5_000;
/// Premier port local (plage éphémère de l'IANA, jusqu'à 65 535).
const FIRST_PORT: u16 = 49_152;
/// Tirages au plus pour trouver un port local libre.
const PORT_DRAWS: usize = 16;

pub(crate) struct Slot {
    serial: u64,
    handle: smoltcp::iface::SocketHandle,
    /// Port local.
    port: u16,
    /// Fermée par l'application à cet instant : la place se rend une fois
    /// la fermeture finie avec l'autre côté, ou le délai de grâce passé.
    closing: Option<Instant>,
}

/// Une carte sans fil ni trame : elle ne sert qu'à faire l'interface
/// jetable d'où sort un numéro de séquence.
struct Blank;

struct Never;

impl RxToken for Never {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&[])
    }
}

impl TxToken for Never {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        f(&mut vec![0; len])
    }
}

impl Device for Blank {
    type RxToken<'a> = Never;
    type TxToken<'a> = Never;

    fn receive(&mut self, _: SmolInstant) -> Option<(Never, Never)> {
        None
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Never> {
        None
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities
    }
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
    /// Fermée, refusée, perdue, ou inconnue. Aussi : fermée par le pair et
    /// lue jusqu'au bout ; la pile ferme alors notre côté d'elle-même et
    /// rend la place, sans attendre [`Stack::tcp_close`] (rien ne peut
    /// plus y être envoyé).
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
    /// Les connexions connues, pour le filtre de ce qui entre : de la
    /// demande de connexion jusqu'à ce que l'emplacement soit rendu.
    pub(crate) fn tcp_flows(&self) -> impl Iterator<Item = crate::filter::Flow> + '_ {
        self.tcp.iter().flatten().filter_map(|slot| {
            match self
                .sockets
                .get::<tcp::Socket>(slot.handle)
                .remote_endpoint()
            {
                Some(IpEndpoint {
                    addr: IpAddress::Ipv4(remote),
                    port: remote_port,
                }) => Some(crate::filter::Flow {
                    local_port: slot.port,
                    remote,
                    remote_port,
                }),
                _ => None,
            }
        })
    }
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
        let own = self
            .iface
            .as_ref()
            .and_then(Interface::ipv4_addr)
            .ok_or(TcpError::NotConnected)?;
        let slot = self
            .tcp
            .iter()
            .position(Option::is_none)
            .ok_or(TcpError::Busy)?;
        let local = self.free_local_port().ok_or(TcpError::Busy)?;
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        );
        socket.set_timeout(Some(Duration::from_millis(TCP_TIMEOUT_MS)));
        socket.set_keep_alive(Some(Duration::from_millis(TCP_KEEP_ALIVE_MS)));
        // `smoltcp` tire le numéro de séquence initial du générateur de
        // l'interface qu'on lui prête, et de là seulement : une interface
        // jetable, semée de 64 bits d'entropie neufs, ne sert qu'à cela.
        // L'adresse locale est donnée : rien d'autre n'y est lu.
        let mut seed = [0_u8; 8];
        self.entropy.fill(&mut seed);
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(self.mac.0)));
        config.random_seed = u64::from_le_bytes(seed);
        let mut scratch = Interface::new(config, &mut Blank, SmolInstant::ZERO);
        socket
            .connect(
                scratch.context(),
                IpEndpoint::new(IpAddress::Ipv4(address), port),
                IpListenEndpoint {
                    addr: Some(IpAddress::Ipv4(own)),
                    port: local,
                },
            )
            .map_err(|_| TcpError::InvalidAddress)?;
        let handle = self.sockets.add(socket);
        self.serial = self.serial.wrapping_add(1);
        let serial = self.serial;
        if let Some(entry) = self.tcp.get_mut(slot) {
            *entry = Some(Slot {
                serial,
                handle,
                port: local,
                closing: None,
            });
        }
        Ok(TcpId { slot, serial })
    }

    /// Un port local tiré de l'entropie, qu'aucune connexion ne tient.
    fn free_local_port(&mut self) -> Option<u16> {
        for _ in 0..PORT_DRAWS {
            let mut draw = [0_u8; 2];
            self.entropy.fill(&mut draw);
            let port = FIRST_PORT | u16::from_be_bytes(draw);
            if !self.tcp.iter().flatten().any(|slot| slot.port == port) {
                return Some(port);
            }
        }
        None
    }

    /// Le nombre de places TCP prises, connexions en cours de fermeture
    /// comprises.
    #[must_use]
    pub fn tcp_in_use(&self) -> usize {
        self.tcp.iter().flatten().count()
    }

    fn tcp_socket(&mut self, id: TcpId) -> Option<&mut tcp::Socket<'static>> {
        let handle = match self.tcp.get(id.slot)? {
            Some(slot) if slot.serial == id.serial && slot.closing.is_none() => slot.handle,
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
    /// fermeture finie, ou, si le pair ne la finit pas, par RST après
    /// [`TCP_CLOSE_GRACE_MS`].
    pub fn tcp_close(&mut self, id: TcpId) {
        let now = self.now;
        let Some(Some(slot)) = self.tcp.get_mut(id.slot) else {
            return;
        };
        if slot.serial == id.serial && slot.closing.is_none() {
            slot.closing = Some(now);
            self.sockets.get_mut::<tcp::Socket>(slot.handle).close();
        }
    }

    /// Coupe la connexion `id` tout de suite (RST), quel que soit son
    /// état ; sa place est rendue au prochain [`IpLayer::poll`]. Ce qui
    /// restait à lire ou à envoyer est perdu.
    ///
    /// [`IpLayer::poll`]: tourmaline_manager::IpLayer::poll
    pub fn tcp_abort(&mut self, id: TcpId) {
        let now = self.now;
        let Some(Some(slot)) = self.tcp.get_mut(id.slot) else {
            return;
        };
        if slot.serial == id.serial {
            slot.closing.get_or_insert(now);
            self.sockets.get_mut::<tcp::Socket>(slot.handle).abort();
        }
    }

    /// Rend la place des connexions finies : fermées des deux côtés,
    /// refusées ou perdues sans rien à lire ; ferme notre côté de celles
    /// que le pair a fermées et dont tout est lu ; coupe celles dont la
    /// fermeture demandée traîne au-delà du délai de grâce (leur place est
    /// rendue au tour suivant, le RST parti).
    pub(crate) fn reap_connections(&mut self) {
        let now = self.now;
        for entry in &mut self.tcp {
            let Some(slot) = entry.as_mut() else {
                continue;
            };
            let socket = self.sockets.get_mut::<tcp::Socket>(slot.handle);
            let done = match (slot.closing, socket.state()) {
                (Some(_), tcp::State::Closed | tcp::State::TimeWait) => true,
                (None, tcp::State::Closed) => !socket.can_recv(),
                (None, tcp::State::CloseWait) if !socket.can_recv() => {
                    // `tcp_state` dit déjà « fermée » : l'appelant peut
                    // s'arrêter là, la place ne doit pas tenir tant que
                    // le pair répond aux sondes.
                    socket.close();
                    slot.closing = Some(now);
                    false
                }
                (Some(since), _) => {
                    if now.millis_since(since) >= TCP_CLOSE_GRACE_MS {
                        socket.abort();
                    }
                    false
                }
                (None, _) => false,
            };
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
