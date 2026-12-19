//! Une session TLS portée par une connexion TCP de `tourmaline-stack`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use rustls::ClientConfig;
use tourmaline_stack::{Stack, TcpId, TcpState};

use crate::session::{PLAIN_BACKLOG, TlsError, TlsSession, TlsState};

/// Octets lus de la connexion TCP d'un coup.
const READ_CHUNK: usize = 4 * 1024;

/// Une connexion TLS sur TCP, menée par [`Self::poll`] à chaque tour du
/// gestionnaire.
#[derive(Debug)]
pub struct TlsStream {
    tcp: TcpId,
    session: TlsSession,
    /// Octets chiffrés pas encore acceptés par la connexion TCP.
    unsent: Vec<u8>,
    /// La connexion TCP est établie.
    established: bool,
}

impl TlsStream {
    /// Ouvre une connexion TCP vers `address`:`port` et y commence une
    /// session TLS vers `server_name`.
    ///
    /// # Errors
    /// Ceux de [`TlsSession::new`] ; [`TlsError::Protocol`] si la pile
    /// n'ouvre pas la connexion (pas d'adresse, plus de place).
    pub fn connect(
        stack: &mut Stack,
        address: Ipv4Addr,
        port: u16,
        config: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TlsError> {
        let session = TlsSession::new(config, server_name)?;
        let tcp = stack
            .tcp_connect(address, port)
            .map_err(|_| TlsError::Protocol)?;
        Ok(Self {
            tcp,
            session,
            unsent: Vec::new(),
            established: false,
        })
    }

    /// Où en est la connexion.
    #[must_use]
    pub fn state(&self) -> TlsState {
        match self.session.state() {
            TlsState::Handshaking if !self.established => TlsState::Connecting,
            state => state,
        }
    }

    /// Fait passer les octets entre la connexion TCP et la session.
    pub fn poll(&mut self, stack: &mut Stack) {
        match stack.tcp_state(self.tcp) {
            TcpState::Connecting => return,
            TcpState::Established => self.established = true,
            TcpState::Closing | TcpState::Closed => {}
        }
        let mut buffer = [0u8; READ_CHUNK];
        // Pas plus de PLAIN_BACKLOG octets de texte clair en attente de
        // lecture : au-delà, les octets restent dans la pile TCP, dont la
        // fenêtre se ferme.
        while self.session.pending() < PLAIN_BACKLOG {
            match stack.tcp_recv(self.tcp, &mut buffer) {
                Ok(0) => break,
                Ok(n) => self.session.received(buffer.get(..n).unwrap_or(&[])),
                Err(_) => {
                    self.session.transport_lost();
                    break;
                }
            }
        }
        self.unsent.extend(self.session.take_outgoing());
        if !self.unsent.is_empty() {
            match stack.tcp_send(self.tcp, &self.unsent) {
                Ok(n) => {
                    self.unsent.drain(..n.min(self.unsent.len()));
                }
                Err(_) => self.session.transport_lost(),
            }
        }
        if matches!(stack.tcp_state(self.tcp), TcpState::Closed) {
            // Fermée avant le `close_notify` du serveur : la réponse n'est
            // pas sûre d'être entière.
            self.session.transport_lost();
        }
        if matches!(self.state(), TlsState::Closed | TlsState::Failed(_)) && self.unsent.is_empty()
        {
            stack.tcp_close(self.tcp);
        }
    }

    /// Écrit du texte clair, chiffré dès que la session est ouverte.
    pub fn write(&mut self, plain: &[u8]) {
        self.session.write(plain);
    }

    /// Octets de texte clair reçus, pas encore lus.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.session.pending()
    }

    /// Lit le texte clair reçu ; rend le nombre d'octets lus.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        self.session.read(out)
    }

    /// Ferme la session (`close_notify`) puis la connexion TCP.
    pub fn close(&mut self) {
        self.session.close();
    }
}
