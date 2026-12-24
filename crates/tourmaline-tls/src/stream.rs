//! Une session TLS portée par une connexion TCP de `tourmaline-stack`.
//!
//! Une connexion ne tient jamais sa place TCP sans fin : la poignée de
//! main a une échéance ([`HANDSHAKE_TIMEOUT_MS`], ouverture TCP comprise),
//! une session finie (fermée ou en échec) rend sa place dès que ses
//! derniers octets sont partis, ou sans eux si TCP est mort ou s'ils ne
//! partent pas dans le délai de grâce de la pile, et [`TlsStream::abort`]
//! coupe tout de suite. Ce qui reste à l'appelant : l'échéance d'une
//! session ouverte dont le serveur ne dit plus rien d'utile.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use rustls::ClientConfig;
use tourmaline_link::Instant;
use tourmaline_stack::{Stack, TCP_CLOSE_GRACE_MS, TcpId, TcpState};

use crate::session::{PLAIN_BACKLOG, TlsError, TlsSession, TlsState};

/// Octets lus de la connexion TCP d'un coup.
const READ_CHUNK: usize = 4 * 1024;
/// Délai, en millisecondes, de [`TlsStream::connect`] à la session
/// ouverte (ouverture TCP et poignée de main) ; passé ce délai, la session
/// échoue ([`TlsError::TimedOut`]) et la connexion TCP est coupée.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 30_000;

/// Une connexion TLS sur TCP, menée par [`Self::poll`] à chaque tour du
/// gestionnaire.
pub struct TlsStream {
    tcp: TcpId,
    session: TlsSession,
    /// Octets chiffrés pas encore acceptés par la connexion TCP.
    unsent: Vec<u8>,
    /// La connexion TCP est établie.
    established: bool,
    /// L'heure de la pile à l'ouverture.
    started: Instant,
    /// L'heure à laquelle la session s'est trouvée finie, des octets
    /// encore à envoyer.
    finished: Option<Instant>,
    /// La place TCP est rendue (fermeture demandée ou coupure) : plus rien
    /// ne passe.
    released: bool,
}

/// `Debug` dit combien d'octets attendent, jamais lesquels : le premier
/// message d'une session porte le nom du serveur en clair.
impl core::fmt::Debug for TlsStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TlsStream")
            .field("tcp", &self.tcp)
            .field("session", &self.session)
            .field("unsent", &format_args!("<{} octets>", self.unsent.len()))
            .field("established", &self.established)
            .field("released", &self.released)
            .finish_non_exhaustive()
    }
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
            started: stack.now(),
            finished: None,
            released: false,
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

    /// Fait passer les octets entre la connexion TCP et la session. À
    /// appeler à chaque tour, jusqu'à [`Self::is_released`] : c'est ce qui
    /// rend la place TCP d'une session finie.
    pub fn poll(&mut self, stack: &mut Stack) {
        if self.released {
            return;
        }
        if matches!(self.state(), TlsState::Connecting | TlsState::Handshaking)
            && stack.now().millis_since(self.started) >= HANDSHAKE_TIMEOUT_MS
        {
            self.session.timed_out();
            self.cut(stack);
            return;
        }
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
                Err(_) => {
                    // TCP est mort : ce qui restait à dire ne partira pas.
                    self.session.transport_lost();
                    self.unsent.clear();
                }
            }
        }
        if matches!(stack.tcp_state(self.tcp), TcpState::Closed) {
            // Fermée avant le `close_notify` du serveur : la réponse n'est
            // pas sûre d'être entière.
            self.session.transport_lost();
            self.unsent.clear();
        }
        if matches!(self.state(), TlsState::Closed | TlsState::Failed(_)) {
            if self.unsent.is_empty() {
                stack.tcp_close(self.tcp);
                self.released = true;
            } else {
                // L'alerte ou le `close_notify` attend que le serveur
                // lise : pas au-delà du délai de grâce.
                let since = *self.finished.get_or_insert(stack.now());
                if stack.now().millis_since(since) >= TCP_CLOSE_GRACE_MS {
                    self.cut(stack);
                }
            }
        }
    }

    /// Coupe la connexion TCP (RST) et rend sa place.
    fn cut(&mut self, stack: &mut Stack) {
        self.unsent.clear();
        stack.tcp_abort(self.tcp);
        self.released = true;
    }

    /// Abandonne la connexion tout de suite : la session, si elle n'était
    /// pas finie, échoue ([`TlsError::Protocol`]) ; la connexion TCP est
    /// coupée (RST) et sa place rendue au prochain tour de la pile. Le
    /// texte clair déjà reçu reste lisible. Pour l'échéance de l'appelant,
    /// ou avant de lâcher une connexion qu'il ne mènera plus.
    pub fn abort(&mut self, stack: &mut Stack) {
        if !self.released {
            self.session.transport_lost();
            self.cut(stack);
        }
    }

    /// Vrai une fois la place TCP rendue : [`Self::poll`] n'a plus rien à
    /// faire.
    #[must_use]
    pub fn is_released(&self) -> bool {
        self.released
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
