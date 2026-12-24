//! Une session TLS sans entrée-sortie : `UnbufferedClientConnection` de
//! `rustls`, des tampons, et un état lisible.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::plain::Plain;
use rustls::client::UnbufferedClientConnection;
use rustls::pki_types::ServerName;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, InsufficientSizeError};
use rustls::{CertificateError, ClientConfig};

/// Taille de départ du tampon où `rustls` écrit un enregistrement : un
/// enregistrement TLS plein et son surcoût. Agrandi si `rustls` le
/// demande.
const RECORD_ROOM: usize = 16 * 1024 + 256;
/// Texte clair chiffré d'un coup, au plus : un enregistrement plein.
const PLAIN_CHUNK: usize = 16 * 1024;
/// Texte clair reçu et pas encore lu au-delà duquel [`crate::TlsStream`]
/// cesse de lire la connexion TCP : la fenêtre TCP se ferme, le serveur
/// attend. Sans cette borne, un serveur qui envoie sans fin remplirait la
/// mémoire d'un lecteur lent.
pub const PLAIN_BACKLOG: usize = 64 * 1024;
/// Octets chiffrés reçus que la session garde au plus sans que `rustls`
/// les ait rendus : le plus grand message de poignée de main qu'il accepte
/// (64 Kio et son en-tête) et un enregistrement plein. `rustls` garde
/// dans le tampon de l'appelant chaque enregistrement d'un message
/// incomplet, en-têtes et étiquettes compris : livré octet par octet, un
/// message de 64 Kio ferait tenir 393 Kio en clair, 1,5 Mio chiffré. Au-delà
/// de cette borne la session échoue ([`TlsError::Protocol`]) : un serveur
/// qui émiette un grand message en enregistrements de moins d'une centaine
/// d'octets est refusé.
pub const INCOMING_LIMIT: usize = 0xffff + 4 + RECORD_ROOM;
/// Le plus haut du tas d'une session avec un serveur honnête à chaîne
/// courte (racine, intermédiaire, feuille en Ed25519, listes de révocation
/// ou non) dont le client lit la réponse à mesure : mesuré à 21 Kio (essai
/// `a_strict_session_is_measured`), 7 Kio session ouverte, rien après. Ce
/// n'est PAS une borne : voir [`SESSION_HEAP_MAX`].
pub const SESSION_HEAP_TYPICAL: usize = 32 << 10;
/// Le plus haut du tas d'une session, quoi qu'envoie le serveur, pour un
/// appelant qui donne les octets reçus par morceaux de 4 Kio au plus et
/// cesse au-delà de [`PLAIN_BACKLOG`] (ce que fait [`crate::TlsStream`]) et
/// qui prend à chaque tour ce qu'il y a à envoyer. Mesuré, en octets
/// demandés à l'allocateur : 194 Kio pour le plus grand message de poignée
/// de main tenu incomplet (`the_largest_handshake_message_is_held_within_the_bound`,
/// `a_handshake_in_crumbs_is_cut_short`), 149 Kio pour un client inondé qui
/// ne lit rien (`a_flooded_idle_session_is_measured`). Les deux tampons
/// pleins ensemble (texte clair en attente et grand message d'après la
/// poignée de main, incomplet) ne sont pas mesurés, faute d'un serveur
/// d'essai qui le fasse ; par leurs bornes — chacun au plus sa limite, un
/// morceau et un enregistrement, doublé par la croissance du `Vec`, plus
/// l'ancien bloc pendant une recopie — ils tiennent sous cette constante.
/// Ni la fragmentation ni les en-têtes de bloc de l'allocateur réel ne
/// sont comptés.
pub const SESSION_HEAP_MAX: usize = 512 << 10;
/// Enregistrements tirés au plus de `rustls` après un échec : l'alerte
/// fatale en est un ; la borne garde la boucle finie.
const FLUSH_LIMIT: usize = 8;

/// Pourquoi une session a échoué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    /// Le nom du serveur n'est ni un nom DNS ni une adresse valable.
    BadServerName,
    /// `rustls` refuse la configuration.
    Config,
    /// Le certificat du serveur a expiré (ou n'est pas encore valable).
    CertificateExpired,
    /// Le certificat du serveur ne remonte à aucune racine connue.
    UnknownIssuer,
    /// Le certificat du serveur n'est pas au nom demandé.
    WrongName,
    /// Le certificat est refusé pour une autre raison (signature,
    /// encodage, extension…).
    BadCertificate,
    /// Le certificat du serveur, ou un intermédiaire, est révoqué par la
    /// liste de son émetteur (alerte `certificate_revoked`).
    Revoked,
    /// Aucune liste ne fait autorité pour un certificat de la chaîne, et
    /// la politique est [`crate::RevocationPolicy::Strict`] (`unknown_ca`).
    RevocationUnknown,
    /// La liste de l'émetteur est périmée : sa prochaine mise à jour est
    /// passée (`unknown_ca`).
    RevocationListExpired,
    /// La liste de l'émetteur ne porte pas sa signature, ou il n'a pas le
    /// droit de signer des listes (`handshake_failure`).
    BadRevocationList,
    /// Une liste donnée a été refusée à son entrée : la configuration
    /// n'est pas faite (rang de la liste et raison).
    RevocationListRefused(crate::CrlRefusal),
    /// Une liste de l'émetteur d'un certificat présenté est émise dans le
    /// futur, au-delà de [`crate::CRL_CLOCK_SKEW`] (`access_denied`) :
    /// horloge en retard, ou autorité qui antidate mal.
    RevocationListNotYetValid,
    /// Le serveur a mis fin par une alerte.
    PeerAlert,
    /// La session n'était pas ouverte à l'échéance de
    /// [`crate::HANDSHAKE_TIMEOUT_MS`] : serveur injoignable ou muet.
    TimedOut,
    /// Le protocole a été violé, ou la connexion TCP a cédé.
    Protocol,
}

impl TlsError {
    fn from_rustls(error: &rustls::Error) -> Self {
        match error {
            rustls::Error::InvalidCertificate(certificate) => match certificate {
                CertificateError::Expired
                | CertificateError::ExpiredContext { .. }
                | CertificateError::NotValidYet
                | CertificateError::NotValidYetContext { .. } => Self::CertificateExpired,
                CertificateError::UnknownIssuer => Self::UnknownIssuer,
                CertificateError::NotValidForName
                | CertificateError::NotValidForNameContext { .. } => Self::WrongName,
                CertificateError::Revoked => Self::Revoked,
                CertificateError::UnknownRevocationStatus => Self::RevocationUnknown,
                // Seul `verifier::RevocationVerifier` la rend.
                CertificateError::ApplicationVerificationFailure => Self::RevocationListNotYetValid,
                CertificateError::ExpiredRevocationList
                | CertificateError::ExpiredRevocationListContext { .. } => {
                    Self::RevocationListExpired
                }
                _ => Self::BadCertificate,
            },
            rustls::Error::InvalidCertRevocationList(_) => Self::BadRevocationList,
            rustls::Error::AlertReceived(_) => Self::PeerAlert,
            _ => Self::Protocol,
        }
    }
}

/// Où en est une session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsState {
    /// La connexion TCP s'ouvre (seulement pour [`crate::TlsStream`]).
    Connecting,
    /// Poignée de main en cours.
    Handshaking,
    /// Poignée de main finie, certificat accepté : le texte clair passe.
    Open,
    /// Le serveur a fermé proprement (`close_notify`), ou nous : cet état
    /// seul ne dit pas lequel. Pour savoir si le serveur a dit sa fin
    /// (une réponse sans cadrage est-elle entière ?), voir
    /// [`TlsSession::peer_closed`].
    Closed,
    /// Échec ; la session ne sert plus.
    Failed(TlsError),
}

/// Une session TLS 1.3 côté client, sans entrée-sortie : l'appelant donne
/// les octets reçus ([`Self::received`]), envoie ceux que rend
/// [`Self::take_outgoing`], écrit et lit le texte clair.
pub struct TlsSession {
    conn: UnbufferedClientConnection,
    /// Octets chiffrés reçus, pas encore traités.
    incoming: Vec<u8>,
    /// Octets chiffrés à envoyer.
    outgoing: Vec<u8>,
    /// Texte clair reçu, pas encore lu.
    plain_in: Plain,
    /// Texte clair écrit, pas encore chiffré.
    plain_out: Plain,
    /// Fermeture demandée, pas encore envoyée.
    closing: bool,
    /// Le `close_notify` du serveur a été reçu.
    peer_closed: bool,
    state: TlsState,
}

impl core::fmt::Debug for TlsSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TlsSession")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl TlsSession {
    /// Une session vers `server_name` (nom DNS ou adresse), qui commence
    /// aussitôt sa poignée de main (premier message dans
    /// [`Self::take_outgoing`]).
    ///
    /// # Errors
    /// [`TlsError::BadServerName`] ; [`TlsError::Config`] si `rustls`
    /// refuse d'ouvrir la session.
    pub fn new(config: Arc<ClientConfig>, server_name: &str) -> Result<Self, TlsError> {
        let name = ServerName::try_from(server_name)
            .map_err(|_| TlsError::BadServerName)?
            .to_owned();
        let conn = UnbufferedClientConnection::new(config, name).map_err(|_| TlsError::Config)?;
        let mut session = Self {
            conn,
            incoming: Vec::new(),
            outgoing: Vec::new(),
            plain_in: Plain::new(),
            plain_out: Plain::new(),
            closing: false,
            peer_closed: false,
            state: TlsState::Handshaking,
        };
        session.process();
        Ok(session)
    }

    /// Où en est la session.
    #[must_use]
    pub fn state(&self) -> TlsState {
        self.state
    }

    /// Octets de texte clair reçus, pas encore lus.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.plain_in.len()
    }

    /// Vrai si le serveur a fermé **proprement** : son `close_notify`,
    /// authentifié, a été reçu ; tout ce qu'il a envoyé est donc arrivé.
    /// Faux si la session a fini autrement : connexion coupée (ce que
    /// quiconque sur le chemin peut provoquer), échec, ou fermeture de
    /// notre côté avant que le serveur ait dit la sienne. C'est la
    /// réponse à donner à `Response::end_of_stream` de `tourmaline-http`.
    #[must_use]
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Octets chiffrés reçus du serveur. À l'appelant de ne plus en donner
    /// tant que [`Self::pending`] dépasse [`PLAIN_BACKLOG`], et de les donner
    /// par petits morceaux : tout `tls` est tenu le temps de l'appel. Si
    /// `rustls` en garde ensuite plus d'[`INCOMING_LIMIT`] (message de
    /// poignée de main émietté), la session échoue — sans alerte TLS : rien
    /// n'est envoyé au serveur, la connexion est simplement à couper.
    pub fn received(&mut self, tls: &[u8]) {
        if self.is_live() {
            self.incoming.extend_from_slice(tls);
            self.process();
            // `rustls` attend la suite d'un message et garde tout ce qu'il
            // en a reçu : pas au-delà de la borne.
            if self.is_live() && self.incoming.len() > INCOMING_LIMIT {
                self.incoming = Vec::new();
                self.state = TlsState::Failed(TlsError::Protocol);
            }
        }
    }

    /// Les octets chiffrés à envoyer au serveur, dans l'ordre.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outgoing)
    }

    /// Écrit du texte clair : chiffré dès que la session est ouverte.
    pub fn write(&mut self, plain: &[u8]) {
        if self.is_live() && !self.closing {
            self.plain_out.push(plain);
            self.process();
        }
    }

    /// Lit le texte clair reçu dans `out` ; rend le nombre d'octets lus.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let from = self.plain_in.head(out.len());
        let n = from.len();
        if let Some(to) = out.get_mut(..n) {
            to.copy_from_slice(from);
        }
        self.plain_in.consume(n);
        n
    }

    /// Ferme la session (`close_notify`, après le texte déjà écrit).
    pub fn close(&mut self) {
        if self.is_live() {
            self.closing = true;
            self.process();
        }
    }

    /// La connexion porteuse a cédé : la session échoue, sauf si elle était
    /// déjà finie.
    pub fn transport_lost(&mut self) {
        if self.is_live() {
            self.state = TlsState::Failed(TlsError::Protocol);
        }
    }

    /// L'échéance de la poignée de main est passée.
    pub(crate) fn timed_out(&mut self) {
        if self.is_live() {
            self.state = TlsState::Failed(TlsError::TimedOut);
        }
    }

    fn is_live(&self) -> bool {
        matches!(self.state, TlsState::Handshaking | TlsState::Open)
    }

    /// Échec : la session ne sert plus, mais l'alerte fatale que `rustls`
    /// a mise en file (`bad_certificate`, `certificate_expired`,
    /// `unknown_ca`… ; RFC 8446, § 6) part avant la fermeture.
    fn fail(&mut self, error: &rustls::Error) {
        self.state = TlsState::Failed(TlsError::from_rustls(error));
        self.flush_alert();
    }

    /// Tire de `rustls` les enregistrements encore en file (l'alerte).
    /// `rustls` n'est rappelé que tant qu'il a de quoi envoyer : il rend
    /// alors sa file avant de lire quoi que ce soit, et ne désencadre plus
    /// les octets reçus — qui, hostiles, lui feraient émettre une seconde
    /// alerte fatale (assertion de `rustls` en construction de débogage).
    /// Le tampon reçu est celui que `rustls` connaît déjà : son
    /// désencadreur y compte ses positions.
    fn flush_alert(&mut self) {
        for _ in 0..FLUSH_LIMIT {
            if !self.conn.wants_write() {
                return;
            }
            let status = self.conn.process_tls_records(&mut self.incoming);
            let discard = status.discard;
            let encoded = match status.state {
                Ok(ConnectionState::EncodeTlsData(mut encode)) => {
                    write_record(&mut self.outgoing, |room| encode.encode(room)).is_ok()
                }
                _ => false,
            };
            self.incoming.drain(..discard.min(self.incoming.len()));
            if !encoded {
                return;
            }
        }
    }

    /// Mène la machine de `rustls` tant qu'elle avance.
    fn process(&mut self) {
        while self.is_live() && self.step() {}
    }

    /// Un pas de la machine ; faux quand il faut attendre des octets ou du
    /// texte à envoyer.
    fn step(&mut self) -> bool {
        let status = self.conn.process_tls_records(&mut self.incoming);
        let discard = status.discard;
        // Un échec n'est traité qu'après l'abandon des octets consommés :
        // `rustls` en a besoin pour rendre ensuite son alerte.
        let mut failure = None;
        let progress = match status.state {
            Err(error) => {
                failure = Some(error);
                false
            }
            Ok(ConnectionState::ReadTraffic(mut traffic)) => {
                while let Some(record) = traffic.next_record() {
                    match record {
                        Ok(record) => self.plain_in.push(record.payload),
                        Err(error) => {
                            failure = Some(error);
                            break;
                        }
                    }
                }
                failure.is_none()
            }
            Ok(ConnectionState::EncodeTlsData(mut encode)) => {
                match write_record(&mut self.outgoing, |room| encode.encode(room)) {
                    Ok(()) => true,
                    Err(()) => {
                        self.state = TlsState::Failed(TlsError::Protocol);
                        false
                    }
                }
            }
            Ok(ConnectionState::TransmitTlsData(transmit)) => {
                // Les octets sont déjà dans `outgoing` : l'appelant les
                // enverra dans l'ordre.
                transmit.done();
                true
            }
            Ok(ConnectionState::WriteTraffic(mut write)) => {
                self.state = TlsState::Open;
                let mut progress = false;
                while !self.plain_out.is_empty() {
                    let chunk = self.plain_out.head(PLAIN_CHUNK);
                    let n = chunk.len();
                    if encrypt_record(&mut self.outgoing, |room| write.encrypt(chunk, room))
                        .is_err()
                    {
                        self.state = TlsState::Failed(TlsError::Protocol);
                        return false;
                    }
                    self.plain_out.consume(n);
                    progress = true;
                }
                if self.closing {
                    if encrypt_record(&mut self.outgoing, |room| write.queue_close_notify(room))
                        .is_err()
                    {
                        self.state = TlsState::Failed(TlsError::Protocol);
                        return false;
                    }
                    self.state = TlsState::Closed;
                    return false;
                }
                // Rien de plus à écrire : on attend des octets reçus.
                progress && discard > 0
            }
            Ok(ConnectionState::PeerClosed) => {
                self.peer_closed = true;
                self.state = TlsState::Closed;
                false
            }
            Ok(ConnectionState::Closed) => {
                self.state = TlsState::Closed;
                false
            }
            // `BlockedHandshake` : il faut des octets du serveur ; un client
            // ne reçoit pas de données précoces.
            Ok(_) => false,
        };
        self.incoming.drain(..discard.min(self.incoming.len()));
        if let Some(error) = failure {
            self.fail(&error);
            return false;
        }
        progress || discard > 0
    }
}

/// Écrit un enregistrement par `encode` au bout de `out`, en agrandissant
/// la place autant que `rustls` le demande.
fn write_record(
    out: &mut Vec<u8>,
    mut encode: impl FnMut(&mut [u8]) -> Result<usize, EncodeError>,
) -> Result<(), ()> {
    let mut room = vec![0u8; RECORD_ROOM];
    loop {
        match encode(&mut room) {
            Ok(n) => {
                out.extend_from_slice(room.get(..n).ok_or(())?);
                return Ok(());
            }
            Err(EncodeError::InsufficientSize(InsufficientSizeError { required_size }))
                if required_size > room.len() =>
            {
                room.resize(required_size, 0);
            }
            Err(_) => return Err(()),
        }
    }
}

/// Comme [`write_record`], pour un enregistrement chiffré.
fn encrypt_record(
    out: &mut Vec<u8>,
    mut encrypt: impl FnMut(&mut [u8]) -> Result<usize, EncryptError>,
) -> Result<(), ()> {
    let mut room = vec![0u8; RECORD_ROOM];
    loop {
        match encrypt(&mut room) {
            Ok(n) => {
                out.extend_from_slice(room.get(..n).ok_or(())?);
                return Ok(());
            }
            Err(EncryptError::InsufficientSize(InsufficientSizeError { required_size }))
                if required_size > room.len() =>
            {
                room.resize(required_size, 0);
            }
            Err(_) => return Err(()),
        }
    }
}
