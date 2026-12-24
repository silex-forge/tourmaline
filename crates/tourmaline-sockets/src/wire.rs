//! Les trames : une par message du noyau (au plus [`FRAME_MAX`] octets),
//! lue comme une donnée hostile **dans les deux sens**.
//!
//! Trame : en-tête de [`HEADER`] octets — code (`u8`), version
//! ([`VERSION`]), deux octets nuls, argument (`u32` petit-boutiste) — puis
//! le corps. Tout écart est refusé : code inconnu, version autre, octets
//! réservés non nuls, corps de la mauvaise taille, valeur hors bornes. Un
//! refus ne panique jamais et ne lit jamais hors de la trame. Une trame
//! acceptée n'a **qu'une écriture** : la réécrire rend les mêmes octets.

use core::net::Ipv4Addr;

use tourmaline_policy::{Code, HostName, Protocol};

/// Octets d'une trame, au plus : ceux d'un message de Basalte.
pub const FRAME_MAX: usize = 256;
/// Octets de l'en-tête.
pub const HEADER: usize = 8;
/// Version du protocole.
pub const VERSION: u8 = 1;
/// Étiquette du protocole dans le mot `info` de Basalte : « NET1 ».
pub const PROTOCOL: u32 = u32::from_le_bytes(*b"NET1");
/// Octets d'un nom à résoudre, au plus : ce qui tient dans une trame.
/// Un manifeste qui nomme un hôte plus long est refusé par
/// [`crate::check_manifest`] : il ne pourrait jamais être demandé.
pub const NAME_MAX: usize = FRAME_MAX - HEADER;
/// Octets d'un datagramme UDP, au plus : ce qui tient dans une trame
/// Ethernet de 1 500 octets sans fragmenter (1 500 − 20 − 8).
pub const DATAGRAM_MAX: u16 = 1_472;
/// Profondeur d'une écoute, au plus.
pub const BACKLOG_MAX: u8 = 8;
/// Adresses d'une réponse de résolution, au plus.
pub const ADDRESSES_MAX: usize = 8;

/// Le numéro d'une prise, donné par le service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketId(pub u32);

/// Une moitié de connexion, pour `Shutdown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Half {
    /// Ne plus lire.
    Read,
    /// Ne plus écrire (`FIN`).
    Write,
}

/// Une demande de l'application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// Les adresses d'un nom (bien formé, [`NAME_MAX`] octets au plus).
    Resolve {
        /// Le nom.
        name: &'a str,
    },
    /// Une prise neuve ; ses mémoires accompagnent le message.
    Open {
        /// TCP ou UDP.
        protocol: Protocol,
    },
    /// Connecter une prise TCP.
    Connect {
        /// La prise.
        socket: SocketId,
        /// L'adresse du pair.
        address: Ipv4Addr,
        /// Le port du pair, jamais 0.
        port: u16,
    },
    /// Écouter sur un port local.
    Listen {
        /// La prise.
        socket: SocketId,
        /// Le port local, jamais 0.
        port: u16,
        /// Connexions en attente, de 1 à [`BACKLOG_MAX`].
        backlog: u8,
    },
    /// Prendre une connexion arrivée ; les mémoires de la nouvelle prise
    /// accompagnent le message.
    Accept {
        /// La prise qui écoute.
        socket: SocketId,
    },
    /// Envoyer le datagramme posé dans la mémoire de la prise UDP.
    SendTo {
        /// La prise.
        socket: SocketId,
        /// L'adresse du pair.
        address: Ipv4Addr,
        /// Le port du pair, jamais 0.
        port: u16,
        /// Octets du datagramme, [`DATAGRAM_MAX`] au plus.
        length: u16,
    },
    /// Fermer une moitié de connexion.
    Shutdown {
        /// La prise.
        socket: SocketId,
        /// La moitié.
        half: Half,
    },
    /// Rendre une prise.
    Close {
        /// La prise.
        socket: SocketId,
    },
    /// L'adresse de la machine et l'état du lien.
    Info,
    /// Où en est une prise TCP connectée ou en cours de connexion : la
    /// réponse est [`Reply::State`]. C'est **la** façon de savoir si un
    /// `Connect` a réussi : la notification du service dit seulement
    /// « quelque chose a changé ».
    Status {
        /// La prise.
        socket: SocketId,
    },
}

/// Pourquoi une connexion a échoué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Le pair a refusé (`RST`).
    Refused,
    /// Le délai est passé sans réponse.
    TimedOut,
    /// Le pair est injoignable (pas de route, pas de voisin).
    Unreachable,
}

impl Reason {
    /// Toutes les raisons, dans l'ordre de leurs numéros (1 à 3).
    pub const ALL: [Self; 3] = [Self::Refused, Self::TimedOut, Self::Unreachable];

    /// Le numéro stable de la raison.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Refused => 1,
            Self::TimedOut => 2,
            Self::Unreachable => 3,
        }
    }

    /// La raison d'un numéro ; `None` s'il est inconnu.
    #[must_use]
    pub fn from_number(number: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|reason| reason.number() == number)
    }
}

/// Où en est une connexion, vue par l'application ([`Reply::State`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// La connexion est demandée, pas encore établie.
    Connecting,
    /// La connexion est établie.
    Connected,
    /// La connexion n'a pas pu s'établir.
    Failed(Reason),
    /// La connexion, établie, a fini.
    Closed,
}

/// Un échec qui n'est pas un refus de politique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Ce numéro n'est pas une prise de ce client.
    BadSocket,
    /// La prise n'est pas dans l'état que la demande suppose.
    BadState,
    /// Le port local est déjà pris.
    PortInUse,
    /// Le nom n'existe pas.
    NoSuchName,
    /// Pas de lien, pas de bail ou pas de serveur de noms.
    Unreachable,
    /// La demande n'a pas pu être lue.
    Malformed,
}

impl Failure {
    /// Tous les échecs, dans l'ordre de leurs numéros (1 à 6).
    pub const ALL: [Self; 6] = [
        Self::BadSocket,
        Self::BadState,
        Self::PortInUse,
        Self::NoSuchName,
        Self::Unreachable,
        Self::Malformed,
    ];

    /// Le numéro stable de l'échec.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::BadSocket => 1,
            Self::BadState => 2,
            Self::PortInUse => 3,
            Self::NoSuchName => 4,
            Self::Unreachable => 5,
            Self::Malformed => 6,
        }
    }

    /// L'échec d'un numéro ; `None` s'il est inconnu.
    #[must_use]
    pub fn from_number(number: u8) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|failure| failure.number() == number)
    }
}

/// Une à [`ADDRESSES_MAX`] adresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addresses {
    /// Les adresses ; les places libres valent `0.0.0.0`.
    list: [Ipv4Addr; ADDRESSES_MAX],
    count: usize,
}

impl Addresses {
    /// Ces adresses ; `None` s'il n'y en a aucune ou trop.
    #[must_use]
    pub fn new(addresses: &[Ipv4Addr]) -> Option<Self> {
        let mut list = [Ipv4Addr::UNSPECIFIED; ADDRESSES_MAX];
        if addresses.is_empty() {
            return None;
        }
        list.get_mut(..addresses.len())?.copy_from_slice(addresses);
        Some(Self {
            list,
            count: addresses.len(),
        })
    }

    /// Les adresses.
    #[must_use]
    pub fn as_slice(&self) -> &[Ipv4Addr] {
        self.list.get(..self.count).unwrap_or(&[])
    }
}

/// Une réponse du service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// C'est fait (`Connect` : c'est parti, la suite vient par
    /// notification).
    Done,
    /// Les adresses du nom et leur durée de vie.
    Resolved {
        /// Les adresses.
        addresses: Addresses,
        /// Durée de vie, en secondes.
        ttl_s: u32,
    },
    /// La prise ouverte.
    Opened {
        /// Son numéro.
        socket: SocketId,
    },
    /// Une connexion arrivée.
    Accepted {
        /// La nouvelle prise.
        socket: SocketId,
        /// L'adresse du pair.
        address: Ipv4Addr,
        /// Le port du pair, jamais 0.
        port: u16,
    },
    /// Aucune connexion n'attend.
    WouldBlock,
    /// L'adresse de la machine et l'état du lien.
    Info {
        /// L'adresse, s'il y a un bail.
        address: Option<Ipv4Addr>,
        /// Le lien est monté.
        link_up: bool,
    },
    /// Où en est la prise ([`Request::Status`]).
    State(Status),
    /// La politique refuse : le code stable de `tourmaline-policy`.
    Refused(Code),
    /// Un autre échec.
    Failed(Failure),
}

/// Pourquoi une trame est refusée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Plus courte que l'en-tête.
    Short,
    /// Plus longue que [`FRAME_MAX`].
    Long,
    /// Une autre version du protocole.
    Version,
    /// Des octets réservés non nuls.
    Reserved,
    /// Un code inconnu.
    Code,
    /// Un argument hors bornes.
    Argument,
    /// Un corps de la mauvaise taille ou au contenu refusé.
    Body,
}

mod code {
    pub(super) const RESOLVE: u8 = 1;
    pub(super) const OPEN: u8 = 2;
    pub(super) const CONNECT: u8 = 3;
    pub(super) const LISTEN: u8 = 4;
    pub(super) const ACCEPT: u8 = 5;
    pub(super) const SEND_TO: u8 = 6;
    pub(super) const SHUTDOWN: u8 = 7;
    pub(super) const CLOSE: u8 = 8;
    pub(super) const INFO: u8 = 9;
    pub(super) const STATUS: u8 = 10;

    pub(super) const DONE: u8 = 0x80;
    pub(super) const RESOLVED: u8 = 0x81;
    pub(super) const OPENED: u8 = 0x82;
    pub(super) const ACCEPTED: u8 = 0x83;
    pub(super) const WOULD_BLOCK: u8 = 0x84;
    pub(super) const INFO_REPLY: u8 = 0x85;
    pub(super) const REFUSED: u8 = 0x86;
    pub(super) const FAILED: u8 = 0x87;
    pub(super) const STATE: u8 = 0x88;
}

/// Bit « lien monté » de l'argument de la réponse `Info`.
const INFO_LINK_UP: u32 = 1;
/// Bit « adresse présente » de l'argument de la réponse `Info`.
const INFO_ADDRESS: u32 = 2;
/// Les bits connus de l'argument de la réponse `Info`.
const INFO_BITS: u32 = 3;

/// Une trame ouverte : code, argument, corps.
struct Frame<'a> {
    code: u8,
    argument: u32,
    body: &'a [u8],
}

fn open(frame: &[u8]) -> Result<Frame<'_>, WireError> {
    if frame.len() > FRAME_MAX {
        return Err(WireError::Long);
    }
    let (head, body) = frame
        .split_first_chunk::<HEADER>()
        .ok_or(WireError::Short)?;
    let [code, version, r0, r1, a0, a1, a2, a3] = *head;
    if version != VERSION {
        return Err(WireError::Version);
    }
    if r0 != 0 || r1 != 0 {
        return Err(WireError::Reserved);
    }
    Ok(Frame {
        code,
        argument: u32::from_le_bytes([a0, a1, a2, a3]),
        body,
    })
}

fn close(
    out: &mut [u8; FRAME_MAX],
    code: u8,
    argument: u32,
    body: &[u8],
) -> Result<usize, WireError> {
    let (head, rest) = out.split_at_mut(HEADER);
    let room = rest.get_mut(..body.len()).ok_or(WireError::Body)?;
    let [a0, a1, a2, a3] = argument.to_le_bytes();
    head.copy_from_slice(&[code, VERSION, 0, 0, a0, a1, a2, a3]);
    room.copy_from_slice(body);
    Ok(HEADER.saturating_add(body.len()))
}

/// Une adresse et un port non nul, en six octets.
fn endpoint(body: &[u8]) -> Result<(Ipv4Addr, u16), WireError> {
    let [a, b, c, d, p0, p1] = *<&[u8; 6]>::try_from(body).map_err(|_| WireError::Body)?;
    let port = u16::from_le_bytes([p0, p1]);
    if port == 0 {
        return Err(WireError::Body);
    }
    Ok((Ipv4Addr::new(a, b, c, d), port))
}

fn endpoint_bytes(address: Ipv4Addr, port: u16) -> Result<[u8; 6], WireError> {
    if port == 0 {
        return Err(WireError::Body);
    }
    let [a, b, c, d] = address.octets();
    let [p0, p1] = port.to_le_bytes();
    Ok([a, b, c, d, p0, p1])
}

/// Vrai si `name` peut être demandé : bien formé, et dans une trame.
fn sound_name(name: &str) -> bool {
    name.len() <= NAME_MAX && HostName::new(name).is_some()
}

/// L'argument nul des demandes et réponses qui n'en ont pas.
fn no_argument(argument: u32) -> Result<(), WireError> {
    if argument == 0 {
        Ok(())
    } else {
        Err(WireError::Argument)
    }
}

fn no_body(body: &[u8]) -> Result<(), WireError> {
    if body.is_empty() {
        Ok(())
    } else {
        Err(WireError::Body)
    }
}

impl<'a> Request<'a> {
    /// Le code de la demande sur le fil.
    pub(crate) const fn code(&self) -> u8 {
        match self {
            Self::Resolve { .. } => code::RESOLVE,
            Self::Open { .. } => code::OPEN,
            Self::Connect { .. } => code::CONNECT,
            Self::Listen { .. } => code::LISTEN,
            Self::Accept { .. } => code::ACCEPT,
            Self::SendTo { .. } => code::SEND_TO,
            Self::Shutdown { .. } => code::SHUTDOWN,
            Self::Close { .. } => code::CLOSE,
            Self::Info => code::INFO,
            Self::Status { .. } => code::STATUS,
        }
    }

    /// Lit une demande.
    ///
    /// # Errors
    /// [`WireError`] : la trame n'est pas une demande bien formée.
    pub fn decode(frame: &'a [u8]) -> Result<Self, WireError> {
        let Frame {
            code,
            argument,
            body,
        } = open(frame)?;
        let socket = SocketId(argument);
        match code {
            code::RESOLVE => {
                no_argument(argument)?;
                let name = core::str::from_utf8(body).map_err(|_| WireError::Body)?;
                if !sound_name(name) {
                    return Err(WireError::Body);
                }
                Ok(Self::Resolve { name })
            }
            code::OPEN => {
                no_body(body)?;
                let protocol = match argument {
                    1 => Protocol::Tcp,
                    2 => Protocol::Udp,
                    _ => return Err(WireError::Argument),
                };
                Ok(Self::Open { protocol })
            }
            code::CONNECT => {
                let (address, port) = endpoint(body)?;
                Ok(Self::Connect {
                    socket,
                    address,
                    port,
                })
            }
            code::LISTEN => {
                let [p0, p1, backlog, pad] =
                    *<&[u8; 4]>::try_from(body).map_err(|_| WireError::Body)?;
                let port = u16::from_le_bytes([p0, p1]);
                if port == 0 || pad != 0 || backlog == 0 || backlog > BACKLOG_MAX {
                    return Err(WireError::Body);
                }
                Ok(Self::Listen {
                    socket,
                    port,
                    backlog,
                })
            }
            code::ACCEPT => {
                no_body(body)?;
                Ok(Self::Accept { socket })
            }
            code::SEND_TO => {
                let (to, length) = body.split_at_checked(6).ok_or(WireError::Body)?;
                let (address, port) = endpoint(to)?;
                let length = <[u8; 2]>::try_from(length).map_err(|_| WireError::Body)?;
                let length = u16::from_le_bytes(length);
                if length > DATAGRAM_MAX {
                    return Err(WireError::Body);
                }
                Ok(Self::SendTo {
                    socket,
                    address,
                    port,
                    length,
                })
            }
            code::SHUTDOWN => {
                let half = match body {
                    [1] => Half::Read,
                    [2] => Half::Write,
                    _ => return Err(WireError::Body),
                };
                Ok(Self::Shutdown { socket, half })
            }
            code::CLOSE => {
                no_body(body)?;
                Ok(Self::Close { socket })
            }
            code::INFO => {
                no_argument(argument)?;
                no_body(body)?;
                Ok(Self::Info)
            }
            code::STATUS => {
                no_body(body)?;
                Ok(Self::Status { socket })
            }
            _ => Err(WireError::Code),
        }
    }

    /// Écrit la demande dans `out` ; rend sa longueur. Ce que
    /// [`Request::decode`] refuserait n'est pas écrit.
    ///
    /// # Errors
    /// [`WireError`] : la demande porte une valeur hors bornes.
    pub fn encode(&self, out: &mut [u8; FRAME_MAX]) -> Result<usize, WireError> {
        match *self {
            Self::Resolve { name } => {
                if !sound_name(name) {
                    return Err(WireError::Body);
                }
                close(out, code::RESOLVE, 0, name.as_bytes())
            }
            Self::Open { protocol } => {
                let argument = match protocol {
                    Protocol::Tcp => 1,
                    Protocol::Udp => 2,
                };
                close(out, code::OPEN, argument, &[])
            }
            Self::Connect {
                socket,
                address,
                port,
            } => close(
                out,
                code::CONNECT,
                socket.0,
                &endpoint_bytes(address, port)?,
            ),
            Self::Listen {
                socket,
                port,
                backlog,
            } => {
                if port == 0 || backlog == 0 || backlog > BACKLOG_MAX {
                    return Err(WireError::Body);
                }
                let [p0, p1] = port.to_le_bytes();
                close(out, code::LISTEN, socket.0, &[p0, p1, backlog, 0])
            }
            Self::Accept { socket } => close(out, code::ACCEPT, socket.0, &[]),
            Self::SendTo {
                socket,
                address,
                port,
                length,
            } => {
                if length > DATAGRAM_MAX {
                    return Err(WireError::Body);
                }
                let [a, b, c, d, p0, p1] = endpoint_bytes(address, port)?;
                let [l0, l1] = length.to_le_bytes();
                close(out, code::SEND_TO, socket.0, &[a, b, c, d, p0, p1, l0, l1])
            }
            Self::Shutdown { socket, half } => {
                let half = match half {
                    Half::Read => 1,
                    Half::Write => 2,
                };
                close(out, code::SHUTDOWN, socket.0, &[half])
            }
            Self::Close { socket } => close(out, code::CLOSE, socket.0, &[]),
            Self::Info => close(out, code::INFO, 0, &[]),
            Self::Status { socket } => close(out, code::STATUS, socket.0, &[]),
        }
    }
}

impl Reply {
    /// Lit une réponse.
    ///
    /// # Errors
    /// [`WireError`] : la trame n'est pas une réponse bien formée.
    pub fn decode(frame: &[u8]) -> Result<Self, WireError> {
        let Frame {
            code,
            argument,
            body,
        } = open(frame)?;
        let small = u8::try_from(argument).map_err(|_| WireError::Argument);
        match code {
            code::DONE => {
                no_argument(argument)?;
                no_body(body)?;
                Ok(Self::Done)
            }
            code::RESOLVED => {
                let (quads, rest) = body.as_chunks::<4>();
                if !rest.is_empty() {
                    return Err(WireError::Body);
                }
                let mut list = [Ipv4Addr::UNSPECIFIED; ADDRESSES_MAX];
                let room = list.get_mut(..quads.len()).ok_or(WireError::Body)?;
                for (slot, quad) in room.iter_mut().zip(quads) {
                    *slot = Ipv4Addr::from(*quad);
                }
                let addresses = Addresses::new(list.get(..quads.len()).unwrap_or(&[]))
                    .ok_or(WireError::Body)?;
                Ok(Self::Resolved {
                    addresses,
                    ttl_s: argument,
                })
            }
            code::OPENED => {
                no_body(body)?;
                Ok(Self::Opened {
                    socket: SocketId(argument),
                })
            }
            code::ACCEPTED => {
                let (address, port) = endpoint(body)?;
                Ok(Self::Accepted {
                    socket: SocketId(argument),
                    address,
                    port,
                })
            }
            code::WOULD_BLOCK => {
                no_argument(argument)?;
                no_body(body)?;
                Ok(Self::WouldBlock)
            }
            code::INFO_REPLY => {
                if argument & !INFO_BITS != 0 {
                    return Err(WireError::Argument);
                }
                let address = if argument & INFO_ADDRESS == 0 {
                    no_body(body)?;
                    None
                } else {
                    let quad = <[u8; 4]>::try_from(body).map_err(|_| WireError::Body)?;
                    Some(Ipv4Addr::from(quad))
                };
                Ok(Self::Info {
                    address,
                    link_up: argument & INFO_LINK_UP != 0,
                })
            }
            code::REFUSED => {
                no_body(body)?;
                Code::from_number(small?)
                    .map(Self::Refused)
                    .ok_or(WireError::Argument)
            }
            code::FAILED => {
                no_body(body)?;
                Failure::from_number(small?)
                    .map(Self::Failed)
                    .ok_or(WireError::Argument)
            }
            code::STATE => {
                let status = match (small?, body) {
                    (1, []) => Status::Connecting,
                    (2, []) => Status::Connected,
                    (3, [reason]) => {
                        Status::Failed(Reason::from_number(*reason).ok_or(WireError::Body)?)
                    }
                    (4, []) => Status::Closed,
                    (1..=4, _) => return Err(WireError::Body),
                    _ => return Err(WireError::Argument),
                };
                Ok(Self::State(status))
            }
            _ => Err(WireError::Code),
        }
    }

    /// Écrit la réponse dans `out` ; rend sa longueur.
    ///
    /// # Errors
    /// [`WireError`] : la réponse porte une valeur hors bornes (port 0).
    pub fn encode(&self, out: &mut [u8; FRAME_MAX]) -> Result<usize, WireError> {
        match *self {
            Self::Done => close(out, code::DONE, 0, &[]),
            Self::Resolved { addresses, ttl_s } => {
                let mut body = [0_u8; 4 * ADDRESSES_MAX];
                let (quads, _) = body.as_chunks_mut::<4>();
                for (quad, address) in quads.iter_mut().zip(addresses.as_slice()) {
                    *quad = address.octets();
                }
                let length = addresses.as_slice().len().saturating_mul(4);
                close(
                    out,
                    code::RESOLVED,
                    ttl_s,
                    body.get(..length).ok_or(WireError::Body)?,
                )
            }
            Self::Opened { socket } => close(out, code::OPENED, socket.0, &[]),
            Self::Accepted {
                socket,
                address,
                port,
            } => close(
                out,
                code::ACCEPTED,
                socket.0,
                &endpoint_bytes(address, port)?,
            ),
            Self::WouldBlock => close(out, code::WOULD_BLOCK, 0, &[]),
            Self::Info { address, link_up } => {
                let up = if link_up { INFO_LINK_UP } else { 0 };
                match address {
                    Some(address) => close(
                        out,
                        code::INFO_REPLY,
                        up.saturating_add(INFO_ADDRESS),
                        &address.octets(),
                    ),
                    None => close(out, code::INFO_REPLY, up, &[]),
                }
            }
            Self::Refused(refusal) => close(out, code::REFUSED, u32::from(refusal.number()), &[]),
            Self::Failed(failure) => close(out, code::FAILED, u32::from(failure.number()), &[]),
            Self::State(status) => match status {
                Status::Connecting => close(out, code::STATE, 1, &[]),
                Status::Connected => close(out, code::STATE, 2, &[]),
                Status::Failed(reason) => close(out, code::STATE, 3, &[reason.number()]),
                Status::Closed => close(out, code::STATE, 4, &[]),
            },
        }
    }

    /// Vrai si cette réponse peut répondre à `request`. Un refus de
    /// politique ou un échec répond à tout ; le reste n'a qu'une demande.
    #[must_use]
    pub const fn answers(&self, request: &Request<'_>) -> bool {
        self.answers_code(request.code())
    }

    /// Comme [`Reply::answers`], pour le code d'une demande.
    pub(crate) const fn answers_code(&self, request: u8) -> bool {
        match self {
            Self::Refused(_) | Self::Failed(_) => true,
            Self::Done => matches!(
                request,
                code::CONNECT | code::LISTEN | code::SEND_TO | code::SHUTDOWN | code::CLOSE
            ),
            Self::Resolved { .. } => request == code::RESOLVE,
            Self::Opened { .. } => request == code::OPEN,
            Self::Accepted { .. } | Self::WouldBlock => request == code::ACCEPT,
            Self::Info { .. } => request == code::INFO,
            Self::State(_) => request == code::STATUS,
        }
    }
}
