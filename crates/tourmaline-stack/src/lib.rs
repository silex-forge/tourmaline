//! Couche IP de Tourmaline : la pile TCP/IP `smoltcp` (version figée)
//! enveloppée derrière le trait [`IpLayer`] du gestionnaire.
//!
//! - client DHCPv4 : adresse, préfixe, passerelle et serveurs DNS posés
//!   dans l'interface dès l'accusé du serveur, retirés à l'expiration du
//!   bail ;
//! - résolveur DNS propre (enregistrements A, module `dns`) vers les
//!   serveurs donnés par DHCP, au plus [`MAX_QUERIES`] questions en cours ;
//!   identifiant et port source de chaque question tirés de l'entropie de
//!   l'appelant, réponse prise seulement si elle vient d'un serveur DNS
//!   du bail (n'importe lequel, pas seulement celui interrogé en dernier :
//!   un serveur lent peut répondre après le passage au suivant) par son
//!   port 53, et porte l'identifiant et la question ; une question se
//!   rend d'elle-même : oubliée à la demande ([`Stack::forget_query`]), ou
//!   [`DNS_UNREAD_MS`] après son issue si personne ne la lit ;
//! - client TCP : au plus [`MAX_TCP`] connexions, tampons de
//!   [`TCP_BUFFER`] octets dans chaque sens, port local et numéro de
//!   séquence tirés de la même entropie, délais bornés (module `tcp`) ;
//! - les trames viennent du gestionnaire ([`IpLayer::deliver`]) et partent
//!   par le pilote de lien qu'il prête à chaque [`IpLayer::poll`] ;
//! - **ce que personne n'a demandé est jeté sans réponse**, avant
//!   `smoltcp` (module `filter`) : une trame n'atteint la pile que si elle
//!   nous est adressée et si elle est un segment d'une connexion TCP
//!   connue, la réponse du DHCP (du port 67 vers le port 68), la réponse
//!   d'un serveur DNS du bail à une question en cours, une question ARP
//!   sur notre adresse ou la réponse ARP à une question que nous venons
//!   de poser. Ni `RST` pour une porte fermée, ni ICMP « inatteignable »,
//!   ni réponse à l'écho ; ICMP n'entre pas du tout.
//!   [`Stack::refused_frames`] compte ce qui est jeté. Ce qui reste
//!   possible sur le lien local (question ARP forgée, serveur DHCP
//!   menteur) est dit au module `filter` et au README.
//!
//! Remplacer `smoltcp` ne toucherait que cette crate.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod dns;
mod filter;
mod tcp;

pub use dns::MAX_ADDRESSES;
pub use tcp::{
    MAX_TCP, TCP_BUFFER, TCP_CLOSE_GRACE_MS, TCP_KEEP_ALIVE_MS, TCP_TIMEOUT_MS, TcpError, TcpId,
    TcpState,
};

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dhcpv4, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Cidr};
use tourmaline_link::{Instant, Link, MAX_FRAME, MacAddress};
use tourmaline_manager::{AddressEvent, IpLayer, Ipv4Config};

/// Questions DNS en cours au plus.
pub const MAX_QUERIES: usize = 8;
/// Trames reçues gardées au plus entre deux [`IpLayer::poll`] ; au-delà,
/// les plus récentes sont perdues (comme une carte pleine).
pub const MAX_PENDING_FRAMES: usize = 64;

/// Attente, en millisecondes, après chaque envoi d'une question à un
/// serveur DNS : trois envois, puis le serveur suivant ; tous les serveurs
/// essayés, la question échoue (7 s par serveur).
pub const DNS_WAITS_MS: [u64; 3] = [1_000, 2_000, 4_000];
/// Durée, en millisecondes, pendant laquelle l'issue d'une question
/// (adresses ou échec) attend d'être lue par [`Stack::resolution`] ; passé
/// ce délai elle est oubliée, et la place rendue.
pub const DNS_UNREAD_MS: u64 = 30_000;
/// Port des serveurs DNS.
const DNS_PORT: u16 = 53;
/// Premier port source d'une question (plage éphémère, jusqu'à 65 535).
const DNS_FIRST_PORT: u16 = 49_152;
/// Tirages au plus pour trouver un port source libre.
const DNS_PORT_DRAWS: usize = 16;
/// Taille des datagrammes DNS reçus gardés pour une question (quatre au
/// plus) : une rafale de faux n'en retient pas davantage.
const DNS_RECEIVE: usize = 2_048;
/// Taille d'une question (un nom de 255 octets, son en-tête, sa fin).
const DNS_SEND: usize = 300;

/// Une source d'octets imprévisibles : sous Silex, l'entropie du noyau.
/// Tout ce qu'un pair hors du chemin doit ne pas deviner en sort :
/// identifiant et port source des questions DNS, port local et numéro de
/// séquence initial des connexions TCP, identifiants DHCP.
pub trait Entropy {
    /// Remplit `out` d'octets imprévisibles.
    fn fill(&mut self, out: &mut [u8]);
}

impl<F: FnMut(&mut [u8])> Entropy for F {
    fn fill(&mut self, out: &mut [u8]) {
        self(out);
    }
}

/// Pourquoi une résolution ne peut pas commencer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveError {
    /// Pas d'adresse ni de serveur DNS (pas encore connecté).
    NotConnected,
    /// Nom vide, trop long ou mal formé.
    InvalidName,
    /// Déjà [`MAX_QUERIES`] questions en cours.
    Busy,
}

/// Une question DNS en cours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryId {
    slot: usize,
    serial: u64,
}

/// Où en est une résolution.
#[derive(Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Pas encore de réponse.
    Pending,
    /// Les adresses IPv4 du nom.
    Found(Vec<Ipv4Addr>),
    /// Nom inconnu, serveur muet, ou question oubliée.
    NotFound,
}

impl core::fmt::Debug for Resolution {
    /// Le nombre d'adresses seulement : `Debug` est ce qui part dans un
    /// journal, et les adresses trouvées disent à qui la machine parle.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Resolution::Pending => f.write_str("Pending"),
            Resolution::Found(found) => write!(f, "Found(<{} adresses>)", found.len()),
            Resolution::NotFound => f.write_str("NotFound"),
        }
    }
}

/// Une question DNS : en cours (`socket` ouverte) ou finie (`outcome`).
struct Query {
    serial: u64,
    /// La socket UDP de la question, à son port tiré ; rendue dès l'issue.
    socket: Option<SocketHandle>,
    /// La question envoyée, entière : les réponses lui sont comparées.
    packet: Vec<u8>,
    /// Rang du serveur interrogé.
    server: usize,
    /// Envois déjà faits à ce serveur.
    sends: usize,
    /// Quand renvoyer, ou passer au serveur suivant.
    next_at: Instant,
    outcome: Option<Resolution>,
    /// Quand l'issue a été connue : elle attend d'être lue jusqu'à
    /// [`DNS_UNREAD_MS`] plus tard.
    settled_at: Instant,
}

/// La couche IP d'une interface.
pub struct Stack {
    mac: MacAddress,
    entropy: Box<dyn Entropy>,
    /// L'instant du dernier [`IpLayer::poll`].
    now: Instant,
    iface: Option<Interface>,
    sockets: SocketSet<'static>,
    dhcp: SocketHandle,
    /// Les serveurs DNS du bail.
    dns_servers: Vec<Ipv4Addr>,
    queries: Vec<Option<Query>>,
    serial: u64,
    /// Notre adresse, tant que le bail tient.
    address: Option<Ipv4Addr>,
    /// Les trames admises par le filtre, pas encore traitées.
    received: VecDeque<filter::Passed>,
    /// Les questions ARP en cours, notées à l'émission.
    asked: filter::Asked,
    /// Trames jetées par le filtre.
    refused: u64,
    /// Parmi elles, celles qui visaient notre adresse matérielle.
    refused_ours: u64,
    active: bool,
    configured: bool,
    tcp: Vec<Option<tcp::Slot>>,
}

impl Stack {
    /// La couche IP de la carte `mac`. `entropy` doit être imprévisible :
    /// identifiants et ports DNS, ports et numéros de séquence TCP,
    /// identifiants DHCP en sortent ; sous Silex, c'est l'entropie du
    /// noyau.
    #[must_use]
    pub fn new(mac: MacAddress, entropy: Box<dyn Entropy>) -> Self {
        let mut sockets = SocketSet::new(Vec::new());
        let dhcp = sockets.add(dhcpv4::Socket::new());
        Self {
            mac,
            entropy,
            now: Instant::from_millis(0),
            iface: None,
            sockets,
            dhcp,
            dns_servers: Vec::new(),
            queries: (0..MAX_QUERIES).map(|_| None).collect(),
            serial: 0,
            address: None,
            received: VecDeque::new(),
            asked: filter::Asked::default(),
            refused: 0,
            refused_ours: 0,
            active: false,
            configured: false,
            tcp: (0..MAX_TCP).map(|_| None).collect(),
        }
    }

    /// L'instant du dernier [`IpLayer::poll`] : l'heure de la pile.
    #[must_use]
    pub fn now(&self) -> Instant {
        self.now
    }

    /// Trames reçues pas encore traitées.
    #[must_use]
    pub fn pending_frames(&self) -> usize {
        self.received.len()
    }

    /// Trames jetées par le filtre de ce qui entre, depuis la création :
    /// ce que personne n'avait demandé. Un balayage est muet sur le fil ;
    /// ce compteur est ce que l'utilisateur peut en voir. (Les trames
    /// perdues parce que la file est pleine ou la pile arrêtée n'y sont
    /// pas.)
    #[must_use]
    pub const fn refused_frames(&self) -> u64 {
        self.refused
    }

    /// Parmi [`Self::refused_frames`], les trames envoyées à l'adresse
    /// matérielle de **cette** carte : quelqu'un visait la machine. Le
    /// reste est la diffusion d'un réseau ordinaire (questions ARP pour
    /// d'autres, annonces), qui gonfle le total sans rien dire.
    #[must_use]
    pub const fn refused_frames_for_us(&self) -> u64 {
        self.refused_ours
    }

    /// Commence la résolution de `name` (enregistrements A). La question
    /// part au premier serveur DNS du bail, trois fois au plus
    /// ([`DNS_WAITS_MS`]), puis aux suivants.
    ///
    /// # Errors
    /// [`ResolveError`] sans adresse ni serveur, pour un nom invalide, ou
    /// si trop de questions sont en cours.
    pub fn resolve(&mut self, name: &str) -> Result<QueryId, ResolveError> {
        if !self.configured || self.dns_servers.is_empty() {
            return Err(ResolveError::NotConnected);
        }
        let slot = self
            .queries
            .iter()
            .position(Option::is_none)
            .ok_or(ResolveError::Busy)?;
        let mut id = [0_u8; 2];
        self.entropy.fill(&mut id);
        let packet =
            dns::encode_query(u16::from_be_bytes(id), name).ok_or(ResolveError::InvalidName)?;
        let socket = self.open_query_socket().ok_or(ResolveError::Busy)?;
        self.serial = self.serial.wrapping_add(1);
        let serial = self.serial;
        if let Some(entry) = self.queries.get_mut(slot) {
            *entry = Some(Query {
                serial,
                socket: Some(socket),
                packet,
                server: 0,
                sends: 0,
                // Envoyée au prochain tour, par `drive_queries`.
                next_at: self.now,
                outcome: None,
                settled_at: self.now,
            });
        }
        Ok(QueryId { slot, serial })
    }

    /// Une socket UDP à un port source tiré de l'entropie.
    fn open_query_socket(&mut self) -> Option<SocketHandle> {
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; DNS_RECEIVE]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 1], vec![0; DNS_SEND]),
        );
        for _ in 0..DNS_PORT_DRAWS {
            let mut draw = [0_u8; 2];
            self.entropy.fill(&mut draw);
            let port = DNS_FIRST_PORT | u16::from_be_bytes(draw);
            let taken = self.queries.iter().flatten().any(|query| {
                query.socket.is_some_and(|handle| {
                    self.sockets.get::<udp::Socket>(handle).endpoint().port == port
                })
            });
            if !taken && socket.bind(port).is_ok() {
                return Some(self.sockets.add(socket));
            }
        }
        None
    }

    /// Où en est la question `query`. Une fois la réponse rendue, la
    /// question est oubliée ; une réponse que personne ne lit l'est aussi,
    /// [`DNS_UNREAD_MS`] après son arrivée (elle rend alors `NotFound`).
    pub fn resolution(&mut self, query: QueryId) -> Resolution {
        let Some(entry) = self.queries.get_mut(query.slot) else {
            return Resolution::NotFound;
        };
        match entry {
            Some(live) if live.serial == query.serial => match live.outcome.take() {
                Some(outcome) => {
                    *entry = None;
                    outcome
                }
                None => Resolution::Pending,
            },
            _ => Resolution::NotFound,
        }
    }

    /// Oublie la question `query`, en cours ou finie : sa place est rendue
    /// tout de suite. À appeler quand la réponse n'intéresse plus (demande
    /// annulée, client disparu).
    pub fn forget_query(&mut self, query: QueryId) {
        let Some(entry) = self.queries.get_mut(query.slot) else {
            return;
        };
        if entry
            .as_ref()
            .is_some_and(|live| live.serial == query.serial)
            && let Some(handle) = entry.take().and_then(|live| live.socket)
        {
            self.sockets.remove(handle);
        }
    }

    /// Lit les réponses reçues et (ré)envoie les questions dues.
    fn drive_queries(&mut self) {
        let now = self.now;
        for entry in &mut self.queries {
            let Some(query) = entry.as_mut() else {
                continue;
            };
            let Some(handle) = query.socket else {
                // Finie : son issue attend d'être lue, pas sans fin.
                if now.millis_since(query.settled_at) >= DNS_UNREAD_MS {
                    *entry = None;
                }
                continue;
            };
            let socket = self.sockets.get_mut::<udp::Socket>(handle);
            let mut answer = None;
            while let Ok((data, from)) = socket.recv() {
                // D'un serveur du bail, par son port DNS : rien d'autre
                // n'est lu.
                let from_server = from.endpoint.port == DNS_PORT
                    && self
                        .dns_servers
                        .iter()
                        .any(|server| IpAddress::Ipv4(*server) == from.endpoint.addr);
                if from_server && answer.is_none() {
                    answer = dns::parse_response(&query.packet, data);
                }
            }
            let mut next_server = false;
            match answer {
                Some(dns::Answer::Addresses(found)) if !found.is_empty() => {
                    query.outcome = Some(Resolution::Found(found));
                }
                Some(dns::Answer::Addresses(_) | dns::Answer::NoSuchName) => {
                    query.outcome = Some(Resolution::NotFound);
                }
                Some(dns::Answer::Unusable) => next_server = true,
                None => {}
            }
            if query.outcome.is_none() && (next_server || now >= query.next_at) {
                if next_server || query.sends >= DNS_WAITS_MS.len() {
                    query.server = query.server.saturating_add(1);
                    query.sends = 0;
                }
                match (
                    self.dns_servers.get(query.server),
                    DNS_WAITS_MS.get(query.sends),
                ) {
                    (Some(server), Some(wait)) => {
                        // Tampon plein (le précédent envoi attend la
                        // résolution ARP) : l'envoi compte quand même.
                        let _ = socket.send_slice(
                            &query.packet,
                            IpEndpoint::new(IpAddress::Ipv4(*server), DNS_PORT),
                        );
                        query.sends = query.sends.saturating_add(1);
                        query.next_at = now.plus_millis(*wait);
                    }
                    _ => query.outcome = Some(Resolution::NotFound),
                }
            }
            if query.outcome.is_some() {
                query.settled_at = now;
                query.socket = None;
                self.sockets.remove(handle);
            }
        }
    }

    fn forget_queries(&mut self) {
        for entry in &mut self.queries {
            if let Some(handle) = entry.take().and_then(|query| query.socket) {
                self.sockets.remove(handle);
            }
        }
    }

    fn clear_address(&mut self) {
        if let Some(iface) = self.iface.as_mut() {
            iface.update_ip_addrs(|addrs| addrs.clear());
            iface.routes_mut().remove_default_ipv4_route();
        }
        self.dns_servers.clear();
        self.address = None;
        self.configured = false;
    }

    fn apply(&mut self, config: &dhcpv4::Config<'_>) -> Ipv4Config {
        if let Some(iface) = self.iface.as_mut() {
            iface.update_ip_addrs(|addrs| {
                addrs.clear();
                // Une seule adresse : la place ne manque pas.
                let _ = addrs.push(IpCidr::Ipv4(config.address));
            });
            let routes = iface.routes_mut();
            routes.remove_default_ipv4_route();
            if let Some(router) = config.router {
                // La table a de la place pour la route par défaut.
                let _ = routes.add_default_ipv4_route(router);
            }
        }
        self.dns_servers = config.dns_servers.iter().copied().collect();
        self.address = Some(config.address.address());
        self.configured = true;
        to_config(config.address, config.router, &config.dns_servers)
    }
}

fn to_config(cidr: Ipv4Cidr, router: Option<Ipv4Addr>, dns: &[Ipv4Addr]) -> Ipv4Config {
    Ipv4Config {
        address: cidr.address(),
        prefix_len: cidr.prefix_len(),
        gateway: router,
        dns_servers: dns.to_vec(),
    }
}

fn smol_instant(now: Instant) -> SmolInstant {
    SmolInstant::from_millis(i64::try_from(now.millis()).unwrap_or(i64::MAX))
}

/// Datagrammes attendus, au plus : le DHCP et une réponse par question.
const UDP_BOUNDS: usize = 1 + MAX_QUERIES;

impl Stack {
    /// Rend `frame` admise si elle est de ce que la pile attend à cet
    /// instant : ses connexions TCP (de la demande à la fermeture), les
    /// réponses du DHCP et de ses questions DNS, l'ARP qui la concerne.
    /// Sans allocation tant que la trame n'est pas admise.
    fn pass(&self, frame: &[u8]) -> Option<filter::Passed> {
        let mut tcp = [None; MAX_TCP];
        for (slot, flow) in tcp.iter_mut().zip(self.tcp_flows()) {
            *slot = Some(flow);
        }
        let dhcp = filter::Bound {
            local_port: filter::DHCP_CLIENT_PORT,
            remote_port: filter::DHCP_SERVER_PORT,
            peers: filter::Peers::Unknown,
        };
        let answers = self
            .queries
            .iter()
            .flatten()
            .filter_map(|query| query.socket)
            .map(|handle| filter::Bound {
                local_port: self.sockets.get::<udp::Socket>(handle).endpoint().port,
                remote_port: DNS_PORT,
                peers: filter::Peers::Among(&self.dns_servers),
            });
        let mut udp = [None; UDP_BOUNDS];
        for (slot, bound) in udp.iter_mut().zip(core::iter::once(dhcp).chain(answers)) {
            *slot = Some(bound);
        }
        filter::Known {
            mac: self.mac.0,
            address: self.address,
            now_ms: self.now.millis(),
            tcp: &tcp,
            udp: &udp,
            asked: &self.asked,
        }
        .pass(frame)
    }
}

impl IpLayer for Stack {
    fn start(&mut self, _now: Instant) {
        self.stop();
        self.active = true;
    }

    fn stop(&mut self) {
        self.active = false;
        self.received.clear();
        self.clear_address();
        self.forget_queries();
        self.forget_connections();
        self.sockets.get_mut::<dhcpv4::Socket>(self.dhcp).reset();
    }

    fn deliver(&mut self, frame: &[u8]) {
        if !self.active || frame.len() > MAX_FRAME {
            return;
        }
        let Some(passed) = self.pass(frame) else {
            self.refused = self.refused.saturating_add(1);
            if frame.first_chunk::<6>() == Some(&self.mac.0) {
                self.refused_ours = self.refused_ours.saturating_add(1);
            }
            return;
        };
        if self.received.len() < MAX_PENDING_FRAMES {
            if let Some(address) = passed.answers() {
                // Une réponse par question : la suivante ne trouvera rien.
                self.asked.answered(address);
            }
            self.received.push_back(passed);
        }
    }

    fn poll(&mut self, now: Instant, link: &mut dyn Link) -> Option<AddressEvent> {
        if !self.active {
            return None;
        }
        self.now = now;
        let timestamp = smol_instant(now);
        let mut port = Port {
            received: &mut self.received,
            asked: &mut self.asked,
            now_ms: now.millis(),
            link: &mut *link,
        };
        let iface = self.iface.get_or_insert_with(|| {
            let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(self.mac.0)));
            // Le générateur de `smoltcp` ne sert plus qu'aux identifiants
            // DHCP.
            let mut seed = [0_u8; 8];
            self.entropy.fill(&mut seed);
            config.random_seed = u64::from_le_bytes(seed);
            Interface::new(config, &mut port, timestamp)
        });
        iface.poll(timestamp, &mut port, &mut self.sockets);
        self.reap_connections();
        self.drive_queries();
        let event = match self.sockets.get_mut::<dhcpv4::Socket>(self.dhcp).poll() {
            None => None,
            Some(dhcpv4::Event::Configured(config)) => {
                let config = dhcpv4::Config {
                    packet: None,
                    ..config
                };
                Some(AddressEvent::Acquired(self.apply(&config)))
            }
            // `smoltcp` signale aussi « déconfiguré » au départ : rien n'est
            // perdu tant que rien n'a été obtenu.
            Some(dhcpv4::Event::Deconfigured) if !self.configured => None,
            Some(dhcpv4::Event::Deconfigured) => {
                self.clear_address();
                self.forget_queries();
                self.forget_connections();
                Some(AddressEvent::Lost)
            }
        };
        if event.is_some()
            && let Some(iface) = self.iface.as_mut()
        {
            // Partir aussitôt avec la nouvelle adresse (requêtes en attente).
            let mut port = Port {
                received: &mut self.received,
                asked: &mut self.asked,
                now_ms: now.millis(),
                link,
            };
            iface.poll(timestamp, &mut port, &mut self.sockets);
        }
        event
    }
}

/// Le pilote de lien vu par `smoltcp` : trames reçues par le gestionnaire
/// et admises par le filtre, trames émises par le pilote.
struct Port<'a> {
    received: &'a mut VecDeque<filter::Passed>,
    asked: &'a mut filter::Asked,
    now_ms: u64,
    link: &'a mut dyn Link,
}

/// Une trame donnée à `smoltcp` : toujours une trame admise.
struct Received(filter::Passed);

struct Transmit<'a> {
    asked: &'a mut filter::Asked,
    now_ms: u64,
    link: &'a mut dyn Link,
}

impl RxToken for Received {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.0.bytes())
    }
}

impl TxToken for Transmit<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        // Une question ARP ou un message DHCP qui part : sa réponse sera
        // attendue.
        self.asked.note(&frame, self.now_ms);
        // Une trame refusée par le pilote est perdue, comme sur le fil : TCP
        // et DHCP la renverront.
        let _ = self.link.transmit(&frame);
        result
    }
}

impl Device for Port<'_> {
    type RxToken<'a>
        = Received
    where
        Self: 'a;
    type TxToken<'a>
        = Transmit<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.received.pop_front()?;
        Some((
            Received(frame),
            Transmit {
                asked: &mut *self.asked,
                now_ms: self.now_ms,
                link: &mut *self.link,
            },
        ))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(Transmit {
            asked: &mut *self.asked,
            now_ms: self.now_ms,
            link: &mut *self.link,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = MAX_FRAME;
        capabilities
    }
}
