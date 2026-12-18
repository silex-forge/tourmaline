//! Couche IP de Tourmaline : la pile TCP/IP `smoltcp` (version figée)
//! enveloppée derrière le trait [`IpLayer`] du gestionnaire.
//!
//! - client DHCPv4 : adresse, préfixe, passerelle et serveurs DNS posés
//!   dans l'interface dès l'accusé du serveur, retirés à l'expiration du
//!   bail ;
//! - résolveur DNS (enregistrements A) vers les serveurs donnés par DHCP,
//!   au plus [`MAX_QUERIES`] questions en cours ;
//! - client TCP : au plus [`MAX_TCP`] connexions, tampons de
//!   [`TCP_BUFFER`] octets dans chaque sens ;
//! - les trames viennent du gestionnaire ([`IpLayer::deliver`]) et partent
//!   par le pilote de lien qu'il prête à chaque [`IpLayer::poll`].
//!
//! Remplacer `smoltcp` ne toucherait que cette crate.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod tcp;

pub use tcp::{MAX_TCP, TCP_BUFFER, TcpError, TcpId, TcpState};

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dhcpv4, dns};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{DnsQueryType, EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Cidr};
use tourmaline_link::{Instant, Link, MAX_FRAME, MacAddress};
use tourmaline_manager::{AddressEvent, IpLayer, Ipv4Config};

/// Questions DNS en cours au plus.
pub const MAX_QUERIES: usize = 8;
/// Trames reçues gardées au plus entre deux [`IpLayer::poll`] ; au-delà,
/// les plus récentes sont perdues (comme une carte pleine).
pub const MAX_PENDING_FRAMES: usize = 64;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Pas encore de réponse.
    Pending,
    /// Les adresses IPv4 du nom.
    Found(Vec<Ipv4Addr>),
    /// Nom inconnu, serveur muet, ou question oubliée.
    NotFound,
}

struct Live {
    serial: u64,
    handle: dns::QueryHandle,
}

/// La couche IP d'une interface.
pub struct Stack {
    mac: MacAddress,
    seed: u64,
    iface: Option<Interface>,
    sockets: SocketSet<'static>,
    dhcp: SocketHandle,
    dns: SocketHandle,
    queries: Vec<Option<Live>>,
    serial: u64,
    received: VecDeque<Vec<u8>>,
    active: bool,
    configured: bool,
    tcp: Vec<Option<tcp::Slot>>,
    next_port: u16,
}

impl Stack {
    /// La couche IP de la carte `mac`. `seed` doit être imprévisible (il
    /// tire les numéros de transaction DHCP et DNS et les numéros de
    /// séquence TCP) : sous Silex, il vient de l'entropie du noyau.
    #[must_use]
    pub fn new(mac: MacAddress, seed: u64) -> Self {
        let mut sockets = SocketSet::new(Vec::new());
        let dhcp = sockets.add(dhcpv4::Socket::new());
        let dns = sockets.add(new_dns_socket());
        Self {
            mac,
            seed,
            iface: None,
            sockets,
            dhcp,
            dns,
            queries: (0..MAX_QUERIES).map(|_| None).collect(),
            serial: 0,
            received: VecDeque::new(),
            active: false,
            configured: false,
            tcp: (0..MAX_TCP).map(|_| None).collect(),
            next_port: tcp::FIRST_PORT,
        }
    }

    /// Trames reçues pas encore traitées.
    #[must_use]
    pub fn pending_frames(&self) -> usize {
        self.received.len()
    }

    /// Commence la résolution de `name` (enregistrements A).
    ///
    /// # Errors
    /// [`ResolveError`] sans adresse, pour un nom invalide, ou si trop de
    /// questions sont en cours.
    pub fn resolve(&mut self, name: &str) -> Result<QueryId, ResolveError> {
        if !self.configured {
            return Err(ResolveError::NotConnected);
        }
        let iface = self.iface.as_mut().ok_or(ResolveError::NotConnected)?;
        let slot = self
            .queries
            .iter()
            .position(Option::is_none)
            .ok_or(ResolveError::Busy)?;
        let socket = self.sockets.get_mut::<dns::Socket>(self.dns);
        let handle = socket
            .start_query(iface.context(), name, DnsQueryType::A)
            .map_err(|error| match error {
                dns::StartQueryError::NoFreeSlot => ResolveError::Busy,
                _ => ResolveError::InvalidName,
            })?;
        self.serial = self.serial.wrapping_add(1);
        let serial = self.serial;
        if let Some(entry) = self.queries.get_mut(slot) {
            *entry = Some(Live { serial, handle });
        }
        Ok(QueryId { slot, serial })
    }

    /// Où en est la question `query`. Une fois la réponse rendue, la
    /// question est oubliée.
    pub fn resolution(&mut self, query: QueryId) -> Resolution {
        let Some(entry) = self.queries.get_mut(query.slot) else {
            return Resolution::NotFound;
        };
        let handle = match entry {
            Some(live) if live.serial == query.serial => live.handle,
            _ => return Resolution::NotFound,
        };
        let socket = self.sockets.get_mut::<dns::Socket>(self.dns);
        match socket.get_query_result(handle) {
            Err(dns::GetQueryResultError::Pending) => Resolution::Pending,
            Err(dns::GetQueryResultError::Failed) => {
                *entry = None;
                Resolution::NotFound
            }
            Ok(addresses) => {
                *entry = None;
                let found: Vec<Ipv4Addr> = addresses
                    .iter()
                    .map(|address| match address {
                        IpAddress::Ipv4(v4) => *v4,
                    })
                    .collect();
                if found.is_empty() {
                    Resolution::NotFound
                } else {
                    Resolution::Found(found)
                }
            }
        }
    }

    fn forget_queries(&mut self) {
        for entry in &mut self.queries {
            *entry = None;
        }
        self.sockets.remove(self.dns);
        self.dns = self.sockets.add(new_dns_socket());
    }

    fn clear_address(&mut self) {
        if let Some(iface) = self.iface.as_mut() {
            iface.update_ip_addrs(|addrs| addrs.clear());
            iface.routes_mut().remove_default_ipv4_route();
        }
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
        let servers: Vec<IpAddress> = config
            .dns_servers
            .iter()
            .map(|server| IpAddress::Ipv4(*server))
            .collect();
        self.sockets
            .get_mut::<dns::Socket>(self.dns)
            .update_servers(&servers);
        self.configured = true;
        to_config(config.address, config.router, &config.dns_servers)
    }
}

fn new_dns_socket() -> dns::Socket<'static> {
    dns::Socket::new(&[], (0..MAX_QUERIES).map(|_| None).collect::<Vec<_>>())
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
        if self.active && self.received.len() < MAX_PENDING_FRAMES && frame.len() <= MAX_FRAME {
            self.received.push_back(frame.to_vec());
        }
    }

    fn poll(&mut self, now: Instant, link: &mut dyn Link) -> Option<AddressEvent> {
        if !self.active {
            return None;
        }
        let timestamp = smol_instant(now);
        let mut port = Port {
            received: &mut self.received,
            link: &mut *link,
        };
        let iface = self.iface.get_or_insert_with(|| {
            let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(self.mac.0)));
            config.random_seed = self.seed;
            Interface::new(config, &mut port, timestamp)
        });
        iface.poll(timestamp, &mut port, &mut self.sockets);
        self.reap_connections();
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
                link,
            };
            iface.poll(timestamp, &mut port, &mut self.sockets);
        }
        event
    }
}

/// Le pilote de lien vu par `smoltcp` : trames reçues par le gestionnaire,
/// trames émises par le pilote.
struct Port<'a> {
    received: &'a mut VecDeque<Vec<u8>>,
    link: &'a mut dyn Link,
}

struct Received(Vec<u8>);

struct Transmit<'a> {
    link: &'a mut dyn Link,
}

impl RxToken for Received {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for Transmit<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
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
                link: &mut *self.link,
            },
        ))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(Transmit {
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
