//! Un réseau local simulé, vu par un seul client : il répond à l'ARP pour
//! la passerelle et le serveur DNS, sert des baux DHCP et répond aux
//! questions DNS (enregistrements A) d'après une table de noms.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress,
    EthernetFrame, EthernetProtocol, EthernetRepr, HardwareAddress, IpAddress, IpCidr, IpProtocol,
    Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
};

/// Longueur d'un en-tête Ethernet.
const ETHERNET_HEADER: usize = 14;
/// Longueur d'un en-tête IPv4 sans options.
const IPV4_HEADER: usize = 20;
/// Longueur d'un en-tête UDP.
const UDP_HEADER: usize = 8;

/// Réglages du réseau simulé.
#[derive(Debug, Clone)]
pub struct LanConfig {
    /// Adresse matérielle des serveurs (passerelle, DHCP, DNS).
    pub server_mac: [u8; 6],
    /// Passerelle, qui est aussi le serveur DHCP.
    pub gateway: Ipv4Addr,
    /// Serveur DNS.
    pub dns: Ipv4Addr,
    /// Adresse donnée au client.
    pub client: Ipv4Addr,
    /// Longueur du préfixe.
    pub prefix_len: u8,
    /// Durée des baux, en secondes.
    pub lease_secs: u32,
    /// Le serveur DHCP répond.
    pub dhcp: bool,
    /// Noms connus du serveur DNS.
    pub hosts: Vec<(String, Ipv4Addr)>,
    /// Port d'un serveur d'écho TCP sur la passerelle (une connexion à la
    /// fois), s'il y en a un.
    pub tcp_echo_port: Option<u16>,
}

impl Default for LanConfig {
    /// Le réseau de `-netdev user` de QEMU.
    fn default() -> Self {
        Self {
            server_mac: [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02],
            gateway: Ipv4Addr::new(10, 0, 2, 2),
            dns: Ipv4Addr::new(10, 0, 2, 3),
            client: Ipv4Addr::new(10, 0, 2, 15),
            prefix_len: 24,
            lease_secs: 86_400,
            dhcp: true,
            hosts: Vec::new(),
            tcp_echo_port: None,
        }
    }
}

impl LanConfig {
    /// Ajoute le nom `name` d'adresse `address` au serveur DNS.
    #[must_use]
    pub fn with_host(mut self, name: &str, address: Ipv4Addr) -> Self {
        self.hosts.push((String::from(name), address));
        self
    }
}

/// Ce que les serveurs ont vu.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// DHCPDISCOVER reçus.
    pub dhcp_discovers: u32,
    /// DHCPACK envoyés.
    pub dhcp_acks: u32,
    /// Questions DNS reçues.
    pub dns_queries: u32,
    /// Trames reçues que personne n'a comprises.
    pub ignored: u32,
}

/// Un réseau local simulé.
pub struct Lan {
    config: LanConfig,
    counters: Counters,
    outgoing: VecDeque<Vec<u8>>,
    server: Option<TcpServer>,
    /// Le serveur DNS répond.
    dns: bool,
    /// Les dernières trames du client, au plus [`CAPTURED`].
    captured: VecDeque<Vec<u8>>,
}

/// `Debug` compte les trames, sans les montrer : celles du client portent
/// son adresse matérielle et les noms qu'il résout.
impl core::fmt::Debug for Lan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lan")
            .field("counters", &self.counters)
            .field("dns", &self.dns)
            .field(
                "outgoing",
                &format_args!("<{} trames>", self.outgoing.len()),
            )
            .field(
                "captured",
                &format_args!("<{} trames>", self.captured.len()),
            )
            .finish_non_exhaustive()
    }
}

/// Trames du client gardées pour [`Lan::captured`].
pub const CAPTURED: usize = 256;

impl Lan {
    /// Un réseau réglé par `config`.
    #[must_use]
    pub fn new(config: LanConfig) -> Self {
        let server = config
            .tcp_echo_port
            .map(|port| TcpServer::new(&config, port, Box::new(Echo)));
        Self {
            config,
            counters: Counters::default(),
            outgoing: VecDeque::new(),
            server,
            dns: true,
            captured: VecDeque::new(),
        }
    }

    /// Le même réseau, avec `service` derrière le port TCP `port` de la
    /// passerelle (à la place du serveur d'écho de la configuration).
    #[must_use]
    pub fn with_tcp_service(mut self, port: u16, service: Box<dyn TcpService>) -> Self {
        self.server = Some(TcpServer::new(&self.config, port, service));
        self
    }

    /// Ce que les serveurs ont vu.
    #[must_use]
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Fait taire (ou reparler) le serveur DHCP.
    pub fn set_dhcp(&mut self, serving: bool) {
        self.config.dhcp = serving;
    }

    /// Fait taire (ou reparler) le serveur DNS.
    pub fn set_dns(&mut self, serving: bool) {
        self.dns = serving;
    }

    /// Les trames que le client a envoyées depuis le dernier appel (les
    /// [`CAPTURED`] dernières).
    pub fn captured(&mut self) -> Vec<Vec<u8>> {
        self.captured.drain(..).collect()
    }

    /// Un datagramme UDP forgé pour le client `client` : de `src` (adresse
    /// et port) vers le port `dst_port` de l'adresse du bail.
    pub fn inject_udp(
        &mut self,
        client: [u8; 6],
        src: (Ipv4Addr, u16),
        dst_port: u16,
        payload: &[u8],
    ) {
        self.send_udp(
            EthernetAddress(client),
            src.0,
            self.config.client,
            (src.1, dst_port),
            payload,
        );
    }

    /// Injecte vers le client un paquet IPv4 quelconque venu de `src` : de
    /// quoi jouer les inconnus (`SYN` vers une porte fermée, écho,
    /// protocole inconnu). `payload` est donné tel quel, sommes comprises.
    pub fn inject_ipv4(&mut self, client: [u8; 6], src: Ipv4Addr, protocol: u8, payload: &[u8]) {
        let ip = Ipv4Repr {
            src_addr: src,
            dst_addr: self.config.client,
            next_header: IpProtocol::from(protocol),
            payload_len: payload.len(),
            hop_limit: 64,
        };
        let mut body = vec![0; IPV4_HEADER.saturating_add(payload.len())];
        let mut packet = Ipv4Packet::new_unchecked(&mut body[..]);
        ip.emit(&mut packet, &ChecksumCapabilities::default());
        packet.payload_mut().copy_from_slice(payload);
        self.send(EthernetAddress(client), EthernetProtocol::Ipv4, &body);
    }

    /// Injecte vers le client une trame ARP forgée : `operation` (1 pour
    /// une question, 2 pour une réponse), de `sender` (adresse matérielle
    /// et adresse IP annoncées) pour la cible `target`.
    pub fn inject_arp(
        &mut self,
        client: [u8; 6],
        operation: u16,
        sender: ([u8; 6], Ipv4Addr),
        target: Ipv4Addr,
    ) {
        let arp = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::from(operation),
            source_hardware_addr: EthernetAddress(sender.0),
            source_protocol_addr: sender.1,
            target_hardware_addr: EthernetAddress(client),
            target_protocol_addr: target,
        };
        let mut body = vec![0; arp.buffer_len()];
        arp.emit(&mut ArpPacket::new_unchecked(&mut body[..]));
        self.send(EthernetAddress(client), EthernetProtocol::Arp, &body);
    }

    /// Une trame envoyée par le client.
    pub fn handle(&mut self, frame: &[u8]) {
        if self.captured.len() >= CAPTURED {
            self.captured.pop_front();
        }
        self.captured.push_back(frame.to_vec());
        let handled = self.try_handle(frame).is_some();
        if !handled {
            self.counters.ignored = self.counters.ignored.saturating_add(1);
        }
    }

    /// La prochaine trame pour le client.
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        if let Some(server) = self.server.as_mut() {
            server.poll();
            self.outgoing.extend(server.outbox.drain(..));
        }
        self.outgoing.pop_front()
    }

    fn server_mac(&self) -> EthernetAddress {
        EthernetAddress(self.config.server_mac)
    }

    fn try_handle(&mut self, frame: &[u8]) -> Option<()> {
        let ethernet = EthernetFrame::new_checked(frame).ok()?;
        let repr = EthernetRepr::parse(&ethernet).ok()?;
        if let Some(server) = self.server.as_mut()
            && server.wants(repr.ethertype, ethernet.payload())
        {
            server.inbox.push_back(frame.to_vec());
            return Some(());
        }
        match repr.ethertype {
            EthernetProtocol::Arp => self.arp(repr.src_addr, ethernet.payload()),
            EthernetProtocol::Ipv4 => self.ipv4(repr.src_addr, ethernet.payload()),
            _ => None,
        }
    }

    fn arp(&mut self, client: EthernetAddress, payload: &[u8]) -> Option<()> {
        let packet = ArpPacket::new_checked(payload).ok()?;
        let ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr,
            source_protocol_addr,
            target_protocol_addr,
            ..
        } = ArpRepr::parse(&packet).ok()?
        else {
            return None;
        };
        if target_protocol_addr != self.config.gateway && target_protocol_addr != self.config.dns {
            return None;
        }
        let reply = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: self.server_mac(),
            source_protocol_addr: target_protocol_addr,
            target_hardware_addr: source_hardware_addr,
            target_protocol_addr: source_protocol_addr,
        };
        let mut body = vec![0; reply.buffer_len()];
        reply.emit(&mut ArpPacket::new_unchecked(&mut body[..]));
        self.send(client, EthernetProtocol::Arp, &body);
        Some(())
    }

    fn ipv4(&mut self, client: EthernetAddress, payload: &[u8]) -> Option<()> {
        let checksums = ChecksumCapabilities::default();
        let packet = Ipv4Packet::new_checked(payload).ok()?;
        let ip = Ipv4Repr::parse(&packet, &checksums).ok()?;
        if ip.next_header != IpProtocol::Udp {
            return None;
        }
        let datagram = UdpPacket::new_checked(packet.payload()).ok()?;
        let udp = UdpRepr::parse(
            &datagram,
            &IpAddress::Ipv4(ip.src_addr),
            &IpAddress::Ipv4(ip.dst_addr),
            &checksums,
        )
        .ok()?;
        match udp.dst_port {
            67 => self.dhcp(client, datagram.payload()),
            53 if ip.dst_addr == self.config.dns => {
                self.dns(client, ip.src_addr, udp.src_port, datagram.payload())
            }
            _ => None,
        }
    }

    fn dhcp(&mut self, client: EthernetAddress, payload: &[u8]) -> Option<()> {
        let packet = DhcpPacket::new_checked(payload).ok()?;
        let request = DhcpRepr::parse(&packet).ok()?;
        let reply_type = match request.message_type {
            DhcpMessageType::Discover => {
                self.counters.dhcp_discovers = self.counters.dhcp_discovers.saturating_add(1);
                DhcpMessageType::Offer
            }
            DhcpMessageType::Request => {
                let asked = request.requested_ip.unwrap_or(request.client_ip);
                if asked == self.config.client {
                    DhcpMessageType::Ack
                } else {
                    DhcpMessageType::Nak
                }
            }
            _ => return Some(()),
        };
        if !self.config.dhcp {
            return Some(());
        }
        if reply_type == DhcpMessageType::Ack {
            self.counters.dhcp_acks = self.counters.dhcp_acks.saturating_add(1);
        }
        let mut dns_servers = heapless::Vec::new();
        // Une place sur trois.
        let _ = dns_servers.push(self.config.dns);
        let mask = prefix_mask(self.config.prefix_len);
        let reply = DhcpRepr {
            message_type: reply_type,
            transaction_id: request.transaction_id,
            secs: 0,
            client_hardware_address: request.client_hardware_address,
            client_ip: Ipv4Addr::UNSPECIFIED,
            your_ip: self.config.client,
            server_ip: self.config.gateway,
            router: Some(self.config.gateway),
            subnet_mask: Some(mask),
            relay_agent_ip: Ipv4Addr::UNSPECIFIED,
            broadcast: false,
            requested_ip: None,
            client_identifier: None,
            server_identifier: Some(self.config.gateway),
            parameter_request_list: None,
            dns_servers: Some(dns_servers),
            max_size: None,
            lease_duration: Some(self.config.lease_secs),
            renew_duration: None,
            rebind_duration: None,
            additional_options: &[],
        };
        let mut body = vec![0; reply.buffer_len()];
        reply
            .emit(&mut DhcpPacket::new_unchecked(&mut body[..]))
            .ok()?;
        self.send_udp(
            client,
            self.config.gateway,
            Ipv4Addr::BROADCAST,
            (67, 68),
            &body,
        );
        Some(())
    }

    fn dns(
        &mut self,
        client: EthernetAddress,
        client_ip: Ipv4Addr,
        client_port: u16,
        query: &[u8],
    ) -> Option<()> {
        self.counters.dns_queries = self.counters.dns_queries.saturating_add(1);
        if !self.dns {
            return Some(());
        }
        let (name, question) = parse_question(query)?;
        let found = self
            .config
            .hosts
            .iter()
            .find(|(host, _)| host.eq_ignore_ascii_case(&name))
            .map(|(_, address)| *address);
        let id = query.get(0..2)?;
        let mut answer = Vec::new();
        answer.extend_from_slice(id);
        // Réponse, récursion voulue et disponible ; NXDOMAIN si inconnu.
        answer.extend_from_slice(if found.is_some() {
            &[0x81, 0x80]
        } else {
            &[0x81, 0x83]
        });
        answer.extend_from_slice(&[0, 1, 0, u8::from(found.is_some()), 0, 0, 0, 0]);
        answer.extend_from_slice(question);
        if let Some(address) = found {
            // Nom compressé (pointeur vers la question), A, IN, TTL 60 s.
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            answer.extend_from_slice(&address.octets());
        }
        self.send_udp(
            client,
            self.config.dns,
            client_ip,
            (53, client_port),
            &answer,
        );
        Some(())
    }

    fn send_udp(
        &mut self,
        client: EthernetAddress,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        (src_port, dst_port): (u16, u16),
        payload: &[u8],
    ) {
        let checksums = ChecksumCapabilities::default();
        let udp = UdpRepr { src_port, dst_port };
        let udp_len = UDP_HEADER.saturating_add(payload.len());
        let ip = Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        };
        let mut body = vec![0; IPV4_HEADER.saturating_add(udp_len)];
        let mut packet = Ipv4Packet::new_unchecked(&mut body[..]);
        ip.emit(&mut packet, &checksums);
        udp.emit(
            &mut UdpPacket::new_unchecked(packet.payload_mut()),
            &IpAddress::Ipv4(src),
            &IpAddress::Ipv4(dst),
            payload.len(),
            |buffer| buffer.copy_from_slice(payload),
            &checksums,
        );
        self.send(client, EthernetProtocol::Ipv4, &body);
    }

    fn send(&mut self, client: EthernetAddress, ethertype: EthernetProtocol, body: &[u8]) {
        let repr = EthernetRepr {
            src_addr: self.server_mac(),
            dst_addr: client,
            ethertype,
        };
        let mut frame = vec![0; ETHERNET_HEADER.saturating_add(body.len())];
        let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
        repr.emit(&mut ethernet);
        ethernet.payload_mut().copy_from_slice(body);
        self.outgoing.push_back(frame);
    }
}

fn prefix_mask(prefix_len: u8) -> Ipv4Addr {
    let bits = u32::MAX
        .checked_shl(32_u32.saturating_sub(u32::from(prefix_len)))
        .unwrap_or(0);
    Ipv4Addr::from(bits)
}

/// La question d'une requête DNS : le nom en texte, et ses octets bruts
/// (nom, type, classe) à recopier dans la réponse.
fn parse_question(query: &[u8]) -> Option<(String, &[u8])> {
    let body = query.get(12..)?;
    let mut name = String::new();
    let mut at = 0_usize;
    loop {
        let len = usize::from(*body.get(at)?);
        at = at.checked_add(1)?;
        if len == 0 {
            break;
        }
        let label = body.get(at..at.checked_add(len)?)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(core::str::from_utf8(label).ok()?);
        at = at.checked_add(len)?;
    }
    let end = at.checked_add(4)?;
    Some((name, body.get(..end)?))
}

/// Une entropie d'essai : une suite déterministe (xorshift64*) tirée de
/// `seed`, la même d'un essai à l'autre. Jamais dans Silex.
#[derive(Debug, Clone)]
pub struct SeededEntropy(u64);

impl SeededEntropy {
    /// La suite de graine `seed` (zéro est pris pour un).
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    /// La même, prête pour [`tourmaline_stack::Stack::new`].
    #[must_use]
    pub fn boxed(seed: u64) -> Box<dyn tourmaline_stack::Entropy> {
        Box::new(Self::new(seed))
    }
}

impl tourmaline_stack::Entropy for SeededEntropy {
    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            *byte = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d).to_be_bytes()[0];
        }
    }
}

/// Ce qu'un serveur TCP du réseau simulé fait des octets reçus : il rend
/// ceux à renvoyer. Une connexion à la fois.
pub trait TcpService {
    /// Rend les octets à envoyer en réponse à `received`.
    fn exchange(&mut self, received: &[u8]) -> Vec<u8>;

    /// Vrai quand le service a tout dit : la connexion est fermée une fois
    /// ses octets envoyés.
    fn finished(&self) -> bool {
        false
    }

    /// Vrai pour un serveur qui ne rend jamais le FIN du client : il
    /// l'acquitte et garde sa moitié de la connexion ouverte.
    fn lingers(&self) -> bool {
        false
    }
}

/// Le service muet : il accepte la connexion et ne répond jamais rien.
#[derive(Debug, Clone, Copy, Default)]
pub struct Mute;

impl TcpService for Mute {
    fn exchange(&mut self, _: &[u8]) -> Vec<u8> {
        Vec::new()
    }
}

/// Un écho qui ne ferme jamais : le FIN du client reste sans retour.
#[derive(Debug, Clone, Copy, Default)]
pub struct Lingering;

impl TcpService for Lingering {
    fn exchange(&mut self, received: &[u8]) -> Vec<u8> {
        received.to_vec()
    }

    fn lingers(&self) -> bool {
        true
    }
}

/// Le service d'écho : il renvoie ce qu'il reçoit.
#[derive(Debug, Clone, Copy, Default)]
pub struct Echo;

impl TcpService for Echo {
    fn exchange(&mut self, received: &[u8]) -> Vec<u8> {
        received.to_vec()
    }
}

/// Un serveur TCP sur la passerelle : une vraie interface `smoltcp` côté
/// serveur, qui reçoit le TCP et les réponses ARP du client, et un
/// [`TcpService`].
struct TcpServer {
    iface: Interface,
    sockets: SocketSet<'static>,
    socket: SocketHandle,
    port: u16,
    service: Box<dyn TcpService>,
    /// Octets du service pas encore acceptés par la socket.
    pending: Vec<u8>,
    inbox: VecDeque<Vec<u8>>,
    outbox: VecDeque<Vec<u8>>,
    clock_ms: i64,
}

impl core::fmt::Debug for TcpServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpServer")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

struct Wire<'a> {
    inbox: &'a mut VecDeque<Vec<u8>>,
    outbox: &'a mut VecDeque<Vec<u8>>,
}

struct Incoming(Vec<u8>);

struct Outgoing<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        self.0.push_back(frame);
        result
    }
}

impl Device for Wire<'_> {
    type RxToken<'a>
        = Incoming
    where
        Self: 'a;
    type TxToken<'a>
        = Outgoing<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: SmolInstant) -> Option<(Incoming, Outgoing<'_>)> {
        let frame = self.inbox.pop_front()?;
        Some((Incoming(frame), Outgoing(self.outbox)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Outgoing<'_>> {
        Some(Outgoing(self.outbox))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = 1514;
        capabilities
    }
}

fn listening_socket(port: u16) -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 16 * 1024]),
        tcp::SocketBuffer::new(vec![0; 16 * 1024]),
    );
    // Un port non nul, jamais encore ouvert : l'écoute ne peut échouer.
    let _ = socket.listen(port);
    socket
}

impl TcpServer {
    fn new(config: &LanConfig, port: u16, service: Box<dyn TcpService>) -> Self {
        let mut inbox = VecDeque::new();
        let mut outbox = VecDeque::new();
        let mut wire = Wire {
            inbox: &mut inbox,
            outbox: &mut outbox,
        };
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress(
                config.server_mac,
            ))),
            &mut wire,
            SmolInstant::from_millis(0),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(config.gateway),
                config.prefix_len,
            ));
        });
        let mut sockets = SocketSet::new(Vec::new());
        let socket = sockets.add(listening_socket(port));
        Self {
            iface,
            sockets,
            socket,
            port,
            service,
            pending: Vec::new(),
            inbox,
            outbox,
            clock_ms: 0,
        }
    }

    /// Vrai pour le TCP et les réponses ARP : ils sont pour l'interface du
    /// serveur.
    fn wants(&self, ethertype: EthernetProtocol, payload: &[u8]) -> bool {
        match ethertype {
            EthernetProtocol::Ipv4 => payload.get(9) == Some(&6),
            EthernetProtocol::Arp => payload.get(6..8) == Some(&[0, 2]),
            _ => false,
        }
    }

    fn poll(&mut self) {
        self.clock_ms = self.clock_ms.saturating_add(1);
        let now = SmolInstant::from_millis(self.clock_ms);
        let mut wire = Wire {
            inbox: &mut self.inbox,
            outbox: &mut self.outbox,
        };
        self.iface.poll(now, &mut wire, &mut self.sockets);
        let socket = self.sockets.get_mut::<tcp::Socket>(self.socket);
        // Rien de nouveau n'est lu tant que la réponse précédente n'est
        // pas partie : le service ne déborde jamais la socket.
        if self.pending.is_empty() && socket.can_recv() {
            let mut buffer = vec![0; 4_096];
            if let Ok(n) = socket.recv_slice(&mut buffer) {
                self.pending = self.service.exchange(buffer.get(..n).unwrap_or(&[]));
            }
        }
        if !self.pending.is_empty()
            && let Ok(sent) = socket.send_slice(&self.pending)
        {
            self.pending.drain(..sent);
        }
        let done = self.service.finished() && self.pending.is_empty();
        let peer_closed = socket.state() == tcp::State::CloseWait && !socket.can_recv();
        if (peer_closed && !self.service.lingers())
            || (done && socket.state() == tcp::State::Established)
        {
            socket.close();
        }
        if matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait) {
            socket.abort();
            *socket = listening_socket(self.port);
            self.pending.clear();
        }
        let mut wire = Wire {
            inbox: &mut self.inbox,
            outbox: &mut self.outbox,
        };
        self.iface.poll(now, &mut wire, &mut self.sockets);
    }
}
