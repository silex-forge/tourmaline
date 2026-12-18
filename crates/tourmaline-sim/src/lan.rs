//! Un réseau local simulé, vu par un seul client : il répond à l'ARP pour
//! la passerelle et le serveur DNS, sert des baux DHCP et répond aux
//! questions DNS (enregistrements A) d'après une table de noms.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress,
    EthernetFrame, EthernetProtocol, EthernetRepr, IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr,
    UdpPacket, UdpRepr,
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
#[derive(Debug)]
pub struct Lan {
    config: LanConfig,
    counters: Counters,
    outgoing: VecDeque<Vec<u8>>,
}

impl Lan {
    /// Un réseau réglé par `config`.
    #[must_use]
    pub fn new(config: LanConfig) -> Self {
        Self {
            config,
            counters: Counters::default(),
            outgoing: VecDeque::new(),
        }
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

    /// Une trame envoyée par le client.
    pub fn handle(&mut self, frame: &[u8]) {
        let handled = self.try_handle(frame).is_some();
        if !handled {
            self.counters.ignored = self.counters.ignored.saturating_add(1);
        }
    }

    /// La prochaine trame pour le client.
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        self.outgoing.pop_front()
    }

    fn server_mac(&self) -> EthernetAddress {
        EthernetAddress(self.config.server_mac)
    }

    fn try_handle(&mut self, frame: &[u8]) -> Option<()> {
        let ethernet = EthernetFrame::new_checked(frame).ok()?;
        let repr = EthernetRepr::parse(&ethernet).ok()?;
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
