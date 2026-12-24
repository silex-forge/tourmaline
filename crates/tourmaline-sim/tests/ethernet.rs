//! Scénarios Ethernet : un câble, un réseau simulé (DHCP, DNS), la vraie
//! pile smoltcp et le vrai gestionnaire.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use core::net::Ipv4Addr;

use tourmaline_link::{Instant, MacAddress};
use tourmaline_manager::machine::{Phase, Timeouts};
use tourmaline_manager::{Event, Manager, OpenOnly, VolatileSecrets};
use tourmaline_sim::{Echo, Lan, LanConfig, Lingering, SimEthernet};
use tourmaline_stack::{
    DNS_UNREAD_MS, MAX_QUERIES, Resolution, ResolveError, Stack, TcpError, TcpState,
};

const MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x10]);

type EthernetManager = Manager<SimEthernet, OpenOnly, Stack, VolatileSecrets>;

fn manager(config: LanConfig) -> (EthernetManager, tourmaline_sim::EthernetHandle) {
    let (link, handle) = SimEthernet::new(MAC, Lan::new(config));
    let manager = Manager::new(
        link,
        OpenOnly,
        Stack::new(MAC, tourmaline_sim::SeededEntropy::boxed(0x5eed)),
        VolatileSecrets::default(),
        Timeouts::default(),
    );
    (manager, handle)
}

/// Fait tourner `manager` par pas de 10 ms jusqu'à `until` (exclu) ou
/// jusqu'à ce que `done` soit vrai ; rend l'instant atteint.
fn run_until(
    manager: &mut EthernetManager,
    from: u64,
    until: u64,
    mut done: impl FnMut(&mut EthernetManager) -> bool,
) -> u64 {
    let mut now = from;
    while now < until {
        manager.poll(Instant::from_millis(now));
        if done(manager) {
            return now;
        }
        now += 10;
    }
    panic!(
        "rien atteint avant {until} ms ; état : {:?}",
        manager.status()
    );
}

#[test]
fn plugged_cable_gets_an_address_by_dhcp() {
    let (mut manager, handle) = manager(LanConfig::default());
    run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    let address = manager.status().address.unwrap();
    assert_eq!(address.address, Ipv4Addr::new(10, 0, 2, 15));
    assert_eq!(address.prefix_len, 24);
    assert_eq!(address.gateway, Some(Ipv4Addr::new(10, 0, 2, 2)));
    assert_eq!(address.dns_servers, vec![Ipv4Addr::new(10, 0, 2, 3)]);
    assert!(handle.lan(|lan| lan.counters().dhcp_acks) >= 1);
    let mut events = Vec::new();
    while let Some(event) = manager.next_event() {
        events.push(event);
    }
    assert!(events.contains(&Event::Connected(address)), "{events:?}");
}

#[test]
fn unplugged_cable_waits_then_connects_when_plugged() {
    let (mut manager, handle) = manager(LanConfig::default());
    handle.unplug();
    for now in (0..2_000).step_by(10) {
        manager.poll(Instant::from_millis(now));
    }
    assert_eq!(manager.status().phase, Phase::Associating);
    handle.plug();
    run_until(&mut manager, 2_000, 4_000, |m| {
        m.status().phase == Phase::Connected
    });
}

#[test]
fn unplugging_goes_back_to_waiting_and_replugging_reconnects() {
    let (mut manager, handle) = manager(LanConfig::default());
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    handle.unplug();
    let now = run_until(&mut manager, now, now + 1_000, |m| {
        m.status().phase == Phase::Associating
    });
    assert_eq!(manager.status().address, None);
    handle.plug();
    run_until(&mut manager, now, now + 5_000, |m| {
        m.status().phase == Phase::Connected
    });
}

#[test]
fn silent_dhcp_server_makes_the_manager_retry_then_give_up() {
    let config = LanConfig {
        dhcp: false,
        ..LanConfig::default()
    };
    let (mut manager, handle) = manager(config);
    let timeouts = Timeouts::default();
    let limit = 4 * timeouts.address_ms;
    run_until(&mut manager, 0, limit, |m| {
        let mut gave_up = false;
        while let Some(event) = m.next_event() {
            gave_up |= matches!(event, Event::GaveUp { .. });
        }
        gave_up
    });
    assert_eq!(manager.status().phase, Phase::Disconnected);
    assert!(handle.lan(|lan| lan.counters().dhcp_discovers) >= 3);
}

#[test]
fn lease_lost_when_the_server_stops_renewing_then_regained() {
    let config = LanConfig {
        lease_secs: 20,
        ..LanConfig::default()
    };
    let (mut manager, handle) = manager(config);
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    // Le serveur se tait : le bail de 20 s expire, l'adresse est retirée.
    handle.lan_mut(|lan| lan.set_dhcp(false));
    let now = run_until(&mut manager, now, now + 30_000, |m| {
        m.status().phase == Phase::Addressing
    });
    assert_eq!(manager.status().address, None);
    // L'adresse perdue n'est plus la nôtre pour le filtre : une question
    // ARP sur elle est jetée, comme toute autre.
    let refused = manager.ip_mut().refused_frames();
    let lost = LanConfig::default().client;
    handle.lan_mut(|lan| lan.inject_arp(MAC.0, 1, ([2, 0, 0, 0, 0, 0x66], GATEWAY), lost));
    let now = run_for(&mut manager, now, 50);
    assert_eq!(manager.ip_mut().refused_frames(), refused + 1);
    handle.lan_mut(|lan| lan.set_dhcp(true));
    run_until(&mut manager, now, now + 30_000, |m| {
        m.status().phase == Phase::Connected
    });
}

#[test]
fn names_are_resolved_through_the_dhcp_given_server() {
    let config = LanConfig::default().with_host("essai.silex", Ipv4Addr::new(10, 0, 2, 42));
    let (mut manager, handle) = manager(config);
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    let query = manager.ip_mut().resolve("essai.silex").unwrap();
    let mut found = None;
    run_until(&mut manager, now, now + 5_000, |m| {
        match m.ip_mut().resolution(query) {
            Resolution::Pending => false,
            other => {
                found = Some(other);
                true
            }
        }
    });
    assert_eq!(
        found,
        Some(Resolution::Found(vec![Ipv4Addr::new(10, 0, 2, 42)]))
    );
    assert_eq!(handle.lan(|lan| lan.counters().dns_queries), 1);
}

#[test]
fn unknown_names_are_reported_as_not_found() {
    let (mut manager, _handle) = manager(LanConfig::default());
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    let query = manager.ip_mut().resolve("absent.silex").unwrap();
    let mut found = None;
    run_until(&mut manager, now, now + 20_000, |m| {
        match m.ip_mut().resolution(query) {
            Resolution::Pending => false,
            other => {
                found = Some(other);
                true
            }
        }
    });
    assert_eq!(found, Some(Resolution::NotFound));
}

#[test]
fn resolving_without_an_address_is_refused() {
    let (mut manager, _handle) = manager(LanConfig::default());
    assert!(manager.ip_mut().resolve("essai.silex").is_err());
}

#[test]
fn a_tcp_connection_carries_data_both_ways() {
    let config = LanConfig {
        tcp_echo_port: Some(7),
        ..LanConfig::default()
    };
    let (mut manager, _handle) = manager(config);
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    let tcp = manager
        .ip_mut()
        .tcp_connect(Ipv4Addr::new(10, 0, 2, 2), 7)
        .unwrap();
    let now = run_until(&mut manager, now, now + 5_000, |m| {
        m.ip_mut().tcp_state(tcp) == TcpState::Established
    });
    let sent: Vec<u8> = (0..65_536_u32).map(|i| (i % 251) as u8).collect();
    let mut offset = 0;
    let mut received = Vec::new();
    let mut buffer = [0; 4_096];
    run_until(&mut manager, now, now + 60_000, |m| {
        if offset < sent.len() {
            offset += m.ip_mut().tcp_send(tcp, &sent[offset..]).unwrap();
        }
        loop {
            let n = m.ip_mut().tcp_recv(tcp, &mut buffer).unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..n]);
        }
        received.len() == sent.len()
    });
    assert_eq!(received, sent);
    manager.ip_mut().tcp_close(tcp);
}

#[test]
fn a_tcp_connection_to_a_closed_port_is_reported_closed() {
    let (mut manager, _handle) = manager(LanConfig {
        tcp_echo_port: Some(7),
        ..LanConfig::default()
    });
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    let tcp = manager
        .ip_mut()
        .tcp_connect(Ipv4Addr::new(10, 0, 2, 2), 9)
        .unwrap();
    run_until(&mut manager, now, now + 5_000, |m| {
        m.ip_mut().tcp_state(tcp) == TcpState::Closed
    });
}

#[test]
fn tcp_without_an_address_is_refused() {
    let (mut manager, _handle) = manager(LanConfig::default());
    assert_eq!(
        manager.ip_mut().tcp_connect(Ipv4Addr::new(10, 0, 2, 2), 7),
        Err(TcpError::NotConnected)
    );
}

// --- Audit du 2026-12-24 : emplacements TCP, délais, DNS ---------------------

const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
const DNS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// Un gestionnaire connecté au réseau `lan` : (gestionnaire, poignée,
/// instant atteint).
fn connected(lan: Lan) -> (EthernetManager, tourmaline_sim::EthernetHandle, u64) {
    let (link, handle) = SimEthernet::new(MAC, lan);
    let mut manager = Manager::new(
        link,
        OpenOnly,
        Stack::new(MAC, tourmaline_sim::SeededEntropy::boxed(0x5eed)),
        VolatileSecrets::default(),
        Timeouts::default(),
    );
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    (manager, handle, now)
}

/// Fait tourner `manager` de `from` pendant `span` ms ; rend l'instant.
fn run_for(manager: &mut EthernetManager, from: u64, span: u64) -> u64 {
    let mut now = from;
    while now < from + span {
        manager.poll(Instant::from_millis(now));
        now += 10;
    }
    now
}

#[test]
fn a_silent_peer_does_not_hold_a_connection_forever() {
    // T2 : aucun serveur TCP, les SYN restent sans réponse. Chaque
    // connexion se dit fermée après le délai ; rendues, elles laissent la
    // place à une cinquième.
    let (mut manager, _handle, now) = connected(Lan::new(LanConfig::default()));
    let ids: Vec<_> = (0..4)
        .map(|_| manager.ip_mut().tcp_connect(GATEWAY, 9).unwrap())
        .collect();
    assert_eq!(
        manager.ip_mut().tcp_connect(GATEWAY, 9),
        Err(TcpError::Busy)
    );
    let now = run_for(&mut manager, now, 40_000);
    for id in ids {
        assert_eq!(manager.ip_mut().tcp_state(id), TcpState::Closed);
        manager.ip_mut().tcp_close(id);
    }
    run_for(&mut manager, now, 100);
    assert!(manager.ip_mut().tcp_connect(GATEWAY, 9).is_ok());
}

#[test]
fn a_peer_that_never_returns_the_fin_is_reset_after_the_grace() {
    // T2 : le serveur acquitte notre FIN et garde sa moitié ouverte. Passé
    // le délai de grâce, l'emplacement est repris : quatre connexions
    // neuves trouvent place.
    let lan = Lan::new(LanConfig::default()).with_tcp_service(7, Box::new(Lingering));
    let (mut manager, _handle, now) = connected(lan);
    let tcp = manager.ip_mut().tcp_connect(GATEWAY, 7).unwrap();
    let now = run_until(&mut manager, now, now + 5_000, |m| {
        m.ip_mut().tcp_state(tcp) == TcpState::Established
    });
    manager.ip_mut().tcp_close(tcp);
    run_for(&mut manager, now, 10_000);
    for _ in 0..4 {
        assert!(manager.ip_mut().tcp_connect(GATEWAY, 9).is_ok());
    }
}

/// Le générateur de `smoltcp` 0.14.0 (`rand.rs`), tel qu'un attaquant le
/// rejoue une fois son état retrouvé.
struct SmoltcpRand(u64);

impl SmoltcpRand {
    fn next_u32(&mut self) -> u32 {
        let s = self
            .0
            .wrapping_mul(0xbb2e_fcec_3c39_611d)
            .wrapping_add(0x7590_ef39);
        self.0 = s;
        (s >> (29 - (s >> 61))) as u32
    }
}

/// Les trames IPv4 du client : (protocole, octets après l'en-tête IP).
fn ipv4_of(frames: &[Vec<u8>]) -> Vec<(u8, Vec<u8>)> {
    frames
        .iter()
        .filter(|frame| frame.len() > 34 && frame[12..14] == [0x08, 0x00])
        .map(|frame| (frame[23], frame[34..].to_vec()))
        .collect()
}

/// La première question DNS du client dans `frames` : (port source,
/// identifiant, question entière).
fn dns_query_in(frames: &[Vec<u8>]) -> Option<(u16, u16, Vec<u8>)> {
    ipv4_of(frames).into_iter().find_map(|(protocol, body)| {
        (protocol == 17 && body.len() > 20 && body[2..4] == 53_u16.to_be_bytes()).then(|| {
            (
                u16::from_be_bytes([body[0], body[1]]),
                u16::from_be_bytes([body[8], body[9]]),
                body[8..].to_vec(),
            )
        })
    })
}

/// Le numéro de séquence du premier SYN du client dans `frames`.
fn syn_in(frames: &[Vec<u8>]) -> Option<u32> {
    ipv4_of(frames).into_iter().find_map(|(protocol, body)| {
        (protocol == 6 && body.len() >= 20 && body[13] & 0x02 != 0)
            .then(|| u32::from_be_bytes([body[4], body[5], body[6], body[7]]))
    })
}

/// L'identifiant de transaction du premier message DHCP du client dans
/// `frames`.
fn dhcp_xid_in(frames: &[Vec<u8>]) -> Option<u32> {
    ipv4_of(frames).into_iter().find_map(|(protocol, body)| {
        (protocol == 17 && body.len() >= 16 && body[2..4] == 67_u16.to_be_bytes())
            .then(|| u32::from_be_bytes([body[12], body[13], body[14], body[15]]))
    })
}

/// Le générateur de l'interface du client des essais, tel qu'un attaquant
/// le tient une fois son état retrouvé : la pile le sème des huit premiers
/// octets de son entropie, lus en petit-boutiste.
fn interface_generator() -> SmoltcpRand {
    use tourmaline_stack::Entropy as _;
    let mut seed = [0_u8; 8];
    tourmaline_sim::SeededEntropy::new(0x5eed).fill(&mut seed);
    SmoltcpRand(u64::from_le_bytes(seed))
}

#[test]
fn a_known_generator_state_predicts_neither_dns_nor_tcp_numbers() {
    // T4 : le générateur de `smoltcp` est une congruence linéaire dont
    // deux numéros de séquence TCP livrent l'état (2^32 essais, non rejoués
    // ici : l'essai part de l'état connu). Ni l'identifiant ni le port
    // d'une question DNS, ni un numéro de séquence, ne doivent en sortir.
    let lan = Lan::new(LanConfig::default()).with_tcp_service(7, Box::new(Echo));
    let (mut manager, handle, now) = connected(lan);
    let boot = handle.lan_mut(Lan::captured);
    let mut known = interface_generator();
    let stream: Vec<u32> = (0..64).map(|_| known.next_u32()).collect();
    // Témoin : la suite rejouée est bien celle de l'interface, puisque
    // l'identifiant DHCP (seul tirage laissé à `smoltcp`) en sort. Sans ce
    // témoin, l'essai ne garderait rien.
    let xid = dhcp_xid_in(&boot).expect("un message DHCP");
    assert!(
        stream.contains(&xid),
        "la suite rejouée n'est pas celle de l'interface"
    );
    // Ce que `smoltcp` ferait d'un tirage : 16 bits repliés, et le port
    // d'une question dans la plage éphémère.
    let folded: Vec<u16> = stream.iter().map(|n| (n ^ (n >> 16)) as u16).collect();
    manager.ip_mut().resolve("essai.silex").unwrap();
    manager.ip_mut().tcp_connect(GATEWAY, 7).unwrap();
    run_for(&mut manager, now, 3_000);
    let frames = handle.lan_mut(Lan::captured);
    let (port, id, _) = dns_query_in(&frames).expect("une question DNS");
    let sequence = syn_in(&frames).expect("un SYN");
    assert!(!folded.contains(&id), "identifiant DNS {id:#06x} prédit");
    assert!(
        !folded.iter().any(|n| *n == port || n | 0xc000 == port),
        "port DNS {port} prédit"
    );
    assert!(
        !stream.contains(&sequence),
        "séquence {sequence:#010x} prédite"
    );
}

/// Une réponse DNS à `question` (la question entière du client) : `flags`,
/// puis une adresse si `address` est donnée.
fn dns_answer(question: &[u8], flags: [u8; 2], address: Option<Ipv4Addr>) -> Vec<u8> {
    let mut answer = question[..2].to_vec();
    answer.extend_from_slice(&flags);
    answer.extend_from_slice(&[0, 1, 0, u8::from(address.is_some()), 0, 0, 0, 0]);
    answer.extend_from_slice(&question[12..]);
    if let Some(address) = address {
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        answer.extend_from_slice(&address.octets());
    }
    answer
}

/// Un client connecté dont le serveur DNS se tait, et sa question pour
/// `essai.silex` : (gestionnaire, poignée, instant, question, port,
/// identifiant de la question pour `resolution`).
fn pending_query() -> (
    EthernetManager,
    tourmaline_sim::EthernetHandle,
    u64,
    Vec<u8>,
    u16,
    tourmaline_stack::QueryId,
) {
    let (mut manager, handle, now) = connected(Lan::new(LanConfig::default()));
    handle.lan_mut(|lan| {
        lan.set_dns(false);
        lan.captured();
    });
    let query = manager.ip_mut().resolve("essai.silex").unwrap();
    let now = run_for(&mut manager, now, 300);
    let frames = handle.lan_mut(Lan::captured);
    let (port, _, question) = dns_query_in(&frames).expect("une question DNS");
    (manager, handle, now, question, port, query)
}

#[test]
fn a_dns_answer_from_a_stranger_is_ignored() {
    // T4 : identifiant et port justes, mais le datagramme ne vient pas du
    // serveur DNS — pas même par le port source 5353, que `smoltcp`
    // acceptait de toute adresse.
    let (mut manager, handle, now, question, port, query) = pending_query();
    let lie = dns_answer(&question, [0x81, 0x80], Some(Ipv4Addr::new(6, 6, 6, 6)));
    let stranger = Ipv4Addr::new(10, 0, 2, 99);
    handle.lan_mut(|lan| {
        lan.inject_udp(MAC.0, (stranger, 5353), port, &lie);
        lan.inject_udp(MAC.0, (stranger, 53), port, &lie);
        lan.inject_udp(MAC.0, (DNS, 5353), port, &lie);
    });
    let now = run_for(&mut manager, now, 300);
    assert_eq!(manager.ip_mut().resolution(query), Resolution::Pending);
    // La vraie réponse, du serveur, est prise.
    let truth = dns_answer(&question, [0x81, 0x80], Some(Ipv4Addr::new(10, 0, 2, 42)));
    handle.lan_mut(|lan| lan.inject_udp(MAC.0, (DNS, 53), port, &truth));
    run_for(&mut manager, now, 300);
    assert_eq!(
        manager.ip_mut().resolution(query),
        Resolution::Found(vec![Ipv4Addr::new(10, 0, 2, 42)])
    );
}

#[test]
fn a_forged_failure_needs_the_right_question() {
    // T4 : « ce nom n'existe pas » (NXDomain) pour une autre question que
    // la nôtre, même identifiant : ignoré. `smoltcp` l'acceptait sans lire
    // la question.
    let (mut manager, handle, now, question, port, query) = pending_query();
    let mut other = question.clone();
    let at = other.len() - 6;
    other[at] ^= 0x01;
    let lie = dns_answer(&other, [0x81, 0x83], None);
    handle.lan_mut(|lan| lan.inject_udp(MAC.0, (DNS, 53), port, &lie));
    let now = run_for(&mut manager, now, 300);
    assert_eq!(manager.ip_mut().resolution(query), Resolution::Pending);
    let truth = dns_answer(&question, [0x81, 0x83], None);
    handle.lan_mut(|lan| lan.inject_udp(MAC.0, (DNS, 53), port, &truth));
    run_for(&mut manager, now, 300);
    assert_eq!(manager.ip_mut().resolution(query), Resolution::NotFound);
}

#[test]
fn answers_nobody_reads_give_their_place_back() {
    // M2 : huit questions répondues, jamais relues. Leur place n'était
    // rendue qu'à la lecture : le résolveur restait pris sans fin.
    let (mut manager, _handle, now) = connected(Lan::new(LanConfig::default()));
    for rank in 0..MAX_QUERIES {
        let name = format!("essai{rank}.silex");
        manager.ip_mut().resolve(&name).unwrap();
    }
    assert_eq!(
        manager.ip_mut().resolve("neuf.silex"),
        Err(ResolveError::Busy)
    );
    let now = run_for(&mut manager, now, 5_000);
    assert_eq!(
        manager.ip_mut().resolve("neuf.silex"),
        Err(ResolveError::Busy),
        "une réponse se garde le temps d'être lue"
    );
    run_for(&mut manager, now, DNS_UNREAD_MS);
    for rank in 0..MAX_QUERIES {
        let name = format!("suite{rank}.silex");
        assert!(manager.ip_mut().resolve(&name).is_ok(), "place {rank}");
    }
}

#[test]
fn a_forgotten_query_gives_its_place_back_at_once() {
    // M2 : l'annulation. Le serveur se tait, les huit questions sont en
    // cours ; oublier l'une d'elles rend sa place et ferme son port.
    let (mut manager, handle, now) = connected(Lan::new(LanConfig::default()));
    handle.lan_mut(|lan| {
        lan.set_dns(false);
        lan.captured();
    });
    let first = manager.ip_mut().resolve("essai.silex").unwrap();
    let now = run_for(&mut manager, now, 300);
    let frames = handle.lan_mut(Lan::captured);
    let (port, _, question) = dns_query_in(&frames).expect("une question DNS");
    for rank in 1..MAX_QUERIES {
        let name = format!("essai{rank}.silex");
        manager.ip_mut().resolve(&name).unwrap();
    }
    assert_eq!(
        manager.ip_mut().resolve("neuf.silex"),
        Err(ResolveError::Busy)
    );
    manager.ip_mut().forget_query(first);
    let ninth = manager.ip_mut().resolve("neuf.silex").unwrap();
    assert_eq!(manager.ip_mut().resolution(first), Resolution::NotFound);
    // Une poignée périmée n'oublie pas la question qui a pris la place.
    manager.ip_mut().forget_query(first);
    assert_eq!(manager.ip_mut().resolution(ninth), Resolution::Pending);
    // La réponse à la question oubliée arrive : elle n'est lue par
    // personne, et surtout pas prise pour celle de la neuvième.
    let late = dns_answer(&question, [0x81, 0x80], Some(Ipv4Addr::new(6, 6, 6, 6)));
    handle.lan_mut(|lan| lan.inject_udp(MAC.0, (DNS, 53), port, &late));
    run_for(&mut manager, now, 300);
    assert_eq!(manager.ip_mut().resolution(ninth), Resolution::Pending);
}

/// Un serveur qui dit un mot et ferme.
struct Once(bool);

impl tourmaline_sim::TcpService for Once {
    fn exchange(&mut self, received: &[u8]) -> Vec<u8> {
        if received.is_empty() {
            return Vec::new();
        }
        self.0 = true;
        b"fin".to_vec()
    }

    fn finished(&self) -> bool {
        self.0
    }
}

#[test]
fn a_connection_the_peer_closed_gives_its_place_back_once_read() {
    // m6 : le pair a fermé, tout est lu, `tcp_state` dit « fermée » ;
    // l'appelant s'arrête là, sans `tcp_close`. La place était tenue tant
    // que le pair répondait aux sondes.
    let lan = Lan::new(LanConfig::default()).with_tcp_service(7, Box::new(Once(false)));
    let (mut manager, _handle, now) = connected(lan);
    let tcp = manager.ip_mut().tcp_connect(GATEWAY, 7).unwrap();
    let now = run_until(&mut manager, now, now + 5_000, |m| {
        m.ip_mut().tcp_state(tcp) == TcpState::Established
    });
    assert_eq!(manager.ip_mut().tcp_send(tcp, b"x"), Ok(1));
    let mut read = Vec::new();
    let now = run_until(&mut manager, now, now + 5_000, |m| {
        let mut buffer = [0; 16];
        match m.ip_mut().tcp_recv(tcp, &mut buffer) {
            Ok(n) => {
                read.extend_from_slice(&buffer[..n]);
                false
            }
            Err(_) => true,
        }
    });
    assert_eq!(read, b"fin");
    assert_eq!(manager.ip_mut().tcp_state(tcp), TcpState::Closed);
    run_for(&mut manager, now, 10_000);
    assert_eq!(manager.ip_mut().tcp_in_use(), 0);
}

// --- Ce qui entre sans avoir été demandé : le silence (jalon H3) ---

/// Somme de contrôle d'Internet (RFC 1071) de `parts` mis bout à bout.
fn internet_checksum(parts: &[&[u8]]) -> [u8; 2] {
    let bytes = parts.concat();
    let mut sum = 0_u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// Un `SYN` de `src` vers le port `dst_port` du client, sommes justes.
fn tcp_syn(src: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut segment = vec![0_u8; 20];
    segment[0..2].copy_from_slice(&src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
    segment[4..8].copy_from_slice(&0x1000_0000_u32.to_be_bytes());
    segment[12] = 0x50;
    segment[13] = 0x02;
    segment[14..16].copy_from_slice(&0x4000_u16.to_be_bytes());
    let client = LanConfig::default().client;
    let sum = internet_checksum(&[&src.octets(), &client.octets(), &[0, 6, 0, 20], &segment]);
    segment[16..18].copy_from_slice(&sum);
    segment
}

/// Une demande d'écho ICMP, somme juste.
fn echo_request() -> Vec<u8> {
    let mut message = [&[8, 0, 0, 0, 0x12, 0x34, 0, 1][..], b"silex"].concat();
    let sum = internet_checksum(&[&message]);
    message[2..4].copy_from_slice(&sum);
    // Une somme fausse ferait jeter la demande : le silence ne prouverait
    // rien.
    assert_eq!(internet_checksum(&[&message]), [0, 0]);
    message
}

const STRANGER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 99);

/// Ce que le client émet dans la demi-seconde qui suit l'arrivée d'un
/// paquet IPv4 que personne n'a demandé. Le client est connecté et au
/// repos : sans ce paquet, il n'émet rien.
fn answers_to(src: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<Vec<u8>> {
    let (mut manager, handle, now) = connected(Lan::new(LanConfig::default()));
    let now = run_for(&mut manager, now, 200);
    handle.lan_mut(Lan::captured);
    let quiet = run_for(&mut manager, now, 500);
    assert!(handle.lan_mut(Lan::captured).is_empty(), "au repos, rien");
    handle.lan_mut(|lan| lan.inject_ipv4(MAC.0, src, protocol, payload));
    run_for(&mut manager, quiet, 500);
    handle.lan_mut(Lan::captured)
}

/// Dit les trames en peu de mots, pour le message d'échec.
fn told(frames: &[Vec<u8>]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| match frame.get(12..14) {
            Some([0x08, 0x06]) => String::from("ARP"),
            Some([0x08, 0x00]) => format!("IPv4 protocole {}", frame.get(23).unwrap_or(&0)),
            _ => String::from("autre"),
        })
        .collect()
}

#[test]
fn a_syn_to_a_closed_port_is_met_with_silence() {
    // Aujourd'hui `smoltcp` répond `RST` : un balayage de ports apprend
    // que la machine existe et quelles portes sont fermées. La conception
    // du pare-feu veut le silence. De la passerelle (adresse matérielle
    // connue) comme d'un inconnu (pas même une question ARP).
    for src in [GATEWAY, STRANGER] {
        let answers = answers_to(src, 6, &tcp_syn(src, 40_000, 8080));
        assert!(answers.is_empty(), "{src} : {:?}", told(&answers));
    }
}

#[test]
fn a_datagram_to_a_closed_port_is_met_with_silence() {
    // Aujourd'hui : ICMP « port inatteignable ».
    let datagram = {
        let mut datagram = [
            &40_000_u16.to_be_bytes()[..],
            &9_999_u16.to_be_bytes(),
            &[0, 12, 0, 0],
            b"toc?",
        ]
        .concat();
        let client = LanConfig::default().client;
        let sum = internet_checksum(&[
            &GATEWAY.octets(),
            &client.octets(),
            &[0, 17, 0, 12],
            &datagram,
        ]);
        datagram[6..8].copy_from_slice(&sum);
        datagram
    };
    let answers = answers_to(GATEWAY, 17, &datagram);
    assert!(answers.is_empty(), "{:?}", told(&answers));
}

#[test]
fn an_echo_request_is_met_with_silence() {
    let answers = answers_to(GATEWAY, 1, &echo_request());
    assert!(answers.is_empty(), "{:?}", told(&answers));
}

#[test]
fn an_unknown_protocol_is_met_with_silence() {
    // Aujourd'hui : ICMP « protocole inatteignable ».
    let answers = answers_to(GATEWAY, 132, &[0; 16]);
    assert!(answers.is_empty(), "{:?}", told(&answers));
}

/// Un datagramme UDP de `src` vers le client, somme juste.
fn udp_datagram(src: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut datagram = [
        &src_port.to_be_bytes()[..],
        &dst_port.to_be_bytes(),
        &[0, 12, 0, 0],
        b"toc?",
    ]
    .concat();
    let client = LanConfig::default().client;
    let sum = internet_checksum(&[&src.octets(), &client.octets(), &[0, 17, 0, 12], &datagram]);
    datagram[6..8].copy_from_slice(&sum);
    datagram
}

#[test]
fn a_datagram_to_the_dhcp_port_is_met_with_silence() {
    // F1 : le port 68 est toujours lié ; un datagramme venu d'un autre
    // port que 67 passait le filtre, `smoltcp` n'en faisait rien et
    // répondait ICMP « port inatteignable » : un seul paquet révélait la
    // machine.
    for src in [GATEWAY, STRANGER] {
        for from in [40_000, 53, 68] {
            let answers = answers_to(src, 17, &udp_datagram(src, from, 68));
            assert!(answers.is_empty(), "{src}:{from} : {:?}", told(&answers));
        }
        // Du port 67 : ce n'est pas du DHCP lisible, et rien ne répond.
        let answers = answers_to(src, 17, &udp_datagram(src, 67, 68));
        assert!(answers.is_empty(), "{src}:67 : {:?}", told(&answers));
    }
}

#[test]
fn nothing_unasked_is_answered_whatever_the_protocol_and_the_port() {
    // Un balayage : les 256 protocoles IPv4, puis TCP et UDP vers des
    // ports choisis (dont 67, 68 et 53) depuis des ports choisis, de la
    // passerelle comme d'un inconnu. Le client n'émet pas une trame.
    let (mut manager, handle, now) = connected(Lan::new(LanConfig::default()));
    let mut now = run_for(&mut manager, now, 700);
    handle.lan_mut(Lan::captured);
    let mut sent = 0_u32;
    for src in [GATEWAY, STRANGER] {
        let mut packets: Vec<(u8, Vec<u8>)> = (0..=255)
            .map(|protocol| (protocol, udp_datagram(src, 40_000, 68)))
            .collect();
        for to in [1, 22, 53, 67, 68, 69, 80, 443, 5353, 49_152, 65_535] {
            for from in [1, 53, 67, 68, 443, 40_000] {
                packets.push((17, udp_datagram(src, from, to)));
                packets.push((6, tcp_syn(src, from, to)));
            }
        }
        packets.push((1, echo_request()));
        for batch in packets.chunks(16) {
            handle.lan_mut(|lan| {
                for (protocol, payload) in batch {
                    lan.inject_ipv4(MAC.0, src, *protocol, payload);
                }
            });
            sent += batch.len() as u32;
            now = run_for(&mut manager, now, 20);
        }
    }
    run_for(&mut manager, now, 1_500);
    assert_eq!(sent, 2 * (256 + 11 * 6 * 2 + 1));
    let answers = handle.lan_mut(Lan::captured);
    assert!(answers.is_empty(), "{:?}", told(&answers));
}

const FORGED: [u8; 6] = [0x02, 0, 0, 0, 0, 0x66];

/// L'adresse matérielle de destination du premier `SYN` de `frames`.
fn syn_destination(frames: &[Vec<u8>]) -> [u8; 6] {
    let syn = frames
        .iter()
        .find(|frame| frame.get(12..14) == Some(&[0x08, 0x00]) && frame.get(23) == Some(&6))
        .expect("un SYN");
    syn[0..6].try_into().unwrap()
}

#[test]
fn an_arp_reply_nobody_asked_for_does_not_move_the_gateway() {
    // F3 : une réponse ARP jamais demandée, adressée à nous, donnait à la
    // passerelle l'adresse matérielle du menteur : le `SYN` suivant
    // partait chez lui.
    let config = LanConfig::default();
    let (client, truth) = (config.client, config.server_mac);
    let lan = Lan::new(config).with_tcp_service(7, Box::new(Echo));
    let (mut manager, handle, now) = connected(lan);
    let now = run_for(&mut manager, now, 200);
    handle.lan_mut(|lan| {
        lan.captured();
        lan.inject_arp(MAC.0, 2, (FORGED, GATEWAY), client);
    });
    let now = run_for(&mut manager, now, 100);
    let tcp = manager.ip_mut().tcp_connect(GATEWAY, 7).unwrap();
    let now = run_until(&mut manager, now, now + 5_000, |m| {
        m.ip_mut().tcp_state(tcp) == TcpState::Established
    });
    assert_eq!(syn_destination(&handle.lan_mut(Lan::captured)), truth);
    // Connexion établie, la passerelle connue : une réponse de plus ne la
    // déplace pas davantage.
    handle.lan_mut(|lan| lan.inject_arp(MAC.0, 2, (FORGED, GATEWAY), client));
    let now = run_for(&mut manager, now, 100);
    let second = manager.ip_mut().tcp_connect(GATEWAY, 7).unwrap();
    run_for(&mut manager, now, 300);
    let _ = second;
    assert_eq!(syn_destination(&handle.lan_mut(Lan::captured)), truth);
}

/// L'identifiant de transaction du dernier message DHCP du client dans
/// `frames` : celui que tout voisin a vu passer en diffusion.
fn last_dhcp_xid_in(frames: &[Vec<u8>]) -> Option<u32> {
    ipv4_of(frames)
        .into_iter()
        .filter(|(protocol, body)| {
            *protocol == 17 && body.len() >= 16 && body[2..4] == 67_u16.to_be_bytes()
        })
        .map(|(_, body)| u32::from_be_bytes([body[12], body[13], body[14], body[15]]))
        .next_back()
}

/// Un message DHCP forgé au nom du serveur du bail : `kind` (5 pour ACK,
/// 6 pour NAK), l'identifiant `xid`, et `dns` pour serveur DNS.
fn dhcp_reply(kind: u8, xid: u32, dns: Ipv4Addr) -> Vec<u8> {
    let client = LanConfig::default().client;
    let mut body = vec![0_u8; 240];
    body[0..3].copy_from_slice(&[2, 1, 6]);
    body[4..8].copy_from_slice(&xid.to_be_bytes());
    body[16..20].copy_from_slice(&client.octets());
    body[28..34].copy_from_slice(&MAC.0);
    body[236..240].copy_from_slice(&[99, 130, 83, 99]);
    let gateway = GATEWAY.octets();
    body.extend_from_slice(&[53, 1, kind, 54, 4]);
    body.extend_from_slice(&gateway);
    body.extend_from_slice(&[51, 4, 0, 1, 0x51, 0x80, 1, 4, 255, 255, 255, 0, 3, 4]);
    body.extend_from_slice(&gateway);
    body.extend_from_slice(&[6, 4]);
    body.extend_from_slice(&dns.octets());
    body.push(255);
    body
}

/// Les adresses à qui le client a posé des questions DNS dans `frames`.
fn dns_destinations(frames: &[Vec<u8>]) -> Vec<Ipv4Addr> {
    frames
        .iter()
        .filter(|frame| {
            frame.len() > 42
                && frame[12..14] == [0x08, 0x00]
                && frame[23] == 17
                && frame[36..38] == 53_u16.to_be_bytes()
        })
        .map(|frame| Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]))
        .collect()
}

#[test]
fn a_forged_dhcp_ack_during_the_lease_does_not_move_the_dns_server() {
    // Seconde relecture, N3 : `smoltcp` ne compare pas le serveur d'un ACK
    // reçu pendant le bail. Un voisin qui avait vu l'échange du début
    // (l'identifiant passe en diffusion) donnait, à tout moment, un autre
    // serveur DNS à la machine.
    let (mut manager, handle, mut now) = connected(Lan::new(LanConfig::default()));
    let xid = last_dhcp_xid_in(&handle.lan_mut(Lan::captured)).expect("un message DHCP");
    for (wait, src) in [(20_000, GATEWAY), (1_000, STRANGER)] {
        now = run_for(&mut manager, now, wait);
        let refused = manager.ip_mut().refused_frames();
        handle.lan_mut(|lan| lan.inject_udp(MAC.0, (src, 67), 68, &dhcp_reply(5, xid, STRANGER)));
        now = run_for(&mut manager, now, 300);
        assert_eq!(manager.ip_mut().refused_frames(), refused + 1, "{src}");
        handle.lan_mut(Lan::captured);
        let query = manager.ip_mut().resolve("silex.test").unwrap();
        now = run_for(&mut manager, now, 300);
        manager.ip_mut().forget_query(query);
        let asked = dns_destinations(&handle.lan_mut(Lan::captured));
        assert!(!asked.is_empty());
        assert!(asked.iter().all(|to| *to == DNS), "{src} : {asked:?}");
    }
}

#[test]
fn a_forged_dhcp_nak_during_the_lease_cuts_nothing() {
    // N3 encore : un NAK forgé retirait l'adresse, et TCP avec elle.
    let lan = Lan::new(LanConfig::default()).with_tcp_service(7, Box::new(Echo));
    let (mut manager, handle, now) = connected(lan);
    let xid = last_dhcp_xid_in(&handle.lan_mut(Lan::captured)).expect("un message DHCP");
    let tcp = manager.ip_mut().tcp_connect(GATEWAY, 7).unwrap();
    let now = run_until(&mut manager, now, now + 5_000, |m| {
        m.ip_mut().tcp_state(tcp) == TcpState::Established
    });
    let now = run_for(&mut manager, now, 20_000);
    handle.lan_mut(|lan| lan.inject_udp(MAC.0, (GATEWAY, 67), 68, &dhcp_reply(6, xid, DNS)));
    run_for(&mut manager, now, 1_000);
    assert_eq!(manager.status().phase, Phase::Connected);
    assert!(manager.status().address.is_some());
    assert_eq!(manager.ip_mut().tcp_state(tcp), TcpState::Established);
}

#[test]
fn a_lease_is_renewed_through_the_filter() {
    // Le chemin légitime : un bail de 20 s se renouvelle (question au
    // serveur du bail, réponse de lui) sans que la connexion bouge.
    let config = LanConfig {
        lease_secs: 20,
        ..LanConfig::default()
    };
    let (mut manager, handle) = manager(config);
    let mut now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Connected
    });
    let acks = handle.lan(|lan| lan.counters().dhcp_acks);
    while now < 70_000 {
        manager.poll(Instant::from_millis(now));
        assert_eq!(manager.status().phase, Phase::Connected, "à {now} ms");
        now += 10;
    }
    assert!(handle.lan(|lan| lan.counters().dhcp_acks) >= acks + 3);
}

#[test]
fn an_arp_reply_that_comes_too_late_is_not_taken() {
    // Mutation survivante de la seconde relecture : le filtre jugé à
    // l'heure 0, une réponse ARP restait admise sans limite de temps.
    // La pile interroge un voisin qui ne répond pas, renonce ; la
    // « réponse » arrive quatre secondes après la dernière question.
    let (mut manager, handle, now) = connected(Lan::new(LanConfig::default()));
    let silent = manager.ip_mut().tcp_connect(STRANGER, 7).unwrap();
    let now = run_for(&mut manager, now, 1_500);
    let asked = handle.lan_mut(Lan::captured);
    assert!(
        told(&asked).contains(&"ARP".to_owned()),
        "{:?}",
        told(&asked)
    );
    manager.ip_mut().tcp_abort(silent);
    let client = LanConfig::default().client;
    // Tant que la question est fraîche, la réponse entre.
    let refused = manager.ip_mut().refused_frames();
    handle.lan_mut(|lan| lan.inject_arp(MAC.0, 2, (FORGED, STRANGER), client));
    let now = run_for(&mut manager, now, 100);
    assert_eq!(manager.ip_mut().refused_frames(), refused);
    // Une réponse par question : la même, rejouée, est jetée.
    handle.lan_mut(|lan| lan.inject_arp(MAC.0, 2, (FORGED, STRANGER), client));
    let now = run_for(&mut manager, now, 100);
    assert_eq!(manager.ip_mut().refused_frames(), refused + 1);
    // Nouvelle question, puis le silence : quatre secondes après, plus
    // rien n'est attendu.
    let silent = manager
        .ip_mut()
        .tcp_connect(Ipv4Addr::new(10, 0, 2, 98), 7)
        .unwrap();
    let now = run_for(&mut manager, now, 300);
    manager.ip_mut().tcp_abort(silent);
    handle.lan_mut(Lan::captured);
    let now = run_for(&mut manager, now, 4_000);
    let late = handle.lan_mut(Lan::captured);
    assert!(
        !told(&late).contains(&"ARP".to_owned()),
        "plus de question depuis quatre secondes : {:?}",
        told(&late)
    );
    let refused = manager.ip_mut().refused_frames();
    let other = (FORGED, Ipv4Addr::new(10, 0, 2, 98));
    handle.lan_mut(|lan| lan.inject_arp(MAC.0, 2, other, client));
    run_for(&mut manager, now, 100);
    assert_eq!(manager.ip_mut().refused_frames(), refused + 1);
}

#[test]
fn arp_meant_for_others_never_waits_in_the_queue() {
    // F3 (b) : l'ARP destiné à d'autres remplissait la file de 64 trames
    // entre deux `poll` et chassait le trafic utile.
    let (mut manager, handle, now) = connected(Lan::new(LanConfig::default()));
    let now = run_for(&mut manager, now, 200);
    let refused = manager.ip_mut().refused_frames();
    handle.lan_mut(|lan| {
        for host in 100..115 {
            let other = Ipv4Addr::new(10, 0, 2, host);
            lan.inject_arp(MAC.0, 1, (FORGED, STRANGER), other);
            lan.inject_arp(MAC.0, 2, (FORGED, STRANGER), other);
        }
    });
    // Le gestionnaire remet les trames, la pile les juge : toutes sont
    // jetées par le filtre et comptées, aucune n'a tenu de place.
    let now = run_for(&mut manager, now, 50);
    assert_eq!(manager.ip_mut().refused_frames(), refused + 30);
    // Une question sur notre adresse entre, et elle a sa réponse.
    handle.lan_mut(|lan| {
        lan.captured();
        lan.inject_arp(MAC.0, 1, (FORGED, STRANGER), LanConfig::default().client);
    });
    run_for(&mut manager, now, 50);
    assert_eq!(manager.ip_mut().refused_frames(), refused + 30);
    assert_eq!(told(&handle.lan_mut(Lan::captured)), ["ARP"]);
}

#[test]
fn strangers_cannot_crowd_a_dns_answer_out() {
    // F2 : la prise d'une question ne garde que quatre datagrammes ; qui
    // devinait le port la remplissait, et la vraie réponse était perdue.
    // Le filtre ne laisse entrer que ce qui vient d'un serveur du bail,
    // port 53.
    let (mut manager, handle, now, question, port, query) = pending_query();
    let lie = dns_answer(&question, [0x81, 0x80], Some(Ipv4Addr::new(6, 6, 6, 6)));
    let truth = dns_answer(&question, [0x81, 0x80], Some(Ipv4Addr::new(10, 0, 2, 42)));
    handle.lan_mut(|lan| {
        for _ in 0..8 {
            lan.inject_udp(MAC.0, (STRANGER, 53), port, &lie);
            lan.inject_udp(MAC.0, (DNS, 5353), port, &lie);
        }
        lan.inject_udp(MAC.0, (DNS, 53), port, &truth);
    });
    run_for(&mut manager, now, 300);
    assert_eq!(
        manager.ip_mut().resolution(query),
        Resolution::Found(vec![Ipv4Addr::new(10, 0, 2, 42)])
    );
}
