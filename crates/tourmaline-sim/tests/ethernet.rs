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
