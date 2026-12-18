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
use tourmaline_sim::{Lan, LanConfig, SimEthernet};
use tourmaline_stack::{Resolution, Stack, TcpError, TcpState};

const MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x10]);

type EthernetManager = Manager<SimEthernet, OpenOnly, Stack, VolatileSecrets>;

fn manager(config: LanConfig) -> (EthernetManager, tourmaline_sim::EthernetHandle) {
    let (link, handle) = SimEthernet::new(MAC, Lan::new(config));
    let manager = Manager::new(
        link,
        OpenOnly,
        Stack::new(MAC, 0x5eed),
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
