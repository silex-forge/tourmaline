//! Essais des types de la couche de lien.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use tourmaline_link::{Bss, Instant, MacAddress, Security, Ssid, SsidError};

#[test]
fn ssid_accepts_up_to_32_bytes() {
    let ssid = Ssid::new(b"Maison").unwrap();
    assert_eq!(ssid.as_bytes(), b"Maison");
    assert_eq!(Ssid::new(&[b'a'; 32]).unwrap().as_bytes().len(), 32);
}

#[test]
fn ssid_refuses_empty_or_too_long() {
    assert_eq!(Ssid::new(b""), Err(SsidError::Empty));
    assert_eq!(Ssid::new(&[b'a'; 33]), Err(SsidError::TooLong));
}

#[test]
fn ssid_displays_printable_text_and_escapes_the_rest() {
    let ssid = Ssid::new(b"Caf\xc3\xa9 \x01").unwrap();
    assert_eq!(format!("{ssid}"), "Café \\x01");
}

#[test]
fn mac_address_displays_as_colon_separated_hex() {
    let mac = MacAddress([0x02, 0, 0, 0xab, 0xcd, 0xef]);
    assert_eq!(format!("{mac}"), "02:00:00:ab:cd:ef");
    assert!(!mac.is_multicast());
    assert!(MacAddress::BROADCAST.is_multicast());
}

#[test]
fn instants_add_saturate_and_compare() {
    let t = Instant::from_millis(1_000);
    assert_eq!(t.plus_millis(500).millis(), 1_500);
    assert_eq!(
        Instant::from_millis(u64::MAX).plus_millis(1).millis(),
        u64::MAX
    );
    assert_eq!(t.millis_since(Instant::from_millis(400)), 600);
    assert_eq!(Instant::from_millis(400).millis_since(t), 0);
}

#[test]
fn security_tells_whether_a_passphrase_is_needed_and_supported() {
    assert!(!Security::Open.needs_passphrase());
    assert!(Security::Wpa2Personal.needs_passphrase());
    assert!(Security::Wpa2Personal.is_supported());
    assert!(Security::Open.is_supported());
    assert!(!Security::Wep.is_supported());
    assert!(!Security::Enterprise.is_supported());
}

#[test]
fn bss_holds_what_a_scan_reports() {
    let bss = Bss {
        bssid: MacAddress([2, 0, 0, 0, 0, 1]),
        ssid: Ssid::new(b"Maison").unwrap(),
        channel: 6,
        signal_dbm: -42,
        security: Security::Wpa2Personal,
        rsne: None,
    };
    assert_eq!(bss.clone(), bss);
}

#[test]
fn debug_output_shows_neither_a_network_name_nor_a_whole_address() {
    // Constat du matériel réel (2026-12-24) : le journal du système, lisible
    // au Terminal, portait `Ssid("…")` et l'adresse de la borne en entier.
    // `Debug` est ce qui part au journal : il ne dit que la longueur du
    // nom et la moitié « fabricant » de l'adresse. `Display` reste entier,
    // pour l'interface qui montre le réseau à son utilisateur.
    let ssid = Ssid::new("Maison-été".as_bytes()).unwrap();
    assert_eq!(format!("{ssid:?}"), "Ssid(<12 octets>)");
    assert_eq!(format!("{ssid}"), "Maison-été");
    let bssid = MacAddress([0x02, 0xaa, 0x10, 0xc4, 0xd5, 0xe6]);
    assert_eq!(format!("{bssid:?}"), "MacAddress(02:aa:10:**:**:**)");
    assert_eq!(format!("{bssid}"), "02:aa:10:c4:d5:e6");
    let bss = Bss {
        bssid,
        ssid,
        channel: 6,
        signal_dbm: -42,
        security: Security::Wpa2Personal,
        rsne: None,
    };
    let shown = format!("{bss:?} {bss:#?}");
    for hidden in ["Maison", "été", "c4", "d5", "e6", "196", "213", "230"] {
        assert!(!shown.contains(hidden), "{hidden} dans {shown}");
    }
}

fn bss(security: Security, rsne: Option<Vec<u8>>) -> Bss {
    Bss {
        bssid: MacAddress([0x02, 0xaa, 0, 0, 0, 1]),
        ssid: Ssid::new(b"Maison").unwrap(),
        channel: 6,
        signal_dbm: -50,
        security,
        rsne,
    }
}

#[test]
fn a_stored_security_accepts_itself_or_better_never_worse() {
    use Security::{Enterprise, Open, Wep, Wpa2Personal, Wpa3Personal};
    let order = [Open, Wep, Wpa2Personal, Wpa3Personal];
    for (stored_rank, stored) in order.iter().enumerate() {
        for (seen_rank, seen) in order.iter().enumerate() {
            assert_eq!(
                seen.is_no_weaker_than(*stored),
                seen_rank >= stored_rank,
                "{seen:?} pour un réseau connu en {stored:?}"
            );
        }
    }
    // 802.1X et WPA3-Personnel ne se remplacent pas l'un l'autre.
    assert!(Enterprise.is_no_weaker_than(Wpa2Personal));
    assert!(Enterprise.is_no_weaker_than(Enterprise));
    assert!(!Enterprise.is_no_weaker_than(Wpa3Personal));
    assert!(!Wpa3Personal.is_no_weaker_than(Enterprise));
    assert!(!Wpa2Personal.is_no_weaker_than(Enterprise));
}

#[test]
fn the_beacon_rsne_is_required_from_wpa3_on() {
    // T6 : en WPA2-Personnel (CCMP et clé partagée seulement) l'élément RSN
    // de la balise peut manquer ; dès qu'une suite se négocie, non.
    assert!(!Security::Open.requires_rsne());
    assert!(!Security::Wep.requires_rsne());
    assert!(!Security::Wpa2Personal.requires_rsne());
    assert!(Security::Wpa3Personal.requires_rsne());
    assert!(Security::Enterprise.requires_rsne());
    let rsne = Some(tourmaline_link::RSNE_WPA2_PSK_CCMP.to_vec());
    assert!(bss(Security::Open, None).is_joinable());
    assert!(bss(Security::Wpa2Personal, None).is_joinable());
    assert!(bss(Security::Wpa2Personal, rsne.clone()).is_joinable());
    assert!(!bss(Security::Wep, rsne.clone()).is_joinable());
    // Pas encore prises en charge : avec ou sans élément, rien n'est joint.
    // Le jour où elles le seront, `is_joinable` exigera encore l'élément.
    assert!(!bss(Security::Wpa3Personal, None).is_joinable());
    assert!(!bss(Security::Wpa3Personal, rsne.clone()).is_joinable());
    assert!(!bss(Security::Enterprise, rsne).is_joinable());
}
