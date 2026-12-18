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
    };
    assert_eq!(bss.clone(), bss);
}
