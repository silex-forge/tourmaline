//! Essais du choix du réseau connu le plus fort.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use tourmaline_link::{Bss, MacAddress, Security, Ssid};
use tourmaline_manager::{Profile, Profiles, choose_network};

fn bss(last: u8, ssid: &[u8], signal_dbm: i8, security: Security) -> Bss {
    Bss {
        bssid: MacAddress([2, 0, 0, 0, 0, last]),
        ssid: Ssid::new(ssid).unwrap(),
        channel: 1,
        signal_dbm,
        security,
        rsne: None,
    }
}

fn known(names: &[(&[u8], Security)]) -> Profiles {
    let mut profiles = Profiles::default();
    for (ssid, security) in names {
        profiles.add(Profile::wifi(Ssid::new(ssid).unwrap(), *security));
    }
    profiles
}

#[test]
fn picks_the_strongest_known_network() {
    let scan = [
        bss(1, b"Voisin", -30, Security::Wpa2Personal),
        bss(2, b"Maison", -70, Security::Wpa2Personal),
        bss(3, b"Bureau", -50, Security::Open),
        bss(4, b"Maison", -55, Security::Wpa2Personal),
    ];
    let profiles = known(&[
        (b"Maison", Security::Wpa2Personal),
        (b"Bureau", Security::Open),
    ]);
    let chosen = choose_network(&scan, &profiles, &[]).unwrap();
    assert_eq!(chosen.bssid, MacAddress([2, 0, 0, 0, 0, 3]));
}

#[test]
fn nothing_known_nothing_chosen() {
    let scan = [bss(1, b"Voisin", -30, Security::Wpa2Personal)];
    assert!(choose_network(&scan, &known(&[]), &[]).is_none());
}

#[test]
fn refuses_a_known_name_announcing_a_weaker_security() {
    // Un faux point d'accès ouvert qui reprend le nom d'un réseau WPA2 connu.
    let scan = [
        bss(1, b"Maison", -20, Security::Open),
        bss(2, b"Maison", -80, Security::Wpa2Personal),
    ];
    let profiles = known(&[(b"Maison", Security::Wpa2Personal)]);
    let chosen = choose_network(&scan, &profiles, &[]).unwrap();
    assert_eq!(chosen.bssid, MacAddress([2, 0, 0, 0, 0, 2]));
}

#[test]
fn skips_unsupported_security_and_avoided_access_points() {
    let scan = [
        bss(1, b"Ancien", -20, Security::Wep),
        bss(2, b"Maison", -30, Security::Wpa2Personal),
        bss(3, b"Maison", -60, Security::Wpa2Personal),
    ];
    let profiles = known(&[
        (b"Ancien", Security::Wep),
        (b"Maison", Security::Wpa2Personal),
    ]);
    let avoid = [MacAddress([2, 0, 0, 0, 0, 2])];
    let chosen = choose_network(&scan, &profiles, &avoid).unwrap();
    assert_eq!(chosen.bssid, MacAddress([2, 0, 0, 0, 0, 3]));
}

#[test]
fn skips_profiles_without_autoconnect() {
    let scan = [bss(1, b"Maison", -30, Security::Wpa2Personal)];
    let mut profiles = Profiles::default();
    let mut profile = Profile::wifi(Ssid::new(b"Maison").unwrap(), Security::Wpa2Personal);
    profile.autoconnect = false;
    profiles.add(profile);
    assert!(choose_network(&scan, &profiles, &[]).is_none());
}

#[test]
fn equal_signals_are_broken_by_the_lowest_bssid() {
    let scan = [
        bss(9, b"Maison", -40, Security::Wpa2Personal),
        bss(4, b"Maison", -40, Security::Wpa2Personal),
    ];
    let profiles = known(&[(b"Maison", Security::Wpa2Personal)]);
    assert_eq!(
        choose_network(&scan, &profiles, &[]).unwrap().bssid,
        MacAddress([2, 0, 0, 0, 0, 4])
    );
}

#[test]
fn profiles_replace_by_ssid_and_remove() {
    let ssid = Ssid::new(b"Maison").unwrap();
    let mut profiles = Profiles::default();
    profiles.add(Profile::wifi(ssid, Security::Open));
    profiles.add(Profile::wifi(ssid, Security::Wpa2Personal));
    assert_eq!(profiles.len(), 1);
    assert_eq!(
        profiles.find(&ssid).unwrap().security,
        Security::Wpa2Personal
    );
    assert!(profiles.remove(&ssid).is_some());
    assert!(profiles.find(&ssid).is_none());
}
