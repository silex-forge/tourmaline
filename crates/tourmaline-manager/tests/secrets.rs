//! Essais des phrases secrètes et de leur magasin.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use tourmaline_link::Ssid;
use tourmaline_manager::{Passphrase, PassphraseError, SecretId, SecretStore, VolatileSecrets};

#[test]
fn passphrase_accepts_8_to_63_printable_ascii_characters() {
    assert!(Passphrase::new(b"12345678").is_ok());
    assert!(Passphrase::new(&[b'a'; 63]).is_ok());
    assert!(Passphrase::new(b"avec des espaces ~").is_ok());
}

#[test]
fn passphrase_accepts_a_raw_key_of_64_hex_digits() {
    let hex = [b'a'; 64];
    assert!(Passphrase::new(&hex).is_ok());
    let mut not_hex = hex;
    not_hex[10] = b'g';
    assert_eq!(
        Passphrase::new(&not_hex).err(),
        Some(PassphraseError::BadLength)
    );
}

#[test]
fn passphrase_refuses_short_long_or_non_printable() {
    assert_eq!(
        Passphrase::new(b"1234567").err(),
        Some(PassphraseError::BadLength)
    );
    assert_eq!(
        Passphrase::new(&[b'a'; 65]).err(),
        Some(PassphraseError::BadLength)
    );
    assert_eq!(
        Passphrase::new(b"1234567\n").err(),
        Some(PassphraseError::NotPrintable)
    );
    assert_eq!(
        Passphrase::new("caf\u{e9}1234".as_bytes()).err(),
        Some(PassphraseError::NotPrintable)
    );
}

#[test]
fn passphrase_never_shows_in_debug_output() {
    let passphrase = Passphrase::new(b"tres-secret-42").unwrap();
    let shown = format!("{passphrase:?}");
    assert!(!shown.contains("tres-secret"), "{shown}");
    assert_eq!(passphrase.expose(), b"tres-secret-42");
}

#[test]
fn secret_id_of_a_wifi_network_is_derived_from_its_ssid_in_hex() {
    let id = SecretId::wifi(&Ssid::new(b"Ma box").unwrap());
    assert_eq!(id.as_str(), "tourmaline/wifi/4d6120626f78");
}

#[test]
fn volatile_store_keeps_forgets_and_never_shows_its_secrets() {
    let id = SecretId::wifi(&Ssid::new(b"Maison").unwrap());
    let mut store = VolatileSecrets::default();
    assert!(store.load(&id).is_none());
    store
        .store(&id, &Passphrase::new(b"cle-de-maison").unwrap())
        .unwrap();
    assert_eq!(store.load(&id).unwrap().expose(), b"cle-de-maison");
    assert!(!format!("{store:?}").contains("cle-de-maison"));
    store.forget(&id);
    assert!(store.load(&id).is_none());
}

#[test]
fn nothing_sent_to_a_log_shows_a_network_name_or_its_secret() {
    // Constat du matériel réel (2026-12-24) : le journal portait
    // `PassphraseRequired(PassphraseRequest { ssid: Ssid("…"), … })`.
    // Aucune sortie `Debug` d'un type du gestionnaire ne montre le nom
    // d'un réseau, pas même en hexadécimal dans le nom de son secret.
    use tourmaline_link::Security;
    use tourmaline_manager::machine::{Phase, PromptReason};
    use tourmaline_manager::{Event, PassphraseRequest, Profile, Profiles, Status};
    let ssid = Ssid::new(b"Maison").unwrap();
    let id = SecretId::wifi(&ssid);
    assert_eq!(id.as_str(), "tourmaline/wifi/4d6169736f6e");
    assert_eq!(format!("{id:?}"), "SecretId(<28 octets>)");
    let mut profiles = Profiles::default();
    profiles.add(Profile::wifi(ssid, Security::Wpa2Personal));
    let mut store = VolatileSecrets::default();
    store
        .store(&id, &Passphrase::new(b"cle-de-maison").unwrap())
        .unwrap();
    let shown = [
        format!(
            "{:?}",
            Event::PassphraseRequired(PassphraseRequest {
                ssid,
                reason: PromptReason::Rejected,
            })
        ),
        format!(
            "{:?}",
            Status {
                phase: Phase::Connected,
                ssid: Some(ssid),
                address: None,
                announcement: tourmaline_manager::Announcement::Unverifiable,
            }
        ),
        format!("{profiles:?}"),
        format!("{store:?}"),
        format!("{:?}", Passphrase::new(b"cle-de-maison").unwrap()),
    ]
    .join(" ");
    for hidden in ["Maison", "4d6169", "cle-de", "maison"] {
        assert!(!shown.contains(hidden), "{hidden} dans {shown}");
    }
    assert!(shown.contains("Ssid(<6 octets>)"), "{shown}");
}
