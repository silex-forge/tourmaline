//! Dérivation des clés : vecteurs officiels de l'IEEE 802.11 (annexe J.4
//! pour la clé partagée, annexe J.3 pour la PRF), PTK recalculée.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::type_complexity,
    reason = "essais : un échec doit paniquer"
)]

use tourmaline_link::{MacAddress, Ssid};
use tourmaline_manager::Passphrase;
use tourmaline_wpa::keys::{Pmk, Ptk, prf_sha1};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn pmk(passphrase: &str, ssid: &str) -> Vec<u8> {
    let passphrase = Passphrase::new(passphrase.as_bytes()).unwrap();
    let ssid = Ssid::new(ssid.as_bytes()).unwrap();
    Pmk::from_passphrase(&passphrase, &ssid)
        .unwrap()
        .expose()
        .to_vec()
}

#[test]
fn psk_from_passphrase_ieee_802_11_annex_j4() {
    assert_eq!(
        pmk("password", "IEEE"),
        hex("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")
    );
    assert_eq!(
        pmk("ThisIsAPassword", "ThisIsASSID"),
        hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af")
    );
    assert_eq!(
        pmk(&"a".repeat(32), &"Z".repeat(32)),
        hex("becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62")
    );
}

#[test]
fn a_64_hex_digit_passphrase_is_the_raw_key() {
    let raw = "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af";
    assert_eq!(pmk(raw, "nimporte"), hex(raw));
    assert_eq!(pmk(&raw.to_uppercase(), "nimporte"), hex(raw));
}

#[test]
fn prf_sha1_ieee_802_11_annex_j3() {
    let cases: [(Vec<u8>, &[u8], &[u8], &str); 3] = [
        (
            vec![0x0b; 20],
            b"prefix",
            b"Hi There",
            "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee\
             75df78c3d31e0f889f012120c0862beb67753e7439ae242edb8373698356cf5a",
        ),
        (
            b"Jefe".to_vec(),
            b"prefix-2",
            b"what do ya want for nothing?",
            "47c4908e30c947521ad20be9053450ecbea23d3aa604b77326d8b3825ff7475c",
        ),
        (
            vec![0xaa; 80],
            b"prefix-3",
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "0ab6c33ccf70d0d736f4b04c8a7373255511abc5073713163bd0b8c9eeb7e195\
             6fa066820a73ddee3f6d3bd407e0682a",
        ),
    ];
    for (key, label, data, expected) in cases {
        let expected: Vec<u8> = hex(&expected.replace(' ', ""));
        let mut out = vec![0; expected.len()];
        prf_sha1(&key, label, &[data], &mut out);
        assert_eq!(out, expected);
    }
}

#[test]
fn ptk_is_split_into_kck_kek_and_tk() {
    // Valeur recalculée indépendamment (Python, hashlib et hmac) : PRF-384
    // « Pairwise key expansion » sur min/max des adresses et des nonces.
    let pmk = Pmk::from_bytes(
        hex("0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af")
            .try_into()
            .unwrap(),
    );
    let aa = MacAddress([0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5]);
    let spa = MacAddress([0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5]);
    let anonce: [u8; 32] = core::array::from_fn(|i| 0xe0 + i as u8);
    let snonce: [u8; 32] = core::array::from_fn(|i| 0xc0 + i as u8);
    let ptk = Ptk::derive(&pmk, aa, spa, &anonce, &snonce);
    assert_eq!(ptk.kck().to_vec(), hex("e677aae82af1fb9a25e93e22ad77022e"));
    assert_eq!(ptk.kek().to_vec(), hex("d90489e672adcc6ae148d0afafb92b69"));
    assert_eq!(ptk.tk().to_vec(), hex("36606222ae74d4d2d1db3ac91f6c2809"));
    // Les rôles sont symétriques : l'ordre des adresses et des nonces ne
    // compte pas.
    let swapped = Ptk::derive(&pmk, spa, aa, &snonce, &anonce);
    assert_eq!(swapped.tk(), ptk.tk());
}

#[test]
fn keys_never_show_in_debug_output() {
    let pmk = Pmk::from_bytes([0x42; 32]);
    assert!(!format!("{pmk:?}").contains("42"));
}
