//! Trames EAPOL-Key, éléments RSN et données de clé : écriture, relecture,
//! refus des trames hostiles.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "essais : un échec doit paniquer"
)]

use tourmaline_link::{MacAddress, RSNE_WPA2_PSK_CCMP};
use tourmaline_wpa::frame::{
    FrameError, KeyFrame, KeyInfo, eapol_payload, ethernet_frame, sign_raw, verify_raw,
};
use tourmaline_wpa::kde::{KeyData, parse_key_data};
use tourmaline_wpa::rsn::Rsne;

fn sample() -> KeyFrame {
    KeyFrame {
        info: KeyInfo::PAIRWISE | KeyInfo::ACK | KeyInfo::VERSION_2,
        key_len: 16,
        replay: 7,
        nonce: [0x11; 32],
        rsc: [9, 8, 7, 6, 5, 4, 0, 0],
        mic: [0; 16],
        data: vec![1, 2, 3],
    }
}

#[test]
fn a_key_frame_survives_writing_and_reading() {
    let bytes = sample().to_bytes();
    assert_eq!(bytes.len(), 4 + 95 + 3);
    assert_eq!(&bytes[..4], &[1, 3, 0, 98]);
    assert_eq!(KeyFrame::parse(&bytes).unwrap(), sample());
}

#[test]
fn the_mic_covers_the_frame_with_its_mic_zeroed() {
    let kck = [9; 16];
    let mut frame = sample();
    frame.info |= KeyInfo::MIC;
    frame.sign(&kck);
    assert_ne!(frame.mic, [0; 16]);
    assert!(frame.verify(&kck));
    assert!(!frame.verify(&[8; 16]));
    let mut tampered = frame.clone();
    tampered.replay += 1;
    assert!(!tampered.verify(&kck));
}

#[test]
fn the_mic_of_a_received_frame_covers_its_bytes_as_they_came() {
    // Version EAPOL 2 et RSC non nul, comme un vrai point d'accès.
    let mut raw = sample().to_bytes();
    raw[0] = 2;
    raw[65] = 0x2a;
    let kck = [7; 16];
    sign_raw(&mut raw, &kck);
    assert!(verify_raw(&raw, &kck));
    // Relue puis récrite, la trame perd ces octets : son MIC ne tient plus.
    assert!(!KeyFrame::parse(&raw).unwrap().verify(&kck));
    // Un octet du RSC changé, ou une autre clé : refusé.
    let mut changed = raw.clone();
    changed[66] ^= 1;
    assert!(!verify_raw(&changed, &kck));
    assert!(!verify_raw(&raw, &[8; 16]));
    // Trop courte : refusée sans panique.
    assert!(!verify_raw(&raw[..40], &kck));
}

#[test]
fn hostile_frames_are_refused_without_panic() {
    let good = sample().to_bytes();
    assert_eq!(KeyFrame::parse(&good[..50]), Err(FrameError::Truncated));
    let mut not_key = good.clone();
    not_key[1] = 0;
    assert_eq!(KeyFrame::parse(&not_key), Err(FrameError::NotKey));
    let mut lying_length = good.clone();
    lying_length[3] = 200;
    assert_eq!(KeyFrame::parse(&lying_length), Err(FrameError::Truncated));
    let mut wrong_descriptor = good.clone();
    wrong_descriptor[4] = 254;
    assert_eq!(KeyFrame::parse(&wrong_descriptor), Err(FrameError::NotRsn));
    let mut lying_data = good.clone();
    lying_data[4 + 93] = 0xff;
    assert_eq!(KeyFrame::parse(&lying_data), Err(FrameError::Truncated));
    for len in 0..good.len() {
        let _ = KeyFrame::parse(&good[..len]);
    }
}

#[test]
fn frames_are_wrapped_in_ethernet_with_the_eapol_type() {
    let aa = MacAddress([2, 0, 0, 0, 0, 1]);
    let spa = MacAddress([2, 0, 0, 0, 0, 2]);
    let frame = ethernet_frame(aa, spa, &[1, 2, 3]);
    assert_eq!(&frame[..6], &aa.0);
    assert_eq!(&frame[6..12], &spa.0);
    assert_eq!(&frame[12..14], &[0x88, 0x8e]);
    assert_eq!(eapol_payload(&frame), Some((spa, &[1_u8, 2, 3][..])));
    assert_eq!(eapol_payload(&frame[..13]), None);
    let mut ip = frame.clone();
    ip[12] = 0x08;
    assert_eq!(eapol_payload(&ip), None);
}

#[test]
fn our_rsne_says_ccmp_and_psk() {
    let rsne = Rsne::parse(&RSNE_WPA2_PSK_CCMP).unwrap();
    assert!(rsne.supports_psk_ccmp());
}

#[test]
fn an_rsne_without_ccmp_or_psk_is_not_enough() {
    // Paire TKIP seulement.
    let mut tkip = RSNE_WPA2_PSK_CCMP;
    tkip[13] = 2;
    assert!(!Rsne::parse(&tkip).unwrap().supports_psk_ccmp());
    // Authentification 802.1X seulement.
    let mut eap = RSNE_WPA2_PSK_CCMP;
    eap[19] = 1;
    assert!(!Rsne::parse(&eap).unwrap().supports_psk_ccmp());
    // Groupe TKIP.
    let mut group = RSNE_WPA2_PSK_CCMP;
    group[7] = 2;
    assert!(!Rsne::parse(&group).unwrap().supports_psk_ccmp());
    assert!(Rsne::parse(&RSNE_WPA2_PSK_CCMP[..10]).is_none());
    let mut lying = RSNE_WPA2_PSK_CCMP;
    lying[8] = 200;
    assert!(Rsne::parse(&lying).is_none());
}

#[test]
fn key_data_yields_rsne_and_gtk() {
    let mut data = RSNE_WPA2_PSK_CCMP.to_vec();
    data.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00]);
    data.extend_from_slice(&[0x77; 16]);
    data.extend_from_slice(&[0xdd, 0x00]);
    let KeyData { rsne, gtk } = parse_key_data(&data);
    assert_eq!(rsne, Some(&RSNE_WPA2_PSK_CCMP[..]));
    let (index, key) = gtk.unwrap();
    assert_eq!(index, 1);
    assert_eq!(key, &[0x77; 16]);
}

#[test]
fn hostile_key_data_never_panics() {
    let mut seed = 0x1234_5678_u64;
    for _ in 0..5_000 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let len = (seed % 64) as usize;
        let data: Vec<u8> = (0..len)
            .map(|i| (seed >> (i % 8 * 8)) as u8 ^ [0x30, 0xdd][i % 2])
            .collect();
        let _ = parse_key_data(&data);
        let _ = Rsne::parse(&data);
    }
}
