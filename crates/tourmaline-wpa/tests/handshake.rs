//! Poignée de main à 4 messages : le vrai supplicant face au faux point
//! d'accès de `tourmaline-sim`, trames réelles, attaques comprises.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    reason = "essais : un échec doit paniquer"
)]

use tourmaline_link::{
    Association, Bss, Instant, Link, LinkError, LinkKind, MacAddress, RSNE_WPA2_PSK_CCMP, Security,
    Ssid, Wifi,
};
use tourmaline_manager::{AuthStatus, Authenticator, Passphrase};
use tourmaline_sim::{ApHandshake, ApOptions, CounterNonces};
use tourmaline_wpa::Wpa2Supplicant;

const AA: MacAddress = MacAddress([0x02, 0xaa, 0, 0, 0, 1]);
const SPA: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x20]);

/// Lien qui garde ce qu'on lui envoie et les clés posées.
#[derive(Default)]
struct Recorder {
    sent: Vec<Vec<u8>>,
    keys: Option<(Vec<u8>, Vec<u8>, u8)>,
    installs: usize,
}

impl Link for Recorder {
    fn kind(&self) -> LinkKind {
        LinkKind::Wifi
    }
    fn mac(&self) -> MacAddress {
        SPA
    }
    fn is_up(&self) -> bool {
        true
    }
    fn transmit(&mut self, frame: &[u8]) -> Result<(), LinkError> {
        self.sent.push(frame.to_vec());
        Ok(())
    }
    fn receive(&mut self, _: &mut [u8]) -> Option<usize> {
        None
    }
    fn wifi(&mut self) -> Option<&mut dyn Wifi> {
        Some(self)
    }
}

impl Wifi for Recorder {
    fn start_scan(&mut self) -> Result<(), LinkError> {
        Ok(())
    }
    fn scan_results(&mut self) -> Option<Vec<Bss>> {
        None
    }
    fn associate(&mut self, _: &Bss) -> Result<(), LinkError> {
        Ok(())
    }
    fn association(&self) -> Association {
        Association::Associated
    }
    fn disassociate(&mut self) {}
    fn install_keys(&mut self, pairwise: &[u8], group: &[u8], index: u8) -> Result<(), LinkError> {
        self.keys = Some((pairwise.to_vec(), group.to_vec(), index));
        self.installs += 1;
        Ok(())
    }
}

fn bss() -> Bss {
    Bss {
        bssid: AA,
        ssid: Ssid::new(b"Maison").unwrap(),
        channel: 6,
        signal_dbm: -50,
        security: Security::Wpa2Personal,
    }
}

fn now() -> Instant {
    Instant::from_millis(0)
}

struct Pair {
    supplicant: Wpa2Supplicant<CounterNonces>,
    ap: ApHandshake,
    link: Recorder,
}

fn pair(ap_passphrase: &[u8], our_passphrase: &[u8], options: ApOptions) -> Pair {
    let mut supplicant = Wpa2Supplicant::new(CounterNonces::new(0x5a));
    supplicant.begin(
        now(),
        SPA,
        &bss(),
        &Passphrase::new(our_passphrase).unwrap(),
    );
    let ap = ApHandshake::new(ap_passphrase, &bss().ssid, AA, SPA, options);
    Pair {
        supplicant,
        ap,
        link: Recorder::default(),
    }
}

impl Pair {
    /// Le point d'accès envoie le message 1 ; rend le verdict du supplicant.
    fn start(&mut self) -> AuthStatus {
        let msg1 = self.ap.start();
        self.feed(&msg1)
    }

    /// Donne `frame` au supplicant et rend son verdict.
    fn feed(&mut self, frame: &[u8]) -> AuthStatus {
        self.supplicant.step(now(), Some(frame), &mut self.link)
    }

    /// Rend au point d'accès ce que le supplicant a envoyé, et rend sa
    /// réponse.
    fn reply(&mut self) -> Option<Vec<u8>> {
        let sent = self.link.sent.pop()?;
        self.ap.on_frame(&sent)
    }
}

#[test]
fn the_handshake_completes_and_installs_the_access_point_keys() {
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    let msg1 = p.ap.start();
    assert_eq!(p.feed(&msg1), AuthStatus::Pending);
    let msg3 = p.reply().expect("message 3");
    assert_eq!(p.feed(&msg3), AuthStatus::Authenticated);
    assert!(p.reply().is_none());
    assert!(
        p.ap.is_complete(),
        "le point d'accès a vérifié le message 4"
    );
    let (tk, gtk, index) = p.link.keys.clone().unwrap();
    assert_eq!(tk, p.ap.tk().unwrap());
    assert_eq!(gtk, p.ap.gtk());
    assert_eq!(index, 1);
}

#[test]
fn a_real_world_message_3_with_eapol_version_2_and_a_group_counter_completes() {
    // Un vrai point d'accès (hostapd) envoie ses trames EAPOL en version 2
    // et pose le compteur de la GTK (RSC) dans le message 3 : le MIC couvre
    // ces octets tels qu'ils sont arrivés.
    let options = ApOptions {
        real_world_msg3: true,
        ..ApOptions::default()
    };
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", options);
    let msg1 = p.ap.start();
    assert_eq!(p.feed(&msg1), AuthStatus::Pending);
    let msg3 = p.reply().expect("message 3");
    assert_eq!(p.feed(&msg3), AuthStatus::Authenticated);
    assert!(p.reply().is_none());
    assert!(
        p.ap.is_complete(),
        "le point d'accès a vérifié le message 4"
    );
}

#[test]
fn our_message_2_carries_our_rsne_and_a_fresh_nonce() {
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    p.start();
    let msg2 = p.link.sent.last().unwrap().clone();
    let body = &msg2[14..];
    assert!(
        body.windows(RSNE_WPA2_PSK_CCMP.len())
            .any(|w| w == RSNE_WPA2_PSK_CCMP)
    );
    // SNonce : ni nul, ni l'ANonce.
    let snonce = &body[4 + 13..4 + 45];
    assert_ne!(snonce, &[0; 32]);
    assert_ne!(snonce, &p.ap.anonce()[..]);
}

#[test]
fn a_wrong_passphrase_is_reported_once_the_access_point_keeps_repeating_message_1() {
    let mut p = pair(b"cle-de-maison", b"mauvaise-cle", ApOptions::default());
    let mut status = p.start();
    for _ in 0..4 {
        // Le point d'accès rejette le MIC du message 2 et se tait…
        assert!(p.reply().is_none());
        assert_eq!(status, AuthStatus::Pending);
        // … puis répète le message 1.
        let again = p.ap.retransmit().unwrap();
        status = p.feed(&again);
        if status != AuthStatus::Pending {
            break;
        }
    }
    assert_eq!(status, AuthStatus::Rejected);
    assert!(p.link.keys.is_none());
}

#[test]
fn a_message_3_with_a_forged_mic_is_ignored() {
    let options = ApOptions {
        corrupt_msg3_mic: true,
        ..ApOptions::default()
    };
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", options);
    p.start();
    let msg3 = p.reply().unwrap();
    assert_eq!(p.feed(&msg3), AuthStatus::Pending);
    assert!(p.link.keys.is_none());
}

#[test]
fn a_message_3_with_another_anonce_is_ignored() {
    let options = ApOptions {
        msg3_anonce: Some([0x99; 32]),
        ..ApOptions::default()
    };
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", options);
    p.start();
    let msg3 = p.reply().unwrap();
    assert_eq!(p.feed(&msg3), AuthStatus::Pending);
}

#[test]
fn a_message_3_reusing_the_counter_of_message_1_is_accepted() {
    // IEEE 802.11, 12.7.2 : le compteur de rejeu local n'est mis à jour
    // qu'après un MIC vérifié, donc jamais par le message 1, qui n'en a
    // pas. Le message 3 peut porter le compteur du message 1.
    let options = ApOptions {
        msg3_replay_same_as_msg1: true,
        ..ApOptions::default()
    };
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", options);
    p.start();
    let msg3 = p.reply().unwrap();
    assert_eq!(p.feed(&msg3), AuthStatus::Authenticated);
    assert_eq!(p.link.installs, 1);
}

#[test]
fn a_forged_message_1_with_a_huge_counter_does_not_block_the_real_message_3() {
    // Le message 1 n'a pas de MIC : n'importe qui peut en envoyer un au
    // nom du point d'accès, avec l'ANonce entendu en clair et un compteur
    // énorme. Il ne doit pas faire refuser le vrai message 3.
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    let msg1 = p.ap.start();
    assert_eq!(p.feed(&msg1), AuthStatus::Pending);
    let msg3 = p.reply().unwrap();
    let mut forged = msg1.clone();
    // Compteur de rejeu : octets 5 à 12 du descripteur, après les en-têtes
    // Ethernet (14) et EAPOL (4).
    forged[14 + 4 + 5..14 + 4 + 13].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
    assert_eq!(p.feed(&forged), AuthStatus::Pending);
    assert_eq!(p.feed(&msg3), AuthStatus::Authenticated);
    assert_eq!(p.link.installs, 1);
}

#[test]
fn a_downgraded_rsne_in_message_3_fails_the_handshake() {
    let mut tkip = RSNE_WPA2_PSK_CCMP.to_vec();
    tkip[13] = 2;
    let options = ApOptions {
        msg3_rsne: Some(tkip),
        ..ApOptions::default()
    };
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", options);
    p.start();
    let msg3 = p.reply().unwrap();
    assert_eq!(p.feed(&msg3), AuthStatus::Failed);
    assert!(p.link.keys.is_none());
}

#[test]
fn frames_from_another_station_are_ignored() {
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    let mut msg1 = p.ap.start();
    msg1[6..12].copy_from_slice(&[0x02, 0xbb, 0, 0, 0, 9]);
    assert_eq!(p.feed(&msg1), AuthStatus::Pending);
    assert!(p.link.sent.is_empty());
}

#[test]
fn garbage_and_truncated_frames_never_panic_nor_answer() {
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    let msg1 = p.ap.start();
    for len in 0..msg1.len() {
        assert_eq!(p.feed(&msg1[..len]), AuthStatus::Pending);
    }
    let mut flipped = msg1.clone();
    for i in 14..flipped.len() {
        flipped[i] ^= 0xff;
        let _ = p.feed(&flipped);
        flipped[i] ^= 0xff;
    }
    // Rien de tout cela n'a mis en danger la suite.
    p.link.sent.clear();
    let mut q = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    q.start();
    let msg3 = q.reply().unwrap();
    assert_eq!(q.feed(&msg3), AuthStatus::Authenticated);
}

#[test]
fn abort_forgets_everything() {
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    p.start();
    let msg3 = p.reply().unwrap();
    p.supplicant.abort();
    assert_eq!(p.feed(&msg3), AuthStatus::Failed);
}

#[test]
fn a_repeated_message_3_gets_message_4_again_but_keys_are_never_reinstalled() {
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    p.start();
    let msg3 = p.reply().unwrap();
    assert_eq!(p.feed(&msg3), AuthStatus::Authenticated);
    assert_eq!(p.link.installs, 1);
    let sent = p.link.sent.len();
    let again = p.ap.repeat_msg3().unwrap();
    assert_eq!(p.feed(&again), AuthStatus::Authenticated);
    assert_eq!(p.link.sent.len(), sent + 1, "message 4 répété");
    assert_eq!(p.link.installs, 1, "clés jamais reposées (KRACK)");
    // L'ancien message 3, rejoué tel quel, ne reçoit rien.
    assert_eq!(p.feed(&msg3), AuthStatus::Authenticated);
    assert_eq!(p.link.sent.len(), sent + 1);
}
