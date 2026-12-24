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
use tourmaline_wpa::frame::{KeyFrame, eapol_payload};

const AA: MacAddress = MacAddress([0x02, 0xaa, 0, 0, 0, 1]);
const SPA: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x20]);

/// Lien qui garde ce qu'on lui envoie et les clés posées.
#[derive(Default)]
struct Recorder {
    sent: Vec<Vec<u8>>,
    keys: Option<(Vec<u8>, Vec<u8>, u8)>,
    installs: usize,
    /// Le compteur de réception de la clé de groupe de la dernière pose.
    group_rsc: Option<u64>,
    /// La carte refuse les clés.
    refuses_keys: bool,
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
    fn install_keys(
        &mut self,
        pairwise: &[u8],
        group: &[u8],
        index: u8,
        group_rsc: u64,
    ) -> Result<(), LinkError> {
        self.installs += 1;
        if self.refuses_keys {
            return Err(LinkError::Rejected);
        }
        self.keys = Some((pairwise.to_vec(), group.to_vec(), index));
        self.group_rsc = Some(group_rsc);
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
        rsne: None,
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
    pair_of(bss(), ap_passphrase, our_passphrase, options)
}

/// Une paire dont la balise portait l'élément RSN `rsne`.
fn pair_seen(rsne: Option<Vec<u8>>, passphrase: &[u8], options: ApOptions) -> Pair {
    pair_of(Bss { rsne, ..bss() }, passphrase, passphrase, options)
}

fn pair_of(bss: Bss, ap_passphrase: &[u8], our_passphrase: &[u8], options: ApOptions) -> Pair {
    let mut supplicant = Wpa2Supplicant::new(CounterNonces::new(0x5a));
    supplicant.begin(now(), SPA, &bss, &Passphrase::new(our_passphrase).unwrap());
    let ap = ApHandshake::new(ap_passphrase, &bss.ssid, AA, SPA, options);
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
    assert_eq!(p.link.group_rsc, Some(0));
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
    // M4 : le compteur de réception de la clé de groupe (2a 01 00 …, numéro
    // de paquet en petit-boutiste) est remis à la carte avec les clés.
    // N1 : CCMP n'en définit que six octets ; les deux octets hauts du
    // champ (ici 5a a5) ne sont pas lus — un compteur au-delà de 2^48
    // ferait jeter toute trame de diffusion par un pilote conforme.
    assert_eq!(p.link.group_rsc, Some(0x012a));
}

#[test]
fn a_card_refusing_the_keys_ends_the_handshake_for_good() {
    // m4 : la pose refusée, la poignée de main est finie. Un second
    // message 3 (authentique, répété) n'est pas une seconde pose.
    let mut p = pair(b"cle-de-maison", b"cle-de-maison", ApOptions::default());
    p.link.refuses_keys = true;
    p.start();
    let msg3 = p.reply().expect("message 3");
    assert_eq!(p.feed(&msg3), AuthStatus::Failed);
    assert_eq!(p.link.installs, 1);
    let again = p.ap.repeat_msg3().expect("message 3 répété");
    assert_eq!(p.feed(&again), AuthStatus::Failed);
    assert_eq!(p.link.installs, 1, "seconde pose de clés");
    assert!(p.link.keys.is_none());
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

/// Une clé donnée telle quelle (64 chiffres hexadécimaux) : pas de
/// PBKDF2, l'essai reste jouable sous Miri.
const RAW_PSK: &[u8] = b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// Un élément RSN qui offre toujours CCMP et PSK, mais dont les capacités
/// diffèrent de celles de `RSNE_WPA2_PSK_CCMP`.
fn other_capabilities() -> Vec<u8> {
    let mut rsne = RSNE_WPA2_PSK_CCMP.to_vec();
    rsne[21] ^= 0x0c;
    rsne
}

#[test]
fn a_message_3_whose_rsne_differs_from_the_beacon_fails_the_handshake() {
    // T6 (IEEE 802.11, 12.7.6.4) : la balise annonçait un élément RSN, le
    // message 3 en porte un autre, qui offre pourtant CCMP et PSK.
    let options = ApOptions {
        msg3_rsne: Some(other_capabilities()),
        ..ApOptions::default()
    };
    let mut p = pair_seen(Some(RSNE_WPA2_PSK_CCMP.to_vec()), RAW_PSK, options);
    p.start();
    let msg3 = p.reply().unwrap();
    assert_eq!(p.feed(&msg3), AuthStatus::Failed);
    assert!(p.link.keys.is_none());
    assert_eq!(p.link.sent.len(), 0, "aucun message 4");
}

#[test]
fn a_message_3_with_the_rsne_of_the_beacon_completes() {
    // Le même élément, quel qu'il soit, des deux côtés : accepté.
    for rsne in [RSNE_WPA2_PSK_CCMP.to_vec(), other_capabilities()] {
        let options = ApOptions {
            msg3_rsne: Some(rsne.clone()),
            ..ApOptions::default()
        };
        let mut p = pair_seen(Some(rsne), RAW_PSK, options);
        p.start();
        let msg3 = p.reply().unwrap();
        assert_eq!(p.feed(&msg3), AuthStatus::Authenticated);
        assert!(p.link.keys.is_some());
    }
    // Un pilote qui ne rapporte pas l'élément de la balise : l'offre de
    // CCMP et de PSK suffit, comme avant.
    let options = ApOptions {
        msg3_rsne: Some(other_capabilities()),
        ..ApOptions::default()
    };
    let mut p = pair_seen(None, RAW_PSK, options);
    p.start();
    let msg3 = p.reply().unwrap();
    assert_eq!(p.feed(&msg3), AuthStatus::Authenticated);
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

#[test]
fn three_message_3_in_a_row_install_the_keys_once_and_rewind_nothing() {
    // Vu sur le matériel réel (2026-12-24) : la borne a envoyé le message 3
    // trois fois avant de voir notre message 4. Attaque de réinstallation
    // de clé (KRACK) : chaque message 3 reçoit son message 4, les clés ne
    // sont posées qu'une fois — donc les compteurs de paquets de la carte,
    // remis à zéro par une pose, ne le sont jamais une seconde fois — et
    // le compteur de rejeu du supplicant ne recule pas.
    let mut p = pair_of(bss(), RAW_PSK, RAW_PSK, ApOptions::default());
    p.start();
    let first = p.reply().unwrap();
    let second = p.ap.repeat_msg3().unwrap();
    let third = p.ap.repeat_msg3().unwrap();
    let before = p.link.sent.len();
    for (n, msg3) in [&first, &second, &third].into_iter().enumerate() {
        assert_eq!(p.feed(msg3), AuthStatus::Authenticated);
        assert_eq!(
            p.link.sent.len(),
            before + n + 1,
            "un message 4 par message 3"
        );
        assert_eq!(p.link.installs, 1, "clés posées une seule fois");
    }
    let keys = p.link.keys.clone();
    // Chaque message 4 porte le compteur de rejeu de son message 3.
    let replay_of = |frame: &[u8]| {
        let (_, payload) = eapol_payload(frame).unwrap();
        KeyFrame::parse(payload).unwrap().replay
    };
    let answers: Vec<u64> = p.link.sent[before..].iter().map(|f| replay_of(f)).collect();
    assert_eq!(
        answers,
        [replay_of(&first), replay_of(&second), replay_of(&third)]
    );
    assert!(answers.is_sorted_by(|a, b| a < b));
    // Les trois, rejoués dans n'importe quel ordre : plus rien ne sort, le
    // compteur de rejeu n'est pas revenu en arrière, rien n'est reposé.
    for msg3 in [&second, &first, &third, &first] {
        assert_eq!(p.feed(msg3), AuthStatus::Authenticated);
    }
    assert_eq!(p.link.sent.len(), before + 3);
    assert_eq!(p.link.installs, 1);
    assert_eq!(p.link.keys, keys);
    // Le point d'accès voit bien la poignée finie avec le dernier message 4.
    let last = p.link.sent.last().unwrap().clone();
    p.ap.on_frame(&last);
    assert!(p.ap.is_complete());
}
