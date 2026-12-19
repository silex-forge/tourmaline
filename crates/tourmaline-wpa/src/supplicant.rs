//! Le supplicant WPA2-Personnel : la poignée de main à 4 messages côté
//! client (IEEE 802.11, 12.7.6), CCMP seulement.
//!
//! 1. message 1 (ANonce) : tirer un SNonce, dériver la PTK, répondre par le
//!    message 2 (SNonce, notre élément RSN, MIC) ;
//! 2. message 3 : même ANonce, compteur de rejeu croissant, MIC valide —
//!    sinon ignoré sans réponse ; données de clé déchiffrées par la KEK ;
//!    élément RSN du point d'accès qui offre bien CCMP et PSK (sinon
//!    échec : on ne se rabat jamais) ; GTK présente ;
//! 3. message 4, puis pose des clés. Un message 3 répété ensuite reçoit le
//!    message 4 de nouveau, **sans reposer les clés** (attaque KRACK).
//!
//! Une phrase fausse ne se voit pas directement : le point d'accès écarte
//! le message 2 (MIC faux) et répète le message 1. Au
//! [`MSG1_BEFORE_REJECTED`]-ième message 1, la phrase est déclarée refusée.

use onyx_crypto::Key16;
use onyx_crypto::legacy::{self, Protocol};
use tourmaline_link::{Bss, Instant, Link, MacAddress, RSNE_WPA2_PSK_CCMP};
use tourmaline_manager::{AuthStatus, Authenticator, Passphrase};

use crate::frame::{KeyFrame, KeyInfo, eapol_payload, ethernet_frame, verify_raw};
use crate::kde::parse_key_data;
use crate::keys::{Pmk, Ptk};
use crate::rsn::Rsne;
use zeroize::Zeroize;

/// Messages 1 reçus pour une même tentative avant de déclarer la phrase
/// secrète refusée.
pub const MSG1_BEFORE_REJECTED: u8 = 4;
/// Longueur d'une clé CCMP.
const CCMP_KEY: usize = 16;

/// Source des nonces : imprévisible (entropie du noyau sous Silex).
pub trait NonceSource {
    /// Remplit `out` d'octets imprévisibles.
    fn fill(&mut self, out: &mut [u8; 32]);
}

struct Handshake {
    pmk: Pmk,
    aa: MacAddress,
    spa: MacAddress,
    anonce: Option<[u8; 32]>,
    snonce: [u8; 32],
    ptk: Option<Ptk>,
    /// Compteur de rejeu du dernier message au MIC vérifié.
    last_replay: Option<u64>,
    msg1_seen: u8,
}

enum State {
    Idle,
    Running(Handshake),
    Done(Handshake),
}

/// Le supplicant WPA2-Personnel.
pub struct Wpa2Supplicant<N> {
    nonces: N,
    state: State,
}

impl<N: NonceSource> Wpa2Supplicant<N> {
    /// Un supplicant qui tire ses nonces de `nonces`.
    pub fn new(nonces: N) -> Self {
        Self {
            nonces,
            state: State::Idle,
        }
    }
}

impl Handshake {
    fn fresh_replay(&self, replay: u64) -> bool {
        self.last_replay.is_none_or(|last| replay > last)
    }

    fn send(&self, frame: &KeyFrame, link: &mut dyn Link) {
        let bytes = ethernet_frame(self.aa, self.spa, &frame.to_bytes());
        // Une trame perdue se rattrape : le point d'accès répétera.
        let _ = link.transmit(&bytes);
    }

    /// Le message 3 `frame`, arrivé sous la forme `raw`, est-il authentique
    /// et de cette poignée ? Le MIC est vérifié sur les octets reçus.
    fn accepts_msg3(&self, frame: &KeyFrame, raw: &[u8]) -> bool {
        frame.info.is_exactly(
            KeyInfo::VERSION_2
                | KeyInfo::PAIRWISE
                | KeyInfo::INSTALL
                | KeyInfo::ACK
                | KeyInfo::MIC
                | KeyInfo::SECURE
                | KeyInfo::ENCRYPTED,
        ) && Some(frame.nonce) == self.anonce
            && self.fresh_replay(frame.replay)
            && self
                .ptk
                .as_ref()
                .is_some_and(|ptk| verify_raw(raw, ptk.kck()))
    }

    fn send_msg4(&self, replay: u64, link: &mut dyn Link) {
        let Some(ptk) = self.ptk.as_ref() else {
            return;
        };
        let mut msg4 = KeyFrame {
            info: KeyInfo::VERSION_2 | KeyInfo::PAIRWISE | KeyInfo::MIC | KeyInfo::SECURE,
            key_len: 0,
            replay,
            nonce: [0; 32],
            mic: [0; 16],
            data: alloc::vec::Vec::new(),
        };
        msg4.sign(ptk.kck());
        self.send(&msg4, link);
    }
}

impl<N: NonceSource> Wpa2Supplicant<N> {
    fn on_msg1(&mut self, frame: &KeyFrame, link: &mut dyn Link) -> AuthStatus {
        let State::Running(hs) = &mut self.state else {
            return AuthStatus::Pending;
        };
        if !hs.fresh_replay(frame.replay) {
            return AuthStatus::Pending;
        }
        hs.msg1_seen = hs.msg1_seen.saturating_add(1);
        if hs.msg1_seen >= MSG1_BEFORE_REJECTED {
            return AuthStatus::Rejected;
        }
        // Le compteur de rejeu n'est pas retenu : le message 1 n'a pas de
        // MIC, un faux au compteur énorme ferait refuser le vrai message 3
        // (IEEE 802.11, 12.7.2 : mise à jour après un MIC vérifié
        // seulement).
        if hs.anonce != Some(frame.nonce) {
            hs.anonce = Some(frame.nonce);
            self.nonces.fill(&mut hs.snonce);
        }
        let ptk = Ptk::derive(&hs.pmk, hs.aa, hs.spa, &frame.nonce, &hs.snonce);
        let mut msg2 = KeyFrame {
            info: KeyInfo::VERSION_2 | KeyInfo::PAIRWISE | KeyInfo::MIC,
            key_len: 0,
            replay: frame.replay,
            nonce: hs.snonce,
            mic: [0; 16],
            data: RSNE_WPA2_PSK_CCMP.to_vec(),
        };
        msg2.sign(ptk.kck());
        hs.ptk = Some(ptk);
        hs.send(&msg2, link);
        AuthStatus::Pending
    }

    fn on_msg3(&mut self, frame: &KeyFrame, raw: &[u8], link: &mut dyn Link) -> AuthStatus {
        let state = core::mem::replace(&mut self.state, State::Idle);
        let (status, state) = match state {
            State::Running(mut hs) if hs.accepts_msg3(frame, raw) => {
                hs.last_replay = Some(frame.replay);
                match install(&hs, frame, link) {
                    Ok(()) => (AuthStatus::Authenticated, State::Done(hs)),
                    Err(()) => (AuthStatus::Failed, State::Running(hs)),
                }
            }
            State::Done(mut hs) if hs.accepts_msg3(frame, raw) => {
                // Notre message 4 s'est perdu : on le répète, sans reposer
                // les clés.
                hs.last_replay = Some(frame.replay);
                hs.send_msg4(frame.replay, link);
                (AuthStatus::Authenticated, State::Done(hs))
            }
            State::Done(hs) => (AuthStatus::Authenticated, State::Done(hs)),
            other => (AuthStatus::Pending, other),
        };
        self.state = state;
        status
    }
}

/// Déchiffre et vérifie les données du message 3, envoie le message 4 et
/// pose les clés.
fn install(hs: &Handshake, frame: &KeyFrame, link: &mut dyn Link) -> Result<(), ()> {
    let ptk = hs.ptk.as_ref().ok_or(())?;
    let mut kek_bytes = *ptk.kek();
    let kek = Key16::from_bytes(kek_bytes);
    kek_bytes.zeroize();
    let plain = legacy::aes128_unwrap(Protocol::Wpa2, &kek, &frame.data).map_err(|_| ())?;
    let found = parse_key_data(plain.expose());
    let rsne = found.rsne.and_then(Rsne::parse).ok_or(())?;
    if !rsne.supports_psk_ccmp() {
        return Err(());
    }
    let (index, gtk) = found.gtk.ok_or(())?;
    if gtk.len() != CCMP_KEY {
        return Err(());
    }
    hs.send_msg4(frame.replay, link);
    link.wifi()
        .ok_or(())?
        .install_keys(ptk.tk(), gtk, index)
        .map_err(|_| ())
}

impl<N: NonceSource> Authenticator for Wpa2Supplicant<N> {
    fn begin(&mut self, _: Instant, own: MacAddress, bss: &Bss, passphrase: &Passphrase) {
        self.state = State::Running(Handshake {
            pmk: Pmk::from_passphrase(passphrase, &bss.ssid),
            aa: bss.bssid,
            spa: own,
            anonce: None,
            snonce: [0; 32],
            ptk: None,
            last_replay: None,
            msg1_seen: 0,
        });
    }

    fn step(&mut self, _: Instant, eapol: Option<&[u8]>, link: &mut dyn Link) -> AuthStatus {
        let aa = match &self.state {
            State::Idle => return AuthStatus::Failed,
            State::Running(hs) | State::Done(hs) => hs.aa,
        };
        let done = matches!(self.state, State::Done(_));
        let idle = if done {
            AuthStatus::Authenticated
        } else {
            AuthStatus::Pending
        };
        let Some((source, payload)) = eapol.and_then(eapol_payload) else {
            return idle;
        };
        if source != aa {
            return idle;
        }
        let Ok(frame) = KeyFrame::parse(payload) else {
            return idle;
        };
        if frame
            .info
            .is_exactly(KeyInfo::VERSION_2 | KeyInfo::PAIRWISE | KeyInfo::ACK)
        {
            if done {
                return idle;
            }
            self.on_msg1(&frame, link)
        } else if frame.info.contains(KeyInfo::INSTALL) {
            self.on_msg3(&frame, payload, link)
        } else {
            idle
        }
    }

    fn abort(&mut self) {
        self.state = State::Idle;
    }
}
