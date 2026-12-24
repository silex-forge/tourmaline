//! Le côté point d'accès de la poignée de main à 4 messages, pour les
//! essais : il envoie le message 1, vérifie le message 2 (MIC, élément RSN),
//! répond par le message 3 (GTK chiffrée par la KEK), vérifie le message 4.
//! Des options lui font commettre les fautes d'un attaquant.

use alloc::vec::Vec;

use onyx_crypto::Key16;
use onyx_crypto::legacy::{self, Protocol};
use tourmaline_link::{MacAddress, RSNE_WPA2_PSK_CCMP, Ssid};
use tourmaline_manager::Passphrase;
use tourmaline_wpa::NonceSource;
use tourmaline_wpa::frame::{KeyFrame, KeyInfo, eapol_payload, ethernet_frame, sign_raw};
use tourmaline_wpa::keys::{Pmk, Ptk};
use tourmaline_wpa::rsn::Rsne;

/// Messages 1 répétés au plus avant d'abandonner.
pub const MAX_RETRANSMITS: u8 = 4;

/// Fautes que le point d'accès commet exprès.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApOptions {
    /// Un bit du MIC du message 3 retourné (message forgé).
    pub corrupt_msg3_mic: bool,
    /// Un autre ANonce dans le message 3.
    pub msg3_anonce: Option<[u8; 32]>,
    /// Le message 3 reprend le compteur de rejeu du message 1.
    pub msg3_replay_same_as_msg1: bool,
    /// Un autre élément RSN dans le message 3 (repli forcé).
    pub msg3_rsne: Option<Vec<u8>>,
    /// Le message 3 d'un vrai point d'accès : version EAPOL 2 et compteur
    /// de séquence de la GTK (RSC) non nul, couverts par le MIC. Les deux
    /// octets hauts du champ, que CCMP ne définit pas, n'y sont pas nuls.
    pub real_world_msg3: bool,
    /// Messages 4 perdus en route avant que le point d'accès en voie un :
    /// il répète alors le message 3.
    pub lose_msg4: u8,
}

/// Le côté point d'accès d'une poignée de main.
pub struct ApHandshake {
    pmk: Pmk,
    aa: MacAddress,
    spa: MacAddress,
    anonce: [u8; 32],
    gtk: [u8; 16],
    replay: u64,
    ptk: Option<tourmaline_wpa::keys::Ptk>,
    complete: bool,
    retransmits: u8,
    options: ApOptions,
    last_msg3: Option<KeyFrame>,
    lost_msg4: u8,
}

impl core::fmt::Debug for ApHandshake {
    /// Ni clé ni nonce : où en est la poignée de main, rien de plus.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApHandshake")
            .field("replay", &self.replay)
            .field("complete", &self.complete)
            .field("retransmits", &self.retransmits)
            .finish_non_exhaustive()
    }
}

impl ApHandshake {
    /// Le point d'accès `aa` du réseau `ssid` protégé par `passphrase`,
    /// face à la station `spa`.
    #[must_use]
    pub fn new(
        passphrase: &[u8],
        ssid: &Ssid,
        aa: MacAddress,
        spa: MacAddress,
        options: ApOptions,
    ) -> Self {
        let pmk = Passphrase::new(passphrase)
            .ok()
            .and_then(|p| Pmk::from_passphrase(&p, ssid).ok())
            .unwrap_or_else(|| Pmk::from_bytes([0; 32]));
        let mut anonce = [0; 32];
        for (i, byte) in anonce.iter_mut().enumerate() {
            *byte = aa.0.get(i % 6).copied().unwrap_or(0) ^ u8::try_from(i).unwrap_or(0) ^ 0xa5;
        }
        Self {
            pmk,
            aa,
            spa,
            anonce,
            gtk: [0x6b; 16],
            replay: 0,
            ptk: None,
            complete: false,
            retransmits: 0,
            options,
            last_msg3: None,
            lost_msg4: 0,
        }
    }

    /// L'ANonce.
    #[must_use]
    pub fn anonce(&self) -> [u8; 32] {
        self.anonce
    }

    /// La clé de groupe.
    #[must_use]
    pub fn gtk(&self) -> [u8; 16] {
        self.gtk
    }

    /// La clé temporelle de la paire, une fois le message 2 vérifié.
    #[must_use]
    pub fn tk(&self) -> Option<[u8; 16]> {
        self.ptk.as_ref().map(|ptk| *ptk.tk())
    }

    /// Vrai une fois le message 4 vérifié.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    fn frame(&self, key: &KeyFrame) -> Vec<u8> {
        ethernet_frame(self.spa, self.aa, &key.to_bytes())
    }

    fn msg1(&mut self) -> Vec<u8> {
        self.replay = self.replay.saturating_add(1);
        self.frame(&KeyFrame {
            info: KeyInfo::VERSION_2 | KeyInfo::PAIRWISE | KeyInfo::ACK,
            key_len: 16,
            replay: self.replay,
            nonce: self.anonce,
            rsc: [0; 8],
            mic: [0; 16],
            data: Vec::new(),
        })
    }

    /// Le message 1.
    pub fn start(&mut self) -> Vec<u8> {
        self.ptk = None;
        self.complete = false;
        self.retransmits = 0;
        self.msg1()
    }

    /// Le message 1 répété (après un message 2 faux ou absent), ou `None`
    /// une fois les répétitions épuisées.
    pub fn retransmit(&mut self) -> Option<Vec<u8>> {
        if self.retransmits >= MAX_RETRANSMITS {
            return None;
        }
        self.retransmits = self.retransmits.saturating_add(1);
        Some(self.msg1())
    }

    /// Ce qu'un point d'accès répète faute de réponse : le message 3 s'il
    /// attend le message 4, sinon le message 1 ; `None` une fois les
    /// répétitions épuisées.
    pub fn resend(&mut self) -> Option<Vec<u8>> {
        if self.ptk.is_none() || self.complete {
            return self.retransmit();
        }
        if self.retransmits >= MAX_RETRANSMITS {
            return None;
        }
        self.retransmits = self.retransmits.saturating_add(1);
        self.repeat_msg3()
    }

    /// Une trame de la station ; rend la réponse s'il y en a une.
    pub fn on_frame(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let (source, payload) = eapol_payload(frame)?;
        if source != self.spa {
            return None;
        }
        let key = KeyFrame::parse(payload).ok()?;
        if key.replay != self.replay {
            return None;
        }
        if key
            .info
            .is_exactly(KeyInfo::VERSION_2 | KeyInfo::PAIRWISE | KeyInfo::MIC)
        {
            self.on_msg2(&key)
        } else if key
            .info
            .is_exactly(KeyInfo::VERSION_2 | KeyInfo::PAIRWISE | KeyInfo::MIC | KeyInfo::SECURE)
        {
            let ptk = self.ptk.as_ref()?;
            if self.lost_msg4 < self.options.lose_msg4 {
                self.lost_msg4 = self.lost_msg4.saturating_add(1);
                return None;
            }
            self.complete = key.verify(ptk.kck());
            None
        } else {
            None
        }
    }

    fn on_msg2(&mut self, msg2: &KeyFrame) -> Option<Vec<u8>> {
        let ptk = Ptk::derive(&self.pmk, self.aa, self.spa, &self.anonce, &msg2.nonce);
        if !msg2.verify(ptk.kck()) {
            return None;
        }
        if !Rsne::parse(&msg2.data).is_some_and(|rsne| rsne.supports_psk_ccmp()) {
            return None;
        }
        let mut data = self
            .options
            .msg3_rsne
            .clone()
            .unwrap_or_else(|| RSNE_WPA2_PSK_CCMP.to_vec());
        data.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00]);
        data.extend_from_slice(&self.gtk);
        data.push(0xdd);
        while !data.len().is_multiple_of(8) {
            data.push(0);
        }
        let kek = Key16::from_bytes(*ptk.kek());
        let wrapped = legacy::aes128_wrap(Protocol::Wpa2, &kek, &data).ok()?;
        if !self.options.msg3_replay_same_as_msg1 {
            self.replay = self.replay.saturating_add(1);
        }
        let mut msg3 = KeyFrame {
            info: KeyInfo::VERSION_2
                | KeyInfo::PAIRWISE
                | KeyInfo::INSTALL
                | KeyInfo::ACK
                | KeyInfo::MIC
                | KeyInfo::SECURE
                | KeyInfo::ENCRYPTED,
            key_len: 16,
            replay: self.replay,
            nonce: self.options.msg3_anonce.unwrap_or(self.anonce),
            rsc: [0; 8],
            mic: [0; 16],
            data: wrapped,
        };
        msg3.sign(ptk.kck());
        if self.options.corrupt_msg3_mic
            && let Some(first) = msg3.mic.first_mut()
        {
            *first ^= 1;
        }
        let mut bytes = self.frame(&msg3);
        if self.options.real_world_msg3 {
            // Après l'en-tête Ethernet : version EAPOL, puis le RSC à
            // l'octet 61 du corps (4 octets d'en-tête EAPOL).
            let eapol = bytes.get_mut(14..)?;
            *eapol.first_mut()? = 2;
            eapol
                .get_mut(65..73)?
                .copy_from_slice(&[0x2a, 0x01, 0, 0, 0, 0, 0x5a, 0xa5]);
            sign_raw(eapol, ptk.kck());
        }
        self.ptk = Some(ptk);
        self.last_msg3 = Some(msg3);
        Some(bytes)
    }

    /// Le message 3 répété (comme si le message 4 s'était perdu), avec un
    /// compteur de rejeu neuf.
    pub fn repeat_msg3(&mut self) -> Option<Vec<u8>> {
        let mut msg3 = self.last_msg3.clone()?;
        self.replay = self.replay.saturating_add(1);
        msg3.replay = self.replay;
        msg3.sign(self.ptk.as_ref()?.kck());
        let bytes = self.frame(&msg3);
        self.last_msg3 = Some(msg3);
        Some(bytes)
    }
}

/// Nonces prévisibles, pour les essais seulement.
#[derive(Debug, Clone)]
pub struct CounterNonces {
    seed: u8,
    counter: u8,
}

impl CounterNonces {
    /// Des nonces tirés de `seed` et d'un compteur.
    #[must_use]
    pub fn new(seed: u8) -> Self {
        Self { seed, counter: 0 }
    }
}

impl NonceSource for CounterNonces {
    fn fill(&mut self, out: &mut [u8; 32]) {
        self.counter = self.counter.wrapping_add(1);
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = self.seed ^ self.counter ^ u8::try_from(i).unwrap_or(0);
        }
    }
}
