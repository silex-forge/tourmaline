//! Trames EAPOL-Key (IEEE 802.11, 12.7.2), descripteur RSN : lecture
//! bornée d'une trame hostile, écriture, MIC HMAC-SHA1-128.
//!
//! ```text
//! EAPOL  : version (1) | type = 3 (1) | longueur (2)
//! clé    : descripteur = 2 (1) | informations (2) | longueur de clé (2)
//!          | compteur de rejeu (8) | nonce (32) | IV (16) | RSC (8)
//!          | réservé (8) | MIC (16) | longueur des données (2) | données
//! ```
//!
//! L'IV et la partie réservée sont écrits à zéro et ignorés à la lecture
//! (descripteur de version 2, CCMP). Le RSC est lu : dans le message 3,
//! c'est le compteur de réception de la clé de groupe, que le pilote doit
//! connaître pour refuser les trames de diffusion rejouées.

use alloc::vec::Vec;
use core::ops::{BitOr, BitOrAssign};

use onyx_crypto::legacy::{self, Protocol};
use tourmaline_link::MacAddress;

/// Type Ethernet des trames EAPOL.
pub const ETHERTYPE_EAPOL: u16 = 0x888e;
/// En-tête EAPOL.
const EAPOL_HEADER: usize = 4;
/// Partie fixe du descripteur de clé.
const KEY_FIXED: usize = 95;
/// Position du MIC dans la trame EAPOL entière.
const MIC_AT: usize = EAPOL_HEADER + 77;
/// Type EAPOL d'une trame de clé.
const EAPOL_KEY: u8 = 3;
/// Descripteur de clé RSN.
const DESCRIPTOR_RSN: u8 = 2;

/// Champ « informations de clé ».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyInfo(pub u16);

impl KeyInfo {
    /// Descripteur de version 2 : HMAC-SHA1-128 et AES key wrap.
    pub const VERSION_2: KeyInfo = KeyInfo(2);
    /// Clé de paire (sinon de groupe).
    pub const PAIRWISE: KeyInfo = KeyInfo(1 << 3);
    /// Poser la clé.
    pub const INSTALL: KeyInfo = KeyInfo(1 << 6);
    /// Réponse attendue (vient de l'authentificateur).
    pub const ACK: KeyInfo = KeyInfo(1 << 7);
    /// La trame porte un MIC.
    pub const MIC: KeyInfo = KeyInfo(1 << 8);
    /// Clés posées des deux côtés.
    pub const SECURE: KeyInfo = KeyInfo(1 << 9);
    /// Les données de clé sont chiffrées.
    pub const ENCRYPTED: KeyInfo = KeyInfo(1 << 12);
    /// Bits que le supplicant examine (version, type, drapeaux).
    const EXAMINED: u16 = 0b111
        | (1 << 3)
        | (1 << 6)
        | (1 << 7)
        | (1 << 8)
        | (1 << 9)
        | (1 << 10)
        | (1 << 11)
        | (1 << 12);

    /// Vrai si tous les bits de `other` sont là.
    #[must_use]
    pub fn contains(self, other: KeyInfo) -> bool {
        self.0 & other.0 == other.0
    }

    /// Vrai si les bits examinés sont exactement ceux de `expected`.
    #[must_use]
    pub fn is_exactly(self, expected: KeyInfo) -> bool {
        self.0 & Self::EXAMINED == expected.0
    }
}

impl BitOr for KeyInfo {
    type Output = KeyInfo;

    fn bitor(self, other: KeyInfo) -> KeyInfo {
        KeyInfo(self.0 | other.0)
    }
}

impl BitOrAssign for KeyInfo {
    fn bitor_assign(&mut self, other: KeyInfo) {
        self.0 |= other.0;
    }
}

/// Pourquoi une trame est refusée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Plus courte que ce qu'elle annonce.
    Truncated,
    /// Pas une trame EAPOL-Key.
    NotKey,
    /// Descripteur autre que RSN.
    NotRsn,
}

/// Une trame EAPOL-Key.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyFrame {
    /// Informations de clé.
    pub info: KeyInfo,
    /// Longueur de la clé de paire (16 pour CCMP, 0 du supplicant).
    pub key_len: u16,
    /// Compteur de rejeu.
    pub replay: u64,
    /// ANonce ou SNonce.
    pub nonce: [u8; 32],
    /// Compteur de réception (RSC) : dans le message 3, le dernier numéro
    /// de paquet émis sous la clé de groupe, en petit-boutiste (six octets
    /// pour CCMP) ; zéro ailleurs.
    pub rsc: [u8; 8],
    /// MIC (zéro s'il n'y en a pas).
    pub mic: [u8; 16],
    /// Données de clé.
    pub data: Vec<u8>,
}

impl core::fmt::Debug for KeyFrame {
    /// Ni nonce, ni MIC, ni données de clé : avec le nom du réseau et les
    /// adresses, les messages 1 et 2 d'un journal suffisent à chercher la
    /// phrase secrète hors ligne. Les longueurs seulement.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyFrame")
            .field("info", &self.info)
            .field("key_len", &self.key_len)
            .field("replay", &self.replay)
            .field("nonce", &format_args!("<{} octets>", self.nonce.len()))
            .field("rsc", &format_args!("<{} octets>", self.rsc.len()))
            .field("mic", &format_args!("<{} octets>", self.mic.len()))
            .field("data", &format_args!("<{} octets>", self.data.len()))
            .finish()
    }
}

fn be16(bytes: &[u8], at: usize) -> Result<u16, FrameError> {
    let end = at.checked_add(2).ok_or(FrameError::Truncated)?;
    bytes
        .get(at..end)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map(u16::from_be_bytes)
        .ok_or(FrameError::Truncated)
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], FrameError> {
    let end = at.checked_add(N).ok_or(FrameError::Truncated)?;
    bytes
        .get(at..end)
        .and_then(|b| <[u8; N]>::try_from(b).ok())
        .ok_or(FrameError::Truncated)
}

impl KeyFrame {
    /// Lit une trame EAPOL entière (en-tête EAPOL compris, sans l'en-tête
    /// Ethernet). Les octets au-delà de la longueur annoncée sont ignorés.
    ///
    /// # Errors
    /// [`FrameError`] si la trame est tronquée, ou n'est pas une clé RSN.
    pub fn parse(eapol: &[u8]) -> Result<Self, FrameError> {
        let kind = *eapol.get(1).ok_or(FrameError::Truncated)?;
        if kind != EAPOL_KEY {
            return Err(FrameError::NotKey);
        }
        let body_len = usize::from(be16(eapol, 2)?);
        let end = EAPOL_HEADER.saturating_add(body_len);
        let frame = eapol.get(..end).ok_or(FrameError::Truncated)?;
        let body = frame.get(EAPOL_HEADER..).ok_or(FrameError::Truncated)?;
        if body.len() < KEY_FIXED {
            return Err(FrameError::Truncated);
        }
        if body.first() != Some(&DESCRIPTOR_RSN) {
            return Err(FrameError::NotRsn);
        }
        let data_len = usize::from(be16(body, 93)?);
        let data = body
            .get(KEY_FIXED..KEY_FIXED.saturating_add(data_len))
            .ok_or(FrameError::Truncated)?;
        Ok(Self {
            info: KeyInfo(be16(body, 1)?),
            key_len: be16(body, 3)?,
            replay: u64::from_be_bytes(array(body, 5)?),
            nonce: array(body, 13)?,
            rsc: array(body, 61)?,
            mic: array(body, 77)?,
            data: data.to_vec(),
        })
    }

    /// La trame EAPOL entière (version 1).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let data_len = u16::try_from(self.data.len()).unwrap_or(u16::MAX);
        let body_len = KEY_FIXED.saturating_add(usize::from(data_len));
        let mut bytes = Vec::with_capacity(EAPOL_HEADER.saturating_add(body_len));
        bytes.extend_from_slice(&[1, EAPOL_KEY]);
        bytes.extend_from_slice(&u16::try_from(body_len).unwrap_or(u16::MAX).to_be_bytes());
        bytes.push(DESCRIPTOR_RSN);
        bytes.extend_from_slice(&self.info.0.to_be_bytes());
        bytes.extend_from_slice(&self.key_len.to_be_bytes());
        bytes.extend_from_slice(&self.replay.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(&self.rsc);
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(&self.mic);
        bytes.extend_from_slice(&data_len.to_be_bytes());
        bytes.extend_from_slice(self.data.get(..usize::from(data_len)).unwrap_or(&[]));
        bytes
    }

    /// La trame avec un MIC nul, telle que le MIC la couvre.
    fn unsigned_bytes(&self) -> Vec<u8> {
        let mut bytes = self.to_bytes();
        if let Some(mic) = bytes.get_mut(MIC_AT..MIC_AT.saturating_add(16)) {
            mic.fill(0);
        }
        bytes
    }

    /// Calcule et pose le MIC sous la clé de confirmation `kck`.
    pub fn sign(&mut self, kck: &[u8; 16]) {
        let tag = legacy::hmac_sha1(Protocol::Wpa2, kck, &[&self.unsigned_bytes()]);
        if let Some(head) = tag.first_chunk::<16>() {
            self.mic = *head;
        }
    }

    /// Vrai si le MIC est celui de la clé `kck` (comparaison à temps
    /// constant).
    #[must_use]
    pub fn verify(&self, kck: &[u8; 16]) -> bool {
        legacy::hmac_sha1_verify(Protocol::Wpa2, kck, &[&self.unsigned_bytes()], &self.mic).is_ok()
    }
}

/// La trame EAPOL `eapol` telle qu'elle est arrivée (en-tête et corps,
/// sans le remplissage qui suit), MIC mis à zéro : ce que le MIC couvre.
/// Version EAPOL, IV, RSC et octets réservés y restent tels quels.
fn unsigned_raw(eapol: &[u8]) -> Option<Vec<u8>> {
    let body_len = usize::from(be16(eapol, 2).ok()?);
    let mut bytes = eapol.get(..EAPOL_HEADER.checked_add(body_len)?)?.to_vec();
    bytes.get_mut(MIC_AT..MIC_AT.checked_add(16)?)?.fill(0);
    Some(bytes)
}

/// Calcule et pose le MIC de la trame EAPOL `eapol` sous `kck`, sur ses
/// octets tels quels (rien n'est fait d'une trame trop courte).
pub fn sign_raw(eapol: &mut [u8], kck: &[u8; 16]) {
    let Some(unsigned) = unsigned_raw(eapol) else {
        return;
    };
    let tag = legacy::hmac_sha1(Protocol::Wpa2, kck, &[&unsigned]);
    if let (Some(head), Some(mic)) = (
        tag.first_chunk::<16>(),
        eapol.get_mut(MIC_AT..MIC_AT.saturating_add(16)),
    ) {
        mic.copy_from_slice(head);
    }
}

/// Vrai si le MIC de la trame EAPOL `eapol`, telle qu'elle est arrivée,
/// est celui de `kck` (comparaison à temps constant). C'est ce que fait un
/// point d'accès réel : version 2, RSC et IV non nuls sont couverts.
#[must_use]
pub fn verify_raw(eapol: &[u8], kck: &[u8; 16]) -> bool {
    let (Some(unsigned), Some(mic)) = (
        unsigned_raw(eapol),
        eapol.get(MIC_AT..MIC_AT.saturating_add(16)),
    ) else {
        return false;
    };
    legacy::hmac_sha1_verify(Protocol::Wpa2, kck, &[&unsigned], mic).is_ok()
}

/// La trame Ethernet de `eapol`, de `src` à `dst`.
#[must_use]
pub fn ethernet_frame(dst: MacAddress, src: MacAddress, eapol: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14_usize.saturating_add(eapol.len()));
    frame.extend_from_slice(&dst.0);
    frame.extend_from_slice(&src.0);
    frame.extend_from_slice(&ETHERTYPE_EAPOL.to_be_bytes());
    frame.extend_from_slice(eapol);
    frame
}

/// L'émetteur et la charge EAPOL d'une trame Ethernet, si c'en est une.
#[must_use]
pub fn eapol_payload(frame: &[u8]) -> Option<(MacAddress, &[u8])> {
    let source: [u8; 6] = frame.get(6..12)?.try_into().ok()?;
    let ethertype = u16::from_be_bytes(frame.get(12..14)?.try_into().ok()?);
    if ethertype != ETHERTYPE_EAPOL {
        return None;
    }
    Some((MacAddress(source), frame.get(14..)?))
}
