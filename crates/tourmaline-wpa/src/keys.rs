//! Clés de WPA2-Personnel (IEEE 802.11, 12.7.1) : clé maîtresse (PMK) tirée
//! de la phrase secrète, PRF-SHA1, clé temporelle de la paire (PTK) pour
//! CCMP. Toutes vivent dans des octets effacés à la libération et ne se
//! montrent pas.

use core::fmt;

use onyx_crypto::legacy::{self, Protocol, SHA1_LEN};
use onyx_crypto::secret::SecretBytes;
use tourmaline_link::{MacAddress, Ssid};
use tourmaline_manager::Passphrase;
use zeroize::Zeroize;

/// Tours de PBKDF2 imposés par la norme.
const PSK_ROUNDS: u32 = 4096;
/// Longueur d'une PTK pour CCMP : KCK, KEK et TK de 16 octets.
const PTK_LEN: usize = 48;

/// Clé maîtresse de la paire (256 bits).
pub struct Pmk(SecretBytes);

impl Pmk {
    /// La PMK du réseau `ssid` : PBKDF2-HMAC-SHA1(phrase, SSID, 4096, 256
    /// bits), ou la clé brute si la phrase est faite de 64 chiffres
    /// hexadécimaux (annexe J.4).
    #[must_use]
    pub fn from_passphrase(passphrase: &Passphrase, ssid: &Ssid) -> Self {
        let text = passphrase.expose();
        let mut key = SecretBytes::new(alloc::vec![0; 32]);
        if !decode_hex(text, key.expose_mut()) {
            // Une phrase n'est jamais vide (`Passphrase::new`) et les tours
            // sont fixés : Onyx ne refuse pas.
            if let Ok(derived) =
                legacy::pbkdf2_hmac_sha1(Protocol::Wpa2, text, ssid.as_bytes(), PSK_ROUNDS)
            {
                key.expose_mut().copy_from_slice(derived.expose());
            }
        }
        Self(key)
    }

    /// Une PMK donnée telle quelle.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::copy_of(&bytes))
    }

    /// Les octets de la clé.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

impl fmt::Debug for Pmk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pmk(…)")
    }
}

/// Décode 64 chiffres hexadécimaux dans `out` (32 octets) ; faux sinon.
fn decode_hex(text: &[u8], out: &mut [u8]) -> bool {
    if text.len() != 64 || out.len() != 32 {
        return false;
    }
    for (pair, byte) in text.chunks_exact(2).zip(out.iter_mut()) {
        let digits = pair.iter().map(|c| char::from(*c).to_digit(16));
        let mut value = 0_u32;
        for digit in digits {
            let Some(digit) = digit else {
                return false;
            };
            value = (value << 4) | digit;
        }
        *byte = u8::try_from(value).unwrap_or(0);
    }
    true
}

/// PRF-SHA1 de l'IEEE 802.11 (12.7.1.2) : HMAC-SHA1(`key`, `label` ‖ 0 ‖
/// `data` ‖ i) pour i = 0, 1, … jusqu'à remplir `out`.
pub fn prf_sha1(key: &[u8], label: &[u8], data: &[&[u8]], out: &mut [u8]) {
    for (counter, chunk) in out.chunks_mut(SHA1_LEN).enumerate() {
        let counter = [u8::try_from(counter).unwrap_or(u8::MAX)];
        let mut parts: alloc::vec::Vec<&[u8]> = alloc::vec![label, &[0]];
        parts.extend_from_slice(data);
        parts.push(&counter);
        // Le bloc rendu par Onyx est de la clé (PMK → PTK) : effacé dès
        // qu'il est recopié dans les octets secrets de l'appelant.
        let mut block = legacy::hmac_sha1(Protocol::Wpa2, key, &parts);
        chunk.copy_from_slice(block.get(..chunk.len()).unwrap_or(&[]));
        block.zeroize();
    }
}

/// Clé temporelle de la paire, pour CCMP : KCK (MIC des trames EAPOL-Key),
/// KEK (chiffrement des données de clé), TK (chiffrement des données).
pub struct Ptk(SecretBytes);

impl Ptk {
    /// PRF-384(PMK, « Pairwise key expansion », min(AA, SPA) ‖ max(AA, SPA)
    /// ‖ min(ANonce, SNonce) ‖ max(ANonce, SNonce)).
    #[must_use]
    pub fn derive(
        pmk: &Pmk,
        aa: MacAddress,
        spa: MacAddress,
        anonce: &[u8; 32],
        snonce: &[u8; 32],
    ) -> Self {
        let (low_mac, high_mac) = if aa <= spa { (aa, spa) } else { (spa, aa) };
        let (low_nonce, high_nonce) = if anonce <= snonce {
            (anonce, snonce)
        } else {
            (snonce, anonce)
        };
        let mut ptk = SecretBytes::new(alloc::vec![0; PTK_LEN]);
        prf_sha1(
            pmk.expose(),
            b"Pairwise key expansion",
            &[&low_mac.0, &high_mac.0, low_nonce, high_nonce],
            ptk.expose_mut(),
        );
        Self(ptk)
    }

    fn part(&self, from: usize) -> &[u8; 16] {
        self.0
            .expose()
            .get(from..)
            .and_then(|rest| rest.first_chunk::<16>())
            .unwrap_or(&[0; 16])
    }

    /// Clé de confirmation (KCK).
    #[must_use]
    pub fn kck(&self) -> &[u8; 16] {
        self.part(0)
    }

    /// Clé de chiffrement des clés (KEK).
    #[must_use]
    pub fn kek(&self) -> &[u8; 16] {
        self.part(16)
    }

    /// Clé temporelle (TK) de CCMP.
    #[must_use]
    pub fn tk(&self) -> &[u8; 16] {
        self.part(32)
    }
}

impl fmt::Debug for Ptk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ptk(…)")
    }
}
