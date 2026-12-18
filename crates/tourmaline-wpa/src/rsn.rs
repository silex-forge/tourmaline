//! Élément RSN (IEEE 802.11, 9.4.2.24) : lecture bornée, et la seule
//! question qui compte pour Tourmaline — le réseau offre-t-il CCMP pour le
//! groupe et la paire, et l'authentification par clé partagée ?

use alloc::vec::Vec;

/// Identifiant de l'élément RSN.
pub const RSNE_ID: u8 = 48;
/// Suite CCMP-128 (00-0F-AC:4).
const CCMP: [u8; 4] = [0x00, 0x0f, 0xac, 4];
/// Authentification par clé partagée (00-0F-AC:2).
const PSK: [u8; 4] = [0x00, 0x0f, 0xac, 2];

/// Un élément RSN lu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rsne {
    /// Suite de groupe.
    pub group: [u8; 4],
    /// Suites de paire.
    pub pairwise: Vec<[u8; 4]>,
    /// Suites d'authentification.
    pub akm: Vec<[u8; 4]>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.bytes.split_at_checked(len)?;
        self.bytes = rest;
        Some(head)
    }

    fn suite(&mut self) -> Option<[u8; 4]> {
        self.take(4)?.try_into().ok()
    }

    fn suites(&mut self) -> Option<Vec<[u8; 4]>> {
        let count = u16::from_le_bytes(self.take(2)?.try_into().ok()?);
        (0..count).map(|_| self.suite()).collect()
    }
}

impl Rsne {
    /// Lit l'élément `bytes` (identifiant et longueur compris). Les champs
    /// après les suites d'authentification sont ignorés.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut outer = Cursor { bytes };
        let header = outer.take(2)?;
        if header.first() != Some(&RSNE_ID) {
            return None;
        }
        let body = outer.take(usize::from(*header.get(1)?))?;
        let mut cursor = Cursor { bytes: body };
        if cursor.take(2)? != [1, 0] {
            return None;
        }
        Some(Self {
            group: cursor.suite()?,
            pairwise: cursor.suites()?,
            akm: cursor.suites()?,
        })
    }

    /// Vrai si le réseau offre CCMP pour le groupe et la paire, et PSK.
    #[must_use]
    pub fn supports_psk_ccmp(&self) -> bool {
        self.group == CCMP && self.pairwise.contains(&CCMP) && self.akm.contains(&PSK)
    }
}
