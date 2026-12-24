//! Phrases secrètes : jamais écrites en clair, jamais montrées.
//!
//! Une phrase secrète vit dans des octets effacés à la libération (le type
//! [`SecretBytes`] d'Onyx) ; son `Debug` ne la montre pas. Elle se garde dans
//! un [`SecretStore`] : aujourd'hui le magasin volatil [`VolatileSecrets`]
//! (en mémoire seulement, perdu à l'arrêt), demain Obsidienne, le coffre de
//! Silex, derrière le même trait.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::fmt::{self, Write};

use onyx_crypto::secret::SecretBytes;
use tourmaline_link::Ssid;

/// Pourquoi une phrase secrète est refusée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassphraseError {
    /// Ni 8 à 63 caractères, ni 64 chiffres hexadécimaux.
    BadLength,
    /// Un caractère hors de l'ASCII imprimable.
    NotPrintable,
}

/// Phrase secrète d'un réseau WPA2-Personnel : 8 à 63 caractères ASCII
/// imprimables, ou la clé brute en 64 chiffres hexadécimaux (IEEE 802.11,
/// annexe J.4).
pub struct Passphrase(SecretBytes);

impl Passphrase {
    /// La phrase `bytes`, vérifiée.
    ///
    /// # Errors
    /// [`PassphraseError`] si sa longueur ou ses caractères sont refusés.
    pub fn new(bytes: &[u8]) -> Result<Self, PassphraseError> {
        let raw_key = bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit);
        if !raw_key && !(8..=63).contains(&bytes.len()) {
            return Err(PassphraseError::BadLength);
        }
        if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(PassphraseError::NotPrintable);
        }
        Ok(Self(SecretBytes::copy_of(bytes)))
    }

    /// Les octets de la phrase, pour qui doit en dériver une clé.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }

    /// Une seconde copie, effacée elle aussi à la libération.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(SecretBytes::copy_of(self.0.expose()))
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(…)")
    }
}

/// Nom sous lequel un secret est gardé dans le magasin.
///
/// `Debug` n'en montre que la longueur : le nom porte celui du réseau, en
/// hexadécimal.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretId(String);

impl fmt::Debug for SecretId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretId(<{} octets>)", self.0.len())
    }
}

impl SecretId {
    /// Le secret du réseau Wi-Fi `ssid` : `tourmaline/wifi/<ssid en hexa>`.
    #[must_use]
    pub fn wifi(ssid: &Ssid) -> Self {
        let mut id = String::from("tourmaline/wifi/");
        for byte in ssid.as_bytes() {
            // Écrire dans une `String` n'échoue pas.
            let _ = write!(id, "{byte:02x}");
        }
        Self(id)
    }

    /// Le nom, en texte.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Refus d'un magasin de secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretError {
    /// Le magasin est fermé (coffre verrouillé).
    Locked,
    /// Le magasin est plein.
    Full,
}

/// Un magasin de secrets : la seule place où une phrase secrète est gardée.
pub trait SecretStore {
    /// Le secret `id`, s'il est gardé.
    fn load(&mut self, id: &SecretId) -> Option<Passphrase>;

    /// Garde `secret` sous `id` (remplace l'ancien).
    ///
    /// # Errors
    /// [`SecretError`] si le magasin refuse.
    fn store(&mut self, id: &SecretId, secret: &Passphrase) -> Result<(), SecretError>;

    /// Oublie le secret `id`.
    fn forget(&mut self, id: &SecretId);
}

/// Magasin en mémoire seulement : rien n'est écrit nulle part, tout est
/// effacé à la libération. Il tient la place d'Obsidienne.
#[derive(Default)]
pub struct VolatileSecrets {
    secrets: BTreeMap<SecretId, Passphrase>,
}

impl SecretStore for VolatileSecrets {
    fn load(&mut self, id: &SecretId) -> Option<Passphrase> {
        self.secrets.get(id).map(Passphrase::duplicate)
    }

    fn store(&mut self, id: &SecretId, secret: &Passphrase) -> Result<(), SecretError> {
        self.secrets.insert(id.clone(), secret.duplicate());
        Ok(())
    }

    fn forget(&mut self, id: &SecretId) {
        self.secrets.remove(id);
    }
}

impl fmt::Debug for VolatileSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.secrets.keys()).finish()
    }
}
