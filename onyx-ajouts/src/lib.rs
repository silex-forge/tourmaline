//! **Proposition pour Onyx** : les primitives qui manquent à Onyx 0.13.0
//! pour WPA2-Personnel, écrites à la façon d'Onyx (enveloppes minces des
//! primitives de RustCrypto, versions figées exactement, vecteurs
//! officiels), pour migrer telles quelles dans `onyx-crypto`.
//!
//! - [`sha1()`] : SHA-1 (FIPS 180-4) ;
//! - [`hmac_sha1`], [`hmac_sha1_verify_truncated`] : HMAC-SHA1 (RFC 2104),
//!   vérification à temps constant d'une étiquette tronquée à gauche ;
//! - [`pbkdf2_hmac_sha1`] : PBKDF2 (RFC 8018) sur HMAC-SHA1 ;
//! - [`aes128_wrap`], [`aes128_unwrap`] : AES-128 key wrap (RFC 3394).
//!
//! SHA-1 n'est plus sûr contre les collisions ; HMAC-SHA1 et PBKDF2-HMAC-SHA1
//! ne reposent pas sur cette propriété, et WPA2 les impose. Rien ici ne
//! doit servir à autre chose que WPA2.
//!
//! Sur la cible nue, les moteurs logiciels (à temps constant pour AES :
//! « fixslice ») sont imposés : l'image n'a pas d'instructions vectorielles
//! et ne doit pas dépendre de la détection du processeur.
#![no_std]
#![forbid(unsafe_code)]

use aes_kw::KwAes128;
use hmac::{Hmac, KeyInit, Mac};
use sha1::{Digest, Sha1};

#[cfg(all(target_os = "none", not(aes_backend = "soft")))]
compile_error!(
    "onyx-ajouts sur cible nue : AES logiciel exigé, ajouter à \
     [target.<cible>] rustflags = [\"--cfg\", 'aes_backend=\"soft\"']"
);
#[cfg(all(target_os = "none", not(sha1_backend = "soft")))]
compile_error!(
    "onyx-ajouts sur cible nue : SHA-1 logiciel exigé, ajouter à \
     [target.<cible>] rustflags = [\"--cfg\", 'sha1_backend=\"soft\"']"
);

/// Longueur d'une empreinte SHA-1.
pub const SHA1_LEN: usize = 20;

/// Étiquette tronquée la plus courte acceptée : la moitié de l'empreinte
/// (RFC 2104, § 5).
pub const MIN_TRUNCATED_TAG: usize = 10;

/// SHA-1 de la concaténation de `parts`.
#[must_use]
pub fn sha1(parts: &[&[u8]]) -> [u8; SHA1_LEN] {
    let mut hasher = Sha1::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Hmac<Sha1> {
    // HMAC accepte une clé de toute longueur : l'erreur n'arrive pas, et
    // la clé vide la remplace au pire (aucune panique).
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| <Hmac<Sha1> as KeyInit>::new(&Default::default()));
    for part in parts {
        mac.update(part);
    }
    mac
}

/// HMAC-SHA1 de la concaténation de `parts` sous la clé `key`.
#[must_use]
pub fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; SHA1_LEN] {
    hmac(key, parts).finalize().into_bytes().into()
}

/// Vrai si `tag` est le début de HMAC-SHA1(`key`, `parts`) ; comparaison à
/// temps constant. Une étiquette de moins de [`MIN_TRUNCATED_TAG`] octets
/// ou de plus de 20 est refusée.
#[must_use]
pub fn hmac_sha1_verify_truncated(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    (MIN_TRUNCATED_TAG..=SHA1_LEN).contains(&tag.len())
        && hmac(key, parts).verify_truncated_left(tag).is_ok()
}

/// PBKDF2-HMAC-SHA1 de `password` et `salt` en `rounds` tours, dans `out`.
pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], rounds: u32, out: &mut [u8]) {
    // Même raison qu'`hmac` : la longueur de clé n'est jamais refusée.
    let _ = pbkdf2::pbkdf2::<Hmac<Sha1>>(password, salt, rounds, out);
}

/// Refus de l'AES key wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyWrapError {
    /// Données ou sortie de mauvaise taille (multiple de 8, au moins 16
    /// octets à envelopper).
    Size,
    /// Le contrôle d'intégrité a échoué : clé fausse ou données modifiées.
    Integrity,
}

/// Enveloppe `key` (multiple de 8 octets, au moins 16) sous `kek` dans
/// `out` (8 octets de plus) ; rend la partie écrite.
///
/// # Errors
/// [`KeyWrapError::Size`] si les tailles ne conviennent pas.
pub fn aes128_wrap<'a>(
    kek: &[u8; 16],
    key: &[u8],
    out: &'a mut [u8],
) -> Result<&'a [u8], KeyWrapError> {
    if key.len() < 16 || !key.len().is_multiple_of(8) {
        return Err(KeyWrapError::Size);
    }
    KwAes128::new(&(*kek).into())
        .wrap_key(key, out)
        .map_err(|_| KeyWrapError::Size)
}

/// Désenveloppe `wrapped` sous `kek` dans `out` (8 octets de moins) ; rend
/// la partie écrite.
///
/// # Errors
/// [`KeyWrapError`] si les tailles ne conviennent pas ou si le contrôle
/// d'intégrité échoue.
pub fn aes128_unwrap<'a>(
    kek: &[u8; 16],
    wrapped: &[u8],
    out: &'a mut [u8],
) -> Result<&'a [u8], KeyWrapError> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(KeyWrapError::Size);
    }
    KwAes128::new(&(*kek).into())
        .unwrap_key(wrapped, out)
        .map_err(|error| match error {
            aes_kw::Error::IntegrityCheckFailed => KeyWrapError::Integrity,
            _ => KeyWrapError::Size,
        })
}
