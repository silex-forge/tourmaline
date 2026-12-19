//! WPA2-Personnel côté client pour Tourmaline.
//!
//! - [`keys`] : clé maîtresse (PBKDF2-HMAC-SHA1, 4 096 tours), PRF-SHA1,
//!   PTK de CCMP (KCK, KEK, TK) ;
//! - [`frame`] : trames EAPOL-Key, MIC HMAC-SHA1-128 ;
//! - [`rsn`], [`kde`] : élément RSN et données de clé du message 3 ;
//! - [`Wpa2Supplicant`] : la poignée de main à 4 messages, branchée au
//!   gestionnaire par le trait `Authenticator`.
//!
//! Toute la cryptographie passe par Onyx : `onyx-crypto`, ses octets
//! secrets et sa famille `legacy` (HMAC-SHA1, PBKDF2-HMAC-SHA1, AES key
//! wrap), appelée pour le protocole `Protocol::Wpa2`.
//!
//! Hors de cette version : WPA3 (SAE), TKIP, la poignée de main de groupe
//! (renouvellement de la GTK), la mise en cache des PMK.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod frame;
pub mod kde;
pub mod keys;
pub mod rsn;
mod supplicant;

pub use supplicant::{MSG1_BEFORE_REJECTED, NonceSource, Wpa2Supplicant};
