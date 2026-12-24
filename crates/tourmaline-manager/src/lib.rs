//! Gestionnaire de réseau de Tourmaline, sans entrée-sortie.
//!
//! - [`Profile`], [`Profiles`] : les réseaux Wi-Fi connus, sans secret ;
//! - [`choose_network`] : le réseau connu le plus fort d'un balayage ;
//! - [`machine`] : la machine à états d'une connexion (association,
//!   authentification, adresse), avec échéances, reprises et retours en
//!   arrière ;
//! - [`Passphrase`], [`SecretStore`] : les phrases secrètes, jamais écrites
//!   en clair ni montrées ;
//! - [`Manager`] : le gestionnaire, qui mène un pilote de lien ([`Link`]),
//!   un authentificateur ([`Authenticator`]) et une couche IP
//!   ([`IpLayer`]) au rythme de [`Manager::poll`].
//!
//! [`Link`]: tourmaline_link::Link
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod machine;
mod manager;
mod profile;
mod secret;

pub use manager::{
    AddressEvent, Announcement, AuthStatus, Authenticator, ConnectError, Event, IpLayer,
    Ipv4Config, Manager, OpenOnly, PassphraseRequest, Status,
};
pub use profile::{Profile, Profiles, choose_network};
pub use secret::{
    Passphrase, PassphraseError, SecretError, SecretId, SecretStore, VolatileSecrets,
};
