//! Monde simulé des essais de Tourmaline, jamais livré dans Silex.
//!
//! - [`Lan`] : un réseau local (ARP, DHCP, DNS) vu par un seul client ;
//! - [`SimEthernet`] : un câble qu'on branche et débranche ;
//! - [`SimWifi`] : une carte Wi-Fi au milieu de points d'accès imaginaires
//!   ([`AccessPoint`]) qu'on met à portée ou non ;
//! - [`SimAuthenticator`] : l'authentificateur de simulation du
//!   gestionnaire seul.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod ethernet;
mod lan;
mod wifi;

pub use ethernet::{EthernetHandle, SimEthernet};
pub use lan::{Counters, Lan, LanConfig};
pub use wifi::{AccessPoint, SimAuthenticator, SimWifi, WifiHandle};
