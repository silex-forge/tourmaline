//! Monde simulé des essais de Tourmaline, jamais livré dans Silex.
//!
//! - [`Lan`] : un réseau local (ARP, DHCP, DNS) vu par un seul client ;
//! - [`SimEthernet`] : un câble qu'on branche et débranche ;
//! - [`SimWifi`] : une carte Wi-Fi au milieu de points d'accès imaginaires
//!   ([`AccessPoint`]) qu'on met à portée ou non ;
//! - [`ApHandshake`] : le côté point d'accès de la poignée de main WPA2,
//!   capable des fautes d'un attaquant ([`ApOptions`]) ;
//! - [`CounterNonces`], [`SeededEntropy`] : des nonces et une entropie
//!   prévisibles, pour les essais seulement.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod ap;
mod ethernet;
mod lan;
mod wifi;

pub use ap::{ApHandshake, ApOptions, CounterNonces, MAX_RETRANSMITS};
pub use ethernet::{EthernetHandle, SimEthernet};
pub use lan::{
    CAPTURED, Counters, Echo, Lan, LanConfig, Lingering, Mute, SeededEntropy, TcpService,
};
pub use wifi::{AccessPoint, RETRANSMIT_POLLS, SimWifi, WifiHandle};
