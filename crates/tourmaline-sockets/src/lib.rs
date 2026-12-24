//! Protocole des **prises réseau par capacité** de Tourmaline, **sans
//! entrée-sortie** : ce que disent une application et le service réseau
//! de Silex, une trame par message du noyau.
//!
//! - [`wire`] : les trames — [`Request`], [`Reply`] — d'au plus
//!   [`FRAME_MAX`] octets, lues comme des données hostiles **dans les deux
//!   sens** : le service décode les demandes de clients quelconques, le
//!   client décode les réponses d'un service qu'il ne tient pas pour sûr ;
//! - [`Client`] : le côté de l'application. Une demande à la fois ; une
//!   réponse qui ne répond pas à la demande en cours est refusée ;
//! - [`Table`] : le côté du service. Les prises ouvertes, à qui elles
//!   sont, où elles en sont ; un numéro de prise périmé ou d'un autre
//!   client n'ouvre rien ;
//! - [`Admitted`] et [`Judged`] : l'ordre **décodage → table → politique
//!   → pile**, tenu par les types. [`Table::admit`] rend un [`Admitted`],
//!   [`Admitted::judge`] interroge le moteur de `tourmaline-policy` et
//!   rend un [`Judged`] : c'est ce que le service exige avant de toucher
//!   à la pile, et il ne s'obtient pas autrement ;
//! - [`check_manifest`] : ce qu'un manifeste demande et que ce protocole
//!   ne sait pas faire (`listen udp`, un nom trop long pour une trame).
//!
//! # Savoir si une connexion a réussi
//!
//! `Connect` répond `Done` : c'est parti. Le service envoie ensuite
//! **une** notification, qui veut dire « quelque chose a changé » et rien
//! de plus — des notifications se fondent et se perdent. La vérité est
//! l'état relu : [`Request::Status`] rend [`Reply::State`] —
//! [`Status::Connecting`], [`Status::Connected`], [`Status::Failed`]
//! (refusée, délai passé, injoignable) ou [`Status::Closed`]. Une prise
//! échouée ou finie n'admet plus que `Status` et `Close`.
//!
//! Les octets des connexions ne passent pas par ces trames (ils vont par
//! des anneaux de mémoire partagée), ni les politiques (elles sont jugées
//! par `tourmaline-policy`, dont [`Reply::Refused`] porte le code).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod client;
mod flow;
mod table;
pub mod wire;

pub use client::{Client, ClientError};
pub use flow::{Admitted, Judged, ManifestError, Unsupported, check_manifest};
pub use table::{SocketState, Table};
pub use tourmaline_policy::{Code, Protocol};
pub use wire::{
    ADDRESSES_MAX, Addresses, BACKLOG_MAX, DATAGRAM_MAX, FRAME_MAX, Failure, HEADER, Half,
    NAME_MAX, PROTOCOL, Reason, Reply, Request, SocketId, Status, VERSION, WireError,
};
