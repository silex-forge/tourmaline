//! Politique réseau **par application** de Tourmaline : le moteur du
//! pare-feu de Silex. Pur, sans entrée-sortie, sans horloge (l'instant est
//! donné en millisecondes), sans dépendance.
//!
//! - [`Entry`] : une entrée du manifeste — sens, protocole, ports, portée
//!   ([`Entry::parse`], [`parse_list`]) —, l'inclusion exacte d'une
//!   entrée dans une autre ([`Entry::includes`]) et l'avertissement d'une
//!   liste qui donne tout ([`is_wide`]) ;
//! - [`Engine`] : la décision. **Tout est refusé par défaut** : un geste
//!   n'est accordé que si une entrée de l'application le couvre en entier
//!   (sens, protocole, port, portée). Jugés : ouvrir une prise, résoudre
//!   un nom, connecter, écouter, ce qui entre (connexion acceptée ou
//!   datagramme reçu), chaque datagramme envoyé ;
//! - [`Code`] : la raison d'un refus, à nom stable (`net.refused.port`…) ;
//! - le journal ([`Record`]) : borné, sans contenu, refus pareils agrégés,
//!   part bornée par application ;
//! - [`Bucket`] : le seau à jetons des taux et du débit.
//!
//! # Portées
//!
//! Les portées sont des ensembles **fixes** d'adresses IPv4, qui ne
//! dépendent pas du bail en cours — c'est ce qui rend l'inclusion exacte :
//!
//! | Portée | Adresses |
//! |---|---|
//! | `loopback` | `127.0.0.0/8` |
//! | `local` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` |
//! | `internet` | tout le reste, **sauf** `0.0.0.0/8`, `100.64.0.0/10`, les blocs réservés `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, et tout à partir de `224.0.0.0` (diffusion comprise) |
//! | `ranges(…)` | exactement les blocs écrits, quels qu'ils soient |
//! | `hosts(…)` | les adresses **de l'internet** qu'une résolution **passée par le moteur** a rendues pour ces noms, tant qu'elle vit |
//!
//! Les trois premières sont disjointes : `internet` ne donne pas le réseau
//! local, ni l'inverse.
//!
//! # Les noms
//!
//! Qui tient un nom, ou qui répond au DNS, choisit les adresses qu'il
//! rend. Une adresse rendue pour un nom de `hosts(…)` n'est donc suivie
//! que si elle est de l'internet. Le réseau local, la boucle, `0/8`,
//! `100.64/10`, les blocs réservés, la multidiffusion et la diffusion ne
//! passent jamais par un nom, quoi que donnent les autres entrées : une
//! adresse locale ne s'ouvre que par une entrée qui la donne elle-même
//! (`local`, `ranges(…)`), à ses propres ports.
//!
//! Une résolution sort de la machine : voir [`Engine::resolve`] pour qui
//! peut résoudre quoi, à quel rythme.
//!
//! # Ce que le moteur ne sait pas
//!
//! Le moteur ne connaît ni le bail ni la pile. Restent à qui l'appelle
//! (`reseau`) :
//!
//! - la **diffusion du sous-réseau** (`192.168.1.255`) : `local` la
//!   donne ; à refuser à l'envoi, le bail connu ;
//! - la **boucle** : tant que la pile n'a pas d'interface de boucle, un
//!   paquet vers `127.0.0.1` suivrait la route par défaut ; à refuser vers
//!   la carte, quoi que dise une entrée `loopback` ;
//! - un réseau local à **adresses publiques** : `internet` y atteint les
//!   voisins ; en `100.64/10`, `local` ne les atteint pas ;
//! - `PortInUse` au sens de la pile (un port pris par autre chose qu'une
//!   écoute jugée ici) ;
//! - rendre une prise ([`Engine::release`]) **quand la pile a rendu la
//!   place**, et dire la fin de chaque résolution ([`Engine::resolved`],
//!   [`Engine::unresolved`]).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod engine;
mod entry;
mod journal;
mod rate;

pub use engine::{
    AppId, AppPolicy, Code, DEFAULT_CONNECTS_PER_SECOND, DEFAULT_SOCKETS, Engine, Limits,
    MAX_ADDRESSES, MAX_NAME_LIFE_MS, MAX_NAMES, MAX_PEERS, MAX_PENDING_RESOLVES, MIN_NAME_LIFE_MS,
    PolicyError, RESOLVE_BURST, RESOLVES_PER_SECOND, Restriction,
};
pub use entry::{
    Cidr, Direction, Entry, EntryError, HostName, ListError, MAX_ENTRIES, MAX_HOSTS, MAX_NAME,
    MAX_PORT_RANGES, MAX_RANGES, PortRange, Protocol, Scope, WIDE_PORTS, internet_ports, is_wide,
    parse_list,
};
pub use journal::{JOURNAL_ENTRIES, JOURNAL_PER_APP, Record};
pub use rate::Bucket;
