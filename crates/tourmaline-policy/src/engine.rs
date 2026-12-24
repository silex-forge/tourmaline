//! Le moteur de décision : tout est refusé, sauf ce qu'une entrée couvre.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::entry::{Direction, Entry, HostName, MAX_ENTRIES, Protocol, Scope};
use crate::journal::{Journal, Record};
use crate::rate::Bucket;

/// Prises simultanées d'une application sans ligne `sockets`. La pile
/// n'a que quatre places TCP (`MAX_TCP`) : deux par application, pour
/// qu'une seule ne les prenne pas toutes.
pub const DEFAULT_SOCKETS: u16 = 2;
/// Nouvelles connexions sortantes par seconde, par défaut.
pub const DEFAULT_CONNECTS_PER_SECOND: u16 = 10;
/// Résolutions par seconde et par application, en régime.
pub const RESOLVES_PER_SECOND: u16 = 2;
/// Résolutions d'affilée qu'une application peut demander avant d'être
/// tenue à [`RESOLVES_PER_SECOND`].
pub const RESOLVE_BURST: u16 = 8;
/// Résolutions en cours par application, au plus : la pile n'a que huit
/// questions, qu'une seule application ne doit pas toutes tenir.
pub const MAX_PENDING_RESOLVES: usize = 2;
/// Pairs dont le taux d'arrivée est suivi, au plus.
pub const MAX_PEERS: usize = 16;
/// Noms résolus retenus par application ; les plus anciens sont oubliés.
pub const MAX_NAMES: usize = 16;
/// Adresses retenues par nom.
pub const MAX_ADDRESSES: usize = 8;
/// Une résolution vit au moins ce temps, même si le serveur dit moins :
/// l'application doit avoir le temps de se connecter.
pub const MIN_NAME_LIFE_MS: u64 = 60_000;
/// Une résolution ne vit jamais plus que ce temps, quoi que dise le
/// serveur : un nom qui change d'adresse cesse d'ouvrir l'ancienne.
pub const MAX_NAME_LIFE_MS: u64 = 3_600_000;

/// L'identité d'une application : l'étiquette de sa poignée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppId(pub u32);

/// La raison d'un refus. Les noms et les numéros sont **stables** : ils
/// passent sur le fil et dans les journaux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// Aucune entrée de ce sens (ou application inconnue).
    Direction,
    /// Aucune entrée de ce sens pour ce protocole.
    Protocol,
    /// Aucune entrée de ce sens et de ce protocole pour ce port.
    Port,
    /// Le port est permis, mais pas vers ce pair.
    Scope,
    /// Trop de prises ouvertes, d'écoutes pour les prises ouvertes, ou de
    /// résolutions en cours.
    Quota,
    /// Trop de nouvelles connexions, d'arrivées ou de résolutions par
    /// seconde.
    Rate,
    /// Ce nom ne peut pas être résolu par cette application.
    Name,
    /// L'application a été coupée du réseau.
    Revoked,
    /// Ce port est déjà écouté, par cette application ou une autre.
    InUse,
}

impl Code {
    /// Tous les codes, dans l'ordre de leurs numéros.
    pub const ALL: [Self; 9] = [
        Self::Port,
        Self::Scope,
        Self::Direction,
        Self::Protocol,
        Self::Quota,
        Self::Rate,
        Self::Name,
        Self::Revoked,
        Self::InUse,
    ];

    /// Le nom stable du code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Port => "net.refused.port",
            Self::Scope => "net.refused.scope",
            Self::Direction => "net.refused.direction",
            Self::Protocol => "net.refused.protocol",
            Self::Quota => "net.refused.quota",
            Self::Rate => "net.refused.rate",
            Self::Name => "net.refused.name",
            Self::Revoked => "net.refused.revoked",
            Self::InUse => "net.refused.in_use",
        }
    }

    /// Le numéro stable du code (1 à 9), pour le fil.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Port => 1,
            Self::Scope => 2,
            Self::Direction => 3,
            Self::Protocol => 4,
            Self::Quota => 5,
            Self::Rate => 6,
            Self::Name => 7,
            Self::Revoked => 8,
            Self::InUse => 9,
        }
    }

    /// Le code d'un numéro ; `None` pour un numéro inconnu.
    #[must_use]
    pub fn from_number(number: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.number() == number)
    }
}

/// Ce que le manifeste accorde à une application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPolicy {
    /// Les entrées `network` ([`MAX_ENTRIES`] au plus).
    pub entries: Vec<Entry>,
    /// Prises simultanées (`sockets`).
    pub sockets: u16,
    /// Débit en octets par seconde, envoi et réception réunis (`rate`) ;
    /// `None` : illimité.
    pub rate: Option<u64>,
    /// Nouvelles connexions sortantes par seconde.
    pub connects_per_second: u16,
}

impl AppPolicy {
    /// Ces entrées, avec les valeurs par défaut du reste.
    #[must_use]
    pub const fn new(entries: Vec<Entry>) -> Self {
        Self {
            entries,
            sockets: DEFAULT_SOCKETS,
            rate: None,
            connects_per_second: DEFAULT_CONNECTS_PER_SECOND,
        }
    }
}

/// Ce que l'utilisateur a réglé. Par construction, **ne peut que
/// restreindre** : retirer des entrées, baisser le débit, couper.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Restriction {
    /// Entrées retirées, désignées par **elles-mêmes** et non par leur
    /// rang : si une mise à jour réordonne le manifeste, le réglage retire
    /// toujours la même entrée. À garder sous la forme écrite par
    /// `Display`, relue par [`Entry::parse`]. La comparaison est de sens
    /// ([`Entry::same_as`]) : une mise à jour qui écrit la même entrée
    /// autrement (ordre des ports, plages réunies) ne rend pas ce que
    /// l'utilisateur a ôté. Une entrée que le manifeste n'a pas (ou n'a
    /// plus, ou a élargie) ne retire rien : [`Engine::unmatched`] la
    /// rend, pour que l'utilisateur le sache.
    pub removed: Vec<Entry>,
    /// Débit plafonné (octets par seconde) ; le plus bas des deux vaut.
    pub rate: Option<u64>,
    /// L'application est coupée du réseau : tout est refusé (`Revoked`).
    pub cut: bool,
}

/// Les bornes communes à toutes les applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Prises ouvertes en tout.
    pub sockets_total: u16,
    /// Nouvelles connexions entrantes par seconde, par écoute.
    pub inbound_per_listen: u16,
    /// Nouvelles connexions entrantes par seconde, en tout.
    pub inbound_total: u16,
    /// Nouvelles connexions entrantes par seconde, par pair : la part
    /// qu'une seule machine peut prendre des deux taux précédents.
    pub inbound_per_peer: u16,
}

impl Limits {
    /// Quatre prises en tout (les quatre places TCP de la pile : la
    /// conception en voulait 32, à reprendre quand `MAX_TCP` grandira), 10
    /// connexions entrantes par seconde et par écoute, 50 en tout, 3 par
    /// pair.
    pub const DEFAULT: Self = Self {
        sockets_total: 4,
        inbound_per_listen: 10,
        inbound_total: 50,
        inbound_per_peer: 3,
    };
}

/// Pourquoi une politique n'est pas prise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Plus de [`MAX_ENTRIES`] entrées.
    TooManyEntries,
    /// Cette application a déjà une politique.
    Known,
}

/// Ce qu'un nom a rendu, pour un temps.
#[derive(Debug)]
struct Resolved {
    name: HostName,
    addresses: Vec<Ipv4Addr>,
    until_ms: u64,
}

/// Une écoute en cours et son taux de nouvelles connexions.
#[derive(Debug)]
struct Listening {
    protocol: Protocol,
    port: u16,
    arrivals: Bucket,
}

/// Un pair qui arrive, et sa part du taux des arrivées.
#[derive(Debug)]
struct Peer {
    address: Ipv4Addr,
    arrivals: Bucket,
    seen_ms: u64,
}

#[derive(Debug)]
struct App {
    id: AppId,
    policy: AppPolicy,
    restriction: Restriction,
    open: u16,
    connects: Bucket,
    resolves: Bucket,
    /// Les noms demandés dont la réponse n'est pas venue.
    pending: Vec<HostName>,
    /// Résolutions accordées depuis le début.
    resolutions: u64,
    bytes: Option<Bucket>,
    names: VecDeque<Resolved>,
    listening: Vec<Listening>,
}

/// Vrai pour un nom qui ne sort pas du réseau local : `….local` (mDNS)
/// ou `….home.arpa` (RFC 8375). Le suffixe du bail n'en est pas : c'est le
/// serveur DHCP qui le choisit, et un serveur hostile choisirait `com`.
fn is_local_name(name: &HostName) -> bool {
    let name = name.as_str();
    name.ends_with(".local") || name.ends_with(".home.arpa")
}

impl App {
    /// Les entrées que l'utilisateur n'a pas retirées. Une entrée est
    /// retirée par un réglage de même **sens** ([`Entry::same_as`]),
    /// quelle que soit l'écriture de l'un et de l'autre.
    fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.policy.entries.iter().filter(|entry| {
            !self
                .restriction
                .removed
                .iter()
                .any(|gone| gone.same_as(entry))
        })
    }

    /// Le débit en vigueur : le plus bas du manifeste et du réglage.
    fn rate(&self) -> Option<u64> {
        match (self.policy.rate, self.restriction.rate) {
            (Some(granted), Some(set)) => Some(granted.min(set)),
            (granted, set) => granted.or(set),
        }
    }

    /// Vrai si `entry` couvre `address` à l'instant `now_ms` : par sa
    /// portée même, ou par une résolution vivante de l'un de ses noms.
    ///
    /// **Un nom n'ouvre que l'internet** : qui tient le nom, ou qui répond
    /// au DNS, choisit ce qu'il rend. Une adresse rendue n'est donc suivie
    /// que si elle est de l'internet. Le réseau local, la boucle, `0/8`,
    /// `100.64/10`, les blocs réservés, la multidiffusion et la
    /// diffusion : jamais par un nom, quoi que donnent les autres entrées
    /// — la portée d'une entrée par nom ne s'unit à celle d'aucune autre
    /// (avec `connect tcp 22 local` et `connect tcp 443 hosts(x)`, un DNS
    /// menteur ouvrait sinon `192.168.1.1:443`). Une adresse locale ne
    /// s'ouvre que par une entrée qui la donne elle-même (`local`,
    /// `ranges(…)`), à ses propres ports.
    fn reaches(&self, entry: &Entry, address: Ipv4Addr, now_ms: u64) -> bool {
        let scope = entry.scope();
        if scope.contains(address) {
            return true;
        }
        let named = self.names.iter().any(|known| {
            now_ms <= known.until_ms
                && scope.names(&known.name)
                && known.addresses.contains(&address)
        });
        named && Scope::Internet.contains(address)
    }

    /// Le jugement : accordé si **une même entrée** couvre le sens, le
    /// protocole, le port et le pair. Le code dit le premier critère
    /// qu'aucune entrée ne passe, dans cet ordre.
    fn judge(
        &self,
        now_ms: u64,
        direction: Direction,
        protocol: Protocol,
        port: u16,
        address: Ipv4Addr,
    ) -> Result<(), Code> {
        if self.restriction.cut {
            return Err(Code::Revoked);
        }
        let mut code = Code::Direction;
        for entry in self.entries() {
            if entry.direction() != direction {
                continue;
            }
            if entry.protocol() != protocol {
                code = later(code, Code::Protocol);
            } else if !entry.allows_port(port) {
                code = later(code, Code::Port);
            } else if !self.reaches(entry, address, now_ms) {
                code = later(code, Code::Scope);
            } else {
                return Ok(());
            }
        }
        Err(code)
    }
}

/// Le plus avancé de deux codes dans l'ordre du jugement : sens, protocole,
/// port, portée.
fn later(a: Code, b: Code) -> Code {
    let rank = |code| match code {
        Code::Direction => 0_u8,
        Code::Protocol => 1,
        Code::Port => 2,
        _ => 3,
    };
    core::cmp::max_by_key(a, b, |code| rank(*code))
}

/// Le moteur : les politiques des applications, leurs compteurs, le
/// journal. Chaque geste rend `Ok(())` ou le [`Code`] du refus ; **tout
/// refus est journalisé**.
#[derive(Debug)]
pub struct Engine {
    limits: Limits,
    apps: Vec<App>,
    open_total: u16,
    arrivals: Bucket,
    peers: Vec<Peer>,
    journal: Journal,
}

impl Engine {
    /// Un moteur sans application : tout est refusé.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        let total = u64::from(limits.inbound_total);
        Self {
            limits,
            apps: Vec::new(),
            open_total: 0,
            arrivals: Bucket::new(total, total, 0),
            peers: Vec::new(),
            journal: Journal::default(),
        }
    }

    /// Donne sa politique à une application.
    ///
    /// # Errors
    /// [`PolicyError`] : trop d'entrées, ou application déjà connue.
    pub fn add(&mut self, now_ms: u64, id: AppId, policy: AppPolicy) -> Result<(), PolicyError> {
        if policy.entries.len() > MAX_ENTRIES {
            return Err(PolicyError::TooManyEntries);
        }
        if self.app(id).is_some() {
            return Err(PolicyError::Known);
        }
        let connects = u64::from(policy.connects_per_second);
        let mut app = App {
            id,
            connects: Bucket::new(connects, connects, now_ms),
            resolves: Bucket::new(
                u64::from(RESOLVES_PER_SECOND),
                u64::from(RESOLVE_BURST),
                now_ms,
            ),
            pending: Vec::new(),
            resolutions: 0,
            policy,
            restriction: Restriction::default(),
            open: 0,
            bytes: None,
            names: VecDeque::new(),
            listening: Vec::new(),
        };
        app.bytes = app.rate().map(|rate| Bucket::new(rate, rate, now_ms));
        self.apps.push(app);
        Ok(())
    }

    /// Applique le réglage de l'utilisateur (il remplace le précédent).
    /// Sans effet pour une application inconnue. Une application coupée
    /// oublie ses écoutes, ses noms et ses résolutions en cours ;
    /// **l'appelant coupe ses connexions**.
    pub fn restrict(&mut self, now_ms: u64, id: AppId, restriction: Restriction) {
        if let Some(app) = self.app_mut(id) {
            let cut = restriction.cut;
            app.restriction = restriction;
            app.bytes = app.rate().map(|rate| Bucket::new(rate, rate, now_ms));
            if cut {
                app.listening.clear();
                app.names.clear();
                app.pending.clear();
            }
        }
    }

    /// Vrai si l'application est coupée du réseau.
    #[must_use]
    pub fn is_cut(&self, id: AppId) -> bool {
        self.app(id).is_some_and(|app| app.restriction.cut)
    }

    /// Les entrées du réglage de `id` qui ne retirent rien : le manifeste
    /// ne les a pas, ou plus, ou les a changées (une plage de plus fait
    /// une autre entrée, que l'utilisateur n'a pas vue). À montrer : un
    /// réglage devenu sans effet après une mise à jour rend à
    /// l'application ce que l'utilisateur croyait ôté.
    pub fn unmatched(&self, id: AppId) -> impl Iterator<Item = &Entry> {
        self.app(id).into_iter().flat_map(|app| {
            app.restriction
                .removed
                .iter()
                .filter(|gone| !app.policy.entries.iter().any(|entry| gone.same_as(entry)))
        })
    }

    /// Les refus, du plus ancien au plus récent
    /// ([`crate::JOURNAL_ENTRIES`] au plus, [`crate::JOURNAL_PER_APP`] par
    /// application).
    pub fn journal(&self) -> impl Iterator<Item = &Record> {
        self.journal.iter()
    }

    /// Refus qui ne sont pas, ou plus, au journal, toutes applications
    /// réunies : refus non gardé d'une application dont la part est
    /// pleine, ligne qui a cédé sa place (avec son compte). Les comptes
    /// du journal et ce nombre font le total des refus : une application
    /// peut effacer ses lignes, pas le fait qu'il y en a eu.
    #[must_use]
    pub fn journal_lost(&self) -> u64 {
        self.journal.lost()
    }

    /// Résolutions accordées à l'application depuis le début : la trace
    /// de ce qu'elle a demandé au DNS, que le journal des refus ne porte
    /// pas.
    #[must_use]
    pub fn resolutions(&self, id: AppId) -> u64 {
        self.app(id).map_or(0, |app| app.resolutions)
    }

    /// Prises ouvertes par l'application.
    #[must_use]
    pub fn open_sockets(&self, id: AppId) -> u16 {
        self.app(id).map_or(0, |app| app.open)
    }

    fn app(&self, id: AppId) -> Option<&App> {
        self.apps.iter().find(|app| app.id == id)
    }

    fn app_mut(&mut self, id: AppId) -> Option<&mut App> {
        self.apps.iter_mut().find(|app| app.id == id)
    }

    /// Journalise un refus et le rend. Les refus pareils d'une même
    /// minute ne font qu'une ligne, avec leur compte.
    fn refuse(&mut self, record: Record) -> Result<(), Code> {
        let code = record.code;
        self.journal.push(record);
        Err(code)
    }

    /// `Open` : l'application ouvre une prise.
    ///
    /// # Errors
    /// `Revoked` ; `Protocol` si aucune entrée n'a ce protocole (`Direction`
    /// si elle n'a aucune entrée) ; `Quota` si l'application ou la machine
    /// a toutes ses prises.
    pub fn open(&mut self, now_ms: u64, id: AppId, protocol: Protocol) -> Result<(), Code> {
        let room = self.open_total < self.limits.sockets_total;
        let verdict = match self.app(id) {
            None => Err(Code::Direction),
            Some(app) if app.restriction.cut => Err(Code::Revoked),
            Some(app) if app.entries().next().is_none() => Err(Code::Direction),
            Some(app) if !app.entries().any(|entry| entry.protocol() == protocol) => {
                Err(Code::Protocol)
            }
            Some(app) if app.open >= app.policy.sockets || !room => Err(Code::Quota),
            Some(_) => Ok(()),
        };
        match verdict {
            Ok(()) => {
                if let Some(app) = self.app_mut(id) {
                    app.open = app.open.saturating_add(1);
                }
                self.open_total = self.open_total.saturating_add(1);
                Ok(())
            }
            Err(code) => self.refuse(Record {
                at_ms: now_ms,
                app: id,
                direction: Direction::Connect,
                protocol: Some(protocol),
                address: None,
                port: None,
                name: None,
                code,
                count: 1,
            }),
        }
    }

    /// Une prise ouverte par [`Engine::open`] est rendue. À appeler quand
    /// **la pile a rendu la place**, pas quand l'application dit `Close` :
    /// une connexion fermée tient encore sa place quelques secondes dans
    /// la pile, et un quota rendu trop tôt accorderait une prise que la
    /// pile n'a pas.
    ///
    /// Jamais plus d'écoutes que de prises : si l'appelant n'a pas dit
    /// [`Engine::unlisten`] pour la prise rendue, l'écoute la plus récente
    /// de l'application cesse.
    pub fn release(&mut self, id: AppId) {
        if let Some(app) = self.app_mut(id)
            && app.open > 0
        {
            app.open = app.open.saturating_sub(1);
            app.listening.truncate(usize::from(app.open));
            self.open_total = self.open_total.saturating_sub(1);
        }
    }

    /// `Resolve` : l'application demande les adresses d'un nom. Rend le
    /// nom normalisé ; l'appelant pose alors la question, puis dit la fin
    /// par [`Engine::resolved`] (une réponse) ou [`Engine::unresolved`]
    /// (échec, délai, abandon).
    ///
    /// Une résolution **sort de la machine** : le nom part vers le serveur
    /// DNS, puis vers qui fait autorité pour lui. Elle n'est donc permise
    /// que dans la mesure de ce que l'application peut atteindre :
    ///
    /// - un nom que l'une de ses entrées `connect` nomme (`hosts`) ;
    /// - n'importe quel nom si l'une donne tout l'internet ;
    /// - un nom du réseau local seulement (`….local`, `….home.arpa`) si
    ///   elle n'a que la portée `local`.
    ///
    /// Pour qui a l'internet, le canal demeure par nature : qui peut
    /// joindre tout l'internet peut aussi lui parler par le DNS. Il est
    /// borné : [`RESOLVE_BURST`] résolutions d'affilée puis
    /// [`RESOLVES_PER_SECOND`] par seconde, [`MAX_PENDING_RESOLVES`] en
    /// cours à la fois ; compté ([`Engine::resolutions`]) ; et tout refus
    /// est journalisé avec le nom.
    ///
    /// # Errors
    /// `Revoked` ; `Name` pour un nom mal formé ou que rien ne permet ;
    /// `Quota` si [`MAX_PENDING_RESOLVES`] résolutions sont en cours ;
    /// `Rate` au-delà du taux.
    pub fn resolve(&mut self, now_ms: u64, id: AppId, name: &str) -> Result<HostName, Code> {
        let name = HostName::new(name);
        let verdict = match (self.app_mut(id), &name) {
            (Some(app), _) if app.restriction.cut => Err(Code::Revoked),
            (Some(app), Some(name)) => {
                let allowed = app.entries().any(|entry| {
                    entry.direction() == Direction::Connect
                        && (entry.scope().names(name)
                            || entry.scope().includes(&Scope::Internet)
                            || (*entry.scope() == Scope::Local && is_local_name(name)))
                });
                if !allowed {
                    Err(Code::Name)
                } else if app.pending.len() >= MAX_PENDING_RESOLVES {
                    Err(Code::Quota)
                } else if !app.resolves.take(now_ms, 1) {
                    Err(Code::Rate)
                } else {
                    app.pending.push(name.clone());
                    app.resolutions = app.resolutions.saturating_add(1);
                    Ok(())
                }
            }
            _ => Err(Code::Name),
        };
        match (verdict, name) {
            (Ok(()), Some(name)) => Ok(name),
            (verdict, name) => {
                let code = verdict.err().unwrap_or(Code::Name);
                let _ = self.refuse(Record {
                    at_ms: now_ms,
                    app: id,
                    direction: Direction::Connect,
                    protocol: None,
                    address: None,
                    port: None,
                    name,
                    code,
                    count: 1,
                });
                Err(code)
            }
        }
    }

    /// La résolution de `name` a fini sans réponse (échec, délai,
    /// abandon) : sa place parmi les résolutions en cours est rendue.
    pub fn unresolved(&mut self, id: AppId, name: &HostName) {
        if let Some(app) = self.app_mut(id)
            && let Some(at) = app.pending.iter().position(|known| known == name)
        {
            app.pending.swap_remove(at);
        }
    }

    /// La résolution de `name` a rendu `addresses` : c'est ce qui ouvre
    /// les portées `hosts(…)`, pour un temps. Rend vrai si la réponse est
    /// retenue : elle ne l'est que pour une résolution **en cours**,
    /// accordée par [`Engine::resolve`], dont la place est alors rendue.
    ///
    /// Ne sont retenues que les adresses de l'internet et du réseau local
    /// ([`MAX_ADDRESSES`] au plus) — et celles du réseau local ne sont
    /// suivies que si une entrée `local` ou `ranges(…)` les donne aussi
    /// (voir la documentation de la crate). La boucle, la diffusion et le
    /// reste ne sont jamais retenus.
    ///
    /// `ttl_ms` est la durée de vie dite par le serveur, bornée entre
    /// [`MIN_NAME_LIFE_MS`] et [`MAX_NAME_LIFE_MS`] ; `None` quand elle
    /// n'est pas connue — `tourmaline_stack::Resolution::Found` ne la
    /// donne pas encore — vaut la plus courte. [`MAX_NAMES`] noms par
    /// application ; le plus ancien est oublié.
    pub fn resolved(
        &mut self,
        now_ms: u64,
        id: AppId,
        name: &HostName,
        addresses: &[Ipv4Addr],
        ttl_ms: Option<u64>,
    ) -> bool {
        let Some(app) = self.app_mut(id) else {
            return false;
        };
        let Some(at) = app.pending.iter().position(|known| known == name) else {
            return false;
        };
        app.pending.swap_remove(at);
        if app.restriction.cut {
            return false;
        }
        app.names.retain(|known| known.name != *name);
        if app.names.len() >= MAX_NAMES {
            app.names.pop_front();
        }
        let life = ttl_ms
            .unwrap_or(MIN_NAME_LIFE_MS)
            .clamp(MIN_NAME_LIFE_MS, MAX_NAME_LIFE_MS);
        app.names.push_back(Resolved {
            name: name.clone(),
            addresses: addresses
                .iter()
                .copied()
                .filter(|address| {
                    Scope::Internet.contains(*address) || Scope::Local.contains(*address)
                })
                .take(MAX_ADDRESSES)
                .collect(),
            until_ms: now_ms.saturating_add(life),
        });
        true
    }

    fn judge(
        &self,
        now_ms: u64,
        id: AppId,
        direction: Direction,
        protocol: Protocol,
        port: u16,
        address: Ipv4Addr,
    ) -> Result<(), Code> {
        match self.app(id) {
            Some(app) => app.judge(now_ms, direction, protocol, port, address),
            None => Err(Code::Direction),
        }
    }

    fn record(
        now_ms: u64,
        id: AppId,
        direction: Direction,
        protocol: Protocol,
        port: u16,
        address: Option<Ipv4Addr>,
        code: Code,
    ) -> Record {
        Record {
            at_ms: now_ms,
            app: id,
            direction,
            protocol: Some(protocol),
            address,
            port: Some(port),
            name: None,
            code,
            count: 1,
        }
    }

    /// `Connect` : une nouvelle connexion TCP vers `address:port`.
    ///
    /// # Errors
    /// `Revoked`, `Direction`, `Protocol`, `Port`, `Scope` ; `Rate` au-delà
    /// du taux de nouvelles connexions.
    pub fn connect(
        &mut self,
        now_ms: u64,
        id: AppId,
        protocol: Protocol,
        address: Ipv4Addr,
        port: u16,
    ) -> Result<(), Code> {
        let mut verdict = self.judge(now_ms, id, Direction::Connect, protocol, port, address);
        if verdict.is_ok()
            && let Some(app) = self.app_mut(id)
            && !app.connects.take(now_ms, 1)
        {
            verdict = Err(Code::Rate);
        }
        match verdict {
            Ok(()) => Ok(()),
            Err(code) => self.refuse(Self::record(
                now_ms,
                id,
                Direction::Connect,
                protocol,
                port,
                Some(address),
                code,
            )),
        }
    }

    /// `SendTo` : un datagramme UDP vers `address:port`, jugé **à chaque
    /// envoi** comme une connexion (sans le taux de connexions : le débit
    /// le borne).
    ///
    /// # Errors
    /// `Revoked`, `Direction`, `Protocol`, `Port`, `Scope`.
    pub fn send_to(
        &mut self,
        now_ms: u64,
        id: AppId,
        address: Ipv4Addr,
        port: u16,
    ) -> Result<(), Code> {
        match self.judge(now_ms, id, Direction::Connect, Protocol::Udp, port, address) {
            Ok(()) => Ok(()),
            Err(code) => self.refuse(Self::record(
                now_ms,
                id,
                Direction::Connect,
                Protocol::Udp,
                port,
                Some(address),
                code,
            )),
        }
    }

    /// `Listen` : l'application attend des pairs sur le port local `port`.
    /// La portée n'est pas jugée ici mais à chaque arrivée
    /// ([`Engine::inbound`]).
    ///
    /// Une écoute tient **une prise ouverte** de l'application
    /// ([`Engine::open`] d'abord) et un port n'a qu'**une** écoute par
    /// protocole dans toute la machine : ni deux applications ni deux
    /// prises n'obtiennent le même. Le nombre d'écoutes est donc borné par
    /// le quota de prises.
    ///
    /// # Errors
    /// `Revoked`, `Direction`, `Protocol`, `Port` ; `InUse` si le port est
    /// déjà écouté ; `Quota` si chaque prise ouverte a déjà son écoute.
    pub fn listen(
        &mut self,
        now_ms: u64,
        id: AppId,
        protocol: Protocol,
        port: u16,
    ) -> Result<(), Code> {
        let per_listen = u64::from(self.limits.inbound_per_listen);
        let verdict = match self.app(id) {
            None => Err(Code::Direction),
            Some(app) if app.restriction.cut => Err(Code::Revoked),
            Some(app) => {
                let mut code = Code::Direction;
                let mut granted = false;
                for entry in app.entries() {
                    if entry.direction() != Direction::Listen {
                        continue;
                    }
                    if entry.protocol() != protocol {
                        code = later(code, Code::Protocol);
                    } else if !entry.allows_port(port) {
                        code = later(code, Code::Port);
                    } else {
                        granted = true;
                    }
                }
                if granted { Ok(()) } else { Err(code) }
            }
        };
        // Un port n'a qu'une écoute, dans toute la machine ; une écoute
        // tient une prise ouverte.
        let taken = self.apps.iter().any(|app| {
            app.listening
                .iter()
                .any(|known| known.protocol == protocol && known.port == port)
        });
        let verdict = verdict.and_then(|()| match self.app(id) {
            _ if taken => Err(Code::InUse),
            Some(app) if app.listening.len() >= usize::from(app.open) => Err(Code::Quota),
            _ => Ok(()),
        });
        match verdict {
            Ok(()) => {
                if let Some(app) = self.app_mut(id) {
                    app.listening.push(Listening {
                        protocol,
                        port,
                        arrivals: Bucket::new(per_listen, per_listen, now_ms),
                    });
                }
                Ok(())
            }
            Err(code) => self.refuse(Self::record(
                now_ms,
                id,
                Direction::Listen,
                protocol,
                port,
                None,
                code,
            )),
        }
    }

    /// L'écoute sur `port` cesse.
    pub fn unlisten(&mut self, id: AppId, protocol: Protocol, port: u16) {
        if let Some(app) = self.app_mut(id) {
            app.listening
                .retain(|known| known.protocol != protocol || known.port != port);
        }
    }

    /// Ce qui entre vers le port local `port` d'une écoute de
    /// l'application, venu de `peer` : un `SYN` ou une connexion à
    /// accepter (`fresh`), ou un datagramme (`fresh` faux). Jugé par les
    /// entrées `listen` : port et **portée du pair**. Une arrivée `fresh`
    /// compte dans la part de son pair ([`Limits::inbound_per_peer`]),
    /// puis dans le taux de l'écoute, puis dans le taux commun : une seule
    /// machine qui inonde est refusée sur sa part et ne ferme pas l'écoute
    /// aux autres. (Des adresses de source forgées, possibles sur le
    /// réseau local, tournent cette part : les deux autres taux restent.)
    ///
    /// Les refus sont agrégés au journal (une entrée par port, raison et
    /// minute, quel que soit le pair).
    ///
    /// # Errors
    /// `Revoked`, `Direction`, `Protocol`, `Port` (aussi : aucune écoute en
    /// cours sur ce port), `Scope`, `Rate`.
    pub fn inbound(
        &mut self,
        now_ms: u64,
        id: AppId,
        protocol: Protocol,
        port: u16,
        peer: Ipv4Addr,
        fresh: bool,
    ) -> Result<(), Code> {
        let mut verdict = self.judge(now_ms, id, Direction::Listen, protocol, port, peer);
        if verdict.is_ok() {
            let listening = self.app(id).is_some_and(|app| {
                app.listening
                    .iter()
                    .any(|known| known.protocol == protocol && known.port == port)
            });
            verdict = if !listening {
                Err(Code::Port)
            } else if fresh && !self.peer_arrives(now_ms, peer) {
                // La part du pair d'abord : un pair qui inonde épuise la
                // sienne, pas le taux de l'écoute ni le taux commun.
                Err(Code::Rate)
            } else {
                Ok(())
            };
        }
        if verdict.is_ok() && fresh {
            let listening = self.app_mut(id).and_then(|app| {
                app.listening
                    .iter_mut()
                    .find(|known| known.protocol == protocol && known.port == port)
            });
            if !listening.is_some_and(|listening| listening.arrivals.take(now_ms, 1)) {
                verdict = Err(Code::Rate);
            }
        }
        if verdict.is_ok() && fresh && !self.arrivals.take(now_ms, 1) {
            verdict = Err(Code::Rate);
        }
        match verdict {
            Ok(()) => Ok(()),
            Err(code) => self.refuse(Self::record(
                now_ms,
                id,
                Direction::Listen,
                protocol,
                port,
                Some(peer),
                code,
            )),
        }
    }

    /// Prend un jeton de la part de `peer` dans le taux des arrivées ;
    /// faux s'il n'en a plus. [`MAX_PEERS`] pairs sont suivis ; au-delà, le
    /// pair vu le moins récemment cède sa place.
    fn peer_arrives(&mut self, now_ms: u64, peer: Ipv4Addr) -> bool {
        let share = u64::from(self.limits.inbound_per_peer);
        if let Some(known) = self.peers.iter_mut().find(|known| known.address == peer) {
            known.seen_ms = now_ms;
            return known.arrivals.take(now_ms, 1);
        }
        if self.peers.len() >= MAX_PEERS
            && let Some(oldest) = self
                .peers
                .iter()
                .enumerate()
                .min_by_key(|(_, known)| known.seen_ms)
                .map(|(at, _)| at)
        {
            self.peers.swap_remove(oldest);
        }
        let mut arrivals = Bucket::new(share, share, now_ms);
        let granted = arrivals.take(now_ms, 1);
        self.peers.push(Peer {
            address: peer,
            arrivals,
            seen_ms: now_ms,
        });
        granted
    }

    /// Débit : combien d'octets, sur `wanted`, l'application peut faire
    /// passer maintenant (envoi et réception réunis). Zéro : attendre
    /// (`WouldBlock`). Une application coupée ou inconnue n'a rien.
    pub fn bytes(&mut self, now_ms: u64, id: AppId, wanted: usize) -> usize {
        let Some(app) = self.app_mut(id) else {
            return 0;
        };
        if app.restriction.cut {
            return 0;
        }
        match &mut app.bytes {
            None => wanted,
            Some(bucket) => {
                let asked = u64::try_from(wanted).unwrap_or(u64::MAX);
                usize::try_from(bucket.take_up_to(now_ms, asked)).unwrap_or(wanted)
            }
        }
    }
}
