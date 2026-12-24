//! Une entrée du manifeste : sens, protocole, ports, portée.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::Ipv4Addr;

/// Plages de ports d'une entrée, au plus.
pub const MAX_PORT_RANGES: usize = 8;
/// Noms d'une portée `hosts(…)`, au plus.
pub const MAX_HOSTS: usize = 8;
/// Blocs d'une portée `ranges(…)`, au plus.
pub const MAX_RANGES: usize = 8;
/// Longueur d'un nom d'hôte, au plus (octets).
pub const MAX_NAME: usize = 253;
/// Entrées d'une application, au plus.
pub const MAX_ENTRIES: usize = 16;

/// Le sens d'un geste.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// L'application va vers un pair.
    Connect,
    /// L'application attend des pairs.
    Listen,
}

/// Le protocole de transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// Une plage de ports, bornes comprises ; jamais le port 0, jamais vide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    first: u16,
    last: u16,
}

impl PortRange {
    /// La plage `first..=last` ; `None` si elle est vide ou contient 0.
    #[must_use]
    pub const fn new(first: u16, last: u16) -> Option<Self> {
        if first == 0 || first > last {
            None
        } else {
            Some(Self { first, last })
        }
    }

    /// Le premier port.
    #[must_use]
    pub const fn first(self) -> u16 {
        self.first
    }

    /// Le dernier port.
    #[must_use]
    pub const fn last(self) -> u16 {
        self.last
    }

    /// Vrai si `port` est dans la plage.
    #[must_use]
    pub const fn contains(self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }
}

/// Un bloc d'adresses IPv4 (`10.0.0.0/8`). Les bits d'hôte sont nuls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    base: u32,
    prefix: u8,
}

/// Le masque d'un préfixe de `prefix` bits (0 à 32).
fn mask(prefix: u8) -> u32 {
    let shift = 32_u32.saturating_sub(u32::from(prefix));
    u32::MAX.checked_shl(shift).unwrap_or(0)
}

impl Cidr {
    /// Le bloc `address/prefix` ; `None` si le préfixe dépasse 32 ou si
    /// l'adresse a des bits d'hôte (`10.0.0.1/8` n'est pas un bloc).
    #[must_use]
    pub fn new(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        let base = u32::from(address);
        if prefix > 32 || base & !mask(prefix) != 0 {
            return None;
        }
        Some(Self { base, prefix })
    }

    /// La première adresse du bloc.
    #[must_use]
    pub fn address(self) -> Ipv4Addr {
        Ipv4Addr::from(self.base)
    }

    /// La longueur du préfixe.
    #[must_use]
    pub const fn prefix(self) -> u8 {
        self.prefix
    }

    /// Vrai si `address` est dans le bloc.
    #[must_use]
    pub fn contains(self, address: Ipv4Addr) -> bool {
        u32::from(address) & mask(self.prefix) == self.base
    }

    /// Le bloc comme intervalle d'adresses, bornes comprises.
    fn interval(self) -> (u32, u32) {
        // La dernière adresse : la première plus la taille du bloc moins un.
        (self.base, self.base.saturating_add(!mask(self.prefix)))
    }
}

/// Un nom d'hôte, en minuscules, sans point final : des étiquettes de 1 à
/// 63 lettres, chiffres ou tirets, sans tiret au bord, 253 octets au plus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostName(String);

impl HostName {
    /// Lit un nom ; `None` s'il est mal formé. La casse est ignorée, un
    /// point final est ôté.
    #[must_use]
    pub fn new(text: &str) -> Option<Self> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() || text.len() > MAX_NAME {
            return None;
        }
        let sound = text.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes.first() != Some(&b'-')
                && bytes.last() != Some(&b'-')
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        });
        sound.then(|| Self(text.to_ascii_lowercase()))
    }

    /// Le nom.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// La portée d'une entrée : les pairs qu'elle couvre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// `127.0.0.0/8`.
    Loopback,
    /// Les adresses privées et de lien local.
    Local,
    /// Les adresses publiques.
    Internet,
    /// Les adresses que ces noms ont rendues (1 à [`MAX_HOSTS`] noms).
    Hosts(Vec<HostName>),
    /// Exactement ces blocs (1 à [`MAX_RANGES`]).
    Ranges(Vec<Cidr>),
}

/// `127.0.0.0/8`.
const LOOPBACK: &[(u32, u32)] = &[(0x7f00_0000, 0x7fff_ffff)];
/// `10/8`, `169.254/16`, `172.16/12`, `192.168/16`.
const LOCAL: &[(u32, u32)] = &[
    (0x0a00_0000, 0x0aff_ffff),
    (0xa9fe_0000, 0xa9fe_ffff),
    (0xac10_0000, 0xac1f_ffff),
    (0xc0a8_0000, 0xc0a8_ffff),
];
/// Tout, sauf `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`,
/// `172.16/12`, `192.168/16`, les blocs réservés qui ne sont pas de
/// l'internet (`192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`,
/// `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24` : protocoles,
/// documentation, relais abandonné, bancs de mesure — parfois employés en
/// interne) et tout à partir de `224.0.0.0`.
const INTERNET: &[(u32, u32)] = &[
    (0x0100_0000, 0x09ff_ffff),
    (0x0b00_0000, 0x643f_ffff),
    (0x6480_0000, 0x7eff_ffff),
    (0x8000_0000, 0xa9fd_ffff),
    (0xa9ff_0000, 0xac0f_ffff),
    (0xac20_0000, 0xbfff_ffff),
    // 192.0.1.0/24, entre 192.0.0.0/24 et 192.0.2.0/24.
    (0xc000_0100, 0xc000_01ff),
    // De 192.0.3.0 à 192.88.98.255.
    (0xc000_0300, 0xc058_62ff),
    // De 192.88.100.0 à 192.167.255.255.
    (0xc058_6400, 0xc0a7_ffff),
    // De 192.169.0.0 à 198.17.255.255.
    (0xc0a9_0000, 0xc611_ffff),
    // De 198.20.0.0 à 198.51.99.255.
    (0xc614_0000, 0xc633_63ff),
    // De 198.51.101.0 à 203.0.112.255.
    (0xc633_6500, 0xcb00_70ff),
    // De 203.0.114.0 à 223.255.255.255.
    (0xcb00_7200, 0xdfff_ffff),
];

/// Trie et fusionne des intervalles (bornes comprises) : ceux qui se
/// touchent ou se chevauchent n'en font qu'un.
fn merged<T: Ord + Copy>(mut spans: Vec<(T, T)>, follows: impl Fn(T, T) -> bool) -> Vec<(T, T)> {
    spans.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(spans.len());
    for (first, last) in spans {
        match out.last_mut() {
            Some(previous) if first <= previous.1 || follows(previous.1, first) => {
                previous.1 = previous.1.max(last);
            }
            _ => out.push((first, last)),
        }
    }
    out
}

/// Vrai si chaque intervalle de `inner` tient dans un intervalle de
/// `outer`, qui est fusionné.
fn covers<T: Ord + Copy>(outer: &[(T, T)], inner: &[(T, T)]) -> bool {
    inner
        .iter()
        .all(|(first, last)| outer.iter().any(|(low, high)| low <= first && last <= high))
}

impl Scope {
    /// Les adresses de la portée, en intervalles fusionnés ; `None` pour
    /// des noms, dont les adresses ne sont connues qu'à la résolution.
    fn intervals(&self) -> Option<Vec<(u32, u32)>> {
        let spans = match self {
            Self::Loopback => LOOPBACK.to_vec(),
            Self::Local => LOCAL.to_vec(),
            Self::Internet => INTERNET.to_vec(),
            Self::Ranges(blocks) => blocks.iter().map(|block| block.interval()).collect(),
            Self::Hosts(_) => return None,
        };
        Some(merged(spans, |end, start| {
            end.checked_add(1) == Some(start)
        }))
    }

    /// Vrai si la portée couvre `address` par elle-même. Toujours faux
    /// pour `hosts(…)` : c'est le moteur qui sait ce que les noms ont rendu.
    #[must_use]
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let address = u32::from(address);
        let within = |spans: &[(u32, u32)]| {
            spans
                .iter()
                .any(|(first, last)| *first <= address && address <= *last)
        };
        match self {
            Self::Loopback => within(LOOPBACK),
            Self::Local => within(LOCAL),
            Self::Internet => within(INTERNET),
            Self::Ranges(blocks) => blocks
                .iter()
                .any(|block| block.contains(Ipv4Addr::from(address))),
            Self::Hosts(_) => false,
        }
    }

    /// Vrai si la portée nomme `name`.
    #[must_use]
    pub fn names(&self, name: &HostName) -> bool {
        matches!(self, Self::Hosts(names) if names.contains(name))
    }

    /// Vrai si tout pair couvert par `other` l'est par `self`. Des noms ne
    /// sont inclus que dans des noms.
    #[must_use]
    pub fn includes(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Hosts(mine), Self::Hosts(theirs)) => {
                theirs.iter().all(|name| mine.contains(name))
            }
            _ => match (self.intervals(), other.intervals()) {
                (Some(mine), Some(theirs)) => covers(&mine, &theirs),
                _ => false,
            },
        }
    }
}

/// Pourquoi une entrée est refusée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    /// Le sens n'est ni `connect` ni `listen`.
    Direction,
    /// Le protocole n'est ni `tcp` ni `udp`.
    Protocol,
    /// Aucun port, ou un port mal écrit (`0`, `022`, `80-22`, `70000`).
    Ports,
    /// Plus de [`MAX_PORT_RANGES`] plages.
    TooManyPorts,
    /// La portée n'est pas l'une des cinq formes.
    Scope,
    /// Un nom mal formé, aucun nom, ou plus de [`MAX_HOSTS`].
    Hosts,
    /// Un bloc mal formé, aucun bloc, ou plus de [`MAX_RANGES`].
    Ranges,
    /// Plus de [`MAX_ENTRIES`] entrées dans la liste.
    TooManyEntries,
    /// `listen … hosts(…)` : le nom d'un pair qui arrive ne se vérifie pas.
    ListenByName,
}

/// Une entrée du manifeste : ce qu'elle couvre est accordé, rien d'autre.
///
/// Les ports sont ceux **du pair** pour `connect`, ceux **de la machine**
/// pour `listen` ; la portée est toujours celle du pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    direction: Direction,
    protocol: Protocol,
    ports: Vec<PortRange>,
    scope: Scope,
}

/// Les seuls blancs de la grammaire : l'espace et la tabulation. Tout
/// autre blanc (saut de ligne, espace insécable, blancs Unicode) fait
/// partie du mot qui le porte, et le rend faux.
const BLANKS: [char; 2] = [' ', '\t'];

/// `text` sans ses blancs de bord.
fn trimmed(text: &str) -> &str {
    text.trim_matches(BLANKS)
}

/// Le premier mot de `text` et ce qui le suit.
fn next_word(text: &str) -> (&str, &str) {
    let text = text.trim_start_matches(BLANKS);
    match text.find(BLANKS) {
        Some(end) => text.split_at_checked(end).unwrap_or((text, "")),
        None => (text, ""),
    }
}

/// Un port en chiffres seulement, sans zéro de tête.
fn port(text: &str) -> Option<u16> {
    let digits = text.bytes().all(|b| b.is_ascii_digit());
    if text.is_empty() || !digits || text.starts_with('0') {
        return None;
    }
    text.parse().ok()
}

fn port_range(text: &str) -> Option<PortRange> {
    match text.split_once('-') {
        Some((first, last)) => PortRange::new(port(first)?, port(last)?),
        None => {
            let only = port(text)?;
            PortRange::new(only, only)
        }
    }
}

fn cidr(text: &str) -> Option<Cidr> {
    let (address, prefix) = text.split_once('/')?;
    // Le préfixe s'écrit comme un port : en chiffres, sans zéro de tête.
    let prefix = if prefix == "0" { 0 } else { port(prefix)? };
    Cidr::new(address.parse().ok()?, u8::try_from(prefix).ok()?)
}

/// Les éléments de `name(a, b, …)`, s'il a cette forme.
fn listed<'a>(text: &'a str, name: &str) -> Option<impl Iterator<Item = &'a str>> {
    let inside = text
        .strip_prefix(name)?
        .strip_prefix('(')?
        .strip_suffix(')')?;
    Some(inside.split(',').map(trimmed))
}

fn scope(text: &str) -> Result<Scope, EntryError> {
    match text {
        "loopback" => return Ok(Scope::Loopback),
        "local" => return Ok(Scope::Local),
        "internet" => return Ok(Scope::Internet),
        _ => {}
    }
    if let Some(items) = listed(text, "hosts") {
        let names: Option<Vec<HostName>> = items.map(HostName::new).collect();
        // Le nombre de noms est jugé par `Entry::new`.
        return names.map(Scope::Hosts).ok_or(EntryError::Hosts);
    }
    if let Some(items) = listed(text, "ranges") {
        let blocks: Option<Vec<Cidr>> = items.map(cidr).collect();
        return blocks.map(Scope::Ranges).ok_or(EntryError::Ranges);
    }
    Err(EntryError::Scope)
}

impl Entry {
    /// Une entrée, vérifiée comme [`Entry::parse`] la vérifie.
    ///
    /// # Errors
    /// [`EntryError`] : nombre de plages, de noms ou de blocs hors bornes,
    /// ou écoute par noms.
    pub fn new(
        direction: Direction,
        protocol: Protocol,
        ports: Vec<PortRange>,
        scope: Scope,
    ) -> Result<Self, EntryError> {
        if ports.is_empty() {
            return Err(EntryError::Ports);
        }
        if ports.len() > MAX_PORT_RANGES {
            return Err(EntryError::TooManyPorts);
        }
        match &scope {
            Scope::Hosts(_) if direction == Direction::Listen => {
                return Err(EntryError::ListenByName);
            }
            Scope::Hosts(names) if names.is_empty() || names.len() > MAX_HOSTS => {
                return Err(EntryError::Hosts);
            }
            Scope::Ranges(blocks) if blocks.is_empty() || blocks.len() > MAX_RANGES => {
                return Err(EntryError::Ranges);
            }
            _ => {}
        }
        Ok(Self {
            direction,
            protocol,
            ports,
            scope,
        })
    }

    /// Lit une entrée du manifeste :
    /// `connect|listen tcp|udp <ports> <portée>` — les ports sont une à
    /// huit plages séparées par des espaces (`22`, `8000-8010`), la portée
    /// `loopback`, `local`, `internet`, `hosts(nom, …)` ou
    /// `ranges(a.b.c.d/n, …)`. Rien n'est deviné : pas de port `0`, pas de
    /// zéro de tête, pas de « tous les ports » autrement qu'en l'écrivant
    /// (`1-65535`).
    ///
    /// # Errors
    /// [`EntryError`], la première faute rencontrée.
    pub fn parse(text: &str) -> Result<Self, EntryError> {
        let (word, rest) = next_word(text);
        let direction = match word {
            "connect" => Direction::Connect,
            "listen" => Direction::Listen,
            _ => return Err(EntryError::Direction),
        };
        let (word, mut rest) = next_word(rest);
        let protocol = match word {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return Err(EntryError::Protocol),
        };
        let mut ports = Vec::new();
        loop {
            let (word, after) = next_word(rest);
            if !word.starts_with(|c: char| c.is_ascii_digit()) {
                break;
            }
            if ports.len() == MAX_PORT_RANGES {
                return Err(EntryError::TooManyPorts);
            }
            ports.push(port_range(word).ok_or(EntryError::Ports)?);
            rest = after;
        }
        Self::new(direction, protocol, ports, scope(trimmed(rest))?)
    }

    /// Le sens.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.direction
    }

    /// Le protocole.
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Les plages de ports, telles qu'écrites.
    #[must_use]
    pub fn ports(&self) -> &[PortRange] {
        &self.ports
    }

    /// La portée.
    #[must_use]
    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Vrai si `port` est dans une plage de l'entrée.
    #[must_use]
    pub fn allows_port(&self, port: u16) -> bool {
        self.ports.iter().any(|range| range.contains(port))
    }

    /// Inclusion exacte : vrai si **tout** geste couvert par `request`
    /// l'est par `self` — même sens, même protocole, chaque port de
    /// `request` dans les plages de `self` (réunies), chaque pair de sa
    /// portée dans celle de `self`.
    #[must_use]
    pub fn includes(&self, request: &Self) -> bool {
        let spans = |entry: &Self| {
            let spans = entry.ports.iter().map(|r| (r.first, r.last)).collect();
            merged(spans, |end: u16, start| end.checked_add(1) == Some(start))
        };
        self.direction == request.direction
            && self.protocol == request.protocol
            && covers(&spans(self), &spans(request))
            && self.scope.includes(&request.scope)
    }

    /// Vrai si les deux entrées couvrent exactement les mêmes gestes,
    /// quelle que soit leur écriture (ordre des ports, plages coupées ou
    /// réunies, ordre des noms, blocs réunis).
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        self.includes(other) && other.includes(self)
    }

    /// Vrai si cette entrée **seule** donne tous les ports de tout
    /// l'internet : voir [`is_wide`], qui juge une liste.
    #[must_use]
    pub fn is_wide(&self) -> bool {
        is_wide(core::slice::from_ref(self))
    }
}

/// Vrai si `entries`, **prises ensemble**, donnent pour un sens et un
/// protocole tous les ports (1 à 65 535) vers tout l'internet — ou plus
/// large encore (`ranges(0.0.0.0/0)` donne aussi le réseau local, la
/// boucle et la diffusion). Permis, mais à montrer en avertissement : le
/// seul que la conception promet à l'utilisateur.
///
/// **Cas extrême seulement** : `1-65534 internet` n'est pas « tout ».
/// Pour avertir avant, voir [`internet_ports`] et [`WIDE_PORTS`].
///
/// Le jugement est exact : chaque port doit être couvert, vers chaque
/// adresse de l'internet, par une entrée au moins — deux entrées qui se
/// partagent les ports ou les adresses sont vues comme une seule. Les
/// portées `hosts(…)` ne comptent pas : leurs adresses ne sont pas connues
/// d'avance.
#[must_use]
pub fn is_wide(entries: &[Entry]) -> bool {
    internet_ports(entries) == ALL_PORTS
}

/// Les ports 1 à 65 535.
const ALL_PORTS: u32 = 65_535;

/// Ports vers tout l'internet à partir desquels avertir l'utilisateur :
/// [`is_wide`] ne dit que le cas extrême, qu'un seul port de moins suffit
/// à manquer (`1-65534 internet`). Aucun besoin ordinaire ne demande mille
/// ports vers n'importe qui.
pub const WIDE_PORTS: u32 = 1_024;

/// Nombre de ports que `entries`, prises ensemble, donnent vers **tout**
/// l'internet, pour le sens et le protocole qui en donnent le plus (les
/// quatre couples ne s'additionnent pas). À comparer à [`WIDE_PORTS`].
/// Jugement exact, comme celui d'[`is_wide`] : un port compte si chaque
/// adresse de l'internet est couverte par une entrée au moins qui le
/// donne ; les portées `hosts(…)` ne comptent pas.
#[must_use]
pub fn internet_ports(entries: &[Entry]) -> u32 {
    let kinds = [
        (Direction::Connect, Protocol::Tcp),
        (Direction::Connect, Protocol::Udp),
        (Direction::Listen, Protocol::Tcp),
        (Direction::Listen, Protocol::Udp),
    ];
    let widest = kinds.into_iter().map(|(direction, protocol)| {
        let same: Vec<&Entry> = entries
            .iter()
            .filter(|entry| entry.direction == direction && entry.protocol == protocol)
            .collect();
        // Ce qui est couvert ne change, d'un port au suivant, qu'au début
        // d'une plage ou au port qui suit sa fin : entre deux de ces
        // ports, il suffit de juger le premier.
        let mut starts: Vec<u32> = alloc::vec![1];
        for range in same.iter().flat_map(|entry| entry.ports.iter()) {
            starts.push(u32::from(range.first));
            starts.push(u32::from(range.last).saturating_add(1));
        }
        starts.sort_unstable();
        starts.dedup();
        let mut count = 0_u32;
        for (at, start) in starts.iter().enumerate() {
            // Après la dernière fin de plage, plus rien n'est donné.
            let (Ok(port), Some(end)) = (u16::try_from(*start), starts.get(at.saturating_add(1)))
            else {
                continue;
            };
            let spans: Vec<(u32, u32)> = same
                .iter()
                .filter(|entry| entry.allows_port(port))
                .filter_map(|entry| entry.scope.intervals())
                .flatten()
                .collect();
            let reached = merged(spans, |end: u32, start| end.checked_add(1) == Some(start));
            if covers(&reached, INTERNET) {
                count = count.saturating_add(end.saturating_sub(*start));
            }
        }
        count
    });
    widest.max().unwrap_or(0)
}

impl fmt::Display for Entry {
    /// La forme que [`Entry::parse`] relit à l'identique.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.direction {
            Direction::Connect => "connect",
            Direction::Listen => "listen",
        })?;
        f.write_str(match self.protocol {
            Protocol::Tcp => " tcp",
            Protocol::Udp => " udp",
        })?;
        for range in &self.ports {
            if range.first == range.last {
                write!(f, " {}", range.first)?;
            } else {
                write!(f, " {}-{}", range.first, range.last)?;
            }
        }
        let list = |f: &mut fmt::Formatter<'_>,
                    items: &mut dyn Iterator<Item = &dyn fmt::Display>| {
            for (rank, item) in items.enumerate() {
                if rank > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{item}")?;
            }
            f.write_str(")")
        };
        match &self.scope {
            Scope::Loopback => f.write_str(" loopback"),
            Scope::Local => f.write_str(" local"),
            Scope::Internet => f.write_str(" internet"),
            Scope::Hosts(names) => {
                f.write_str(" hosts(")?;
                list(
                    f,
                    &mut names.iter().map(|name| &name.0 as &dyn fmt::Display),
                )
            }
            Scope::Ranges(blocks) => {
                f.write_str(" ranges(")?;
                list(
                    f,
                    &mut blocks.iter().map(|block| block as &dyn fmt::Display),
                )
            }
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address(), self.prefix)
    }
}

/// Une entrée refusée dans une liste : son rang (à partir de 0) et la faute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListError {
    /// Rang de l'entrée fautive.
    pub index: usize,
    /// La faute.
    pub error: EntryError,
}

/// Lit la valeur de `network` du manifeste : des entrées séparées par des
/// virgules, entre crochets ou non (`[connect tcp 22 internet, listen tcp
/// 22 local]`). Les virgules entre parenthèses appartiennent à la portée.
/// Une liste vide est permise : rien n'est accordé. [`MAX_ENTRIES`]
/// entrées au plus : la suivante est refusée (`TooManyEntries`) sans être
/// lue.
///
/// # Errors
/// [`ListError`] : la première entrée mal formée arrête la lecture.
pub fn parse_list(text: &str) -> Result<Vec<Entry>, ListError> {
    let text = trimmed(text);
    let text = text
        .strip_prefix('[')
        .and_then(|inside| inside.strip_suffix(']'))
        .unwrap_or(text);
    let mut entries = Vec::new();
    if trimmed(text).is_empty() {
        return Ok(entries);
    }
    let mut depth = 0_u32;
    let pieces = text.split(|c| {
        match c {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        c == ',' && depth == 0
    });
    for (index, piece) in pieces.enumerate() {
        if index >= MAX_ENTRIES {
            return Err(ListError {
                index,
                error: EntryError::TooManyEntries,
            });
        }
        entries.push(Entry::parse(piece).map_err(|error| ListError { index, error })?);
    }
    Ok(entries)
}
