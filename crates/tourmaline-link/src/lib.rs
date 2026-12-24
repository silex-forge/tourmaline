//! Couche de lien de Tourmaline : ce qu'un pilote de carte réseau offre au
//! gestionnaire de réseau, qu'elle soit Ethernet ou Wi-Fi.
//!
//! - [`Link`] : un lien qui déplace des trames Ethernet (802.3), et dit s'il
//!   est prêt ; une carte Wi-Fi livre aussi ses trames de données converties
//!   en 802.3, trames EAPOL comprises ;
//! - [`Wifi`] : ce qu'une carte Wi-Fi offre en plus — balayage, association,
//!   pose des clés ; atteint par [`Link::wifi`] ;
//! - le modèle du balayage : [`Bss`] (point d'accès vu, signal, sécurité),
//!   [`Ssid`], [`Security`] ;
//! - [`MacAddress`] et [`Instant`] (millisecondes depuis un départ
//!   quelconque, fourni par l'appelant : rien ici ne lit d'horloge).
//!
//! Aucune entrée-sortie ici : le pilote réel vit dans Quartz, le faux pilote
//! des essais dans `tourmaline-sim`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

/// Taille maximale d'une trame Ethernet sans VLAN ni somme finale.
pub const MAX_FRAME: usize = 1514;

/// Adresse matérielle (MAC) de 48 bits.
///
/// `Debug` — ce qui part dans un journal — n'en montre que la moitié
/// « fabricant » : l'adresse d'une borne situe un lieu, celle d'une carte
/// désigne une machine. `Display` la montre entière, pour l'interface.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddress(pub [u8; 6]);

impl fmt::Debug for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, ..] = self.0;
        write!(f, "MacAddress({a:02x}:{b:02x}:{c:02x}:**:**:**)")
    }
}

impl MacAddress {
    /// L'adresse de diffusion.
    pub const BROADCAST: MacAddress = MacAddress([0xff; 6]);

    /// Vrai pour une adresse de groupe (diffusion comprise).
    #[must_use]
    pub fn is_multicast(&self) -> bool {
        self.0[0] & 1 == 1
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// Un instant, en millisecondes depuis un départ quelconque.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Instant(u64);

impl Instant {
    /// L'instant `millis`.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// Millisecondes depuis le départ.
    #[must_use]
    pub const fn millis(self) -> u64 {
        self.0
    }

    /// Cet instant plus `millis`, saturé.
    #[must_use]
    pub const fn plus_millis(self, millis: u64) -> Self {
        Self(self.0.saturating_add(millis))
    }

    /// Millisecondes écoulées depuis `earlier` (zéro s'il est plus tard).
    #[must_use]
    pub const fn millis_since(self, earlier: Instant) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// Pourquoi un SSID est refusé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsidError {
    /// Aucun octet.
    Empty,
    /// Plus de 32 octets.
    TooLong,
}

/// Nom d'un réseau Wi-Fi : de 1 à 32 octets quelconques (rien n'oblige
/// l'UTF-8).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ssid {
    len: u8,
    bytes: [u8; 32],
}

impl Ssid {
    /// Taille maximale d'un SSID.
    pub const MAX_LEN: usize = 32;

    /// Le SSID `bytes`.
    ///
    /// # Errors
    /// [`SsidError`] s'il est vide ou trop long.
    pub fn new(bytes: &[u8]) -> Result<Self, SsidError> {
        if bytes.is_empty() {
            return Err(SsidError::Empty);
        }
        let len = u8::try_from(bytes.len()).map_err(|_| SsidError::TooLong)?;
        let mut stored = [0; 32];
        stored
            .get_mut(..bytes.len())
            .ok_or(SsidError::TooLong)?
            .copy_from_slice(bytes);
        Ok(Self { len, bytes: stored })
    }

    /// Les octets du nom.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

impl fmt::Display for Ssid {
    /// Le texte UTF-8 imprimable tel quel, tout le reste en `\xNN`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for chunk in self.as_bytes().utf8_chunks() {
            for c in chunk.valid().chars() {
                if c.is_control() {
                    for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                        write!(f, "\\x{byte:02x}")?;
                    }
                } else {
                    write!(f, "{c}")?;
                }
            }
            for byte in chunk.invalid() {
                write!(f, "\\x{byte:02x}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Ssid {
    /// La longueur seulement : `Debug` est ce qui part dans un journal, et
    /// le nom d'un réseau dit où est la machine. `Display` montre le nom,
    /// pour l'interface.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ssid(<{} octets>)", self.len)
    }
}

/// Sécurité annoncée par un point d'accès.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Security {
    /// Réseau ouvert, sans chiffrement.
    Open,
    /// WEP : cassé, jamais pris en charge.
    Wep,
    /// WPA2-Personnel (RSN, clé partagée, CCMP pour la paire et le groupe ;
    /// un réseau qui garde TKIP pour le groupe n'est pas de ce type).
    Wpa2Personal,
    /// WPA3-Personnel (SAE) : pas encore pris en charge.
    Wpa3Personal,
    /// 802.1X (entreprise) : pas encore pris en charge.
    Enterprise,
}

impl Security {
    /// Vrai si s'y connecter demande une phrase secrète.
    #[must_use]
    pub fn needs_passphrase(self) -> bool {
        !matches!(self, Security::Open)
    }

    /// Vrai si Tourmaline sait s'y connecter.
    #[must_use]
    pub fn is_supported(self) -> bool {
        matches!(self, Security::Open | Security::Wpa2Personal)
    }

    /// Vrai si rejoindre un réseau de cette sécurité exige de connaître
    /// l'élément RSN de sa balise ([`Bss::rsne`]) : dès WPA3, plusieurs
    /// suites se négocient, et ce que le point d'accès annonçait en clair
    /// doit pouvoir être comparé à ce que la poignée de main authentifie,
    /// sinon un attaquant choisit la plus faible. En WPA2-Personnel,
    /// Tourmaline n'accepte que CCMP et la clé partagée : il n'y a rien
    /// vers quoi déclasser, et l'élément peut manquer (c'est alors dit :
    /// « sécurité annoncée non vérifiable »).
    #[must_use]
    pub fn requires_rsne(self) -> bool {
        matches!(self, Security::Wpa3Personal | Security::Enterprise)
    }

    /// Vrai si cette sécurité vaut au moins `stored`, celle sous laquelle
    /// un réseau est connu : la même, ou une plus forte (ouvert, puis WEP,
    /// puis WPA2-Personnel, puis WPA3-Personnel ou 802.1X).
    #[must_use]
    pub fn is_no_weaker_than(self, stored: Security) -> bool {
        self == stored || self.rank() > stored.rank()
    }

    fn rank(self) -> u8 {
        match self {
            Security::Open => 0,
            Security::Wep => 1,
            Security::Wpa2Personal => 2,
            Security::Wpa3Personal | Security::Enterprise => 3,
        }
    }
}

/// Un point d'accès vu au balayage (« basic service set »).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bss {
    /// Adresse du point d'accès.
    pub bssid: MacAddress,
    /// Nom du réseau.
    pub ssid: Ssid,
    /// Canal.
    pub channel: u16,
    /// Puissance reçue, en dBm (plus grand = plus fort).
    pub signal_dbm: i8,
    /// Sécurité annoncée.
    pub security: Security,
    /// L'élément RSN de la balise ou de la réponse de sonde, entier
    /// (identifiant 48 et longueur compris), si le pilote le rapporte. Le
    /// supplicant exige alors que le message 3 de la poignée de main porte
    /// le même, octet pour octet (IEEE 802.11, 12.7.6.4) : ce que le point
    /// d'accès annonçait en clair ne peut pas avoir été réécrit en route.
    /// `None` : seule l'offre de CCMP et de PSK est exigée du message 3.
    pub rsne: Option<Vec<u8>>,
}

impl Bss {
    /// Vrai si Tourmaline peut rejoindre ce point d'accès : sécurité prise
    /// en charge, et élément RSN connu quand elle l'exige
    /// ([`Security::requires_rsne`]).
    #[must_use]
    pub fn is_joinable(&self) -> bool {
        self.security.is_supported() && (self.rsne.is_some() || !self.security.requires_rsne())
    }
}

/// Type d'un lien.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// Ethernet filaire (ou virtio-net).
    Ethernet,
    /// Wi-Fi.
    Wifi,
}

/// Refus d'un pilote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// Le lien n'est pas prêt (câble débranché, pas associé).
    Down,
    /// Plus de place pour l'instant : réessayer plus tard.
    Busy,
    /// Trame trop grande ou trop petite.
    BadFrame,
    /// Demande impossible dans l'état du pilote.
    Rejected,
}

/// État de l'association d'une carte Wi-Fi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Association {
    /// Aucune.
    Idle,
    /// Demandée, pas encore conclue.
    Pending,
    /// Associé au point d'accès demandé.
    Associated,
    /// Refusée ou perdue.
    Failed,
}

/// Un pilote de lien : il déplace des trames Ethernet, rien de plus.
pub trait Link {
    /// Type du lien.
    fn kind(&self) -> LinkKind;

    /// Adresse matérielle de la carte.
    fn mac(&self) -> MacAddress;

    /// Vrai si le lien porte des trames (câble branché ; Wi-Fi associé).
    fn is_up(&self) -> bool;

    /// Envoie la trame `frame` (en-tête Ethernet compris).
    ///
    /// # Errors
    /// [`LinkError`] si le lien est coupé, plein, ou la trame invalide.
    fn transmit(&mut self, frame: &[u8]) -> Result<(), LinkError>;

    /// Reçoit une trame dans `buffer` ; rend sa longueur, ou `None` s'il n'y
    /// en a pas. Une trame plus grande que `buffer` est perdue.
    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize>;

    /// La partie Wi-Fi de la carte, si c'en est une.
    fn wifi(&mut self) -> Option<&mut dyn Wifi> {
        None
    }
}

/// Ce qu'une carte Wi-Fi offre en plus des trames.
pub trait Wifi {
    /// Lance un balayage.
    ///
    /// # Errors
    /// [`LinkError::Busy`] si un balayage est déjà en cours.
    fn start_scan(&mut self) -> Result<(), LinkError>;

    /// Résultats du dernier balayage, une fois fini (`None` avant).
    fn scan_results(&mut self) -> Option<Vec<Bss>>;

    /// Demande l'association au point d'accès `bss`.
    ///
    /// # Errors
    /// [`LinkError`] si la demande ne peut partir.
    fn associate(&mut self, bss: &Bss) -> Result<(), LinkError>;

    /// État de l'association.
    fn association(&self) -> Association;

    /// Quitte le point d'accès (et oublie les clés posées).
    fn disassociate(&mut self);

    /// Pose les clés négociées par la poignée de main WPA2 : la clé
    /// temporelle de la paire (`pairwise`, CCMP) et la clé de groupe
    /// (`group`, d'indice `group_index`). Le lien porte ensuite des données
    /// chiffrées.
    ///
    /// `group_rsc` est le compteur de réception de la clé de groupe donné
    /// par le message 3 (IEEE 802.11, 12.7.2 : le dernier numéro de paquet
    /// que le point d'accès a émis sous cette clé, six octets pour CCMP,
    /// lus en petit-boutiste). Le pilote doit en faire le point de départ
    /// de son contrôle de rejeu : une trame de diffusion dont le numéro de
    /// paquet ne le dépasse pas a été captée avant notre arrivée, et doit
    /// être jetée.
    ///
    /// # Errors
    /// [`LinkError::Rejected`] si la carte refuse les clés.
    fn install_keys(
        &mut self,
        pairwise: &[u8],
        group: &[u8],
        group_index: u8,
        group_rsc: u64,
    ) -> Result<(), LinkError>;
}

/// L'élément RSN que Tourmaline annonce, pour WPA2-Personnel seulement :
/// version 1, groupe CCMP, paire CCMP, authentification par clé partagée
/// (PSK), aucune capacité. Le pilote le met dans sa demande d'association
/// à un réseau [`Security::Wpa2Personal`] ; le supplicant le répète dans le
/// message 2 de la poignée de main.
pub const RSNE_WPA2_PSK_CCMP: [u8; 22] = [
    0x30, 20, // élément 48, 20 octets
    1, 0, // version 1
    0x00, 0x0f, 0xac, 4, // groupe : CCMP
    1, 0, 0x00, 0x0f, 0xac, 4, // une paire : CCMP
    1, 0, 0x00, 0x0f, 0xac, 2, // une authentification : PSK
    0, 0, // capacités
];
