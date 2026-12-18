//! Profils de connexion et choix du réseau connu le plus fort.
//!
//! Un profil dit quel réseau Wi-Fi est connu et avec quelle sécurité ; il
//! ne porte jamais de secret (la phrase est dans le magasin de secrets, sous
//! [`SecretId::wifi`](crate::SecretId::wifi)). L'Ethernet n'a pas besoin de
//! profil : un câble branché se configure seul par DHCP.

use alloc::vec::Vec;

use tourmaline_link::{Bss, MacAddress, Security, Ssid};

/// Un réseau Wi-Fi connu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Nom du réseau.
    pub ssid: Ssid,
    /// Sécurité attendue : un point d'accès qui en annonce une autre n'est
    /// jamais choisi (pas de repli vers moins sûr).
    pub security: Security,
    /// Se connecter seul quand le réseau est en vue.
    pub autoconnect: bool,
}

impl Profile {
    /// Le profil du réseau `ssid`, connexion automatique comprise.
    #[must_use]
    pub fn wifi(ssid: Ssid, security: Security) -> Self {
        Self {
            ssid,
            security,
            autoconnect: true,
        }
    }

    fn accepts(&self, bss: &Bss) -> bool {
        self.ssid == bss.ssid && self.security == bss.security && bss.security.is_supported()
    }
}

/// Les profils connus, un par SSID.
#[derive(Debug, Clone, Default)]
pub struct Profiles {
    list: Vec<Profile>,
}

impl Profiles {
    /// Ajoute `profile`, ou remplace celui du même SSID.
    pub fn add(&mut self, profile: Profile) {
        match self.list.iter_mut().find(|p| p.ssid == profile.ssid) {
            Some(slot) => *slot = profile,
            None => self.list.push(profile),
        }
    }

    /// Retire et rend le profil de `ssid`.
    pub fn remove(&mut self, ssid: &Ssid) -> Option<Profile> {
        let index = self.list.iter().position(|p| p.ssid == *ssid)?;
        Some(self.list.remove(index))
    }

    /// Le profil de `ssid`.
    #[must_use]
    pub fn find(&self, ssid: &Ssid) -> Option<&Profile> {
        self.list.iter().find(|p| p.ssid == *ssid)
    }

    /// Nombre de profils.
    #[must_use]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// Vrai s'il n'y en a aucun.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Les profils, dans l'ordre d'ajout.
    pub fn iter(&self) -> impl Iterator<Item = &Profile> {
        self.list.iter()
    }
}

/// Le point d'accès à joindre : parmi ceux de `scan` qu'un profil à
/// connexion automatique accepte (même nom, même sécurité, prise en
/// charge) et hors de `avoid`, le plus fort ; à signal égal, la plus petite
/// adresse (choix stable).
#[must_use]
pub fn choose_network<'a>(
    scan: &'a [Bss],
    profiles: &Profiles,
    avoid: &[MacAddress],
) -> Option<&'a Bss> {
    scan.iter()
        .filter(|bss| !avoid.contains(&bss.bssid))
        .filter(|bss| profiles.iter().any(|p| p.autoconnect && p.accepts(bss)))
        .min_by(|a, b| {
            b.signal_dbm
                .cmp(&a.signal_dbm)
                .then_with(|| a.bssid.cmp(&b.bssid))
        })
}
