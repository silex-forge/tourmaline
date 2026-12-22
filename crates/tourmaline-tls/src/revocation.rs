//! La révocation des certificats par des listes (CRL, RFC 5280, § 5) que
//! l'appelant fournit. Conception : docs/design/2026-12-22-revocation.md.
//!
//! Chaque liste est jugée à son entrée : bornée en taille, analysée seule
//! par `rustls-webpki` (une liste illisible est refusée seule, avec sa
//! raison), refusée si une liste du même émetteur et du même point de
//! distribution est déjà là. Sa signature, elle, est vérifiée à chaque
//! poignée de main, avec la clé de l'émetteur trouvée dans la chaîne et
//! les algorithmes d'Onyx : avant, on ne sait pas encore qui l'a signée.

use alloc::vec::Vec;

use rustls::pki_types::CertificateRevocationListDer;
use webpki::{CertRevocationList, OwnedCertRevocationList};

/// Taille maximale d'une liste, en octets. Les listes d'une autorité
/// privée ou les listes découpées des autorités publiques tiennent en
/// quelques dizaines de Kio ; au-delà d'un Mio, la mémoire du service
/// `reseau` ne suffirait plus pour plusieurs.
pub const MAX_CRL_LEN: usize = 1 << 20;
/// Taille maximale de toutes les listes ensemble, en octets : `rustls`
/// garde chacune analysée (ses numéros révoqués), soit environ le double.
pub const MAX_CRLS_TOTAL: usize = 4 << 20;
/// Nombre maximal de listes : `rustls-webpki` les parcourt une à une pour
/// chaque certificat de la chaîne.
pub const MAX_CRLS: usize = 64;

/// Que faire d'un certificat de la chaîne dont aucune liste fournie ne
/// fait autorité (autre émetteur, autre point de distribution).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissingStatus {
    /// L'accepter (échec ouvert) : le défaut. Silex ne tient pas encore à
    /// jour les listes des autorités publiques ; refuser par défaut
    /// refuserait tout site public.
    #[default]
    Accept,
    /// Le refuser (`unknown_ca`) : pour une PKI fermée dont toutes les
    /// listes sont fournies.
    Refuse,
}

/// Pourquoi une liste est refusée à son entrée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlError {
    /// Plus de [`MAX_CRL_LEN`] octets ; rien n'est analysé.
    TooLarge,
    /// Plus de place : [`MAX_CRLS`] listes ou [`MAX_CRLS_TOTAL`] octets.
    Full,
    /// Illisible : DER faux, tronqué, suivi d'octets, version autre que
    /// 2, liste delta, extension critique inconnue…
    Malformed,
    /// Déjà une liste du même émetteur et du même point de distribution :
    /// `rustls-webpki` ne prendrait que la première.
    Duplicate,
}

/// Les listes de révocation données au client, et la politique quand
/// aucune ne fait autorité.
#[derive(Debug, Clone, Default)]
pub struct RevocationLists {
    lists: Vec<CertificateRevocationListDer<'static>>,
    /// Émetteur et point de distribution de chaque liste, dans l'ordre.
    scopes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    total: usize,
    missing: MissingStatus,
}

impl RevocationLists {
    /// Aucune liste, sous la politique `missing`.
    #[must_use]
    pub fn new(missing: MissingStatus) -> Self {
        Self {
            lists: Vec::new(),
            scopes: Vec::new(),
            total: 0,
            missing,
        }
    }

    /// La politique quand aucune liste ne fait autorité.
    #[must_use]
    pub fn missing(&self) -> MissingStatus {
        self.missing
    }

    /// Ajoute la liste `der` (DER d'une `CertificateList`).
    ///
    /// # Errors
    /// [`CrlError`] ; la liste n'est alors pas gardée, les autres restent.
    pub fn add(&mut self, der: &[u8]) -> Result<(), CrlError> {
        if der.len() > MAX_CRL_LEN {
            return Err(CrlError::TooLarge);
        }
        let room = MAX_CRLS_TOTAL.saturating_sub(self.total);
        if self.lists.len() >= MAX_CRLS || der.len() > room {
            return Err(CrlError::Full);
        }
        let parsed = OwnedCertRevocationList::from_der(der).map_err(|_| CrlError::Malformed)?;
        let parsed = CertRevocationList::from(parsed);
        let scope = (
            parsed.issuer().to_vec(),
            parsed.issuing_distribution_point().map(<[u8]>::to_vec),
        );
        if self.scopes.contains(&scope) {
            return Err(CrlError::Duplicate);
        }
        self.scopes.push(scope);
        self.lists
            .push(CertificateRevocationListDer::from(der.to_vec()));
        self.total = self.total.saturating_add(der.len());
        Ok(())
    }

    /// Le nombre de listes gardées.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lists.len()
    }

    /// Vrai si aucune liste n'est gardée.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    /// Les listes, pour le vérificateur de `rustls`.
    pub(crate) fn into_lists(self) -> Vec<CertificateRevocationListDer<'static>> {
        self.lists
    }
}
