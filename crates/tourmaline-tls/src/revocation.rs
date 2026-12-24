//! La révocation des certificats par des listes (CRL, RFC 5280, § 5) que
//! l'appelant fournit. Conception : docs/design/2026-12-22-revocation.md ;
//! durcissement de la 0.9.0 : docs/audit/2026-12-23-revocation.md.
//!
//! Chaque liste est jugée à son entrée, en entier : bornée en taille,
//! analysée par `rustls-webpki` comme le vérificateur l'analysera (forme,
//! extensions, point de distribution, chaque entrée), refusée si une liste
//! du même émetteur couvre déjà le même champ ou un champ qui le recouvre.
//! Un refus est rendu avec le rang de la liste et sa raison, et
//! **retenu** : la configuration faite de ces listes échoue ([`crate::TlsError::RevocationListRefused`]). Aucune
//! liste n'est écartée en silence, aucun émetteur ne devient « sans liste »
//! parce que la sienne a été refusée.
//!
//! Ce qui n'est jugé qu'à la poignée de main, faute de savoir avant qui
//! signe : la signature de la liste (clé de l'émetteur trouvée dans le
//! chemin, algorithmes d'Onyx), le droit `cRLSign` de cet émetteur, la
//! fraîcheur (`nextUpdate`), et une date d'émission (`thisUpdate`) dans le
//! futur, jugée contre l'heure de la poignée de main (l'horloge peut être
//! inconnue quand la configuration est faite).

use alloc::vec::Vec;

use rustls::pki_types::CertificateRevocationListDer;
use webpki::{CertRevocationList, OwnedCertRevocationList};

/// Taille maximale d'une liste, en octets. Les listes d'une autorité
/// privée ou les listes découpées des autorités publiques tiennent en
/// quelques dizaines de Kio.
pub const MAX_CRL_LEN: usize = 1 << 20;
/// Taille maximale de toutes les listes ensemble, en octets. Ce qu'elles
/// coûtent au tas : [`revocation_heap_peak`]. Cette borne-ci ne protège
/// pas un petit tas : la règle donne 37 Mio pour quatre listes d'1 Mio
/// (31 Mio mesurés).
pub const MAX_CRLS_TOTAL: usize = 4 << 20;
/// Octets de tas, au plus haut, par octet de liste **donnée** (toutes
/// listes ensemble, refusées comprises) : ce qui reste tenu de chaque
/// liste, son DER et l'arbre de numéros de `rustls-webpki` — 4,3 à 5,1
/// fois sa taille pour une grande liste, jusqu'à 6,7 fois pour 64 petites
/// (feuilles de l'arbre à moitié pleines, coût fixe par liste) —, arrondi
/// au-dessus. Voir [`revocation_heap_peak`].
pub const CRL_HEAP_PER_BYTE: usize = 7;
/// Octets de tas en plus, au plus haut, par octet de la plus grande liste
/// donnée : l'analyse d'une liste par `rustls-webpki` (`to_owned`) tient,
/// en plus de l'arbre qu'elle remplit, un `Vec` de toutes les entrées qui
/// double en grandissant ; juste après un doublement (2^k + 1 entrées) et
/// pour les plus petites entrées (numéro d'un octet, 20 octets de DER),
/// une liste seule monte à 13,9 fois sa taille (mesuré jusqu'à
/// [`MAX_CRL_LEN`]). Avec [`CRL_HEAP_PER_BYTE`] : 16 fois, marge comprise.
pub const CRL_HEAP_PER_LARGEST_BYTE: usize = 9;
/// Octets de tas indépendants des listes : le fournisseur d'Onyx, le
/// vérificateur et la configuration de `rustls` (7,7 Kio mesurés pour une
/// liste vide).
pub const CRL_HEAP_BASE: usize = 16 << 10;
/// Octets de tas en plus par liste donnée : l'arbre de `rustls-webpki`
/// alloue par nœuds entiers (onze entrées), si bien qu'une liste de
/// quelques entrées tient bien plus que [`CRL_HEAP_PER_BYTE`] fois sa
/// taille (64 listes de 17 entrées : 8,1 fois mesurés).
pub const CRL_HEAP_PER_LIST: usize = 2 << 10;

/// Le plus haut du tas que demande, au pire, la construction entière —
/// chaque [`RevocationLists::add`] puis
/// [`crate::client_config_with_revocation`] — pour `lists` listes de
/// `total` octets en tout dont la plus grande en fait `largest`,
/// **refusées comprises** (une liste refusée est analysée avant de
/// l'être) : [`CRL_HEAP_BASE`] + [`CRL_HEAP_PER_LIST`] × `lists` +
/// [`CRL_HEAP_PER_BYTE`] × `total` + [`CRL_HEAP_PER_LARGEST_BYTE`] ×
/// `largest`.
///
/// Garanti par l'essai `the_heap_rule_holds_for_every_shape`, qui mesure
/// avec un allocateur qui compte : toutes les longueurs de numéro, les
/// nombres d'entrées autour de chaque doublement jusqu'à [`MAX_CRL_LEN`],
/// 64 listes de 0 à 24 entrées puis jusqu'à 2049, quatre d'1 Mio, grande liste en tête ou
/// en queue, doublon et liste fausse refusés. Une mise à jour de `rustls-webpki` qui dépasse la
/// règle fait rougir l'essai.
///
/// Ce qui est compté : les octets demandés à l'allocateur par Tourmaline,
/// `rustls` et `rustls-webpki`, une recopie (`realloc`) comptant l'ancien
/// bloc et le nouveau. Ce qui ne l'est pas : la copie des listes que tient
/// l'appelant, les racines qu'il donne, la fragmentation et les en-têtes
/// de bloc de son allocateur. Ce qui reste tenu une fois la configuration
/// faite : 4,3 à 6,7 fois `total`.
#[must_use]
pub const fn revocation_heap_peak(lists: usize, total: usize, largest: usize) -> usize {
    CRL_HEAP_BASE
        .saturating_add(lists.saturating_mul(CRL_HEAP_PER_LIST))
        .saturating_add(total.saturating_mul(CRL_HEAP_PER_BYTE))
        .saturating_add(largest.saturating_mul(CRL_HEAP_PER_LARGEST_BYTE))
}
/// Nombre maximal de listes : `rustls-webpki` les parcourt une à une pour
/// chaque certificat de la chaîne.
pub const MAX_CRLS: usize = 64;
/// Tolérance d'horloge, en secondes, sur la date d'émission d'une liste :
/// une liste émise plus de 600 s après l'heure de la poignée de main est
/// refusée ([`crate::TlsError::RevocationListNotYetValid`]). `rustls-webpki`
/// lit cette date et la jette ; c'est Tourmaline qui la juge.
pub const CRL_CLOCK_SKEW: u64 = 600;

/// Que faire d'un certificat de la chaîne dont aucune liste fournie ne
/// fait autorité (autre émetteur, autre encodage du nom de l'émetteur,
/// autre point de distribution). Pas de défaut : l'appelant choisit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationPolicy {
    /// L'accepter (échec ouvert ; `UnknownStatusPolicy::Allow` de
    /// `rustls-webpki`). Seuls les certificats dont l'émetteur a une liste
    /// installée, au même nom octet pour octet et au même point de
    /// distribution, sont jugés. Un chemin qui passe par un émetteur sans
    /// liste n'est pas jugé à ce maillon : un intermédiaire révoqué
    /// présenté aussi sous une signature croisée d'une racine sans liste
    /// passe, comme une liste qui code le nom de l'émetteur autrement que
    /// le certificat. Pour le web public, tant que Silex n'en tient pas les
    /// listes à jour : y refuser l'inconnu refuserait tout site.
    Lenient,
    /// Le refuser (`unknown_ca` ; `UnknownStatusPolicy::Deny`) : chaque
    /// certificat de la chaîne retenue, sauf la racine, doit être jugé par
    /// une liste qui fait autorité, signée par son émetteur, fraîche, où il
    /// n'est pas. `rustls-webpki` essaie tous les chemins : un chemin qui a
    /// un maillon sans liste est refusé comme un chemin révoqué, il n'en
    /// reste aucun qui échappe. Pour une PKI fermée dont toutes les listes
    /// sont fournies.
    Strict,
}

/// Pourquoi une liste est refusée à son entrée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlError {
    /// Plus de [`MAX_CRL_LEN`] octets ; rien n'est analysé.
    TooLarge,
    /// Plus de place : [`MAX_CRLS`] listes ou [`MAX_CRLS_TOTAL`] octets.
    Full,
    /// Illisible : DER faux, tronqué, suivi d'octets, algorithme intérieur
    /// autre que l'extérieur, numéro de liste ou de série faux…
    Malformed,
    /// Version autre que 2.
    UnsupportedVersion,
    /// Liste delta (`deltaCRLIndicator`) : `rustls-webpki` ne les prend
    /// pas ; donner la liste complète.
    DeltaCrl,
    /// Une extension critique inconnue, de la liste ou d'une entrée
    /// (RFC 5280, § 5.2 : la liste ne doit alors pas servir).
    UnsupportedCriticalExtension,
    /// Un champ que `rustls-webpki` ne sait pas juger : liste indirecte
    /// (`indirectCRL`, entrée `certificateIssuer`), découpée par raisons
    /// (`onlySomeReasons`), point de distribution sans nom complet ou
    /// relatif à l'émetteur, liste de certificats d'attributs.
    UnsupportedScope,
    /// Un motif de révocation hors de RFC 5280, § 5.3.1.
    UnsupportedRevocationReason,
    /// Une liste du même émetteur (nom octet pour octet) couvre déjà le
    /// même champ : toutes deux sans point de distribution (complètes), ou
    /// toutes deux au même. `rustls-webpki` jugerait par la première
    /// trouvée ; plutôt que de deviner la plus récente, Tourmaline refuse :
    /// l'appelant ne donne que la dernière.
    Duplicate {
        /// Rang (à partir de 0, dans l'ordre des [`RevocationLists::add`])
        /// de la liste déjà gardée.
        first: usize,
    },
    /// Une liste complète (sans point de distribution) et une liste
    /// découpée (avec) du même émetteur : `rustls-webpki` sait juger
    /// chacune, mais toutes deux font autorité pour les certificats du
    /// point découpé, et il jugerait par la première dans l'ordre donné
    /// (`crl/mod.rs:133-136`). Refusé, quel que soit l'ordre : l'appelant
    /// donne soit la liste complète, soit les listes découpées.
    Overlapping {
        /// Rang de la liste déjà gardée.
        first: usize,
    },
}

impl CrlError {
    /// La raison d'un refus de `rustls-webpki` à l'analyse.
    fn from_webpki(error: &webpki::Error) -> Self {
        match error {
            webpki::Error::UnsupportedCrlVersion => Self::UnsupportedVersion,
            webpki::Error::UnsupportedDeltaCrl => Self::DeltaCrl,
            webpki::Error::UnsupportedCriticalExtension => Self::UnsupportedCriticalExtension,
            webpki::Error::UnsupportedIndirectCrl
            | webpki::Error::UnsupportedRevocationReasonsPartitioning
            | webpki::Error::UnsupportedCrlIssuingDistributionPoint => Self::UnsupportedScope,
            webpki::Error::UnsupportedRevocationReason => Self::UnsupportedRevocationReason,
            _ => Self::Malformed,
        }
    }
}

/// Un refus : quelle liste (son rang dans l'ordre des
/// [`RevocationLists::add`], à partir de 0, refusées comprises) et
/// pourquoi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlRefusal {
    /// Rang de la liste refusée.
    pub index: usize,
    /// Raison du refus.
    pub reason: CrlError,
}

/// Une liste gardée, et ce que la vérification en lira.
#[derive(Debug, Clone)]
struct Kept {
    der: CertificateRevocationListDer<'static>,
    index: usize,
    issuer: Vec<u8>,
    distribution_point: Option<Vec<u8>>,
    /// `thisUpdate`, en secondes depuis 1970.
    this_update: u64,
}

/// Les listes de révocation données au client, et la politique quand
/// aucune ne fait autorité.
#[derive(Debug, Clone)]
pub struct RevocationLists {
    kept: Vec<Kept>,
    /// Listes données, refusées comprises.
    given: usize,
    total: usize,
    /// Le premier refus : la configuration échoue tant qu'il y en a un.
    refusal: Option<CrlRefusal>,
    policy: RevocationPolicy,
}

impl RevocationLists {
    /// Aucune liste, sous la politique `policy`.
    #[must_use]
    pub fn new(policy: RevocationPolicy) -> Self {
        Self {
            kept: Vec::new(),
            given: 0,
            total: 0,
            refusal: None,
            policy,
        }
    }

    /// La politique quand aucune liste ne fait autorité.
    #[must_use]
    pub fn policy(&self) -> RevocationPolicy {
        self.policy
    }

    /// Ajoute la liste `der` (DER d'une `CertificateList`).
    ///
    /// # Errors
    /// [`CrlRefusal`] : la liste n'est pas gardée, et le premier refus est
    /// retenu ([`Self::refusal`]) : la configuration faite de ces listes
    /// échouera. Les listes suivantes sont encore jugées, pour que
    /// l'appelant puisse dire tous les refus.
    pub fn add(&mut self, der: &[u8]) -> Result<(), CrlRefusal> {
        let index = self.given;
        self.given = self.given.saturating_add(1);
        self.keep(der, index).map_err(|reason| {
            let refusal = CrlRefusal { index, reason };
            self.refusal.get_or_insert(refusal);
            refusal
        })
    }

    fn keep(&mut self, der: &[u8], index: usize) -> Result<(), CrlError> {
        if der.len() > MAX_CRL_LEN {
            return Err(CrlError::TooLarge);
        }
        let room = MAX_CRLS_TOTAL.saturating_sub(self.total);
        if self.kept.len() >= MAX_CRLS || der.len() > room {
            return Err(CrlError::Full);
        }
        // L'analyse même que fera le vérificateur de `rustls` : entête,
        // extensions, point de distribution et chaque entrée.
        let parsed = OwnedCertRevocationList::from_der(der)
            .map_err(|error| CrlError::from_webpki(&error))?;
        let parsed = CertRevocationList::from(parsed);
        let issuer = parsed.issuer().to_vec();
        let distribution_point = parsed.issuing_distribution_point().map(<[u8]>::to_vec);
        // Même émetteur : même champ (Duplicate), ou une complète et une
        // découpée qui se recouvrent (Overlapping) ; des points de
        // distribution différents restent permis. La raison ne dépend que
        // des deux listes, pas de leur ordre.
        for kept in self.kept.iter().filter(|kept| kept.issuer == issuer) {
            let first = kept.index;
            match (&kept.distribution_point, &distribution_point) {
                (a, b) if a == b => return Err(CrlError::Duplicate { first }),
                (None, _) | (_, None) => return Err(CrlError::Overlapping { first }),
                _ => {}
            }
        }
        // Lue par `rustls-webpki`, qui l'a donc trouvée valable : un échec
        // ici est un désaccord entre les deux lecteurs, refusé.
        let this_update = this_update(der).ok_or(CrlError::Malformed)?;
        self.kept.push(Kept {
            der: CertificateRevocationListDer::from(der.to_vec()),
            index,
            issuer,
            distribution_point,
            this_update,
        });
        self.total = self.total.saturating_add(der.len());
        Ok(())
    }

    /// Le premier refus, s'il y en a eu un.
    #[must_use]
    pub fn refusal(&self) -> Option<CrlRefusal> {
        self.refusal
    }

    /// Le nombre de listes gardées.
    #[must_use]
    pub fn len(&self) -> usize {
        self.kept.len()
    }

    /// Vrai si aucune liste n'est gardée.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// Les listes pour le vérificateur de `rustls`, et l'émetteur et la
    /// date d'émission de chacune.
    pub(crate) fn into_parts(self) -> (Vec<CertificateRevocationListDer<'static>>, Vec<Issued>) {
        self.kept
            .into_iter()
            .map(|kept| {
                (
                    kept.der,
                    Issued {
                        issuer: kept.issuer,
                        this_update: kept.this_update,
                    },
                )
            })
            .unzip()
    }
}

/// L'émetteur d'une liste gardée et sa date d'émission.
#[derive(Debug, Clone)]
pub(crate) struct Issued {
    /// Nom DER de l'émetteur.
    pub(crate) issuer: Vec<u8>,
    /// `thisUpdate`, en secondes depuis 1970.
    pub(crate) this_update: u64,
}

/// Un élément DER à étiquette d'un octet : (étiquette, contenu, reste).
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let len = bytes.iter().try_fold(0usize, |len, &b| {
            len.checked_mul(256)?.checked_add(usize::from(b))
        })?;
        (len, rest)
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// `thisUpdate` d'une liste que `rustls-webpki` a déjà lue, en secondes
/// depuis 1970 : `CertificateList` → `TBSCertList` → après la version,
/// l'algorithme et l'émetteur.
fn this_update(der: &[u8]) -> Option<u64> {
    let (_, list, _) = element(der)?;
    let (_, mut tbs, _) = element(list)?;
    for _ in 0..3 {
        tbs = element(tbs)?.2;
    }
    let (tag, time, _) = element(tbs)?;
    match tag {
        // UTCTime `AAMMJJhhmmssZ` : 1950 à 2049 (RFC 5280, § 4.1.2.5.1).
        0x17 => {
            let (yy, rest) = time.split_at_checked(2)?;
            let yy = digits(yy)?;
            let century = if yy < 50 { 2000 } else { 1900 };
            seconds(yy.checked_add(century)?, rest)
        }
        // GeneralizedTime `AAAAMMJJhhmmssZ`.
        0x18 => {
            let (yyyy, rest) = time.split_at_checked(4)?;
            seconds(digits(yyyy)?, rest)
        }
        _ => None,
    }
}

/// Le nombre décimal écrit par `text`, chiffres seulement.
fn digits(text: &[u8]) -> Option<u64> {
    text.iter().try_fold(0u64, |n, &c| {
        let d = char::from(c).to_digit(10)?;
        n.checked_mul(10)?.checked_add(u64::from(d))
    })
}

/// Secondes depuis 1970 de l'année `year` et de `MMJJhhmmssZ`.
fn seconds(year: u64, rest: &[u8]) -> Option<u64> {
    let [m0, m1, d0, d1, h0, h1, i0, i1, s0, s1, b'Z'] = *rest else {
        return None;
    };
    let month = digits(&[m0, m1])?;
    let day = digits(&[d0, d1])?;
    let hour = digits(&[h0, h1])?;
    let minute = digits(&[i0, i1])?;
    let second = digits(&[s0, s1])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    if day > days_in_month(year, month) {
        return None;
    }
    let days = days_since_epoch(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)
}

/// Vrai pour une année bissextile du calendrier grégorien.
fn leap(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Le nombre de jours du mois `month` (1 à 12) de `year`.
fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Jours depuis le 1er janvier 1970 (calendrier grégorien) ; `None` avant
/// 1970.
fn days_since_epoch(year: u64, month: u64, day: u64) -> Option<u64> {
    const BEFORE: [u64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let mut days = 0u64;
    for y in 1970..year {
        days = days.checked_add(if leap(y) { 366 } else { 365 })?;
    }
    if year < 1970 {
        return None;
    }
    let index = usize::try_from(month.checked_sub(1)?).ok()?;
    let mut before = *BEFORE.get(index)?;
    if month > 2 && leap(year) {
        before = before.checked_add(1)?;
    }
    days.checked_add(before)?.checked_add(day.checked_sub(1)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Une `CertificateList` réduite dont `thisUpdate` a l'étiquette `tag`.
    fn wrap(tag: u8, time: &[u8]) -> Vec<u8> {
        let tlv = |tag: u8, content: &[u8]| {
            let mut out = alloc::vec![tag, u8::try_from(content.len()).unwrap_or(0)];
            out.extend_from_slice(content);
            out
        };
        let tbs = [
            tlv(0x02, &[1]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            tlv(tag, time),
        ]
        .concat();
        tlv(0x30, &tlv(0x30, &tbs))
    }

    #[test]
    fn dates_are_read_as_seconds_since_1970() {
        let utc = |text: &[u8]| this_update(&wrap(0x17, text));
        let generalized = |text: &[u8]| this_update(&wrap(0x18, text));
        assert_eq!(utc(b"700101000000Z"), Some(0));
        assert_eq!(utc(b"261219000000Z"), Some(1_797_638_400));
        assert_eq!(utc(b"261219001001Z"), Some(1_797_639_001));
        assert_eq!(utc(b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(utc(b"960229235959Z"), Some(825_638_399));
        assert_eq!(generalized(b"20000229120000Z"), Some(951_825_600));
        assert_eq!(generalized(b"21000301000000Z"), Some(4_107_542_400));
        // Avant 1970, ou une forme fausse : rien.
        for bad in [
            &b"500101000000Z"[..],
            b"261319000000Z",
            b"261200000000Z",
            b"261219240000Z",
            b"261219006000Z",
            b"261219000060Z",
            b"2612190000Z",
            b"261219000000",
            b"26121900000xZ",
        ] {
            assert_eq!(utc(bad), None, "{bad:?}");
        }
        assert_eq!(generalized(b"19691231235959Z"), None);
        // Jours par mois et années bissextiles.
        assert_eq!(utc(b"240229000000Z"), Some(1_709_164_800));
        assert_eq!(generalized(b"20000229000000Z"), Some(951_782_400));
        for bad in [
            &b"260231000000Z"[..],
            b"260230000000Z",
            b"250229000000Z",
            b"260431000000Z",
            b"261131000000Z",
            b"261300000000Z",
            b"261219240000Z",
        ] {
            assert_eq!(utc(bad), None, "{bad:?}");
        }
        assert_eq!(generalized(b"21000229000000Z"), None);
        assert_eq!(this_update(&wrap(0x05, b"261219000000Z")), None);
    }

    #[test]
    fn lying_lengths_are_not_read() {
        assert_eq!(element(&[0x30, 0x85, 1, 1, 1, 1, 1]), None);
        assert_eq!(element(&[0x30, 0x80]), None);
        assert_eq!(element(&[0x30, 0x82, 0x01]), None);
        assert_eq!(element(&[0x30, 0x05, 1, 2]), None);
        assert_eq!(
            element(&[0x30, 0x81, 0x02, 7, 8, 9]),
            Some((0x30, &[7, 8][..], &[9][..]))
        );
        assert_eq!(
            element(&[0x04, 0x82, 0x00, 0x01, 7]),
            Some((0x04, &[7][..], &[][..]))
        );
    }
}
