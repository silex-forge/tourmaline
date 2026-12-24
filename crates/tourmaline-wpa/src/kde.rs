//! Données de clé du message 3 (IEEE 802.11, 12.7.2) : une suite
//! d'éléments (identifiant, longueur, contenu), dont l'élément RSN du point
//! d'accès et la KDE de la clé de groupe (GTK). Lecture bornée : un élément
//! qui déborde arrête la lecture.

use crate::rsn::RSNE_ID;

/// Identifiant des éléments propres à un fabricant, dont les KDE.
const VENDOR: u8 = 0xdd;
/// OUI et type de la KDE de la GTK (00-0F-AC:1).
const GTK_KDE: [u8; 4] = [0x00, 0x0f, 0xac, 1];

/// Ce que les données de clé contiennent.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyData<'a> {
    /// L'élément RSN entier (identifiant et longueur compris).
    pub rsne: Option<&'a [u8]>,
    /// L'indice et la clé de groupe.
    pub gtk: Option<(u8, &'a [u8])>,
}

impl core::fmt::Debug for KeyData<'_> {
    /// La clé de groupe n'est jamais montrée : son indice et sa longueur
    /// seulement, comme la longueur de l'élément RSN.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut shown = f.debug_struct("KeyData");
        match self.rsne {
            Some(element) => shown.field("rsne", &format_args!("<{} octets>", element.len())),
            None => shown.field("rsne", &format_args!("aucun")),
        };
        match self.gtk {
            Some((index, key)) => shown.field(
                "gtk",
                &format_args!("<indice {index}, {} octets>", key.len()),
            ),
            None => shown.field("gtk", &format_args!("aucune")),
        };
        shown.finish()
    }
}

/// Lit les données de clé déchiffrées `data`.
#[must_use]
pub fn parse_key_data(data: &[u8]) -> KeyData<'_> {
    let mut found = KeyData::default();
    let mut rest = data;
    while let [id, len, tail @ ..] = rest {
        let Some((body, next)) = tail.split_at_checked(usize::from(*len)) else {
            break;
        };
        match *id {
            RSNE_ID if found.rsne.is_none() => {
                found.rsne = rest.get(..usize::from(*len).saturating_add(2));
            }
            // Un élément propre de longueur nulle : début du remplissage.
            VENDOR if body.is_empty() => break,
            VENDOR if body.get(..4) == Some(&GTK_KDE) && found.gtk.is_none() => {
                if let (Some(flags), Some(key)) = (body.get(4), body.get(6..))
                    && !key.is_empty()
                {
                    found.gtk = Some((flags & 0b11, key));
                }
            }
            _ => {}
        }
        rest = next;
    }
    found
}
