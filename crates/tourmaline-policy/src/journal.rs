//! Le journal des refus : borné, sans contenu, partagé entre les
//! applications.

use alloc::collections::VecDeque;
use core::net::Ipv4Addr;

use crate::engine::{AppId, Code};
use crate::entry::{Direction, HostName, Protocol};

/// Entrées gardées par le journal ; les plus anciennes cèdent la place.
pub const JOURNAL_ENTRIES: usize = 256;

/// Entrées d'une même application dans le journal, au plus : aucune ne
/// peut en chasser les refus des autres.
pub const JOURNAL_PER_APP: usize = 32;

/// Durée d'agrégation des refus, et temps pendant lequel une entrée ne
/// peut pas être chassée par les refus suivants de la même application
/// (millisecondes).
const MINUTE_MS: u64 = 60_000;

/// Un refus. Jamais de contenu : qui, vers quoi, pourquoi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Instant du (premier) refus, en millisecondes.
    pub at_ms: u64,
    /// L'application.
    pub app: AppId,
    /// Le sens du geste refusé.
    pub direction: Direction,
    /// Le protocole, quand le geste en a un (pas une résolution).
    pub protocol: Option<Protocol>,
    /// L'adresse du pair, quand le geste en a une. Pour un refus entrant
    /// agrégé : celle du premier pair refusé.
    pub address: Option<Ipv4Addr>,
    /// Le port jugé (du pair pour `connect`, de la machine pour `listen`).
    pub port: Option<u16>,
    /// Le nom, pour une résolution refusée.
    pub name: Option<HostName>,
    /// La raison.
    pub code: Code,
    /// Nombre de refus que cette entrée résume.
    pub count: u32,
}

impl Record {
    /// Vrai si `other` est le même refus, à l'instant près : il s'ajoute
    /// alors au compte au lieu de faire une ligne. Un refus sortant est le
    /// même vers la même adresse ; un refus entrant, quel que soit le pair
    /// (un balayage vient de partout).
    fn is_like(&self, other: &Self) -> bool {
        self.app == other.app
            && self.direction == other.direction
            && self.protocol == other.protocol
            && self.port == other.port
            && self.code == other.code
            && self.name == other.name
            && self.address.is_some() == other.address.is_some()
            && (self.direction == Direction::Listen || self.address == other.address)
    }
}

/// L'anneau des refus.
#[derive(Debug, Default)]
pub(crate) struct Journal {
    records: VecDeque<Record>,
    lost: u64,
}

impl Journal {
    /// Ajoute un refus.
    ///
    /// - Les refus pareils d'une même minute ne font qu'une entrée, avec
    ///   leur compte : une rafale ne chasse pas le reste.
    /// - Une application n'a que [`JOURNAL_PER_APP`] entrées. Quand sa
    ///   part est pleine, son entrée la plus ancienne cède la place si
    ///   elle a plus d'une minute ; sinon le **nouveau** refus n'est pas
    ///   gardé : une application ne chasse pas les refus des autres
    ///   (faire varier le port ne sert à rien).
    /// - Quand tout l'anneau est plein, c'est l'application qui a le plus
    ///   d'entrées qui cède sa plus ancienne.
    ///
    /// **Une application peut toujours effacer ses propres lignes** : une
    /// minute passée, [`JOURNAL_PER_APP`] refus nouveaux remplacent toute
    /// sa part. Ce qu'elle ne peut pas, c'est le faire en silence : tout
    /// refus qui n'est pas ou n'est plus dans le journal — nouveau refus
    /// non gardé, ligne qui cède sa place, avec son compte — est compté
    /// perdu. Les comptes du journal et [`Self::lost`] font toujours le
    /// total des refus.
    pub(crate) fn push(&mut self, record: Record) {
        let same = self.records.iter_mut().rev().find(|known| {
            known.is_like(&record) && record.at_ms.saturating_sub(known.at_ms) < MINUTE_MS
        });
        if let Some(known) = same {
            known.count = known.count.saturating_add(record.count);
            return;
        }
        let held = |records: &VecDeque<Record>, app: AppId| {
            records.iter().filter(|known| known.app == app).count()
        };
        if held(&self.records, record.app) >= JOURNAL_PER_APP {
            let oldest = self
                .records
                .iter()
                .position(|known| known.app == record.app);
            let old_enough = oldest
                .and_then(|at| self.records.get(at))
                .is_some_and(|known| record.at_ms.saturating_sub(known.at_ms) >= MINUTE_MS);
            match oldest {
                Some(at) if old_enough => self.evict(at),
                _ => {
                    self.lost = self.lost.saturating_add(u64::from(record.count));
                    return;
                }
            }
        } else if self.records.len() >= JOURNAL_ENTRIES {
            let greediest = self
                .records
                .iter()
                .map(|known| known.app)
                .max_by_key(|app| held(&self.records, *app));
            let at = greediest
                .and_then(|app| self.records.iter().position(|known| known.app == app))
                .unwrap_or(0);
            self.evict(at);
        }
        self.records.push_back(record);
    }

    /// Ôte l'entrée de rang `at` et compte perdus les refus qu'elle
    /// résumait.
    fn evict(&mut self, at: usize) {
        if let Some(gone) = self.records.remove(at) {
            self.lost = self.lost.saturating_add(u64::from(gone.count));
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Record> {
        self.records.iter()
    }

    /// Refus qui ne sont pas, ou plus, dans le journal.
    pub(crate) const fn lost(&self) -> u64 {
        self.lost
    }
}
