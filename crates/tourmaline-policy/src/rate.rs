//! Seau à jetons, en entiers.

/// Un seau à jetons : `per_second` jetons par seconde, `burst` au plus en
/// réserve. Plein à la création. L'instant est donné par l'appelant, en
/// millisecondes ; une horloge qui recule ne remplit rien.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bucket {
    per_second: u64,
    /// Réserve la plus grande, en millièmes de jeton.
    cap: u64,
    /// Réserve, en millièmes de jeton.
    level: u64,
    last_ms: u64,
}

impl Bucket {
    /// Un seau plein à l'instant `now_ms`.
    #[must_use]
    pub const fn new(per_second: u64, burst: u64, now_ms: u64) -> Self {
        let cap = burst.saturating_mul(1000);
        Self {
            per_second,
            cap,
            level: cap,
            last_ms: now_ms,
        }
    }

    fn refill(&mut self, now_ms: u64) {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        self.level = self
            .level
            .saturating_add(elapsed.saturating_mul(self.per_second))
            .min(self.cap);
    }

    /// Prend `tokens` jetons, tous ou aucun.
    pub fn take(&mut self, now_ms: u64, tokens: u64) -> bool {
        self.refill(now_ms);
        let cost = tokens.saturating_mul(1000);
        if cost > self.level {
            return false;
        }
        self.level = self.level.saturating_sub(cost);
        true
    }

    /// Prend jusqu'à `wanted` jetons ; rend ce qui a été pris.
    pub fn take_up_to(&mut self, now_ms: u64, wanted: u64) -> u64 {
        self.refill(now_ms);
        let granted = wanted.min(self.level.checked_div(1000).unwrap_or(0));
        self.level = self.level.saturating_sub(granted.saturating_mul(1000));
        granted
    }
}
