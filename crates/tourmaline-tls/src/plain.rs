//! Le texte clair en attente d'une session : ce que l'application a écrit
//! et qui n'est pas encore chiffré, ce qui est déchiffré et pas encore lu.
//! Un mot de passe ou une clé d'API y passe ; chaque octet est donc effacé
//! dès qu'il a servi, et tout le tampon à la libération.
//!
//! Le tampon garde ses octets sur toute son étendue (`bytes`), la partie
//! vivante en tête (`len`) : au-delà, tout est à zéro — c'est l'invariant
//! que les essais vérifient. Quand il grandit, l'ancienne étendue est
//! effacée avant d'être rendue au tas.
//!
//! Limite : `rustls` tient aussi du texte clair le temps d'un
//! enregistrement, dans ses propres tampons, hors de portée d'ici.

use alloc::vec;
use alloc::vec::Vec;

use zeroize::Zeroize;

/// Du texte clair en attente.
pub(crate) struct Plain {
    /// Toute l'étendue du tampon ; à zéro au-delà de `len`.
    bytes: Vec<u8>,
    /// Octets vivants, en tête.
    len: usize,
}

impl Plain {
    pub(crate) const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Les `n` premiers octets en attente (moins s'il y en a moins).
    pub(crate) fn head(&self, n: usize) -> &[u8] {
        self.bytes.get(..n.min(self.len)).unwrap_or(&[])
    }

    /// Ajoute `more` à la fin.
    pub(crate) fn push(&mut self, more: &[u8]) {
        let needed = self.len.saturating_add(more.len());
        if needed > self.bytes.len() {
            // Une étendue neuve (au moins le double, pour ne pas recopier
            // à chaque ajout) ; l'ancienne est effacée avant d'être rendue.
            let mut grown = vec![0; needed.max(self.bytes.len().saturating_mul(2))];
            if let (Some(to), Some(from)) = (grown.get_mut(..self.len), self.bytes.get(..self.len))
            {
                to.copy_from_slice(from);
            }
            self.bytes.as_mut_slice().zeroize();
            self.bytes = grown;
        }
        if let Some(room) = self.bytes.get_mut(self.len..needed) {
            room.copy_from_slice(more);
            self.len = needed;
        }
    }

    /// Retire les `n` premiers octets (ils ont servi) ; la place qu'ils
    /// laissent est effacée.
    pub(crate) fn consume(&mut self, n: usize) {
        let n = n.min(self.len);
        let rest = self.len.saturating_sub(n);
        self.bytes.copy_within(n..self.len, 0);
        if let Some(dead) = self.bytes.get_mut(rest..self.len) {
            dead.zeroize();
        }
        self.len = rest;
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        self.bytes.as_mut_slice().zeroize();
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]
mod tests {
    use super::*;

    /// Tout ce qui n'est plus vivant est à zéro.
    fn nothing_dead_remains(plain: &Plain) {
        assert!(
            plain.bytes[plain.len..].iter().all(|byte| *byte == 0),
            "du texte clair reste après les {} octets vivants : {:?}",
            plain.len,
            plain.bytes
        );
    }

    #[test]
    fn what_is_pushed_comes_back_in_order() {
        let mut plain = Plain::new();
        assert!(plain.is_empty());
        plain.push(b"mot de ");
        plain.push(b"passe");
        assert_eq!(plain.len(), 12);
        assert_eq!(plain.head(3), b"mot");
        assert_eq!(plain.head(64), b"mot de passe");
        plain.consume(7);
        assert_eq!(plain.head(64), b"passe");
        plain.push(b" 2");
        assert_eq!(plain.head(64), b"passe 2");
        plain.consume(64);
        assert!(plain.is_empty());
        assert_eq!(plain.head(64), b"");
    }

    #[test]
    fn consumed_bytes_are_wiped() {
        // m9 : `Vec::drain` décalait le reste et laissait, au-delà de la
        // longueur, une copie du texte clair déjà servi.
        let mut plain = Plain::new();
        plain.push(&[0xa7; 40]);
        plain.consume(10);
        nothing_dead_remains(&plain);
        assert_eq!(plain.head(64), &[0xa7; 30]);
        plain.consume(30);
        nothing_dead_remains(&plain);
        assert!(plain.bytes.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn growing_keeps_the_content_and_the_invariant() {
        let mut plain = Plain::new();
        for round in 0..20_u8 {
            plain.push(&[round.wrapping_add(1); 37]);
            nothing_dead_remains(&plain);
            if round % 3 == 0 {
                plain.consume(11);
                nothing_dead_remains(&plain);
            }
        }
        assert_eq!(plain.len(), 20 * 37 - 7 * 11);
        assert_eq!(plain.head(usize::MAX).last(), Some(&20));
    }
}
