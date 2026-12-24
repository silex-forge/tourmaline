//! Le résolveur DNS de Tourmaline (enregistrements A, RFC 1035) : la
//! question à envoyer et la lecture de la réponse. Rien ici ne touche au
//! réseau ; [`crate::Stack`] porte les datagrammes sur une socket UDP.
//!
//! Tout octet d'une réponse est hostile. Une réponse n'est **prise** que
//! si elle porte l'identifiant de la question et la question elle-même,
//! octet pour octet (casse des lettres mise à part) ; sinon elle est
//! ignorée et la question attend toujours — un « ce nom n'existe pas »
//! forgé sans connaître le nom ne la fait donc pas échouer. D'où vient le
//! datagramme (adresse et port du serveur interrogé) est jugé par
//! [`crate::Stack`], avant cette lecture.
//!
//! Bornes : un nom fait au plus 255 octets, suit au plus
//! [`MAX_POINTERS`] renvois de compression, tous vers l'arrière ; au plus
//! [`MAX_RECORDS`] enregistrements sont lus, [`MAX_ALIASES`] alias suivis,
//! [`MAX_ADDRESSES`] adresses rendues. Aucune boucle ne dépend d'un
//! compteur donné par le serveur sans plafond.

use alloc::vec::Vec;
use core::net::Ipv4Addr;

/// Adresses rendues au plus pour un nom.
pub const MAX_ADDRESSES: usize = 8;
/// Enregistrements de réponse lus au plus.
const MAX_RECORDS: usize = 32;
/// Renvois de compression suivis au plus dans un nom.
const MAX_POINTERS: usize = 16;
/// Alias (CNAME) suivis au plus.
const MAX_ALIASES: usize = 8;
/// Taille d'un nom sur le fil, au plus (RFC 1035, § 2.3.4).
const MAX_NAME: usize = 255;
/// Taille d'une étiquette, au plus.
const MAX_LABEL: usize = 63;
/// Taille de l'en-tête d'un message.
const HEADER: usize = 12;

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const CLASS_IN: u16 = 1;
/// Drapeaux : réponse (QR).
const FLAG_RESPONSE: u16 = 0x8000;
/// Drapeaux : code d'opération (0 = question ordinaire).
const FLAG_OPCODE: u16 = 0x7800;
/// Drapeaux : réponse tronquée.
const FLAG_TRUNCATED: u16 = 0x0200;
/// Drapeaux : récursion demandée.
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
/// Drapeaux : code de réponse.
const FLAG_RCODE: u16 = 0x000f;
/// Code de réponse : ce nom n'existe pas.
const RCODE_NAME_ERROR: u16 = 3;

/// Ce que dit une réponse prise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Les adresses du nom (aucune : le nom existe, sans adresse IPv4).
    Addresses(Vec<Ipv4Addr>),
    /// Ce nom n'existe pas.
    NoSuchName,
    /// Le serveur ne répond pas à la question (échec, refus, réponse
    /// tronquée ou mal formée) : en essayer un autre.
    Unusable,
}

/// La question « adresses IPv4 de `name` », d'identifiant `id` ; `None`
/// si le nom est vide, trop long ou porte autre chose que des lettres,
/// chiffres, tirets et soulignés ASCII. Les lettres partent en minuscules.
pub(crate) fn encode_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let mut out = Vec::with_capacity(HEADER.saturating_add(name.len()).saturating_add(6));
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RECURSION_DESIRED.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let len = u8::try_from(label.len()).ok()?;
        if len == 0 || usize::from(len) > MAX_LABEL {
            return None;
        }
        if !label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return None;
        }
        out.push(len);
        out.extend(label.bytes().map(|c| c.to_ascii_lowercase()));
    }
    out.push(0);
    if out.len().saturating_sub(HEADER) > MAX_NAME {
        return None;
    }
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(out)
}

/// Deux octets gros-boutistes à `at`.
fn be16(message: &[u8], at: usize) -> Option<u16> {
    let bytes = message.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(<[u8; 2]>::try_from(bytes).ok()?))
}

/// Le nom qui commence à `start`, décompressé et en minuscules (étiquettes
/// et zéro final), et la position qui le suit dans le message.
fn read_name(message: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut at = start;
    let mut after = None;
    let mut pointers = 0_usize;
    loop {
        let len = *message.get(at)?;
        match len & 0xc0 {
            0x00 if len == 0 => {
                name.push(0);
                let end = at.checked_add(1)?;
                return Some((name, after.unwrap_or(end)));
            }
            0x00 => {
                let from = at.checked_add(1)?;
                let to = from.checked_add(usize::from(len))?;
                let label = message.get(from..to)?;
                // Le zéro final compris : pas au-delà de 255 octets.
                if name.len().saturating_add(label.len()).saturating_add(2) > MAX_NAME {
                    return None;
                }
                name.push(len);
                name.extend(label.iter().map(u8::to_ascii_lowercase));
                at = to;
            }
            0xc0 => {
                let low = *message.get(at.checked_add(1)?)?;
                let target = usize::from(u16::from_be_bytes([len & 0x3f, low]));
                pointers = pointers.checked_add(1)?;
                // Vers l'arrière seulement, et pas sans fin.
                if target >= at || pointers > MAX_POINTERS {
                    return None;
                }
                after.get_or_insert(at.checked_add(2)?);
                at = target;
            }
            _ => return None,
        }
    }
}

/// Lit `response` comme réponse à `query` (la question envoyée, entière).
/// `None` : ce n'est pas la réponse à cette question (autre identifiant,
/// autre question, pas une réponse) — à ignorer, la question attend
/// encore.
pub(crate) fn parse_response(query: &[u8], response: &[u8]) -> Option<Answer> {
    let question = query.get(HEADER..)?;
    if response.get(..2)? != query.get(..2)? {
        return None;
    }
    let flags = be16(response, 2)?;
    if flags & FLAG_RESPONSE == 0 || flags & FLAG_OPCODE != 0 || be16(response, 4)? != 1 {
        return None;
    }
    let echoed = response.get(HEADER..query.len())?;
    if !echoed.eq_ignore_ascii_case(question) {
        return None;
    }
    // À partir d'ici, la réponse est celle de notre question.
    if flags & FLAG_TRUNCATED != 0 {
        return Some(Answer::Unusable);
    }
    match flags & FLAG_RCODE {
        0 => {}
        RCODE_NAME_ERROR => return Some(Answer::NoSuchName),
        _ => return Some(Answer::Unusable),
    }
    Some(read_answers(query, response).map_or(Answer::Unusable, Answer::Addresses))
}

/// Les adresses de la section de réponse ; `None` si elle est mal formée.
fn read_answers(query: &[u8], response: &[u8]) -> Option<Vec<Ipv4Addr>> {
    let (mut wanted, _) = read_name(query, HEADER)?;
    let count = usize::from(be16(response, 6)?).min(MAX_RECORDS);
    let mut at = query.len();
    let mut aliases = 0_usize;
    let mut found = Vec::new();
    for _ in 0..count {
        let (owner, fixed) = read_name(response, at)?;
        let kind = be16(response, fixed)?;
        let class = be16(response, fixed.checked_add(2)?)?;
        let len = usize::from(be16(response, fixed.checked_add(8)?)?);
        let data_at = fixed.checked_add(10)?;
        let end = data_at.checked_add(len)?;
        let data = response.get(data_at..end)?;
        if class == CLASS_IN && owner == wanted {
            if kind == TYPE_A {
                if let Ok(octets) = <[u8; 4]>::try_from(data)
                    && found.len() < MAX_ADDRESSES
                {
                    found.push(Ipv4Addr::from(octets));
                }
            } else if kind == TYPE_CNAME && aliases < MAX_ALIASES && found.is_empty() {
                let (target, after) = read_name(response, data_at)?;
                if after > end {
                    return None;
                }
                wanted = target;
                aliases = aliases.saturating_add(1);
            }
        }
        at = end;
    }
    Some(found)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "essais : données maîtrisées"
)]
mod tests {
    use super::*;
    use alloc::vec;

    const NAME: &str = "essai.silex";

    fn query() -> Vec<u8> {
        encode_query(0x1234, NAME).unwrap()
    }

    /// L'en-tête d'une réponse à `query` : `flags`, `answers` réponses, et
    /// la question recopiée.
    fn head(query: &[u8], flags: u16, answers: u16) -> Vec<u8> {
        let mut out = query[..2].to_vec();
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&answers.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&query[HEADER..]);
        out
    }

    /// Un enregistrement : `owner` (déjà sur le fil), type, données.
    fn record(owner: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 60]);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    /// Le renvoi vers le nom de la question.
    const TO_QUESTION: [u8; 2] = [0xc0, 0x0c];

    fn wire(name: &str) -> Vec<u8> {
        encode_query(0, name).unwrap()[HEADER..]
            .split_last_chunk::<4>()
            .unwrap()
            .0
            .to_vec()
    }

    #[test]
    fn a_question_is_encoded_as_rfc_1035_says() {
        let q = query();
        assert_eq!(&q[..HEADER], &[0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[HEADER..], b"\x05essai\x05silex\x00\x00\x01\x00\x01");
        assert_eq!(
            encode_query(1, "Essai.Silex."),
            Some(encode_query(1, NAME).unwrap())
        );
    }

    #[test]
    fn names_that_cannot_be_asked_are_refused() {
        let long_label = "a".repeat(64);
        let long_name = ["abcdefgh"; 32].join(".");
        for bad in [
            "",
            ".",
            "a..b",
            ".a",
            "a b",
            "é.fr",
            "a\0.fr",
            &long_label,
            &long_name,
        ] {
            assert_eq!(encode_query(1, bad), None, "{bad:?}");
        }
        assert!(encode_query(1, &"a".repeat(63)).is_some());
        assert!(encode_query(1, &["abcdefg"; 31].join(".")).is_some());
    }

    #[test]
    fn an_address_is_read_from_the_answer() {
        let q = query();
        let mut r = head(&q, 0x8180, 2);
        r.extend(record(&TO_QUESTION, TYPE_A, &[10, 0, 2, 42]));
        r.extend(record(&TO_QUESTION, TYPE_A, &[10, 0, 2, 43]));
        assert_eq!(
            parse_response(&q, &r),
            Some(Answer::Addresses(vec![
                Ipv4Addr::new(10, 0, 2, 42),
                Ipv4Addr::new(10, 0, 2, 43)
            ]))
        );
        // La casse de la question recopiée ne compte pas.
        let mut shouted = r.clone();
        shouted[HEADER + 1..HEADER + 6].make_ascii_uppercase();
        assert!(matches!(
            parse_response(&q, &shouted),
            Some(Answer::Addresses(found)) if found.len() == 2
        ));
    }

    #[test]
    fn aliases_are_followed_and_strangers_left_out() {
        let q = query();
        let mut r = head(&q, 0x8180, 4);
        // Une adresse pour un autre nom : pas la nôtre.
        r.extend(record(&wire("autre.silex"), TYPE_A, &[6, 6, 6, 6]));
        r.extend(record(&TO_QUESTION, TYPE_CNAME, &wire("vrai.silex")));
        r.extend(record(&wire("VRAI.silex"), TYPE_A, &[10, 0, 2, 7]));
        r.extend(record(&TO_QUESTION, TYPE_A, &[6, 6, 6, 6]));
        assert_eq!(
            parse_response(&q, &r),
            Some(Answer::Addresses(vec![Ipv4Addr::new(10, 0, 2, 7)]))
        );
    }

    #[test]
    fn what_is_not_our_answer_is_ignored() {
        let q = query();
        let good = {
            let mut r = head(&q, 0x8180, 1);
            r.extend(record(&TO_QUESTION, TYPE_A, &[10, 0, 2, 42]));
            r
        };
        assert!(parse_response(&q, &good).is_some());
        // Autre identifiant.
        let mut r = good.clone();
        r[1] ^= 1;
        assert_eq!(parse_response(&q, &r), None);
        // Une question, pas une réponse ; un autre code d'opération.
        for flags in [0x0180_u16, 0x8980] {
            let mut r = good.clone();
            r[2..4].copy_from_slice(&flags.to_be_bytes());
            assert_eq!(parse_response(&q, &r), None, "{flags:#06x}");
        }
        // Aucune question, ou deux.
        for count in [0_u8, 2] {
            let mut r = good.clone();
            r[5] = count;
            assert_eq!(parse_response(&q, &r), None);
        }
        // Une autre question, même sous un « nom inconnu ».
        let mut r = head(&q, 0x8183, 0);
        r[HEADER + 3] ^= 0x02;
        assert_eq!(parse_response(&q, &r), None);
        // Un autre type demandé.
        let mut r = good.clone();
        r[q.len() - 3] = 28;
        assert_eq!(parse_response(&q, &r), None);
        // Trop courte pour porter la question.
        assert_eq!(parse_response(&q, &good[..q.len() - 1]), None);
        assert_eq!(parse_response(&q, &[]), None);
    }

    #[test]
    fn failures_of_our_answer_are_told_apart() {
        let q = query();
        assert_eq!(
            parse_response(&q, &head(&q, 0x8183, 0)),
            Some(Answer::NoSuchName)
        );
        // Échec du serveur, refus, réponse tronquée.
        for flags in [0x8182_u16, 0x8185, 0x8380] {
            assert_eq!(
                parse_response(&q, &head(&q, flags, 0)),
                Some(Answer::Unusable),
                "{flags:#06x}"
            );
        }
        // Le nom existe, sans adresse IPv4.
        assert_eq!(
            parse_response(&q, &head(&q, 0x8180, 0)),
            Some(Answer::Addresses(vec![]))
        );
        // Une réponse annoncée et absente, une longueur qui ment.
        assert_eq!(
            parse_response(&q, &head(&q, 0x8180, 1)),
            Some(Answer::Unusable)
        );
        let mut r = head(&q, 0x8180, 1);
        r.extend(record(&TO_QUESTION, TYPE_A, &[10, 0, 2, 42]));
        let at = r.len() - 5;
        r[at] = 200;
        assert_eq!(parse_response(&q, &r), Some(Answer::Unusable));
    }

    #[test]
    fn compression_cannot_loop_nor_run_away() {
        let q = query();
        // Un renvoi vers lui-même, vers l'avant, puis une chaîne de renvois
        // qui revient sur ses pas.
        for owner in [
            vec![0xc0, (q.len()) as u8],
            vec![0xc0, (q.len() + 2) as u8],
            vec![0xff, 0xff],
            vec![0x80, 0x01],
            vec![0x40, 0x01],
        ] {
            let mut r = head(&q, 0x8180, 1);
            r.extend(record(&owner, TYPE_A, &[1, 2, 3, 4]));
            assert_eq!(
                parse_response(&q, &r),
                Some(Answer::Unusable),
                "{owner:02x?}"
            );
        }
        // Étiquettes puis renvoi vers ces mêmes étiquettes : le nom
        // grandirait sans fin ; la borne de 255 octets l'arrête.
        let mut r = head(&q, 0x8180, 1);
        let start = r.len();
        r.extend_from_slice(&[1, b'a']);
        r.extend(record(&[1, b'b', 0xc0, start as u8], TYPE_A, &[1, 2, 3, 4]));
        let _ = parse_response(&q, &r);
        let mut looping = head(&q, 0x8180, 1);
        let at = looping.len();
        looping.extend_from_slice(&[1, b'a', 0xc0, at as u8]);
        assert_eq!(read_name(&looping, at + 2), None);
        // Plus de MAX_POINTERS renvois en chaîne, tous vers l'arrière.
        let mut chain = vec![0_u8];
        for hop in 0..=MAX_POINTERS {
            let target = if hop == 0 { 0 } else { 1 + 2 * (hop - 1) };
            chain.extend_from_slice(&[0xc0, target as u8]);
        }
        assert_eq!(read_name(&chain, chain.len() - 2), None);
        assert!(read_name(&chain, chain.len() - 4).is_some());
    }

    #[test]
    fn counts_from_the_server_are_capped() {
        let q = query();
        let mut r = head(&q, 0x8180, u16::MAX);
        for n in 0..40_u8 {
            r.extend(record(&TO_QUESTION, TYPE_A, &[10, 0, 0, n]));
        }
        let Some(Answer::Addresses(found)) = parse_response(&q, &r) else {
            panic!("réponse refusée");
        };
        assert_eq!(found.len(), MAX_ADDRESSES);
        // Une chaîne d'alias plus longue que la borne : sans adresse.
        let mut r = head(&q, 0x8180, 12);
        let mut owner = wire(NAME);
        for n in 0..11_u8 {
            let next = wire(&alloc::format!("a{n}.silex"));
            r.extend(record(&owner, TYPE_CNAME, &next));
            owner = next;
        }
        r.extend(record(&owner, TYPE_A, &[1, 2, 3, 4]));
        assert_eq!(parse_response(&q, &r), Some(Answer::Addresses(vec![])));
    }

    /// Générateur déterministe (xorshift64*).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }
    }

    #[test]
    fn mutated_answers_never_panic_and_stay_bounded() {
        // Graine fixe : une réponse valable (alias, adresses, renvois),
        // abîmée de une à huit façons — octet changé, renvoi posé, coupe,
        // répétition. Aucune panique, aucune boucle (l'essai finit),
        // jamais plus d'adresses que la borne ; et toute réponse prise
        // porte l'identifiant et la question.
        // Sous Miri : moins de tirages, mêmes chemins (les huit sortes de
        // dégât sortent dès les premières centaines).
        let rounds = if cfg!(miri) { 300 } else { 200_000 };
        let q = query();
        let mut valid = head(&q, 0x8180, 4);
        valid.extend(record(&TO_QUESTION, TYPE_CNAME, &wire("vrai.silex")));
        let alias_at = valid.len() - wire("vrai.silex").len();
        valid.extend(record(&[0xc0, alias_at as u8], TYPE_A, &[10, 0, 2, 7]));
        valid.extend(record(&wire("vrai.silex"), TYPE_A, &[10, 0, 2, 8]));
        valid.extend(record(&TO_QUESTION, TYPE_A, &[10, 0, 2, 9]));
        assert_eq!(
            parse_response(&q, &valid),
            Some(Answer::Addresses(vec![
                Ipv4Addr::new(10, 0, 2, 7),
                Ipv4Addr::new(10, 0, 2, 8)
            ]))
        );
        let mut rng = Rng(0x5112_e42d_0bad_cafe);
        let mut taken = 0_u32;
        for _ in 0..rounds {
            let mut r = valid.clone();
            for _ in 0..=rng.below(8) {
                if r.is_empty() {
                    break;
                }
                let at = rng.below(r.len());
                match rng.below(8) {
                    0 => r[at] = rng.next() as u8,
                    1 => r[at] ^= 1 << rng.below(8),
                    2 => r[at] = 0xc0,
                    3 => r[at] = 0xff,
                    4 => r.truncate(at),
                    5 => {
                        let piece = r[at..].to_vec();
                        r.extend_from_slice(&piece);
                    }
                    6 => {
                        r.insert(at, rng.next() as u8);
                    }
                    _ => {
                        r.remove(at);
                    }
                }
            }
            match parse_response(&q, &r) {
                None => {}
                Some(answer) => {
                    taken += 1;
                    assert_eq!(r[..2], q[..2]);
                    assert!(r[HEADER..q.len()].eq_ignore_ascii_case(&q[HEADER..]));
                    if let Answer::Addresses(found) = answer {
                        assert!(found.len() <= MAX_ADDRESSES);
                    }
                }
            }
        }
        // Le générateur atteint bien les deux issues.
        assert!(taken > rounds / 50, "{taken}");
    }

    #[test]
    fn random_bytes_never_panic() {
        let rounds = if cfg!(miri) { 300 } else { 100_000 };
        let q = query();
        let mut rng = Rng(0x0dd5_ba11_f00d_5eed);
        for _ in 0..rounds {
            let len = rng.below(600);
            let mut r: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // Une fois sur deux, l'en-tête et la question justes : la
            // lecture des enregistrements reçoit le hasard.
            if rng.below(2) == 0 {
                let mut prefixed = head(&q, 0x8180, rng.next() as u16);
                prefixed.append(&mut r);
                r = prefixed;
            }
            let _ = parse_response(&q, &r);
            let _ = read_name(&r, rng.below(r.len().max(1)));
        }
    }
}
