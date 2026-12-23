//! L'empreinte mémoire des listes de révocation, mesurée (constat m3 de la
//! relecture de la 0.8.0) : 4 Mio de listes ([`MAX_CRLS_TOTAL`]) aux
//! entrées les plus petites que `rustls-webpki` accepte, puis aux entrées
//! d'un numéro de 16 octets (celui des autorités publiques), gardées par la
//! configuration du client.
//!
//! Mesure : la mémoire résidente du processus (`VmRSS` et `VmHWM` de
//! `/proc/self/status`), seul essai de ce binaire, donc seul fil qui
//! alloue. C'est une borne haute de ce que tiennent les listes :
//! l'allocateur de l'hôte peut garder des pages libérées. Les signatures
//! des listes sont fausses : la configuration ne les vérifie pas (c'est à
//! la poignée de main, avec la clé de l'émetteur).
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    missing_docs
)]

use std::sync::Arc;

use onyx_crypto::RandomError;
use onyx_rustls::SharedEntropy;
use tourmaline_tls::{
    MAX_CRL_LEN, MAX_CRLS_TOTAL, RevocationLists, RevocationPolicy, SecondsClock,
    client_config_with_revocation, public_roots,
};

/// Une source d'entropie qui ne sert pas : aucune poignée de main ici.
#[derive(Debug)]
struct NoEntropy;

impl SharedEntropy for NoEntropy {
    fn fill(&self, _dest: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError)
    }
}

static NO_ENTROPY: NoEntropy = NoEntropy;

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

/// Une liste de l'émetteur `issuer` d'au plus `size` octets, dont chaque
/// entrée a un numéro de `serial_len` octets (distincts), signature nulle.
fn crl(issuer: &str, size: usize, serial_len: usize, base: u64) -> (Vec<u8>, usize) {
    let algorithm = seq(&[&[0x06, 0x03, 0x2b, 0x65, 0x70]]);
    let name = seq(&[&der(
        0x31,
        &seq(&[
            &[0x06, 0x03, 0x55, 0x04, 0x03],
            &der(0x0c, issuer.as_bytes()),
        ]),
    )]);
    let entry_len = seq(&[
        &der(0x02, &vec![1; serial_len]),
        &der(0x17, b"261201000000Z"),
    ])
    .len();
    let count = (size - 512) / entry_len;
    let mut entries = Vec::with_capacity(count * entry_len);
    for n in 0..count as u64 {
        let number = (base + n).to_be_bytes();
        let mut serial = vec![0x01; serial_len];
        let tail = serial_len.min(8);
        serial[serial_len - tail..].copy_from_slice(&number[8 - tail..]);
        entries.extend(seq(&[&der(0x02, &serial), &der(0x17, b"261201000000Z")]));
    }
    let tbs = seq(&[
        &der(0x02, &[1]),
        &algorithm,
        &name,
        &der(0x17, b"261201000000Z"),
        &der(0x17, b"261226000000Z"),
        &der(0x30, &entries),
        &der(
            0xa0,
            &seq(&[&seq(&[
                &[0x06, 0x03, 0x55, 0x1d, 0x14],
                &der(0x04, &der(0x02, &[1])),
            ])]),
        ),
    ]);
    let signature = der(0x03, &[0u8; 65]);
    let list = seq(&[&tbs, &algorithm, &signature]);
    assert!(list.len() <= size, "{} > {size}", list.len());
    (list, count)
}

/// `VmRSS` et `VmHWM` du processus, en octets.
fn resident() -> (usize, usize) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let field = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|rest| {
                rest.trim()
                    .trim_end_matches(" kB")
                    .trim()
                    .parse::<usize>()
                    .unwrap()
                    * 1024
            })
            .unwrap()
    };
    (field("VmRSS:"), field("VmHWM:"))
}

/// Remet `VmHWM` à la mémoire résidente du moment.
fn reset_peak() {
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
}

/// Croissance de la mémoire résidente (gardée, au plus haut) quand la
/// configuration garde `lists`.
fn footprint(lists: &[Vec<u8>]) -> (usize, usize) {
    reset_peak();
    let (before, _) = resident();
    let mut revocation = RevocationLists::new(RevocationPolicy::Lenient);
    for list in lists {
        revocation.add(list).unwrap();
    }
    fn clock() -> Option<u64> {
        Some(1_797_638_400)
    }
    let roots = public_roots();
    let config = client_config_with_revocation(
        &NO_ENTROPY,
        Arc::new(SecondsClock(clock)),
        roots,
        revocation,
    )
    .unwrap();
    let (held, peak) = resident();
    drop(config);
    (held.saturating_sub(before), peak.saturating_sub(before))
}

/// La variable qui dit au processus enfant quel cas mesurer.
const CASE: &str = "TOURMALINE_MEMOIRE_NUMERO";

/// Mesure, dans ce processus, 4 Mio de listes aux numéros de `serial_len`
/// octets ; écrit la mesure.
fn measure(serial_len: usize) {
    const MIB: f64 = 1_048_576.0;
    let mut lists = Vec::new();
    let mut entries = 0;
    for index in 0..MAX_CRLS_TOTAL / MAX_CRL_LEN {
        let (list, count) = crl(
            &format!("Autorite {index}"),
            MAX_CRL_LEN,
            serial_len,
            (index as u64) << 32,
        );
        entries += count;
        lists.push(list);
    }
    let bytes: usize = lists.iter().map(Vec::len).sum();
    let (held, peak) = footprint(&lists);
    println!(
        "MESURE numéros de {serial_len} octets : {} listes, {bytes} octets DER ({:.2} Mio), \
         {entries} entrées ; gardé {:.1} Mio ({:.1}× le DER, {} o/entrée), au plus haut {:.1} Mio \
         PEAK={peak}",
        lists.len(),
        bytes as f64 / MIB,
        held as f64 / MIB,
        held as f64 / bytes as f64,
        held / entries,
        peak as f64 / MIB,
    );
}

#[test]
fn four_mebibytes_of_lists_measured() {
    if let Ok(serial_len) = std::env::var(CASE) {
        measure(serial_len.parse().unwrap());
        return;
    }
    // Chaque cas dans un processus neuf : l'allocateur de l'hôte garde les
    // pages libérées, un second cas dans le même processus les reprendrait
    // et paraîtrait plus petit (vu : 23 Mio au lieu de 35).
    for serial_len in [3, 16] {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "four_mebibytes_of_lists_measured", "--nocapture"])
            .env(CASE, serial_len.to_string())
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        let out = String::from_utf8(child.stdout).unwrap();
        let line = out.lines().find(|l| l.starts_with("MESURE")).unwrap();
        println!("{line}");
        let peak: usize = line.rsplit("PEAK=").next().unwrap().parse().unwrap();
        // La borne écrite dans la documentation (README, revocation.rs).
        assert!(peak < 40 << 20, "{line}");
    }
}
