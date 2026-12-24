//! Le moteur : refus par défaut, codes stables, quotas, taux, journal.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use std::net::Ipv4Addr;

use tourmaline_policy::{
    AppId, AppPolicy, Bucket, Code, Direction, Engine, Entry, HostName, JOURNAL_ENTRIES,
    JOURNAL_PER_APP, Limits, MAX_ADDRESSES, MAX_ENTRIES, MAX_NAME_LIFE_MS, MAX_NAMES, MAX_PEERS,
    MAX_PENDING_RESOLVES, MIN_NAME_LIFE_MS, PolicyError, Protocol, RESOLVE_BURST,
    RESOLVES_PER_SECOND, Restriction, Scope, parse_list,
};

use Protocol::{Tcp, Udp};

const SSH: AppId = AppId(7);
const SSHD: AppId = AppId(8);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const NEIGHBOUR: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
const SELF: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);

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

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

fn rounds(host: usize) -> usize {
    if cfg!(miri) { host / 100 } else { host }
}

fn policy(list: &str) -> AppPolicy {
    AppPolicy::new(parse_list(list).unwrap())
}

/// Des bornes larges, pour les essais dont elles ne sont pas le sujet :
/// 64 prises, et la part d'un pair aussi grande que le taux commun.
const ROOMY: Limits = Limits {
    sockets_total: 64,
    inbound_per_peer: u16::MAX,
    ..Limits::DEFAULT
};

/// Prises qu'ouvre [`with_sockets`] : de quoi écouter sans compter.
const OPENED: u16 = 8;

/// Donne à `engine` l'application `id`, seize prises permises, dont
/// [`OPENED`] déjà ouvertes (une écoute tient une prise ouverte).
fn with_sockets(engine: &mut Engine, id: AppId, list: &str) {
    let mut app = policy(list);
    app.sockets = 16;
    let protocol = app.entries.first().map(Entry::protocol);
    engine.add(0, id, app).unwrap();
    if let Some(protocol) = protocol {
        for _ in 0..OPENED {
            engine.open(0, id, protocol).unwrap();
        }
    }
}

/// Un moteur aux bornes larges, avec une application et ses prises.
fn engine(id: AppId, list: &str) -> Engine {
    let mut engine = Engine::new(ROOMY);
    with_sockets(&mut engine, id, list);
    engine
}

#[test]
fn without_a_policy_everything_is_refused_and_written() {
    let mut engine = Engine::new(Limits::DEFAULT);
    assert_eq!(engine.open(1, SSH, Tcp), Err(Code::Direction));
    assert_eq!(
        engine.connect(2, SSH, Tcp, PUBLIC, 22),
        Err(Code::Direction)
    );
    assert_eq!(engine.send_to(3, SSH, PUBLIC, 53), Err(Code::Direction));
    assert_eq!(engine.listen(4, SSH, Tcp, 22), Err(Code::Direction));
    assert_eq!(
        engine.inbound(5, SSH, Tcp, 22, PUBLIC, true),
        Err(Code::Direction)
    );
    assert_eq!(engine.resolve(6, SSH, "exemple.org"), Err(Code::Name));
    assert_eq!(engine.bytes(7, SSH, 100), 0);
    assert_eq!(engine.journal().count(), 6);
    // Une application sans entrée : pareil.
    let mut engine = self::engine(SSH, "[]");
    assert_eq!(engine.open(1, SSH, Tcp), Err(Code::Direction));
    assert_eq!(
        engine.connect(2, SSH, Tcp, PUBLIC, 22),
        Err(Code::Direction)
    );
    assert_eq!(engine.resolve(6, SSH, "exemple.org"), Err(Code::Name));
    // Et la politique d'une autre ne sert à personne.
    let mut engine = self::engine(SSH, "[connect tcp 22 internet]");
    assert_eq!(
        engine.connect(2, SSHD, Tcp, PUBLIC, 22),
        Err(Code::Direction)
    );
    assert_eq!(engine.connect(2, SSH, Tcp, PUBLIC, 22), Ok(()));
}

#[test]
fn the_ssh_client_of_the_design_reaches_port_22_and_nothing_else() {
    let mut engine = engine(SSH, "[connect tcp 22 internet, connect tcp 22 local]");
    assert_eq!(engine.open(0, SSH, Tcp), Ok(()));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Ok(()));
    assert_eq!(engine.connect(0, SSH, Tcp, NEIGHBOUR, 22), Ok(()));
    assert_eq!(engine.journal().count(), 0, "rien d'accordé n'est écrit");
    // Chaque critère a son code, dans l'ordre : sens, protocole, port, portée.
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Err(Code::Direction));
    assert_eq!(
        engine.inbound(0, SSH, Tcp, 22, PUBLIC, true),
        Err(Code::Direction)
    );
    assert_eq!(engine.open(0, SSH, Udp), Err(Code::Protocol));
    assert_eq!(engine.connect(0, SSH, Udp, PUBLIC, 22), Err(Code::Protocol));
    assert_eq!(engine.send_to(0, SSH, PUBLIC, 22), Err(Code::Protocol));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 80), Err(Code::Port));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 21), Err(Code::Port));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 23), Err(Code::Port));
    assert_eq!(engine.connect(0, SSH, Tcp, SELF, 22), Err(Code::Scope));
    assert_eq!(
        engine.connect(0, SSH, Tcp, Ipv4Addr::BROADCAST, 22),
        Err(Code::Scope)
    );
    // Tout refus est écrit ; deux refus pareils (UDP vers le même pair et
    // le même port, par `connect` puis `send_to`) font une ligne de deux.
    assert_eq!(engine.journal().count(), 9);
    assert_eq!(
        engine.journal().map(|record| record.count).sum::<u32>(),
        10,
        "tout refus est compté"
    );
}

#[test]
fn one_entry_must_cover_the_whole_gesture() {
    // Le port d'une entrée et la portée d'une autre ne s'additionnent pas.
    let mut engine = engine(
        SSH,
        "[connect tcp 22 local, connect tcp 443 internet, connect udp 53 loopback, listen tcp 8000-8010 local]",
    );
    assert_eq!(engine.connect(0, SSH, Tcp, NEIGHBOUR, 22), Ok(()));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 443), Ok(()));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Err(Code::Scope));
    assert_eq!(
        engine.connect(0, SSH, Tcp, NEIGHBOUR, 443),
        Err(Code::Scope)
    );
    assert_eq!(engine.connect(0, SSH, Tcp, NEIGHBOUR, 53), Err(Code::Port));
    assert_eq!(engine.send_to(0, SSH, SELF, 53), Ok(()));
    assert_eq!(engine.send_to(0, SSH, NEIGHBOUR, 53), Err(Code::Scope));
    assert_eq!(engine.send_to(0, SSH, SELF, 22), Err(Code::Port));
    // Une entrée d'écoute ne permet pas de connecter, ni l'inverse.
    assert_eq!(
        engine.connect(0, SSH, Tcp, NEIGHBOUR, 8000),
        Err(Code::Port)
    );
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Err(Code::Port));
    assert_eq!(engine.listen(0, SSH, Udp, 8000), Err(Code::Protocol));
    assert_eq!(engine.listen(0, SSH, Tcp, 8010), Ok(()));
}

#[test]
fn the_codes_are_stable() {
    let table = [
        (Code::Port, 1, "net.refused.port"),
        (Code::Scope, 2, "net.refused.scope"),
        (Code::Direction, 3, "net.refused.direction"),
        (Code::Protocol, 4, "net.refused.protocol"),
        (Code::Quota, 5, "net.refused.quota"),
        (Code::Rate, 6, "net.refused.rate"),
        (Code::Name, 7, "net.refused.name"),
        (Code::Revoked, 8, "net.refused.revoked"),
        (Code::InUse, 9, "net.refused.in_use"),
    ];
    assert_eq!(Code::ALL.to_vec(), table.map(|(code, _, _)| code).to_vec());
    for (code, number, name) in table {
        assert_eq!(code.number(), number);
        assert_eq!(code.as_str(), name);
        assert_eq!(Code::from_number(number), Some(code));
    }
    for unknown in [0, 10, 255] {
        assert_eq!(Code::from_number(unknown), None);
    }
}

/// Demande `name` et donne la réponse `addresses` : ce que fait `reseau`
/// autour d'une question au DNS.
fn answer(
    engine: &mut Engine,
    now: u64,
    id: AppId,
    name: &str,
    addresses: &[Ipv4Addr],
    ttl_ms: Option<u64>,
) -> HostName {
    let name = engine.resolve(now, id, name).unwrap();
    assert!(engine.resolved(now, id, &name, addresses, ttl_ms));
    name
}

#[test]
fn names_open_only_what_they_resolved_to_and_only_for_a_time() {
    let mut engine = engine(SSH, "[connect tcp 22 hosts(git.exemple.org, b.test)]");
    let other = Ipv4Addr::new(93, 184, 216, 35);
    // Avant toute résolution, rien.
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Err(Code::Scope));
    // Un nom hors de la liste ne se résout pas ; un nom mal formé non plus.
    assert_eq!(engine.resolve(0, SSH, "ailleurs.test"), Err(Code::Name));
    assert_eq!(engine.resolve(0, SSH, "git..exemple.org"), Err(Code::Name));
    let journal: Vec<_> = engine.journal().collect();
    assert_eq!(journal[1].name.as_ref().unwrap().as_str(), "ailleurs.test");
    assert_eq!(
        (journal[1].protocol, journal[1].address, journal[1].port),
        (None, None, None)
    );
    assert_eq!(journal[2].name, None, "un nom mal formé n'est pas gardé");
    // Le nom de la liste, quelle que soit la casse.
    let name = engine.resolve(1_000, SSH, "Git.Exemple.ORG.").unwrap();
    assert_eq!(name.as_str(), "git.exemple.org");
    assert_eq!(
        engine.connect(1_000, SSH, Tcp, PUBLIC, 22),
        Err(Code::Scope)
    );
    assert!(engine.resolved(1_000, SSH, &name, &[PUBLIC], Some(300_000)));
    assert_eq!(engine.connect(1_000, SSH, Tcp, PUBLIC, 22), Ok(()));
    assert_eq!(engine.connect(1_000, SSH, Tcp, other, 22), Err(Code::Scope));
    assert_eq!(engine.connect(1_000, SSH, Tcp, PUBLIC, 80), Err(Code::Port));
    // Jusqu'à la fin de sa vie, pas après.
    assert_eq!(engine.connect(301_000, SSH, Tcp, PUBLIC, 22), Ok(()));
    assert_eq!(
        engine.connect(301_001, SSH, Tcp, PUBLIC, 22),
        Err(Code::Scope)
    );
    // Une nouvelle réponse remplace l'ancienne.
    answer(
        &mut engine,
        400_000,
        SSH,
        "git.exemple.org",
        &[other],
        Some(300_000),
    );
    assert_eq!(engine.connect(400_000, SSH, Tcp, other, 22), Ok(()));
    assert_eq!(
        engine.connect(400_000, SSH, Tcp, PUBLIC, 22),
        Err(Code::Scope)
    );
    // Ce qu'un nom a rendu ne sert pas aux autres applications.
    engine
        .add(0, SSHD, policy("[connect tcp 22 hosts(git.exemple.org)]"))
        .unwrap();
    assert_eq!(
        engine.connect(400_000, SSHD, Tcp, other, 22),
        Err(Code::Scope)
    );
    // Ni une réponse que personne n'a demandée : ni pour un nom que
    // l'entrée ne nomme pas, ni pour un nom permis mais pas en cours.
    let stray = HostName::new("ailleurs.test").unwrap();
    assert!(!engine.resolved(400_000, SSH, &stray, &[PUBLIC], Some(300_000)));
    assert!(!engine.resolved(400_000, SSH, &name, &[PUBLIC], Some(300_000)));
    assert!(!engine.resolved(400_000, AppId(99), &name, &[PUBLIC], None));
    assert_eq!(
        engine.connect(400_000, SSH, Tcp, PUBLIC, 22),
        Err(Code::Scope)
    );
    assert_eq!(engine.connect(400_000, SSH, Tcp, other, 22), Ok(()));
}

#[test]
fn a_name_never_opens_the_local_network_the_loopback_or_a_broadcast() {
    // P1 de la relecture : qui tient le nom, ou qui répond au DNS,
    // choisit ce qu'il rend. Les six adresses de la relecture.
    let inside = [
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(169, 254, 1, 1),
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(255, 255, 255, 255),
        Ipv4Addr::new(224, 0, 0, 1),
    ];
    let more = [
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(240, 0, 0, 1),
    ];
    let mut engine = engine(SSH, "[connect tcp 1-65535 hosts(git.exemple.org)]");
    let mut all = inside.to_vec();
    all.extend_from_slice(&more);
    for (now, address) in (0_u64..).step_by(1_000).zip(all.iter().copied()) {
        answer(&mut engine, now, SSH, "git.exemple.org", &[address], None);
        assert_eq!(
            engine.connect(now, SSH, Tcp, address, 22),
            Err(Code::Scope),
            "{address}"
        );
        // Mêlée à une adresse publique : la publique seule est suivie.
        let now = now + 500;
        answer(
            &mut engine,
            now,
            SSH,
            "git.exemple.org",
            &[address, PUBLIC],
            None,
        );
        assert_eq!(engine.connect(now, SSH, Tcp, PUBLIC, 22), Ok(()));
        assert_eq!(
            engine.connect(now, SSH, Tcp, address, 22),
            Err(Code::Scope),
            "{address}"
        );
    }
    // Des adresses refusées ne prennent pas la place des bonnes.
    let mut junk = vec![Ipv4Addr::new(127, 0, 0, 1); 2 * MAX_ADDRESSES];
    junk.push(PUBLIC);
    answer(&mut engine, 100_000, SSH, "git.exemple.org", &junk, None);
    assert_eq!(engine.connect(100_000, SSH, Tcp, PUBLIC, 22), Ok(()));
}

#[test]
fn a_name_opens_the_internet_only_whatever_else_is_granted() {
    // Seconde relecture, N1 : avec `connect tcp 22 local` et
    // `connect tcp 443 hosts(x)`, un DNS menteur ouvrait 192.168.1.1:443 —
    // la portée de l'entrée `local` s'unissait au port de l'entrée par
    // nom. Un nom n'ouvre que l'internet ; une adresse locale ne s'ouvre
    // que par une entrée qui la donne elle-même, à **son** port.
    let router = Ipv4Addr::new(192, 168, 1, 1);
    let mut lied = engine(
        SSH,
        "[connect tcp 22 local, connect tcp 443 hosts(x.exemple.test)]",
    );
    answer(&mut lied, 0, SSH, "x.exemple.test", &[router, PUBLIC], None);
    assert_eq!(lied.connect(0, SSH, Tcp, router, 443), Err(Code::Scope));
    assert_eq!(lied.connect(0, SSH, Tcp, router, 22), Ok(()));
    assert_eq!(lied.connect(0, SSH, Tcp, PUBLIC, 443), Ok(()));
    let nas = Ipv4Addr::new(192, 168, 1, 50);
    for (list, reached) in [
        ("[connect tcp 445 hosts(nas.home.arpa)]", false),
        (
            "[connect tcp 445 hosts(nas.home.arpa), connect tcp 22 local]",
            false,
        ),
        (
            "[connect tcp 445 hosts(nas.home.arpa), connect tcp 22 ranges(192.168.1.0/24)]",
            false,
        ),
        // L'entrée qui donne l'adresse elle-même, à ce port : oui.
        ("[connect tcp 445 local]", true),
        (
            "[connect tcp 445 hosts(nas.home.arpa), connect tcp 445 ranges(192.168.1.0/24)]",
            true,
        ),
        (
            "[connect tcp 445 hosts(nas.home.arpa), connect tcp 22 ranges(192.168.2.0/24)]",
            false,
        ),
        (
            "[connect tcp 445 hosts(nas.home.arpa), connect udp 22 local]",
            false,
        ),
        (
            "[connect tcp 445 hosts(nas.home.arpa), listen tcp 22 local]",
            false,
        ),
        (
            "[connect tcp 445 hosts(nas.home.arpa), connect tcp 22 internet]",
            false,
        ),
    ] {
        let mut engine = engine(SSH, list);
        answer(&mut engine, 0, SSH, "nas.home.arpa", &[nas], None);
        assert_eq!(
            engine.connect(0, SSH, Tcp, nas, 445).is_ok(),
            reached,
            "{list}"
        );
    }
    // Même avec une entrée qui les donne, ni la boucle, ni la diffusion,
    // ni le réseau local ne passent par un nom.
    let list = "[connect tcp 445 hosts(nas.home.arpa), connect tcp 22 local, \
        connect tcp 22 loopback, connect tcp 22 ranges(255.255.255.255/32, 224.0.0.0/4)]";
    let mut engine = engine(SSH, list);
    let never = [
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(255, 255, 255, 255),
        Ipv4Addr::new(224, 0, 0, 1),
    ];
    let mut addresses = never.to_vec();
    addresses.push(nas);
    answer(&mut engine, 0, SSH, "nas.home.arpa", &addresses, None);
    for address in never {
        assert_eq!(
            engine.connect(0, SSH, Tcp, address, 445),
            Err(Code::Scope),
            "{address}"
        );
        assert_eq!(
            engine.connect(0, SSH, Tcp, address, 22),
            Ok(()),
            "{address}"
        );
    }
    assert_eq!(engine.connect(0, SSH, Tcp, nas, 445), Err(Code::Scope));
    assert_eq!(engine.connect(0, SSH, Tcp, nas, 22), Ok(()));
}

#[test]
fn the_life_of_a_name_is_bounded_both_ways() {
    let mut engine = engine(SSH, "[connect tcp 22 hosts(a.test)]");
    answer(&mut engine, 10, SSH, "a.test", &[PUBLIC], Some(0));
    assert_eq!(
        engine.connect(10 + MIN_NAME_LIFE_MS, SSH, Tcp, PUBLIC, 22),
        Ok(())
    );
    assert_eq!(
        engine.connect(11 + MIN_NAME_LIFE_MS, SSH, Tcp, PUBLIC, 22),
        Err(Code::Scope)
    );
    // Durée inconnue (la pile ne la donne pas encore) : la plus courte.
    answer(&mut engine, 100_000, SSH, "a.test", &[PUBLIC], None);
    assert_eq!(
        engine.connect(100_000 + MIN_NAME_LIFE_MS, SSH, Tcp, PUBLIC, 22),
        Ok(())
    );
    assert_eq!(
        engine.connect(100_001 + MIN_NAME_LIFE_MS, SSH, Tcp, PUBLIC, 22),
        Err(Code::Scope)
    );
    let later = 10_000_000;
    answer(&mut engine, later, SSH, "a.test", &[PUBLIC], Some(u64::MAX));
    assert_eq!(
        engine.connect(later + MAX_NAME_LIFE_MS, SSH, Tcp, PUBLIC, 22),
        Ok(())
    );
    assert_eq!(
        engine.connect(later + 1 + MAX_NAME_LIFE_MS, SSH, Tcp, PUBLIC, 22),
        Err(Code::Scope)
    );
    // Au bout du temps, rien ne déborde.
    answer(
        &mut engine,
        u64::MAX,
        SSH,
        "a.test",
        &[PUBLIC],
        Some(u64::MAX),
    );
    assert_eq!(engine.connect(u64::MAX, SSH, Tcp, PUBLIC, 22), Ok(()));
}

#[test]
fn only_so_many_names_and_addresses_are_kept() {
    let names: Vec<String> = (0..8).map(|i| format!("n{i}.test")).collect();
    let mut engine = Engine::new(Limits::DEFAULT);
    let mut app = policy(&format!(
        "[connect tcp 22 hosts({}), connect tcp 80 internet]",
        names.join(", ")
    ));
    app.connects_per_second = u16::MAX;
    engine.add(0, SSH, app).unwrap();
    // Le port 22 n'est ouvert que par les noms.
    let at = |i: u8, j: u8| Ipv4Addr::new(93, 184, i, j);
    let many: Vec<Ipv4Addr> = (0..12).map(|j| at(0, j)).collect();
    answer(&mut engine, 0, SSH, &names[0], &many, None);
    for (j, address) in many.iter().enumerate() {
        let kept = j < MAX_ADDRESSES;
        assert_eq!(
            engine.connect(0, SSH, Tcp, *address, 22).is_ok(),
            kept,
            "{j}"
        );
    }
    // Seize noms retenus (d'autres noms, permis par `internet`) : le plus
    // ancien — le premier — est oublié au dix-septième. Une résolution par
    // seconde : le taux n'est pas le sujet ici.
    let mut now = 0;
    for i in 1..MAX_NAMES {
        now += 1_000;
        answer(
            &mut engine,
            now,
            SSH,
            &format!("autre{i}.test"),
            &[at(1, 1)],
            None,
        );
    }
    assert_eq!(
        engine.connect(now, SSH, Tcp, at(0, 0), 22),
        Ok(()),
        "seize tiennent"
    );
    now += 1_000;
    answer(&mut engine, now, SSH, "dernier.test", &[at(1, 1)], None);
    assert_eq!(
        engine.connect(now, SSH, Tcp, at(0, 0), 22),
        Err(Code::Scope)
    );
    // Redonner un nom connu ne chasse personne.
    let mut engine = self::engine(
        SSH,
        &format!("[connect tcp 22 hosts({})]", names.join(", ")),
    );
    answer(&mut engine, 0, SSH, &names[0], &[at(0, 0)], None);
    let mut now = 0;
    for _ in 0..2 * MAX_NAMES {
        now += 1_000;
        answer(&mut engine, now, SSH, &names[1], &[at(1, 1)], None);
    }
    assert_eq!(engine.connect(now, SSH, Tcp, at(0, 0), 22), Ok(()));
}

#[test]
fn a_name_is_resolved_only_by_who_may_reach_it() {
    for (list, name, allowed) in [
        ("[connect tcp 22 internet]", "a.test", true),
        ("[connect tcp 22 ranges(0.0.0.0/0)]", "a.test", true),
        ("[connect tcp 22 hosts(a.test)]", "a.test", true),
        ("[connect tcp 22 hosts(b.test)]", "a.test", false),
        ("[connect tcp 22 loopback]", "a.test", false),
        ("[connect tcp 22 ranges(10.0.0.0/8)]", "a.test", false),
        ("[listen tcp 22 internet]", "a.test", false),
        (
            "[listen tcp 22 local, connect tcp 22 loopback]",
            "a.test",
            false,
        ),
        // P2 : qui n'a que le réseau local ne résout que des noms locaux.
        ("[connect udp 5353 local]", "a.test", false),
        ("[connect udp 5353 local]", "secret.pirate.example", false),
        ("[connect udp 5353 local]", "imprimante", false),
        ("[connect udp 5353 local]", "local", false),
        ("[connect udp 5353 local]", "pas-local", false),
        ("[connect udp 5353 local]", "home.arpa", false),
        ("[connect udp 5353 local]", "x.local.pirate.example", false),
        ("[connect udp 5353 local]", "imprimante.local", true),
        ("[connect udp 5353 local]", "Imprimante.LOCAL.", true),
        ("[connect udp 5353 local]", "nas.home.arpa", true),
        ("[connect udp 5353 local]", "a.b.home.arpa", true),
        ("[listen udp 5353 local]", "imprimante.local", false),
        ("[connect udp 5353 loopback]", "imprimante.local", false),
    ] {
        let mut engine = engine(SSH, list);
        assert_eq!(
            engine.resolve(0, SSH, name).is_ok(),
            allowed,
            "{list} {name}"
        );
        assert_eq!(engine.journal().count(), usize::from(!allowed), "{list}");
        assert_eq!(engine.resolutions(SSH), u64::from(allowed), "{list}");
    }
}

#[test]
fn resolutions_are_paced_bounded_and_counted() {
    // P2 : mille noms publics distincts demandés au même instant par une
    // application qui a l'internet — le canal demeure, mais borné, compté
    // et journalisé.
    let mut engine = engine(SSH, "[connect tcp 443 internet]");
    let mut granted = 0;
    for i in 0..1_000 {
        match engine.resolve(0, SSH, &format!("secret{i}.pirate.example")) {
            Ok(_) => granted += 1,
            Err(code) => assert_eq!(code, Code::Quota, "{i}"),
        }
    }
    assert_eq!(granted, MAX_PENDING_RESOLVES);
    assert_eq!(engine.resolutions(SSH), 2);
    // Chaque refus est écrit, avec le nom ; la part de l'application dans
    // le journal est bornée, le reste est compté.
    let refused = 1_000 - MAX_PENDING_RESOLVES;
    let kept = engine.journal().count();
    assert_eq!(kept, JOURNAL_PER_APP);
    assert_eq!(engine.journal_lost(), (refused - kept) as u64);
    let first = engine.journal().next().unwrap();
    assert_eq!(
        first.name.as_ref().unwrap().as_str(),
        "secret2.pirate.example"
    );
    // Les questions finies rendent leur place : par une réponse, par un
    // échec ; pas celle d'une autre application, ni d'un autre nom.
    let mut engine = self::engine(SSH, "[connect tcp 443 internet]");
    let a = engine.resolve(0, SSH, "a.test").unwrap();
    let b = engine.resolve(0, SSH, "b.test").unwrap();
    assert_eq!(engine.resolve(0, SSH, "c.test"), Err(Code::Quota));
    engine.unresolved(AppId(99), &a);
    engine.unresolved(SSH, &HostName::new("c.test").unwrap());
    assert_eq!(engine.resolve(0, SSH, "c.test"), Err(Code::Quota));
    engine.unresolved(SSH, &a);
    let c = engine.resolve(0, SSH, "c.test").unwrap();
    assert_eq!(engine.resolve(0, SSH, "d.test"), Err(Code::Quota));
    assert!(engine.resolved(0, SSH, &b, &[PUBLIC], None));
    engine.unresolved(SSH, &c);
    // Le taux : une rafale, puis tant par seconde.
    let mut engine = self::engine(SSH, "[connect tcp 443 internet]");
    let ask = |engine: &mut Engine, now: u64| {
        let verdict = engine.resolve(now, SSH, "a.test");
        if let Ok(name) = &verdict {
            engine.unresolved(SSH, name);
        }
        verdict.map(|_| ())
    };
    for i in 0..RESOLVE_BURST {
        assert_eq!(ask(&mut engine, 0), Ok(()), "{i}");
    }
    assert_eq!(ask(&mut engine, 0), Err(Code::Rate));
    assert_eq!(ask(&mut engine, 499), Err(Code::Rate));
    assert_eq!(ask(&mut engine, 500), Ok(()));
    assert_eq!(ask(&mut engine, 500), Err(Code::Rate));
    let mut in_ten_seconds = 0;
    for now in (1_000..=11_000).step_by(10) {
        in_ten_seconds += u32::from(ask(&mut engine, now).is_ok());
    }
    assert_eq!(in_ten_seconds, 10 * u32::from(RESOLVES_PER_SECOND) + 1);
    assert_eq!(
        engine.resolutions(SSH),
        u64::from(RESOLVE_BURST) + 1 + u64::from(in_ten_seconds)
    );
    // Un refus par le taux ne prend pas de place en cours ; une question
    // en trop ne prend pas de jeton.
    let mut engine = self::engine(SSH, "[connect tcp 443 internet]");
    engine.resolve(0, SSH, "a.test").unwrap();
    engine.resolve(0, SSH, "b.test").unwrap();
    for _ in 0..100 {
        assert_eq!(engine.resolve(0, SSH, "c.test"), Err(Code::Quota));
    }
    engine.unresolved(SSH, &HostName::new("a.test").unwrap());
    assert!(engine.resolve(0, SSH, "c.test").is_ok());
    // Une application coupée oublie ses questions.
    engine.restrict(
        0,
        SSH,
        Restriction {
            cut: true,
            ..Restriction::default()
        },
    );
    let c = HostName::new("c.test").unwrap();
    assert!(!engine.resolved(0, SSH, &c, &[PUBLIC], None));
    engine.restrict(0, SSH, Restriction::default());
    assert!(!engine.resolved(0, SSH, &c, &[PUBLIC], None));
    assert!(engine.resolve(0, SSH, "c.test").is_ok());
}

#[test]
fn sockets_are_counted_per_application_and_in_all() {
    let mut engine = Engine::new(Limits {
        sockets_total: 4,
        ..Limits::DEFAULT
    });
    engine
        .add(0, SSH, policy("[connect tcp 22 internet]"))
        .unwrap();
    let mut wide = policy("[listen tcp 22 local]");
    wide.sockets = 8;
    engine.add(0, SSHD, wide).unwrap();
    for _ in 0..2 {
        assert_eq!(engine.open(0, SSH, Tcp), Ok(()));
    }
    assert_eq!(
        engine.open(0, SSH, Tcp),
        Err(Code::Quota),
        "deux par défaut"
    );
    assert_eq!(engine.open_sockets(SSH), 2);
    assert_eq!(engine.open(0, SSHD, Tcp), Ok(()));
    assert_eq!(engine.open(0, SSHD, Tcp), Ok(()));
    assert_eq!(
        engine.open(0, SSHD, Tcp),
        Err(Code::Quota),
        "quatre en tout"
    );
    assert_eq!(engine.open_sockets(SSHD), 2);
    // Rendre une prise en redonne une, à qui la demande.
    engine.release(SSH);
    assert_eq!(engine.open_sockets(SSH), 1);
    assert_eq!(engine.open(0, SSHD, Tcp), Ok(()));
    assert_eq!(engine.open(0, SSH, Tcp), Err(Code::Quota));
    // Rendre ce qu'on n'a pas ne donne rien à personne.
    let mut engine = Engine::new(Limits {
        sockets_total: 1,
        ..Limits::DEFAULT
    });
    engine
        .add(0, SSH, policy("[connect tcp 22 internet]"))
        .unwrap();
    engine
        .add(0, SSHD, policy("[listen tcp 22 local]"))
        .unwrap();
    assert_eq!(engine.open(0, SSH, Tcp), Ok(()));
    engine.release(SSHD);
    engine.release(AppId(99));
    assert_eq!(engine.open(0, SSHD, Tcp), Err(Code::Quota));
    assert_eq!(engine.open_sockets(SSHD), 0);
    assert_eq!(engine.open_sockets(AppId(99)), 0);
    // Un refus ne compte pas de prise.
    assert_eq!(engine.open(0, SSHD, Udp), Err(Code::Protocol));
    engine.release(SSH);
    assert_eq!(engine.open(0, SSHD, Tcp), Ok(()));
}

#[test]
fn a_policy_is_taken_once_and_within_bounds() {
    let mut engine = Engine::new(Limits::DEFAULT);
    let entry = Entry::parse("connect tcp 22 internet").unwrap();
    assert_eq!(
        engine.add(0, SSH, AppPolicy::new(vec![entry.clone(); MAX_ENTRIES + 1])),
        Err(PolicyError::TooManyEntries)
    );
    assert_eq!(
        engine.connect(0, SSH, Tcp, PUBLIC, 22),
        Err(Code::Direction)
    );
    assert_eq!(
        engine.add(0, SSH, AppPolicy::new(vec![entry; MAX_ENTRIES])),
        Ok(())
    );
    assert_eq!(
        engine.add(0, SSH, policy("[connect tcp 80 internet]")),
        Err(PolicyError::Known)
    );
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 80), Err(Code::Port));
    let defaults = policy("[]");
    assert_eq!(
        (
            defaults.sockets,
            defaults.rate,
            defaults.connects_per_second
        ),
        (2, None, 10)
    );
    // P9 : les quotas par défaut tiennent dans les quatre places TCP de
    // la pile, et une application seule ne les prend pas toutes.
    assert_eq!(Limits::DEFAULT.sockets_total, 4);
    assert!(defaults.sockets < Limits::DEFAULT.sockets_total);
}

#[test]
fn new_connections_are_paced() {
    let mut engine = engine(SSH, "[connect tcp 22 internet, connect udp 53 internet]");
    for _ in 0..10 {
        assert_eq!(engine.connect(5_000, SSH, Tcp, PUBLIC, 22), Ok(()));
    }
    assert_eq!(engine.connect(5_000, SSH, Tcp, PUBLIC, 22), Err(Code::Rate));
    assert_eq!(engine.connect(5_099, SSH, Tcp, PUBLIC, 22), Err(Code::Rate));
    assert_eq!(engine.connect(5_100, SSH, Tcp, PUBLIC, 22), Ok(()));
    assert_eq!(engine.connect(5_100, SSH, Tcp, PUBLIC, 22), Err(Code::Rate));
    // Un refus de politique ne coûte pas de jeton ; un datagramme non plus.
    assert_eq!(engine.connect(5_200, SSH, Tcp, PUBLIC, 80), Err(Code::Port));
    for _ in 0..50 {
        assert_eq!(engine.send_to(5_200, SSH, PUBLIC, 53), Ok(()));
    }
    assert_eq!(engine.connect(5_200, SSH, Tcp, PUBLIC, 22), Ok(()));
    // La réserve ne dépasse jamais une seconde.
    for _ in 0..10 {
        assert_eq!(engine.connect(900_000, SSH, Tcp, PUBLIC, 22), Ok(()));
    }
    assert_eq!(
        engine.connect(900_000, SSH, Tcp, PUBLIC, 22),
        Err(Code::Rate)
    );
    // Le taux est celui de l'application, pas du voisin.
    engine
        .add(900_000, SSHD, policy("[connect tcp 22 internet]"))
        .unwrap();
    assert_eq!(engine.connect(900_000, SSHD, Tcp, PUBLIC, 22), Ok(()));
}

#[test]
fn what_comes_in_is_judged_by_port_peer_and_pace() {
    let mut engine = engine(
        SSHD,
        "[listen tcp 22 local, listen udp 5353 ranges(192.168.1.0/24)]",
    );
    // Sans écoute en cours, rien n'entre, même sur un port permis.
    assert_eq!(
        engine.inbound(0, SSHD, Tcp, 22, NEIGHBOUR, true),
        Err(Code::Port)
    );
    assert_eq!(engine.listen(0, SSHD, Tcp, 22), Ok(()));
    assert_eq!(engine.listen(0, SSHD, Udp, 5353), Ok(()));
    assert_eq!(engine.inbound(0, SSHD, Tcp, 22, NEIGHBOUR, true), Ok(()));
    assert_eq!(
        engine.inbound(0, SSHD, Tcp, 22, PUBLIC, true),
        Err(Code::Scope)
    );
    assert_eq!(
        engine.inbound(0, SSHD, Tcp, 23, NEIGHBOUR, true),
        Err(Code::Port)
    );
    assert_eq!(
        engine.inbound(0, SSHD, Udp, 22, NEIGHBOUR, false),
        Err(Code::Port)
    );
    assert_eq!(engine.inbound(0, SSHD, Udp, 5353, NEIGHBOUR, false), Ok(()));
    assert_eq!(
        engine.inbound(0, SSHD, Udp, 5353, Ipv4Addr::new(192, 168, 2, 20), false),
        Err(Code::Scope)
    );
    // Dix nouvelles connexions par seconde et par écoute.
    for _ in 0..9 {
        assert_eq!(engine.inbound(0, SSHD, Tcp, 22, NEIGHBOUR, true), Ok(()));
    }
    assert_eq!(
        engine.inbound(0, SSHD, Tcp, 22, NEIGHBOUR, true),
        Err(Code::Rate)
    );
    assert_eq!(engine.inbound(100, SSHD, Tcp, 22, NEIGHBOUR, true), Ok(()));
    // Ce qui n'est pas une arrivée nouvelle ne coûte rien.
    for _ in 0..100 {
        assert_eq!(
            engine.inbound(100, SSHD, Udp, 5353, NEIGHBOUR, false),
            Ok(())
        );
        assert_eq!(engine.inbound(100, SSHD, Tcp, 22, NEIGHBOUR, false), Ok(()));
    }
    // Un refus de portée non plus.
    for _ in 0..30 {
        assert_eq!(
            engine.inbound(5_000, SSHD, Tcp, 22, PUBLIC, true),
            Err(Code::Scope)
        );
    }
    assert_eq!(
        engine.inbound(5_000, SSHD, Tcp, 22, NEIGHBOUR, true),
        Ok(())
    );
    // L'écoute cesse : plus rien n'entre. Elle reprend : son taux est neuf.
    engine.unlisten(SSHD, Udp, 22);
    engine.unlisten(SSHD, Tcp, 5353);
    assert_eq!(
        engine.inbound(5_000, SSHD, Tcp, 22, NEIGHBOUR, false),
        Ok(())
    );
    engine.unlisten(SSHD, Tcp, 22);
    assert_eq!(
        engine.inbound(5_000, SSHD, Tcp, 22, NEIGHBOUR, true),
        Err(Code::Port)
    );
    assert_eq!(
        engine.inbound(5_000, SSHD, Udp, 5353, NEIGHBOUR, false),
        Ok(())
    );
    assert_eq!(engine.listen(5_000, SSHD, Tcp, 22), Ok(()));
    assert_eq!(
        engine.listen(5_000, SSHD, Tcp, 22),
        Err(Code::InUse),
        "un port n'a qu'une écoute"
    );
    for _ in 0..10 {
        assert_eq!(
            engine.inbound(5_000, SSHD, Tcp, 22, NEIGHBOUR, true),
            Ok(())
        );
    }
    assert_eq!(
        engine.inbound(5_000, SSHD, Tcp, 22, NEIGHBOUR, true),
        Err(Code::Rate)
    );
}

#[test]
fn listens_on_one_port_are_told_apart_by_protocol() {
    let mut engine = engine(SSHD, "[listen tcp 53 54 local, listen udp 53 local]");
    engine.listen(0, SSHD, Tcp, 53).unwrap();
    engine.listen(0, SSHD, Udp, 53).unwrap();
    engine.listen(0, SSHD, Tcp, 54).unwrap();
    for (protocol, port) in [(Tcp, 53), (Udp, 53), (Tcp, 54)] {
        assert_eq!(
            engine.inbound(0, SSHD, protocol, port, NEIGHBOUR, false),
            Ok(())
        );
    }
    // Écouter deux fois est refusé et ne change rien : rendre l'écoute
    // une fois suffit, et ne touche pas aux autres.
    assert_eq!(engine.listen(0, SSHD, Tcp, 53), Err(Code::InUse));
    for (protocol, port) in [(Tcp, 53), (Udp, 53), (Tcp, 54)] {
        assert_eq!(
            engine.inbound(0, SSHD, protocol, port, NEIGHBOUR, false),
            Ok(())
        );
    }
    engine.unlisten(SSHD, Tcp, 53);
    assert_eq!(
        engine.inbound(0, SSHD, Tcp, 53, NEIGHBOUR, false),
        Err(Code::Port)
    );
    assert_eq!(engine.inbound(0, SSHD, Udp, 53, NEIGHBOUR, false), Ok(()));
    assert_eq!(engine.inbound(0, SSHD, Tcp, 54, NEIGHBOUR, false), Ok(()));
}

#[test]
fn arrivals_are_paced_in_all_too() {
    let mut engine = Engine::new(Limits {
        inbound_total: 25,
        ..ROOMY
    });
    with_sockets(&mut engine, SSHD, "[listen tcp 1-10 local]");
    for port in 1..=3 {
        assert_eq!(engine.listen(0, SSHD, Tcp, port), Ok(()));
    }
    let mut granted = 0;
    for port in [1, 2, 3] {
        for _ in 0..10 {
            if engine.inbound(0, SSHD, Tcp, port, NEIGHBOUR, true).is_ok() {
                granted += 1;
            }
        }
    }
    assert_eq!(granted, 25, "dix par écoute, vingt-cinq en tout");
    assert_eq!(engine.inbound(0, SSHD, Tcp, 3, NEIGHBOUR, false), Ok(()));
    assert_eq!(engine.inbound(100, SSHD, Tcp, 3, NEIGHBOUR, true), Ok(()));
    assert_eq!(
        engine.inbound(100, SSHD, Tcp, 3, NEIGHBOUR, true),
        Err(Code::Rate)
    );
    assert_eq!(Limits::DEFAULT.sockets_total, 4);
    assert_eq!(Limits::DEFAULT.inbound_per_listen, 10);
    assert_eq!(Limits::DEFAULT.inbound_total, 50);
    assert_eq!(Limits::DEFAULT.inbound_per_peer, 3);
}

#[test]
fn one_peer_does_not_close_a_listen_to_the_others() {
    // P11 : une machine du réseau local qui envoie des `SYN` épuisait le
    // taux de l'écoute (10 par seconde) et fermait SSH aux autres.
    let flooder = Ipv4Addr::new(192, 168, 1, 66);
    let mut engine = Engine::new(Limits {
        sockets_total: 64,
        ..Limits::DEFAULT
    });
    with_sockets(&mut engine, SSHD, "[listen tcp 22 local]");
    engine.listen(0, SSHD, Tcp, 22).unwrap();
    let mut granted = 0;
    for _ in 0..1_000 {
        granted += u32::from(engine.inbound(0, SSHD, Tcp, 22, flooder, true).is_ok());
    }
    assert_eq!(granted, 3, "sa part, pas plus");
    // Les autres entrent : chacun sa part, jusqu'au taux de l'écoute.
    assert_eq!(engine.inbound(0, SSHD, Tcp, 22, NEIGHBOUR, true), Ok(()));
    let mut others = 1;
    for last in 100..120_u8 {
        let peer = Ipv4Addr::new(192, 168, 1, last);
        others += u32::from(engine.inbound(0, SSHD, Tcp, 22, peer, true).is_ok());
    }
    assert_eq!(granted + others, 10, "le taux de l'écoute tient toujours");
    // La part se refait au rythme de la part, pas plus vite.
    assert_eq!(engine.inbound(1_000, SSHD, Tcp, 22, flooder, true), Ok(()));
    let mut again = 1;
    for _ in 0..1_000 {
        again += u32::from(engine.inbound(1_000, SSHD, Tcp, 22, flooder, true).is_ok());
    }
    assert_eq!(again, 3);
    // Ce qui n'est pas une arrivée nouvelle ne coûte rien à personne.
    for _ in 0..100 {
        assert_eq!(engine.inbound(1_000, SSHD, Tcp, 22, flooder, false), Ok(()));
    }
    // Les pairs suivis sont bornés : le moins récent cède sa place, et
    // un pair revenu repart avec une part neuve — jamais plus que le taux
    // de l'écoute et le taux commun, qui restent.
    let mut engine = Engine::new(Limits {
        sockets_total: 64,
        inbound_per_listen: u16::MAX,
        inbound_total: u16::MAX,
        inbound_per_peer: 1,
    });
    with_sockets(&mut engine, SSHD, "[listen tcp 22 local]");
    engine.listen(0, SSHD, Tcp, 22).unwrap();
    let peer = |i: usize| Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8);
    for i in 0..MAX_PEERS {
        assert_eq!(
            engine.inbound(i as u64, SSHD, Tcp, 22, peer(i), true),
            Ok(())
        );
    }
    let now = MAX_PEERS as u64;
    for i in 0..MAX_PEERS {
        assert_eq!(
            engine.inbound(now, SSHD, Tcp, 22, peer(i), true),
            Err(Code::Rate),
            "{i} est suivi"
        );
    }
    // Un pair de plus : le moins récemment vu lui cède sa place — s'il
    // revient, il repart avec une part neuve, et les autres restent
    // suivis.
    assert_eq!(engine.inbound(now, SSHD, Tcp, 22, peer(999), true), Ok(()));
    assert_eq!(
        engine.inbound(now, SSHD, Tcp, 22, peer(999), true),
        Err(Code::Rate)
    );
    let forgotten = (0..MAX_PEERS)
        .filter(|i| engine.inbound(now, SSHD, Tcp, 22, peer(*i), true).is_ok())
        .count();
    assert!(forgotten >= 1, "la table des pairs est bornée");
    assert_eq!(MAX_PEERS, 16);
    // « Le moins récemment vu » : un pair qui revient, même refusé, est
    // vu de nouveau — un pair qui insiste ne se fait pas oublier pour
    // retrouver une part neuve.
    let mut engine = Engine::new(Limits {
        sockets_total: 64,
        inbound_per_listen: u16::MAX,
        inbound_total: u16::MAX,
        inbound_per_peer: 1,
    });
    with_sockets(&mut engine, SSHD, "[listen tcp 22 local]");
    engine.listen(0, SSHD, Tcp, 22).unwrap();
    for i in 0..MAX_PEERS {
        assert_eq!(
            engine.inbound(i as u64, SSHD, Tcp, 22, peer(i), true),
            Ok(())
        );
    }
    let insisting = engine.inbound(500, SSHD, Tcp, 22, peer(0), true);
    assert_eq!(insisting, Err(Code::Rate));
    assert_eq!(engine.inbound(500, SSHD, Tcp, 22, peer(999), true), Ok(()));
    assert_eq!(
        engine.inbound(500, SSHD, Tcp, 22, peer(0), true),
        Err(Code::Rate),
        "celui qui insiste est toujours suivi"
    );
    assert_eq!(
        engine.inbound(500, SSHD, Tcp, 22, peer(1), true),
        Ok(()),
        "c'est le moins récemment vu qui a cédé"
    );
}

#[test]
fn a_port_has_one_listen_and_a_listen_holds_a_socket() {
    // P10 : deux applications, ou deux prises, obtenaient le même port ;
    // les écoutes n'étaient bornées par rien.
    let mut engine = Engine::new(Limits::DEFAULT);
    engine
        .add(
            0,
            SSHD,
            policy("[listen tcp 22 2222 local, listen udp 22 local]"),
        )
        .unwrap();
    engine.add(0, SSH, policy("[listen tcp 22 local]")).unwrap();
    // Sans prise ouverte, pas d'écoute.
    assert_eq!(engine.listen(0, SSHD, Tcp, 22), Err(Code::Quota));
    assert_eq!(engine.open(0, SSHD, Tcp), Ok(()));
    assert_eq!(engine.listen(0, SSHD, Tcp, 22), Ok(()));
    // Le même port : ni par la même application, ni par une autre.
    assert_eq!(engine.open(0, SSH, Tcp), Ok(()));
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Err(Code::InUse));
    assert_eq!(engine.open(0, SSHD, Tcp), Ok(()));
    assert_eq!(engine.listen(0, SSHD, Tcp, 22), Err(Code::InUse));
    // Un autre protocole est un autre port.
    assert_eq!(engine.listen(0, SSHD, Udp, 22), Ok(()));
    // Une écoute par prise ouverte : la troisième n'a pas de prise.
    assert_eq!(engine.listen(0, SSHD, Tcp, 2222), Err(Code::Quota));
    // Le refus de la politique passe avant : il ne dit rien des autres.
    assert_eq!(engine.listen(0, SSH, Tcp, 2222), Err(Code::Port));
    assert_eq!(engine.listen(0, SSH, Udp, 22), Err(Code::Protocol));
    // L'écoute de l'autre ne laisse rien entrer chez qui ne l'a pas.
    assert_eq!(
        engine.inbound(0, SSH, Tcp, 22, NEIGHBOUR, true),
        Err(Code::Port)
    );
    assert_eq!(engine.inbound(0, SSHD, Tcp, 22, NEIGHBOUR, true), Ok(()));
    // L'écoute rendue, le port est libre pour l'autre.
    engine.unlisten(SSH, Tcp, 22);
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Err(Code::InUse));
    engine.unlisten(SSHD, Tcp, 22);
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Ok(()));
    assert_eq!(engine.listen(0, SSHD, Tcp, 2222), Ok(()));
    // Une prise rendue sans `unlisten` : jamais plus d'écoutes que de
    // prises, la plus récente cesse.
    engine.release(SSHD);
    assert_eq!(engine.inbound(1, SSHD, Udp, 22, NEIGHBOUR, false), Ok(()));
    assert_eq!(
        engine.inbound(1, SSHD, Tcp, 2222, NEIGHBOUR, true),
        Err(Code::Port)
    );
    engine.release(SSHD);
    assert_eq!(
        engine.inbound(1, SSHD, Udp, 22, NEIGHBOUR, false),
        Err(Code::Port)
    );
    assert_eq!(engine.open_sockets(SSHD), 0);
    // Une application coupée libère ses ports.
    engine.restrict(
        2,
        SSH,
        Restriction {
            cut: true,
            ..Restriction::default()
        },
    );
    assert_eq!(engine.open(2, SSHD, Tcp), Ok(()));
    assert_eq!(engine.listen(2, SSHD, Tcp, 22), Ok(()));
}

#[test]
fn a_setting_follows_its_entry_when_the_manifest_is_reordered() {
    // P8 : le réglage désignait une entrée par son rang ; une mise à jour
    // qui réordonne le manifeste retirait une autre ligne et rendait celle
    // que l'utilisateur avait ôtée.
    let removed = Entry::parse("connect tcp 443 internet").unwrap();
    // Gardé sous sa forme écrite, relu à l'identique.
    let kept = removed.to_string();
    assert_eq!(kept, "connect tcp 443 internet");
    let setting = Restriction {
        removed: vec![Entry::parse(&kept).unwrap()],
        ..Restriction::default()
    };
    for list in [
        "[connect tcp 22 internet, connect tcp 443 internet]",
        "[connect tcp 443 internet, connect tcp 22 internet]",
        "[connect udp 53 internet, connect tcp 22 internet, connect tcp 443 internet]",
        "[connect tcp 443 internet, connect tcp 22 internet, connect tcp 443 internet]",
    ] {
        let mut engine = engine(SSH, list);
        engine.restrict(0, SSH, setting.clone());
        assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Ok(()), "{list}");
        assert_eq!(
            engine.connect(0, SSH, Tcp, PUBLIC, 443),
            Err(Code::Port),
            "{list}"
        );
    }
    // Une entrée qui n'est pas la même (une plage de plus) n'est pas
    // retirée : le réglage ne retire que ce que l'utilisateur a vu.
    let mut other = engine(SSH, "[connect tcp 443 8443 internet]");
    other.restrict(0, SSH, setting);
    assert_eq!(other.connect(0, SSH, Tcp, PUBLIC, 443), Ok(()));
    // Seconde relecture, N7 : la même entrée écrite autrement (ordre des
    // ports, plages coupées, ordre des noms, blocs réunis) est la même —
    // le réglage compare le sens, pas l'écriture.
    for (written, set) in [
        ("connect tcp 443 80 internet", "connect tcp 80 443 internet"),
        (
            "connect tcp 1-10 11-20 internet",
            "connect tcp 1-20 internet",
        ),
        (
            "connect tcp 5-20 1-10 internet",
            "connect tcp 1-20 internet",
        ),
        (
            "connect tcp 443 hosts(b.test, a.test)",
            "connect tcp 443 hosts(a.test, b.test)",
        ),
        (
            "connect tcp 443 ranges(10.0.0.0/9, 10.128.0.0/9)",
            "connect tcp 443 ranges(10.0.0.0/8)",
        ),
    ] {
        let mut engine = engine(SSH, &format!("[{written}]"));
        engine.restrict(
            0,
            SSH,
            Restriction {
                removed: vec![Entry::parse(set).unwrap()],
                ..Restriction::default()
            },
        );
        // Plus aucune entrée : même une prise est refusée.
        assert_eq!(engine.open(0, SSH, Tcp), Err(Code::Direction), "{written}");
        assert_eq!(engine.unmatched(SSH).count(), 0, "{written}");
    }
    // Un réglage devenu sans effet (l'entrée a changé, ou n'est plus) est
    // dit : l'utilisateur doit savoir que ce qu'il a ôté est revenu.
    let gone = Entry::parse("connect tcp 443 internet").unwrap();
    let stays = Entry::parse("connect tcp 22 internet").unwrap();
    let mut engine = engine(
        SSH,
        "[connect tcp 22 internet, connect tcp 443 8443 internet]",
    );
    assert_eq!(engine.unmatched(SSH).count(), 0);
    engine.restrict(
        0,
        SSH,
        Restriction {
            removed: vec![stays, gone.clone()],
            ..Restriction::default()
        },
    );
    assert_eq!(engine.unmatched(SSH).collect::<Vec<_>>(), [&gone]);
    assert_eq!(engine.unmatched(SSHD).count(), 0, "application inconnue");
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Err(Code::Port));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 443), Ok(()));
}

#[test]
fn the_user_can_only_restrict() {
    let list = "[connect tcp 22 internet, connect tcp 443 internet, listen tcp 22 local]";
    let mut engine = engine(SSH, list);
    engine.restrict(
        0,
        SSH,
        Restriction {
            removed: vec![Entry::parse("connect tcp 443 internet").unwrap()],
            ..Restriction::default()
        },
    );
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Ok(()));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 443), Err(Code::Port));
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Ok(()));
    // Une entrée que le manifeste n'a pas ne retire ni ne donne rien ;
    // le réglage remplace le précédent.
    engine.restrict(
        0,
        SSH,
        Restriction {
            removed: parse_list(
                "[connect tcp 22 internet, listen tcp 22 local, connect tcp 80 internet, \
                 listen tcp 22 internet]",
            )
            .unwrap(),
            ..Restriction::default()
        },
    );
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Err(Code::Port));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 443), Ok(()));
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Err(Code::Direction));
    assert_eq!(
        engine.inbound(0, SSH, Tcp, 22, NEIGHBOUR, true),
        Err(Code::Direction)
    );
    engine.restrict(
        0,
        SSH,
        Restriction {
            removed: parse_list(list).unwrap(),
            ..Restriction::default()
        },
    );
    assert_eq!(engine.open(0, SSH, Tcp), Err(Code::Direction));
    assert_eq!(engine.resolve(0, SSH, "a.test"), Err(Code::Name));
    // Régler une inconnue ne crée rien.
    engine.restrict(0, SSHD, Restriction::default());
    assert_eq!(
        engine.connect(0, SSHD, Tcp, PUBLIC, 22),
        Err(Code::Direction)
    );
    assert!(!engine.is_cut(SSHD));
}

#[test]
fn a_cut_application_has_nothing_left() {
    let mut engine = engine(
        SSH,
        "[connect tcp 22 hosts(a.test), connect udp 53 internet, listen tcp 22 local]",
    );
    let name = answer(&mut engine, 0, SSH, "a.test", &[PUBLIC], None);
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Ok(()));
    let asked = engine.resolve(0, SSH, "a.test").unwrap();
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Ok(()));
    assert_eq!(engine.open(0, SSH, Tcp), Ok(()));
    assert!(!engine.is_cut(SSH));
    let cut = Restriction {
        cut: true,
        ..Restriction::default()
    };
    engine.restrict(0, SSH, cut);
    assert!(engine.is_cut(SSH));
    assert_eq!(engine.open(0, SSH, Tcp), Err(Code::Revoked));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Err(Code::Revoked));
    assert_eq!(engine.send_to(0, SSH, PUBLIC, 53), Err(Code::Revoked));
    assert_eq!(engine.listen(0, SSH, Tcp, 22), Err(Code::Revoked));
    assert_eq!(
        engine.inbound(0, SSH, Tcp, 22, NEIGHBOUR, false),
        Err(Code::Revoked)
    );
    assert_eq!(engine.resolve(0, SSH, "a.test"), Err(Code::Revoked));
    assert_eq!(engine.bytes(0, SSH, 10), 0);
    // La réponse à une question posée avant la coupure n'est pas retenue.
    assert!(!engine.resolved(0, SSH, &asked, &[PUBLIC], None));
    assert!(!engine.resolved(0, SSH, &name, &[PUBLIC], None));
    // Ses prises restent comptées tant que l'appelant ne les a pas rendues.
    assert_eq!(engine.open_sockets(SSH), OPENED + 1);
    // Rétablie, elle repart sans ses écoutes ni ses noms.
    engine.restrict(0, SSH, Restriction::default());
    assert!(!engine.is_cut(SSH));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Err(Code::Scope));
    assert_eq!(
        engine.inbound(0, SSH, Tcp, 22, NEIGHBOUR, false),
        Err(Code::Port)
    );
    assert_eq!(engine.send_to(0, SSH, PUBLIC, 53), Ok(()));
    assert_eq!(engine.bytes(0, SSH, 10), 10);
    // Les questions en attente meurent avec la coupure : rétablie,
    // l'application a ses places, et une réponse tardive à une question
    // d'avant n'est pas retenue.
    let mut engine = self::engine(SSH, "[connect tcp 22 internet]");
    let first = engine.resolve(0, SSH, "a.test").unwrap();
    let second = engine.resolve(0, SSH, "b.test").unwrap();
    assert_eq!(engine.resolve(0, SSH, "c.test"), Err(Code::Quota));
    let cut = Restriction {
        cut: true,
        ..Restriction::default()
    };
    engine.restrict(0, SSH, cut);
    engine.restrict(0, SSH, Restriction::default());
    assert!(engine.resolve(0, SSH, "c.test").is_ok());
    assert!(!engine.resolved(0, SSH, &first, &[PUBLIC], None));
    assert!(!engine.resolved(0, SSH, &second, &[PUBLIC], None));
    assert_eq!(engine.connect(0, SSH, Tcp, PUBLIC, 22), Ok(()));
}

#[test]
fn bytes_flow_at_the_lower_of_the_two_rates() {
    let mut app = policy("[connect tcp 22 internet]");
    assert_eq!(app.rate, None);
    let mut engine = Engine::new(Limits::DEFAULT);
    engine.add(0, SSHD, app.clone()).unwrap();
    assert_eq!(engine.bytes(0, SSHD, usize::MAX), usize::MAX, "illimité");
    app.rate = Some(1_000);
    engine.add(10_000, SSH, app).unwrap();
    assert_eq!(engine.bytes(10_000, SSH, 600), 600);
    assert_eq!(
        engine.bytes(10_000, SSH, 600),
        400,
        "une seconde de réserve"
    );
    assert_eq!(engine.bytes(10_000, SSH, 600), 0);
    assert_eq!(engine.bytes(10_250, SSH, 600), 250);
    assert_eq!(engine.bytes(60_000, SSH, 5_000), 1_000);
    // L'utilisateur baisse le débit ; il ne peut pas le monter.
    let slow = Restriction {
        rate: Some(100),
        ..Restriction::default()
    };
    engine.restrict(60_000, SSH, slow.clone());
    assert_eq!(engine.bytes(60_000, SSH, 5_000), 100);
    assert_eq!(engine.bytes(60_500, SSH, 5_000), 50);
    let fast = Restriction {
        rate: Some(1_000_000),
        ..Restriction::default()
    };
    engine.restrict(70_000, SSH, fast);
    assert_eq!(engine.bytes(70_000, SSH, 5_000), 1_000);
    // Sans débit au manifeste, celui de l'utilisateur vaut.
    engine.restrict(70_000, SSHD, slow);
    assert_eq!(engine.bytes(70_000, SSHD, 5_000), 100);
    engine.restrict(70_000, SSHD, Restriction::default());
    assert_eq!(engine.bytes(70_000, SSHD, 5_000), 5_000);
}

#[test]
fn a_bucket_fills_at_its_rate_and_never_past_its_burst() {
    let mut bucket = Bucket::new(10, 3, 1_000);
    assert!(bucket.take(1_000, 3));
    assert!(!bucket.take(1_000, 1));
    assert!(!bucket.take(1_099, 1));
    assert!(bucket.take(1_100, 1));
    // Tout ou rien.
    assert!(!bucket.take(1_250, 2));
    assert!(bucket.take(1_300, 2), "le jeton refusé n'a pas été pris");
    // Une horloge qui recule ne remplit rien, et ne vide rien.
    assert!(!bucket.take(0, 1));
    assert!(!bucket.take(1_399, 1));
    assert!(bucket.take(1_400, 1));
    // Jamais plus que la réserve, même après un siècle.
    assert!(!bucket.take(u64::MAX, 4));
    assert_eq!(bucket.take_up_to(u64::MAX, 100), 3);
    assert_eq!(bucket.take_up_to(u64::MAX, 100), 0);
    let mut bucket = Bucket::new(u64::MAX, u64::MAX, 0);
    assert!(bucket.take(u64::MAX, u64::MAX / 1000));
    let mut empty = Bucket::new(0, 0, 0);
    assert!(!empty.take(u64::MAX, 1));
    assert!(empty.take(0, 0));
    assert_eq!(empty.take_up_to(5, 9), 0);
    let mut partial = Bucket::new(1_000, 1_000, 0);
    assert_eq!(partial.take_up_to(0, 300), 300);
    assert_eq!(partial.take_up_to(0, 1_000), 700);
    assert_eq!(partial.take_up_to(1, 1_000), 1);
}

#[test]
fn the_journal_tells_who_what_and_why_and_stays_bounded() {
    let mut engine = engine(SSH, "[connect tcp 22 internet]");
    assert_eq!(
        engine.connect(1_234, SSH, Tcp, NEIGHBOUR, 80),
        Err(Code::Port)
    );
    let record = engine.journal().next().unwrap().clone();
    assert_eq!(record.at_ms, 1_234);
    assert_eq!(record.app, SSH);
    assert_eq!(record.direction, Direction::Connect);
    assert_eq!(record.protocol, Some(Tcp));
    assert_eq!(record.address, Some(NEIGHBOUR));
    assert_eq!(record.port, Some(80));
    assert_eq!(record.name, None);
    assert_eq!(record.code, Code::Port);
    assert_eq!(record.count, 1);
    assert_eq!(engine.listen(1_235, SSH, Udp, 53), Err(Code::Direction));
    let record = engine.journal().nth(1).unwrap();
    assert_eq!(
        (record.direction, record.address, record.port),
        (Direction::Listen, None, Some(53))
    );
    assert_eq!(engine.open(1_236, SSH, Udp), Err(Code::Protocol));
    let record = engine.journal().nth(2).unwrap();
    assert_eq!(
        (record.protocol, record.address, record.port),
        (Some(Udp), None, None)
    );
    assert_eq!(JOURNAL_ENTRIES, 256);
    assert_eq!(JOURNAL_PER_APP, 32);
}

#[test]
fn an_application_cannot_wash_its_refusals_out_of_the_journal() {
    // P3 : un refus révélateur suivi de 256 refus quelconques
    // disparaissait, et avec lui les refus de toutes les autres
    // applications.
    let telling = Ipv4Addr::new(93, 184, 216, 7);
    let mut engine = engine(SSH, "[connect tcp 22 internet]");
    with_sockets(&mut engine, SSHD, "[connect tcp 22 internet]");
    assert_eq!(engine.connect(0, SSHD, Tcp, PUBLIC, 80), Err(Code::Port));
    assert_eq!(engine.connect(1, SSH, Tcp, telling, 6667), Err(Code::Port));
    // Le même refus, répété : une ligne, un compte.
    for now in 2..1_000 {
        assert_eq!(
            engine.connect(now, SSH, Tcp, telling, 6667),
            Err(Code::Port)
        );
    }
    assert_eq!(engine.journal().count(), 2);
    assert_eq!(engine.journal().nth(1).unwrap().count, 999);
    assert_eq!(engine.journal().nth(1).unwrap().at_ms, 1);
    // Faire varier le port, l'adresse, le protocole ou le nom ne chasse
    // rien : la part de l'application se remplit, le reste est compté.
    let mut refused = 0_u64;
    for i in 0..300_u16 {
        assert_eq!(
            engine.connect(1_000, SSH, Tcp, PUBLIC, 1_000 + i),
            Err(Code::Port)
        );
        let peer = Ipv4Addr::new(93, 184, 0, (i % 256) as u8);
        assert_eq!(engine.connect(1_000, SSH, Tcp, peer, 80), Err(Code::Port));
        assert_eq!(
            engine.send_to(1_000, SSH, PUBLIC, 1_000 + i),
            Err(Code::Protocol)
        );
        assert!(engine.resolve(1_000, SSH, &format!("x{i}..test")).is_err());
        refused += 4;
    }
    let journal: Vec<_> = engine.journal().cloned().collect();
    assert_eq!(journal.len(), 1 + JOURNAL_PER_APP);
    assert_eq!(journal[0].app, SSHD, "le refus de l'autre est toujours là");
    assert_eq!(
        (journal[1].address, journal[1].port, journal[1].count),
        (Some(telling), Some(6667), 999),
        "le refus révélateur aussi"
    );
    let told: u64 = journal[2..].iter().map(|r| u64::from(r.count)).sum();
    assert_eq!(told + engine.journal_lost(), refused, "rien n'est muet");
    assert!(engine.journal_lost() > 0);
    // Une minute plus tard, le journal de l'application tourne : ses
    // plus anciennes lignes cèdent la place, pas celles des autres. Ce
    // qui cède est **compté** (seconde relecture, N2 : la ligne aux 999
    // refus disparaissait sans que `journal_lost` bouge).
    let lost = engine.journal_lost();
    assert_eq!(engine.connect(61_000, SSH, Tcp, PUBLIC, 9), Err(Code::Port));
    assert_eq!(engine.journal_lost(), lost + 999);
    let all = |engine: &Engine| -> u64 {
        engine.journal().map(|r| u64::from(r.count)).sum::<u64>() + engine.journal_lost()
    };
    assert_eq!(all(&engine), 1 + 999 + refused + 1, "rien n'est muet");
    // Trente-deux refus nouveaux effacent toute la part de l'application,
    // jamais le compte.
    for port in 0..JOURNAL_PER_APP as u16 {
        let _ = engine.connect(200_000, SSH, Tcp, PUBLIC, 2_000 + port);
    }
    assert_eq!(all(&engine), 1 + 999 + refused + 1 + 32);
    assert!(
        engine
            .journal()
            .all(|r| r.app == SSHD || r.at_ms == 200_000)
    );
    let mut engine = self::engine(SSH, "[connect tcp 22 internet]");
    with_sockets(&mut engine, SSHD, "[connect tcp 22 internet]");
    assert_eq!(engine.connect(0, SSHD, Tcp, PUBLIC, 80), Err(Code::Port));
    for i in 0..JOURNAL_PER_APP as u16 {
        let _ = engine.connect(1, SSH, Tcp, PUBLIC, 1_000 + i);
    }
    assert_eq!(engine.connect(61_000, SSH, Tcp, PUBLIC, 9), Err(Code::Port));
    let journal: Vec<_> = engine.journal().cloned().collect();
    assert_eq!(journal.len(), 1 + JOURNAL_PER_APP);
    assert_eq!(journal[0].app, SSHD);
    assert_eq!(journal.last().unwrap().port, Some(9));
    assert!(journal.iter().all(|r| r.port != Some(1_000)));
    assert_eq!(engine.journal_lost(), 1);
    // Tout l'anneau plein : c'est qui tient le plus de lignes qui cède sa
    // plus ancienne. Neuf applications qui remplissent chacune leur part
    // se partagent l'anneau à parts égales, à une ligne près.
    let mut engine = Engine::new(ROOMY);
    for app in 0..9_u32 {
        for port in 0..JOURNAL_PER_APP as u16 {
            let _ = engine.connect(0, AppId(app), Tcp, PUBLIC, 1 + port);
        }
    }
    assert_eq!(engine.journal().count(), JOURNAL_ENTRIES);
    assert_eq!(
        engine.journal_lost(),
        (9 * JOURNAL_PER_APP - JOURNAL_ENTRIES) as u64,
        "ce que l'anneau plein a chassé est compté"
    );
    let lines =
        |engine: &Engine, app: u32| engine.journal().filter(|r| r.app == AppId(app)).count();
    for app in 0..9 {
        let held = lines(&engine, app);
        assert!((28..=29).contains(&held), "{app} : {held}");
    }
    // Une application qui n'écrit qu'une ligne la garde.
    let _ = engine.connect(0, AppId(77), Tcp, PUBLIC, 1);
    assert_eq!(engine.journal().count(), JOURNAL_ENTRIES);
    assert_eq!(lines(&engine, 77), 1);
    for port in 0..JOURNAL_PER_APP as u16 {
        let _ = engine.connect(0, AppId(0), Tcp, PUBLIC, 100 + port);
    }
    assert_eq!(lines(&engine, 77), 1);
    assert_eq!(engine.journal().count(), JOURNAL_ENTRIES);
}

#[test]
fn a_burst_of_refused_arrivals_is_one_line_a_minute() {
    let mut engine = engine(SSHD, "[listen tcp 22 23 local]");
    engine.listen(0, SSHD, Tcp, 22).unwrap();
    engine.listen(0, SSHD, Tcp, 23).unwrap();
    assert_eq!(
        engine.connect(0, SSHD, Tcp, PUBLIC, 22),
        Err(Code::Direction)
    );
    for i in 0..1_000_u32 {
        let peer = Ipv4Addr::from(0x5db8_d800 + i);
        assert_eq!(
            engine.inbound(u64::from(i), SSHD, Tcp, 22, peer, true),
            Err(Code::Scope)
        );
    }
    let journal: Vec<_> = engine.journal().cloned().collect();
    assert_eq!(journal.len(), 2, "le refus sortant est toujours là");
    assert_eq!(journal[0].code, Code::Direction);
    assert_eq!(journal[1].count, 1_000);
    assert_eq!(journal[1].at_ms, 0, "l'instant du premier");
    assert_eq!(journal[1].address, Some(Ipv4Addr::from(0x5db8_d800)));
    assert_eq!(journal[1].direction, Direction::Listen);
    // Un autre port, une autre raison, un autre protocole, une autre
    // minute : une autre ligne.
    assert_eq!(
        engine.inbound(1_000, SSHD, Tcp, 23, PUBLIC, true),
        Err(Code::Scope)
    );
    for _ in 0..11 {
        let _ = engine.inbound(1_000, SSHD, Tcp, 22, NEIGHBOUR, true);
    }
    assert_eq!(
        engine.inbound(1_000, SSHD, Udp, 22, PUBLIC, false),
        Err(Code::Protocol)
    );
    assert_eq!(
        engine.inbound(59_999, SSHD, Tcp, 22, PUBLIC, true),
        Err(Code::Scope)
    );
    assert_eq!(
        engine.inbound(60_000, SSHD, Tcp, 22, PUBLIC, true),
        Err(Code::Scope)
    );
    assert_eq!(
        engine.inbound(60_001, SSHD, Tcp, 22, PUBLIC, true),
        Err(Code::Scope)
    );
    let journal: Vec<_> = engine.journal().cloned().collect();
    let told: Vec<_> = journal[1..]
        .iter()
        .map(|r| {
            (
                r.at_ms,
                r.protocol.unwrap(),
                r.port.unwrap(),
                r.code,
                r.count,
            )
        })
        .collect();
    assert_eq!(
        told,
        [
            (0, Tcp, 22, Code::Scope, 1_001),
            (1_000, Tcp, 23, Code::Scope, 1),
            (1_000, Tcp, 22, Code::Rate, 1),
            (1_000, Udp, 22, Code::Protocol, 1),
            (60_000, Tcp, 22, Code::Scope, 2),
        ]
    );
    // Les refus d'une autre application ne se mêlent pas à ceux-ci.
    with_sockets(&mut engine, SSH, "[listen tcp 2222 local]");
    engine.listen(60_002, SSH, Tcp, 2222).unwrap();
    assert_eq!(
        engine.inbound(60_002, SSH, Tcp, 2222, PUBLIC, true),
        Err(Code::Scope)
    );
    assert_eq!(engine.journal().count(), 7);
}

/// L'oracle : la définition même, écrite sans les tables du moteur.
fn covered(
    entries: &[Entry],
    direction: Direction,
    protocol: Protocol,
    port: u16,
    peer: Ipv4Addr,
) -> bool {
    let [a, b, c, _] = peer.octets();
    entries.iter().any(|entry| {
        let scope = match entry.scope() {
            Scope::Loopback => a == 127,
            Scope::Local => {
                a == 10
                    || (a == 172 && (16..32).contains(&b))
                    || (a, b) == (192, 168)
                    || (a, b) == (169, 254)
            }
            Scope::Internet => {
                let special = a == 0
                    || a == 10
                    || a == 127
                    || a >= 224
                    || (a == 100 && (64..128).contains(&b))
                    || (a == 172 && (16..32).contains(&b))
                    || (a, b) == (192, 168)
                    || (a, b) == (169, 254)
                    // Les blocs réservés (P5).
                    || ((a, b) == (192, 0) && (c == 0 || c == 2))
                    || (a, b, c) == (192, 88, 99)
                    || (a == 198 && (b == 18 || b == 19))
                    || (a, b, c) == (198, 51, 100)
                    || (a, b, c) == (203, 0, 113);
                !special
            }
            Scope::Ranges(blocks) => blocks.iter().any(|block| {
                let size = 1_u64 << (32 - u32::from(block.prefix()));
                let first = u64::from(u32::from(block.address()));
                (first..first + size).contains(&u64::from(u32::from(peer)))
            }),
            Scope::Hosts(_) => false,
        };
        entry.direction() == direction
            && entry.protocol() == protocol
            && entry
                .ports()
                .iter()
                .any(|r| r.first() <= port && port <= r.last())
            && scope
    })
}

const POOL: [&str; 14] = [
    "connect tcp 22 internet",
    "connect tcp 22 local",
    "connect tcp 80 443 8000-8010 internet",
    "connect udp 53 ranges(8.8.8.0/24, 192.168.1.1/32)",
    "connect udp 1-65535 loopback",
    "connect tcp 1-1023 ranges(10.0.0.0/8)",
    "connect tcp 443 hosts(a.test)",
    "listen tcp 22 local",
    "listen tcp 8000-8010 loopback",
    "listen udp 5353 ranges(192.168.0.0/16, 169.254.0.0/16)",
    "listen tcp 80 internet",
    "listen udp 53 local",
    "connect tcp 65535 ranges(0.0.0.0/0)",
    "listen tcp 1-65535 ranges(127.0.0.0/8, 10.0.0.0/8)",
];

const PORTS: [u16; 16] = [
    1, 21, 22, 23, 53, 79, 80, 81, 443, 1023, 1024, 5353, 7999, 8000, 8010, 65_535,
];

fn random_peer(rng: &mut Rng) -> Ipv4Addr {
    let base = rng.pick(&[
        0x0000_0000_u32,
        0x0808_0800,
        0x0a00_0000,
        0x5db8_d822,
        0x6440_0000,
        0x7f00_0000,
        0xa9fe_0000,
        0xac10_0000,
        0xac20_0000,
        0xc0a8_0000,
        0xc0a8_0100,
        0xc0a9_0000,
        0xc000_0000,
        0xc000_0200,
        0xc058_6300,
        0xc612_0000,
        0xc633_6400,
        0xcb00_7100,
        0xe000_0000,
        0xffff_ff00,
    ]);
    let noise = rng.pick(&[0_u32, 1, 0xff, 0x100, 0xffff, 0x00ff_ffff]) & rng.next() as u32;
    Ipv4Addr::from(base.wrapping_add(noise))
}

#[test]
fn nothing_is_granted_outside_an_entry() {
    // Graine fixe : des politiques tirées au hasard, des gestes tirés au
    // hasard. Le moteur accorde si et seulement si une entrée couvre le
    // geste en entier — la définition, écrite à part.
    let mut rng = Rng(0x706f_6c69_6379_0004);
    let (mut granted, mut refused) = (0_u32, 0_u32);
    for round in 0..rounds(3_000) {
        let entries: Vec<Entry> = (0..rng.below(5))
            .map(|_| Entry::parse(rng.pick(&POOL)).unwrap())
            .collect();
        // Une fois sur trois, l'utilisateur retire des entrées : désignées
        // par elles-mêmes (une entrée écrite deux fois part deux fois), ou
        // par une entrée que le manifeste n'a pas.
        let mut removed: Vec<Entry> = Vec::new();
        if rng.below(3) == 0 {
            removed.extend(entries.iter().filter(|_| rng.below(2) == 0).cloned());
            removed.push(Entry::parse(rng.pick(&POOL)).unwrap());
        }
        let active: Vec<Entry> = entries
            .iter()
            .filter(|entry| !removed.contains(entry))
            .cloned()
            .collect();
        let mut app = AppPolicy::new(entries);
        app.connects_per_second = u16::MAX;
        let mut engine = Engine::new(Limits {
            inbound_per_listen: u16::MAX,
            inbound_total: u16::MAX,
            ..ROOMY
        });
        engine.add(0, SSH, app).unwrap();
        engine.restrict(
            0,
            SSH,
            Restriction {
                removed,
                ..Restriction::default()
            },
        );
        // Une prise ouverte, si une entrée le permet : une écoute en tient
        // une. Chaque écoute cesse dans le pas qui l'a demandée.
        let opened = [Tcp, Udp]
            .into_iter()
            .any(|protocol| engine.open(0, SSH, protocol).is_ok());
        assert_eq!(opened, !active.is_empty());
        let told = |engine: &Engine| {
            engine.journal().map(|r| u64::from(r.count)).sum::<u64>() + engine.journal_lost()
        };
        for step in 0..40_u64 {
            let now = step * 1_000;
            let mut protocol = rng.pick(&[Tcp, Udp]);
            let mut port = rng.pick(&PORTS);
            let peer = random_peer(&mut rng);
            // Une fois sur deux, le geste vise une entrée (protocole et
            // bord d'une plage) : accords et refus se jouent près du bord.
            if !active.is_empty() && rng.below(2) == 0 {
                let aimed = &active[rng.below(active.len())];
                let range = aimed.ports()[rng.below(aimed.ports().len())];
                protocol = aimed.protocol();
                port = rng.pick(&[range.first(), range.last()]);
            }
            let before = told(&engine);
            let (verdict, expected) = match rng.below(4) {
                0 => (
                    engine.connect(now, SSH, protocol, peer, port),
                    covered(&active, Direction::Connect, protocol, port, peer),
                ),
                1 => (
                    engine.send_to(now, SSH, peer, port),
                    covered(&active, Direction::Connect, Udp, port, peer),
                ),
                2 => {
                    let listened = engine.listen(now, SSH, protocol, port);
                    engine.unlisten(SSH, protocol, port);
                    let any_peer = active.iter().any(|entry| {
                        entry.direction() == Direction::Listen
                            && entry.protocol() == protocol
                            && entry.allows_port(port)
                    });
                    (listened, any_peer)
                }
                _ => {
                    let listening = engine.listen(now, SSH, protocol, port).is_ok();
                    let fresh = rng.below(2) == 0;
                    let entered = engine.inbound(now, SSH, protocol, port, peer, fresh);
                    engine.unlisten(SSH, protocol, port);
                    (
                        entered,
                        listening && covered(&active, Direction::Listen, protocol, port, peer),
                    )
                }
            };
            assert_eq!(
                verdict.is_ok(),
                expected,
                "tour {round}, pas {step} : {verdict:?}"
            );
            let after = told(&engine);
            if expected {
                granted += 1;
            } else {
                refused += 1;
                // Un refus n'est jamais muet : il est au journal, ou compté
                // parmi ceux que le journal n'a pas gardés (un `listen`
                // refusé juste avant un `inbound` compte aussi : au moins
                // un).
                assert!(after > before, "tour {round}, pas {step}");
            }
        }
    }
    if !cfg!(miri) {
        assert!(granted > 5_000 && refused > 50_000, "{granted} {refused}");
    }
}

#[test]
fn a_restriction_never_grants_more() {
    // Graine fixe : deux moteurs, la même politique, l'un réglé par
    // l'utilisateur. Ce que le second accorde, le premier l'accorde.
    let mut rng = Rng(0x706f_6c69_6379_0005);
    let mut narrowed = 0_u32;
    for round in 0..rounds(3_000) {
        let entries: Vec<Entry> = (0..1 + rng.below(4))
            .map(|_| Entry::parse(rng.pick(&POOL)).unwrap())
            .collect();
        let mut app = AppPolicy::new(entries);
        app.connects_per_second = u16::MAX;
        app.rate = rng.pick(&[None, Some(1_000), Some(50)]);
        let restriction = Restriction {
            removed: app
                .entries
                .iter()
                .filter(|_| rng.below(2) == 0)
                .cloned()
                .collect(),
            rate: rng.pick(&[None, Some(10), Some(10_000)]),
            cut: rng.below(8) == 0,
        };
        let limits = Limits {
            inbound_per_listen: u16::MAX,
            inbound_total: u16::MAX,
            ..ROOMY
        };
        let mut free = Engine::new(limits);
        let mut set = Engine::new(limits);
        free.add(0, SSH, app.clone()).unwrap();
        set.add(0, SSH, app).unwrap();
        set.restrict(0, SSH, restriction);
        // Une prise chacun si la politique le permet ; écoutes et
        // questions cessent dans le pas qui les a demandées, pour que les
        // quotas ne départagent pas les deux moteurs à la place de la
        // politique.
        for protocol in [Tcp, Udp] {
            let (with, without) = (
                set.open(0, SSH, protocol).is_ok(),
                free.open(0, SSH, protocol).is_ok(),
            );
            assert!(!with || without, "tour {round}");
        }
        for step in 0..30_u64 {
            let now = step * 1_000;
            let protocol = rng.pick(&[Tcp, Udp]);
            let port = rng.pick(&PORTS);
            let peer = random_peer(&mut rng);
            let (with, without) = match rng.below(6) {
                0 => (
                    set.connect(now, SSH, protocol, peer, port).is_ok(),
                    free.connect(now, SSH, protocol, peer, port).is_ok(),
                ),
                1 => (
                    set.send_to(now, SSH, peer, port).is_ok(),
                    free.send_to(now, SSH, peer, port).is_ok(),
                ),
                2 => {
                    let verdicts = (
                        set.listen(now, SSH, protocol, port).is_ok(),
                        free.listen(now, SSH, protocol, port).is_ok(),
                    );
                    set.unlisten(SSH, protocol, port);
                    free.unlisten(SSH, protocol, port);
                    verdicts
                }
                3 => {
                    let _ = (
                        set.listen(now, SSH, protocol, port),
                        free.listen(now, SSH, protocol, port),
                    );
                    let verdicts = (
                        set.inbound(now, SSH, protocol, port, peer, true).is_ok(),
                        free.inbound(now, SSH, protocol, port, peer, true).is_ok(),
                    );
                    set.unlisten(SSH, protocol, port);
                    free.unlisten(SSH, protocol, port);
                    verdicts
                }
                4 => {
                    let name = rng.pick(&["a.test", "nas.home.arpa", "imprimante.local"]);
                    let (with, without) =
                        (set.resolve(now, SSH, name), free.resolve(now, SSH, name));
                    if let Ok(name) = &with {
                        set.unresolved(SSH, name);
                    }
                    if let Ok(name) = &without {
                        free.unresolved(SSH, name);
                    }
                    (with.is_ok(), without.is_ok())
                }
                _ => {
                    let (with, without) = (set.bytes(now, SSH, 700), free.bytes(now, SSH, 700));
                    assert!(with <= without, "tour {round} : {with} > {without}");
                    (false, false)
                }
            };
            assert!(!with || without, "tour {round}, pas {step}");
            narrowed += u32::from(without && !with);
        }
    }
    if !cfg!(miri) {
        assert!(narrowed > 2_000, "{narrowed}");
    }
}
