//! Les entrées du manifeste : lecture stricte, portées, inclusion exacte.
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
    Cidr, Direction, Entry, EntryError, HostName, ListError, MAX_ENTRIES, PortRange, Protocol,
    Scope, WIDE_PORTS, internet_ports, is_wide, parse_list,
};

/// Générateur à graine fixe (xorshift64*).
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

fn entry(text: &str) -> Entry {
    Entry::parse(text).unwrap_or_else(|error| panic!("{text} : {error:?}"))
}

#[test]
fn the_entries_of_the_design_are_read() {
    let ssh = entry("connect tcp 22 internet");
    assert_eq!(ssh.direction(), Direction::Connect);
    assert_eq!(ssh.protocol(), Protocol::Tcp);
    assert_eq!(ssh.ports(), &[PortRange::new(22, 22).unwrap()]);
    assert_eq!(ssh.scope(), &Scope::Internet);

    let dev = entry("  listen   udp 8000-8010  53\t9 local ");
    assert_eq!(dev.direction(), Direction::Listen);
    assert_eq!(dev.protocol(), Protocol::Udp);
    assert_eq!(
        dev.ports(),
        &[
            PortRange::new(8000, 8010).unwrap(),
            PortRange::new(53, 53).unwrap(),
            PortRange::new(9, 9).unwrap()
        ]
    );
    assert_eq!(dev.scope(), &Scope::Local);
    assert_eq!(entry("connect tcp 1 loopback").scope(), &Scope::Loopback);

    let git = entry("connect tcp 22 hosts(Git.Exemple.org., autre.test)");
    assert_eq!(
        git.scope(),
        &Scope::Hosts(vec![
            HostName::new("git.exemple.org").unwrap(),
            HostName::new("autre.test").unwrap()
        ])
    );
    let lab = entry("connect udp 53 ranges(10.0.0.0/8,192.168.1.0/24 , 8.8.8.8/32, 0.0.0.0/0)");
    let Scope::Ranges(blocks) = lab.scope() else {
        panic!("{lab:?}");
    };
    assert_eq!(blocks.len(), 4);
    assert_eq!(blocks[1].address(), Ipv4Addr::new(192, 168, 1, 0));
    assert_eq!(blocks[1].prefix(), 24);
}

#[test]
fn what_strays_from_the_grammar_is_refused() {
    use EntryError::{
        Direction, Hosts, ListenByName, Ports, Protocol, Ranges, Scope, TooManyPorts,
    };
    let cases: &[(&str, EntryError)] = &[
        ("", Direction),
        ("tcp 22 internet", Direction),
        ("Connect tcp 22 internet", Direction),
        ("both tcp 22 internet", Direction),
        ("connect", Protocol),
        ("connect icmp 22 internet", Protocol),
        ("connect TCP 22 internet", Protocol),
        ("connect tcp internet", Ports),
        ("connect tcp 0 internet", Ports),
        ("connect tcp 022 internet", Ports),
        ("connect tcp 65536 internet", Ports),
        ("connect tcp 80-22 internet", Ports),
        ("connect tcp 0-22 internet", Ports),
        ("connect tcp 22- internet", Ports),
        ("connect tcp 22-23-24 internet", Ports),
        ("connect tcp 22-+23 internet", Ports),
        ("connect tcp 2+2 internet", Ports),
        ("connect tcp 22,23 internet", Ports),
        ("connect tcp 2a internet", Ports),
        ("connect tcp 1 2 3 4 5 6 7 8 9 internet", TooManyPorts),
        ("connect tcp 22", Scope),
        ("connect tcp 22 any", Scope),
        ("connect tcp 22 *", Scope),
        ("connect tcp -22 internet", Scope),
        ("connect tcp +22 internet", Scope),
        ("connect tcp 22 Internet", Scope),
        ("connect tcp 22 internet local", Scope),
        ("connect tcp 22 internet 23", Scope),
        ("connect tcp 22 hosts", Scope),
        ("connect tcp 22 hosts(a.test", Scope),
        ("connect tcp 22 hosts (a.test)", Scope),
        ("connect tcp 22 hosts()", Hosts),
        ("connect tcp 22 hosts(a.test,)", Hosts),
        ("connect tcp 22 hosts(a..test)", Hosts),
        ("connect tcp 22 hosts(-a.test)", Hosts),
        ("connect tcp 22 hosts(a_b.test)", Hosts),
        ("connect tcp 22 hosts(a b)", Hosts),
        (
            "connect tcp 22 hosts(1.test,2.test,3.test,4.test,5.test,6.test,7.test,8.test,9.test)",
            Hosts,
        ),
        ("connect tcp 22 ranges()", Ranges),
        ("connect tcp 22 ranges(10.0.0.0)", Ranges),
        ("connect tcp 22 ranges(10.0.0.1/8)", Ranges),
        ("connect tcp 22 ranges(10.0.0.0/33)", Ranges),
        ("connect tcp 22 ranges(10.0.0.0/08x)", Ranges),
        ("connect tcp 22 ranges(10.0.0.0/+8)", Ranges),
        ("connect tcp 22 ranges(10.0.0.0/08)", Ranges),
        ("connect tcp 22 ranges(10.0.0.0/008)", Ranges),
        ("connect tcp 22 ranges(0.0.0.0/00)", Ranges),
        ("connect tcp 22 ranges(10.0.0.0/)", Ranges),
        ("connect tcp 22 ranges(10.0.0.0/256)", Ranges),
        ("connect tcp 22 ranges(10.0.0.0/264)", Ranges),
        ("connect tcp 22 ranges(10.0.0/8)", Ranges),
        ("connect tcp 22 ranges(010.0.0.0/8)", Ranges),
        ("connect tcp 22 ranges(256.0.0.0/8)", Ranges),
        ("connect tcp 22 ranges(a.test)", Ranges),
        (
            "connect tcp 22 ranges(1.0.0.0/8,2.0.0.0/8,3.0.0.0/8,4.0.0.0/8,5.0.0.0/8,6.0.0.0/8,7.0.0.0/8,8.0.0.0/8,9.0.0.0/8)",
            Ranges,
        ),
        ("listen tcp 22 hosts(a.test)", ListenByName),
    ];
    for (text, error) in cases {
        assert_eq!(Entry::parse(text), Err(*error), "{text}");
    }
    // Les bornes mêmes passent : huit plages, huit noms, huit blocs.
    entry("connect tcp 1 2 3 4 5 6 7 8 internet");
    entry("connect tcp 1-65535 hosts(1.test,2.test,3.test,4.test,5.test,6.test,7.test,8.test)");
    entry(
        "listen tcp 65535 ranges(1.0.0.0/8,2.0.0.0/8,3.0.0.0/8,4.0.0.0/8,5.0.0.0/8,6.0.0.0/8,7.0.0.0/8,8.0.0.0/32)",
    );
}

#[test]
fn building_an_entry_by_hand_is_checked_the_same() {
    let port = vec![PortRange::new(1, 1).unwrap()];
    let name = HostName::new("a.test").unwrap();
    let block = Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
    let make = |direction, ports, scope| Entry::new(direction, Protocol::Tcp, ports, scope);
    assert_eq!(
        make(Direction::Connect, vec![], Scope::Local),
        Err(EntryError::Ports)
    );
    assert_eq!(
        make(Direction::Connect, vec![port[0]; 9], Scope::Local),
        Err(EntryError::TooManyPorts)
    );
    assert!(make(Direction::Connect, vec![port[0]; 8], Scope::Local).is_ok());
    assert_eq!(
        make(
            Direction::Listen,
            port.clone(),
            Scope::Hosts(vec![name.clone()])
        ),
        Err(EntryError::ListenByName)
    );
    assert_eq!(
        make(Direction::Connect, port.clone(), Scope::Hosts(vec![])),
        Err(EntryError::Hosts)
    );
    assert_eq!(
        make(
            Direction::Connect,
            port.clone(),
            Scope::Hosts(vec![name.clone(); 9])
        ),
        Err(EntryError::Hosts)
    );
    assert!(
        make(
            Direction::Connect,
            port.clone(),
            Scope::Hosts(vec![name; 8])
        )
        .is_ok()
    );
    assert_eq!(
        make(Direction::Listen, port.clone(), Scope::Ranges(vec![])),
        Err(EntryError::Ranges)
    );
    assert_eq!(
        make(
            Direction::Listen,
            port.clone(),
            Scope::Ranges(vec![block; 9])
        ),
        Err(EntryError::Ranges)
    );
    assert!(make(Direction::Listen, port, Scope::Ranges(vec![block; 8])).is_ok());
}

#[test]
fn ports_names_and_blocks_keep_their_bounds() {
    assert_eq!(PortRange::new(0, 5), None);
    assert_eq!(PortRange::new(6, 5), None);
    let range = PortRange::new(5, 7).unwrap();
    assert_eq!((range.first(), range.last()), (5, 7));
    assert_eq!(
        [4, 5, 6, 7, 8].map(|port| range.contains(port)),
        [false, true, true, true, false]
    );

    assert_eq!(Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 33), None);
    assert_eq!(Cidr::new(Ipv4Addr::new(10, 0, 0, 1), 31), None);
    let block = Cidr::new(Ipv4Addr::new(10, 1, 2, 0), 23).unwrap();
    assert!(!block.contains(Ipv4Addr::new(10, 1, 1, 255)));
    assert!(block.contains(Ipv4Addr::new(10, 1, 2, 0)));
    assert!(block.contains(Ipv4Addr::new(10, 1, 3, 255)));
    assert!(!block.contains(Ipv4Addr::new(10, 1, 4, 0)));
    let all = Cidr::new(Ipv4Addr::UNSPECIFIED, 0).unwrap();
    assert!(all.contains(Ipv4Addr::BROADCAST) && all.contains(Ipv4Addr::UNSPECIFIED));
    let one = Cidr::new(Ipv4Addr::new(8, 8, 8, 8), 32).unwrap();
    assert!(one.contains(Ipv4Addr::new(8, 8, 8, 8)));
    assert!(!one.contains(Ipv4Addr::new(8, 8, 8, 9)));

    assert_eq!(
        HostName::new("Exemple.ORG.").unwrap().as_str(),
        "exemple.org"
    );
    assert_eq!(HostName::new("a").unwrap().as_str(), "a");
    let label = "a".repeat(63);
    assert!(HostName::new(&label).is_some());
    assert!(HostName::new(&"a".repeat(64)).is_none());
    let long = [label.as_str(); 4].join(".");
    assert_eq!(long.len(), 255);
    assert!(HostName::new(&long).is_none());
    assert!(HostName::new(&long[2..]).is_some(), "253 octets passent");
    for bad in [
        "", ".", "a..b", "a-", "-a", "a.-b", "a b", "é.test", "a\0.test", "a/b",
    ] {
        assert!(HostName::new(bad).is_none(), "{bad:?}");
    }
}

/// La portée d'une adresse, dite autrement que par les tables du moteur.
fn class(address: Ipv4Addr) -> Option<Scope> {
    let [a, b, c, _] = address.octets();
    match (a, b) {
        (127, _) => Some(Scope::Loopback),
        (10, _) | (192, 168) | (169, 254) => Some(Scope::Local),
        (172, b) if (16..32).contains(&b) => Some(Scope::Local),
        (0, _) => None,
        (100, b) if (64..128).contains(&b) => None,
        (a, _) if a >= 224 => None,
        // P5 : les blocs réservés qui ne sont pas de l'internet.
        (192, 0) if c == 0 || c == 2 => None,
        (192, 88) if c == 99 => None,
        (198, 18 | 19) => None,
        (198, 51) if c == 100 => None,
        (203, 0) if c == 113 => None,
        _ => Some(Scope::Internet),
    }
}

#[test]
fn the_three_scopes_are_the_ones_written_and_never_overlap() {
    let fixed = [Scope::Loopback, Scope::Local, Scope::Internet];
    let check = |address: Ipv4Addr| {
        let held: Vec<&Scope> = fixed.iter().filter(|s| s.contains(address)).collect();
        assert_eq!(held, class(address).iter().collect::<Vec<_>>(), "{address}");
    };
    // Chaque bord de chaque bloc, de part et d'autre.
    let edges: [u32; 12] = [
        0x0000_0000,
        0x0100_0000,
        0x0a00_0000,
        0x0b00_0000,
        0x6440_0000,
        0x6480_0000,
        0x7f00_0000,
        0x8000_0000,
        0xa9fe_0000,
        0xa9ff_0000,
        0xac10_0000,
        0xac20_0000,
    ];
    for edge in edges
        .into_iter()
        .chain([0xc0a8_0000, 0xc0a9_0000, 0xe000_0000, 0xffff_ffff])
        // P5 : les deux bords de chacun des six blocs réservés.
        .chain([
            0xc000_0000,
            0xc000_0100,
            0xc000_0200,
            0xc000_0300,
            0xc058_6300,
            0xc058_6400,
            0xc612_0000,
            0xc614_0000,
            0xc633_6400,
            0xc633_6500,
            0xcb00_7100,
            0xcb00_7200,
        ])
    {
        for address in [edge.wrapping_sub(1), edge, edge.wrapping_add(1)] {
            check(Ipv4Addr::from(address));
        }
    }
    let mut rng = Rng(0x706f_6c69_6379_0001);
    for _ in 0..rounds(200_000) {
        check(Ipv4Addr::from(rng.next() as u32));
    }
    // Les six blocs de la relecture, par une adresse chacun, et leurs
    // voisines publiques.
    for inside in [
        [192, 0, 0, 8],
        [192, 0, 2, 1],
        [192, 88, 99, 1],
        [198, 18, 0, 1],
        [198, 19, 255, 254],
        [198, 51, 100, 7],
        [203, 0, 113, 7],
    ] {
        let address = Ipv4Addr::from(inside);
        assert!(
            fixed.iter().all(|scope| !scope.contains(address)),
            "{address}"
        );
    }
    for outside in [
        [192, 0, 1, 1],
        [198, 17, 255, 255],
        [198, 20, 0, 0],
        [203, 0, 114, 1],
    ] {
        assert!(Scope::Internet.contains(Ipv4Addr::from(outside)));
    }
    // Des noms ne couvrent aucune adresse par eux-mêmes.
    let names = Scope::Hosts(vec![HostName::new("a.test").unwrap()]);
    assert!(!names.contains(Ipv4Addr::new(93, 184, 216, 34)));
    assert!(names.names(&HostName::new("A.test").unwrap()));
    assert!(!names.names(&HostName::new("b.test").unwrap()));
    assert!(!Scope::Internet.names(&HostName::new("a.test").unwrap()));
}

#[test]
fn an_entry_is_written_as_it_is_read() {
    for text in [
        "connect tcp 22 internet",
        "listen udp 8000-8010 53 local",
        "connect tcp 1-65535 loopback",
        "connect tcp 443 hosts(api.exemple.org, autre.test)",
        "listen tcp 22 ranges(10.0.0.0/8, 192.168.1.7/32, 0.0.0.0/0)",
    ] {
        assert_eq!(entry(text).to_string(), text);
    }
    let mut rng = Rng(0x706f_6c69_6379_0002);
    for _ in 0..rounds(20_000) {
        let any = random_entry(&mut rng);
        assert_eq!(entry(&any.to_string()), any, "{any}");
    }
}

#[test]
fn a_list_is_split_outside_parentheses_only() {
    assert_eq!(parse_list(""), Ok(vec![]));
    assert_eq!(parse_list("  [ ]  "), Ok(vec![]));
    let list = "[connect tcp 22 internet, connect tcp 22 hosts(a.test, b.test),\t \
                listen tcp 22 ranges(10.0.0.0/8, 172.16.0.0/12)]";
    let entries = parse_list(list).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[1], entry("connect tcp 22 hosts(a.test, b.test)"));
    assert_eq!(
        entries[2],
        entry("listen tcp 22 ranges(10.0.0.0/8, 172.16.0.0/12)")
    );
    assert_eq!(
        parse_list("connect tcp 22 local"),
        Ok(vec![entry("connect tcp 22 local")])
    );
    // Une entrée mal formée arrête tout, et dit laquelle.
    assert_eq!(
        parse_list("[connect tcp 22 internet, connect tcp 0 internet, x]"),
        Err(ListError {
            index: 1,
            error: EntryError::Ports
        })
    );
    assert_eq!(
        parse_list("[connect tcp 22 internet,]"),
        Err(ListError {
            index: 1,
            error: EntryError::Direction
        })
    );
    assert_eq!(
        parse_list("[connect tcp 22 hosts(a.test, listen tcp 22 local]"),
        Err(ListError {
            index: 0,
            error: EntryError::Scope
        })
    );
}

#[test]
fn only_the_space_and_the_tab_are_blanks() {
    // P12 : tout blanc Unicode séparait les mots, espace insécable et
    // saut de ligne compris — une entrée pouvait ne pas être ce qu'elle
    // semblait à qui la lisait.
    assert_eq!(
        entry("\t connect\ttcp  22 \t 80\tinternet \t"),
        entry("connect tcp 22 80 internet")
    );
    assert_eq!(
        entry("connect tcp 22 hosts(\ta.test ,\t b.test )"),
        entry("connect tcp 22 hosts(a.test, b.test)")
    );
    for blank in [
        "\n", "\r", "\r\n", "\u{a0}", "\u{b}", "\u{c}", "\u{85}", "\u{2003}", "\u{2028}",
        "\u{3000}", "\u{feff}", "\u{200b}",
    ] {
        for text in [
            format!("connect{blank}tcp 22 internet"),
            format!("connect tcp{blank}22 internet"),
            format!("connect tcp 22{blank}internet"),
            format!("connect tcp 22{blank}80 internet"),
            format!("{blank}connect tcp 22 internet"),
            format!("connect tcp 22 internet{blank}"),
            format!("connect tcp 22 hosts({blank}a.test)"),
            format!("connect tcp 22 hosts(a.test{blank})"),
            format!("connect tcp 22 ranges(10.0.0.0/8,{blank}172.16.0.0/12)"),
        ] {
            assert!(Entry::parse(&text).is_err(), "{text:?}");
            assert!(parse_list(&text).is_err(), "{text:?}");
            assert!(parse_list(&format!("[{text}]")).is_err(), "{text:?}");
        }
        assert!(parse_list(&format!("{blank}[connect tcp 22 internet]")).is_err());
        assert!(parse_list(&format!("[connect tcp 22 internet]{blank}")).is_err());
        assert!(parse_list(&format!("[{blank}]")).is_err(), "{blank:?}");
    }
}

#[test]
fn a_list_has_only_so_many_entries() {
    // P12 : le nombre d'entrées n'était jugé qu'à `Engine::add`.
    let list = |count: usize| format!("[{}]", vec!["connect tcp 22 internet"; count].join(", "));
    assert_eq!(parse_list(&list(MAX_ENTRIES)).unwrap().len(), MAX_ENTRIES);
    assert_eq!(MAX_ENTRIES, 16);
    assert_eq!(
        parse_list(&list(MAX_ENTRIES + 1)),
        Err(ListError {
            index: MAX_ENTRIES,
            error: EntryError::TooManyEntries
        })
    );
    // La dix-septième n'est pas lue : sa faute n'est pas dite.
    let seventeenth_bad = format!("{}, x]", list(MAX_ENTRIES).trim_end_matches(']'));
    assert_eq!(
        parse_list(&seventeenth_bad),
        Err(ListError {
            index: MAX_ENTRIES,
            error: EntryError::TooManyEntries
        })
    );
    assert!(parse_list(&list(1_000)).is_err());
}

#[test]
fn the_widest_entry_is_told() {
    assert!(entry("connect tcp 1-65535 internet").is_wide());
    assert!(entry("connect tcp 1-1000 1001-65535 internet").is_wide());
    assert!(entry("listen udp 1-65535 internet").is_wide());
    assert!(!entry("connect tcp 2-65535 internet").is_wide());
    assert!(!entry("connect tcp 1-65534 internet").is_wide());
    assert!(!entry("connect tcp 1-65535 local").is_wide());
    assert!(!entry("connect tcp 1-65535 loopback").is_wide());
    assert!(!entry("connect tcp 1-65535 hosts(a.test)").is_wide());
    // P4 : plus large qu'`internet` est large aussi.
    assert!(entry("connect tcp 1-65535 ranges(0.0.0.0/0)").is_wide());
    assert!(entry("connect tcp 1-65535 ranges(0.0.0.0/1, 128.0.0.0/1)").is_wide());
    assert!(!entry("connect tcp 1-65535 ranges(0.0.0.0/1)").is_wide());
    assert!(!entry("connect tcp 1-65535 ranges(0.0.0.0/1, 128.0.0.0/2)").is_wide());
}

#[test]
fn a_list_is_wide_when_its_entries_together_are() {
    // P4 : c'est la liste qui est jugée — deux entrées qui se partagent
    // les ports, ou les adresses, échappaient au seul avertissement promis
    // à l'utilisateur.
    let wide = |list: &str| is_wide(&parse_list(list).unwrap());
    assert!(!wide("[]"));
    assert!(wide("[connect tcp 1-65535 internet]"));
    assert!(wide("[connect tcp 22 local, listen udp 1-65535 internet]"));
    assert!(wide(
        "[connect tcp 1-32767 internet, connect tcp 32768-65535 internet]"
    ));
    assert!(wide(
        "[connect tcp 32768-65535 internet, connect tcp 22 local, connect tcp 1-32767 internet]"
    ));
    assert!(wide(
        "[connect tcp 1-65535 ranges(0.0.0.0/1), connect tcp 1-65535 ranges(128.0.0.0/1)]"
    ));
    // Les ports et les adresses partagés en croix : chaque port atteint
    // tout l'internet par l'une ou l'autre.
    assert!(wide(
        "[connect tcp 1-100 ranges(0.0.0.0/1), connect tcp 1-100 ranges(128.0.0.0/1), \
         connect tcp 101-65535 internet]"
    ));
    assert!(wide(
        "[connect tcp 1-40000 internet, connect tcp 30000-65535 ranges(0.0.0.0/0)]"
    ));
    // Un port manque, une adresse manque, le sens ou le protocole diffère :
    // ce n'est pas tout.
    assert!(!wide(
        "[connect tcp 1-32767 internet, connect tcp 32769-65535 internet]"
    ));
    assert!(!wide(
        "[connect tcp 1-32767 internet, connect udp 32768-65535 internet]"
    ));
    assert!(!wide(
        "[connect tcp 1-32767 internet, listen tcp 32768-65535 internet]"
    ));
    assert!(!wide(
        "[connect tcp 1-65535 ranges(0.0.0.0/1), connect tcp 1-65534 ranges(128.0.0.0/1)]"
    ));
    assert!(!wide(
        "[connect tcp 1-100 ranges(0.0.0.0/1), connect tcp 101-65535 ranges(128.0.0.0/1)]"
    ));
    assert!(!wide("[connect tcp 2-65535 internet, connect tcp 1 local]"));
    assert!(!wide(
        "[connect tcp 1-65535 hosts(a.test), connect tcp 1-65535 local]"
    ));
    // Seconde relecture, N9 : « tous les ports » est un seuil qu'un port
    // de moins suffit à manquer. `internet_ports` compte, pour le sens et
    // le protocole qui en donnent le plus, les ports ouverts vers tout
    // l'internet : à l'appelant d'avertir dès `WIDE_PORTS`.
    let ports = |list: &str| internet_ports(&parse_list(list).unwrap());
    assert_eq!(WIDE_PORTS, 1_024);
    assert_eq!(ports("[]"), 0);
    assert_eq!(ports("[connect tcp 1-65535 internet]"), 65_535);
    assert_eq!(ports("[connect tcp 1-65534 internet]"), 65_534);
    assert_eq!(ports("[connect tcp 2-65535 internet]"), 65_534);
    assert_eq!(ports("[connect tcp 22 internet]"), 1);
    assert_eq!(ports("[connect tcp 22 443 8000-8009 internet]"), 12);
    assert_eq!(ports("[connect tcp 1-10 5-20 internet]"), 20);
    assert_eq!(ports("[connect tcp 65535 internet]"), 1);
    assert_eq!(ports("[connect tcp 1-65535 local]"), 0);
    assert_eq!(ports("[connect tcp 1-65535 hosts(a.test)]"), 0);
    assert_eq!(ports("[connect tcp 1-65535 ranges(0.0.0.0/1)]"), 0);
    // Le plus large des quatre couples sens-protocole, sans les sommer.
    assert_eq!(
        ports("[connect tcp 1-32767 internet, connect udp 32768-65535 internet]"),
        32_768
    );
    assert_eq!(
        ports("[connect tcp 1-1023 internet, listen tcp 1-1023 internet]"),
        1_023
    );
    // Les adresses partagées entre deux entrées, port par port.
    assert_eq!(
        ports(
            "[connect tcp 1-100 ranges(0.0.0.0/1), connect tcp 51-200 ranges(128.0.0.0/1), \
             connect tcp 1000-1999 internet]"
        ),
        1_050
    );
    assert!(ports("[connect tcp 1-1024 internet]") >= WIDE_PORTS);
    assert!(ports("[connect tcp 1-1023 internet]") < WIDE_PORTS);
    // Une entrée large le reste dans toute liste.
    let mut rng = Rng(0x706f_6c69_6379_0006);
    for _ in 0..rounds(2_000) {
        let mut entries: Vec<Entry> = (0..rng.below(5)).map(|_| random_entry(&mut rng)).collect();
        let alone = entries.iter().any(Entry::is_wide);
        assert!(!alone || is_wide(&entries));
        assert_eq!(is_wide(&entries), internet_ports(&entries) == 65_535);
        entries.push(entry("listen tcp 1-65535 internet"));
        assert!(is_wide(&entries));
        assert_eq!(internet_ports(&entries), 65_535);
    }
}

#[test]
fn inclusion_by_examples() {
    let includes = |declared: &str, request: &str| entry(declared).includes(&entry(request));
    assert!(includes(
        "connect tcp 22 internet",
        "connect tcp 22 internet"
    ));
    assert!(includes(
        "connect tcp 8000-8010 local",
        "connect tcp 8003 8010 local"
    ));
    assert!(!includes(
        "connect tcp 8000-8010 local",
        "connect tcp 8010-8011 local"
    ));
    assert!(!includes(
        "connect tcp 8000-8010 local",
        "connect tcp 7999 local"
    ));
    // Des plages qui se suivent n'en font qu'une.
    assert!(includes(
        "connect tcp 10-15 16-20 local",
        "connect tcp 12-18 local"
    ));
    assert!(!includes(
        "connect tcp 10-15 17-20 local",
        "connect tcp 12-18 local"
    ));
    assert!(includes(
        "connect tcp 1-65534 65535 local",
        "connect tcp 1-65535 local"
    ));
    // Sens et protocole ne se mélangent pas.
    assert!(!includes("connect tcp 22 local", "listen tcp 22 local"));
    assert!(!includes("connect tcp 22 local", "connect udp 22 local"));
    // Les portées fixes sont disjointes.
    assert!(!includes("connect tcp 22 internet", "connect tcp 22 local"));
    assert!(!includes("connect tcp 22 local", "connect tcp 22 loopback"));
    assert!(!includes(
        "connect tcp 22 internet",
        "connect tcp 22 loopback"
    ));
    // Des blocs dans une portée fixe, et l'inverse.
    assert!(includes(
        "connect tcp 22 local",
        "connect tcp 22 ranges(192.168.1.0/24, 10.2.0.0/16)"
    ));
    assert!(!includes(
        "connect tcp 22 local",
        "connect tcp 22 ranges(192.168.0.0/15)"
    ));
    assert!(includes(
        "connect tcp 22 internet",
        "connect tcp 22 ranges(8.8.8.0/24)"
    ));
    assert!(includes(
        "connect tcp 22 internet",
        "connect tcp 22 ranges(8.0.0.0/7)"
    ));
    assert!(!includes(
        "connect tcp 22 internet",
        "connect tcp 22 ranges(10.0.0.0/7)"
    ));
}

#[test]
fn inclusion_of_blocks_is_exact() {
    let includes = |declared: &str, request: &str| entry(declared).includes(&entry(request));
    // Deux moitiés font le tout.
    assert!(includes(
        "connect tcp 22 ranges(10.0.0.0/9, 10.128.0.0/9)",
        "connect tcp 22 ranges(10.0.0.0/8)"
    ));
    assert!(includes(
        "connect tcp 22 ranges(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16)",
        "connect tcp 22 local"
    ));
    assert!(!includes(
        "connect tcp 22 ranges(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)",
        "connect tcp 22 local"
    ));
    assert!(includes(
        "connect tcp 22 ranges(127.0.0.0/8)",
        "connect tcp 22 loopback"
    ));
    assert!(!includes(
        "connect tcp 22 ranges(127.0.0.0/9)",
        "connect tcp 22 loopback"
    ));
    assert!(includes(
        "connect tcp 22 ranges(0.0.0.0/0)",
        "connect tcp 22 internet"
    ));
    assert!(!includes(
        "connect tcp 22 internet",
        "connect tcp 22 ranges(0.0.0.0/0)"
    ));
    assert!(!includes(
        "connect tcp 22 internet",
        "connect tcp 22 ranges(100.64.0.0/10)"
    ));
    assert!(!includes(
        "connect tcp 22 internet",
        "connect tcp 22 ranges(224.0.0.0/4)"
    ));
    assert!(includes(
        "connect tcp 22 internet",
        "connect tcp 22 ranges(223.255.255.255/32)"
    ));
    assert!(!includes(
        "connect tcp 22 internet",
        "connect tcp 22 ranges(255.255.255.255/32)"
    ));
    // Des noms ne sont inclus que dans des noms.
    assert!(includes(
        "connect tcp 22 hosts(a.test, b.test)",
        "connect tcp 22 hosts(b.test)"
    ));
    assert!(!includes(
        "connect tcp 22 hosts(a.test)",
        "connect tcp 22 hosts(a.test, b.test)"
    ));
    assert!(!includes(
        "connect tcp 22 internet",
        "connect tcp 22 hosts(a.test)"
    ));
    assert!(!includes(
        "connect tcp 22 ranges(0.0.0.0/0)",
        "connect tcp 22 hosts(a.test)"
    ));
    assert!(!includes(
        "connect tcp 22 hosts(a.test)",
        "connect tcp 22 loopback"
    ));
}

const NAMES: [&str; 4] = ["a.test", "b.test", "c.exemple.org", "d"];

/// Une entrée au hasard, dans un petit monde où les inclusions sont
/// fréquentes.
fn random_entry(rng: &mut Rng) -> Entry {
    let direction = rng.pick(&[Direction::Connect, Direction::Connect, Direction::Listen]);
    let protocol = rng.pick(&[Protocol::Tcp, Protocol::Tcp, Protocol::Udp]);
    let ports = (0..=rng.below(3))
        .map(|_| {
            let first = rng.pick(&[1_u16, 20, 22, 23, 80, 8000, 65_535]);
            let span = rng.pick(&[0_u16, 0, 1, 2, 60, 65_535]);
            PortRange::new(first, first.saturating_add(span)).unwrap()
        })
        .collect();
    let scope = match rng.below(if direction == Direction::Listen { 4 } else { 5 }) {
        0 => Scope::Loopback,
        1 => Scope::Local,
        2 => Scope::Internet,
        3 => Scope::Ranges(
            (0..=rng.below(3))
                .map(|_| {
                    let prefix = rng.pick(&[0_u8, 7, 8, 9, 10, 12, 16, 24, 32]);
                    let base = rng.pick(&[
                        0x0a00_0000_u32,
                        0x0a80_0000,
                        0x7f00_0000,
                        0x7f80_0000,
                        0xc0a8_0000,
                        0xc0a8_0100,
                        0x0808_0808,
                        0x6440_0000,
                        0xac10_0000,
                        0xe000_0000,
                        0x0800_0000,
                        0x0900_0000,
                    ]);
                    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                    Cidr::new(Ipv4Addr::from(base & mask), prefix).unwrap()
                })
                .collect(),
        ),
        _ => Scope::Hosts(
            (0..=rng.below(2))
                .map(|_| HostName::new(rng.pick(&NAMES)).unwrap())
                .collect(),
        ),
    };
    Entry::new(direction, protocol, ports, scope).unwrap()
}

/// Une entrée taillée dans `from` : des morceaux de ses plages, une part
/// de sa portée — parfois un peu trop large, pour que le refus soit jugé
/// aussi près du bord que l'accord.
fn carved(rng: &mut Rng, from: &Entry) -> Entry {
    let ports = from
        .ports()
        .iter()
        .take(1 + rng.below(from.ports().len()))
        .map(|range| {
            let first = range.first().saturating_add(rng.pick(&[0, 0, 1]));
            let last = range.last().saturating_sub(rng.pick(&[0, 0, 1]));
            let last = last.saturating_add(rng.pick(&[0, 0, 0, 0, 1]));
            PortRange::new(first.min(last), last).unwrap_or(*range)
        })
        .collect();
    let block = |a: u8, b: u8, prefix: u8| {
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        let base = u32::from(Ipv4Addr::new(a, b, 0, 0)) & mask;
        Cidr::new(Ipv4Addr::from(base), prefix).unwrap()
    };
    let scope = match from.scope() {
        Scope::Local if rng.below(2) == 0 => Scope::Ranges(vec![
            block(192, rng.pick(&[168, 168, 169]), 16),
            block(rng.pick(&[10, 10, 11]), 0, 8),
        ]),
        Scope::Internet if rng.below(2) == 0 => {
            Scope::Ranges(vec![block(rng.pick(&[8, 9, 10, 126, 127, 128]), 0, 8)])
        }
        Scope::Loopback if rng.below(2) == 0 => {
            Scope::Ranges(vec![block(127, 0, rng.pick(&[8, 8, 9, 7]))])
        }
        Scope::Ranges(blocks) => Scope::Ranges(
            blocks
                .iter()
                .take(1 + rng.below(blocks.len()))
                .map(|block| {
                    // Le bloc, sa première moitié, ou son double.
                    let prefix = match rng.below(4) {
                        0 => block.prefix().saturating_add(1).min(32),
                        1 => block.prefix().saturating_sub(1),
                        _ => block.prefix(),
                    };
                    Cidr::new(block.address(), prefix).unwrap_or(*block)
                })
                .collect(),
        ),
        Scope::Hosts(names) => {
            let mut names: Vec<HostName> = names
                .iter()
                .take(1 + rng.below(names.len()))
                .cloned()
                .collect();
            if rng.below(4) == 0 {
                names.push(HostName::new(rng.pick(&NAMES)).unwrap());
            }
            Scope::Hosts(names)
        }
        other => other.clone(),
    };
    Entry::new(from.direction(), from.protocol(), ports, scope).unwrap()
}

/// Les adresses où une portée peut changer d'avis : les bords de ses
/// blocs, de part et d'autre.
fn address_edges(scope: &Scope, out: &mut Vec<u32>) {
    let fixed: &[u32] = &[
        0,
        0x0100_0000,
        0x0a00_0000,
        0x0b00_0000,
        0x6440_0000,
        0x6480_0000,
        0x7f00_0000,
        0x8000_0000,
        0xa9fe_0000,
        0xa9ff_0000,
        0xac10_0000,
        0xac20_0000,
        0xc0a8_0000,
        0xc0a9_0000,
        0xe000_0000,
        u32::MAX,
    ];
    let mut edge = |at: u32| out.extend([at.wrapping_sub(1), at, at.wrapping_add(1)]);
    match scope {
        Scope::Ranges(blocks) => {
            for block in blocks {
                let first = u32::from(block.address());
                let size = 1_u64 << (32 - u32::from(block.prefix()));
                edge(first);
                edge((u64::from(first) + size - 1) as u32);
            }
        }
        _ => fixed.iter().copied().for_each(&mut edge),
    }
}

#[test]
fn inclusion_is_exact() {
    // Graine fixe. L'inclusion est comparée à sa définition : `declared`
    // inclut `request` si et seulement si tout geste (port, pair) que
    // `request` couvre, `declared` le couvre. Les ensembles sont des
    // réunions d'intervalles : il suffit de juger les bords, de part et
    // d'autre. Des noms : chaque nom de `request` doit être dans
    // `declared`, et rien d'autre que des noms ne les inclut.
    let mut rng = Rng(0x706f_6c69_6379_0003);
    let (mut included, mut excluded) = (0_u32, 0_u32);
    for round in 0..rounds(40_000) {
        let declared = random_entry(&mut rng);
        // Une fois sur deux, une demande taillée dans la déclaration (le
        // plus souvent incluse) ; sinon, une demande sans rapport.
        let request = if rng.below(2) == 0 {
            carved(&mut rng, &declared)
        } else {
            random_entry(&mut rng)
        };
        let mut ports = Vec::new();
        for range in declared.ports().iter().chain(request.ports()) {
            for edge in [range.first(), range.last()] {
                ports.extend([edge.wrapping_sub(1), edge, edge.wrapping_add(1)]);
            }
        }
        let ports_in = ports
            .iter()
            .all(|port| !request.allows_port(*port) || declared.allows_port(*port));
        let scope_in = match (declared.scope(), request.scope()) {
            (Scope::Hosts(mine), Scope::Hosts(theirs)) => {
                theirs.iter().all(|name| mine.contains(name))
            }
            (Scope::Hosts(_), _) | (_, Scope::Hosts(_)) => false,
            (mine, theirs) => {
                let mut addresses = Vec::new();
                address_edges(mine, &mut addresses);
                address_edges(theirs, &mut addresses);
                addresses
                    .into_iter()
                    .map(Ipv4Addr::from)
                    .all(|address| !theirs.contains(address) || mine.contains(address))
            }
        };
        let expected = declared.direction() == request.direction()
            && declared.protocol() == request.protocol()
            && ports_in
            && scope_in;
        assert_eq!(
            declared.includes(&request),
            expected,
            "tour {round} : « {declared} » inclut « {request} » ?"
        );
        if expected {
            included += 1;
        } else {
            excluded += 1;
        }
        assert!(declared.includes(&declared), "{declared}");
    }
    if !cfg!(miri) {
        assert!(
            included > 5_000 && excluded > 10_000,
            "{included} {excluded}"
        );
    }
}
