//! Rien de privé dans `Debug` : c'est ce qui part dans un journal. Un seul
//! essai passe en revue toutes les structures qui portent un nom de
//! réseau, une adresse matérielle, une phrase, une clé, un nonce, un MIC
//! ou les adresses d'un nom résolu.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use core::fmt::Debug;
use core::net::Ipv4Addr;

use tourmaline_link::{Bss, MacAddress, Security, Ssid};
use tourmaline_manager::machine::{Failure, Phase, PromptReason};
use tourmaline_manager::{
    AddressEvent, Announcement, Event, Ipv4Config, Passphrase, PassphraseRequest, Profile,
    Profiles, SecretId, SecretStore, Status, VolatileSecrets,
};
use tourmaline_sim::{AccessPoint, ApHandshake, ApOptions, Lan, LanConfig, SimEthernet};
use tourmaline_stack::Resolution;
use tourmaline_wpa::frame::{KeyFrame, KeyInfo};
use tourmaline_wpa::kde::parse_key_data;
use tourmaline_wpa::keys::{Pmk, Ptk};

/// Une clé donnée telle quelle (64 chiffres hexadécimaux) : pas de PBKDF2,
/// l'essai reste jouable sous Miri.
const PHRASE: &str = "c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9";
const NAME: &[u8] = b"ReseauSecret";
const AP: MacAddress = MacAddress([0x02, 0x11, 0x22, 0xd1, 0xd2, 0xd3]);
const OWN: MacAddress = MacAddress([0x02, 0x33, 0x44, 0xe4, 0xe5, 0xe6]);

/// Les deux formes de `Debug`, sans blancs : `{:#?}` met un octet par
/// ligne, ce qui cacherait une suite d'octets à une recherche naïve.
fn shown(value: &dyn Debug) -> String {
    format!("{value:?}|{value:#?}")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Les formes sous lesquelles `bytes` pourrait fuir : suite décimale
/// (`[201,201,…]`), hexadécimale collée ou séparée par deux-points, texte.
fn leaks_of(bytes: &[u8]) -> Vec<String> {
    let head = &bytes[..bytes.len().min(4)];
    let join = |parts: Vec<String>, with: &str| parts.join(with);
    let mut all = vec![
        join(head.iter().map(u8::to_string).collect(), ","),
        join(head.iter().map(|b| format!("{b:02x}")).collect(), ""),
        join(head.iter().map(|b| format!("{b:02x}")).collect(), ":"),
        join(head.iter().map(|b| format!("{b:02X}")).collect(), ""),
    ];
    if let Ok(text) = core::str::from_utf8(bytes) {
        all.push(text.chars().filter(|c| !c.is_whitespace()).collect());
    }
    all
}

#[test]
fn no_debug_output_shows_a_name_an_address_a_secret_or_a_key() {
    let ssid = Ssid::new(NAME).unwrap();
    let passphrase = Passphrase::new(PHRASE.as_bytes()).unwrap();
    let pmk = Pmk::from_bytes([0xa7; 32]);
    let anonce = [0xc5; 32];
    let snonce = [0xb9; 32];
    let ptk = Ptk::derive(&pmk, AP, OWN, &anonce, &snonce);
    let gtk = [0xb3; 16];
    let mut key_data = tourmaline_link::RSNE_WPA2_PSK_CCMP.to_vec();
    key_data.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00]);
    key_data.extend_from_slice(&gtk);
    let parsed = parse_key_data(&key_data);
    assert_eq!(parsed.gtk, Some((1, &gtk[..])), "la clé de groupe est lue");
    let frame = KeyFrame {
        info: KeyInfo::VERSION_2 | KeyInfo::PAIRWISE | KeyInfo::MIC,
        key_len: 16,
        replay: 3,
        nonce: snonce,
        rsc: [0xf1, 0xf2, 0xf3, 0xf4, 0, 0, 0, 0],
        mic: [0xe9; 16],
        data: gtk.to_vec(),
    };
    let bss = Bss {
        bssid: AP,
        ssid,
        channel: 6,
        signal_dbm: -50,
        security: Security::Wpa2Personal,
        rsne: None,
    };
    let mut profiles = Profiles::default();
    profiles.add(Profile::wifi(ssid, Security::Wpa2Personal));
    let mut store = VolatileSecrets::default();
    store.store(&SecretId::wifi(&ssid), &passphrase).unwrap();
    let access_point = AccessPoint::new(
        bss.clone(),
        Some(PHRASE.as_bytes()),
        Lan::new(LanConfig::default()),
    );
    let mut handshake = ApHandshake::new(PHRASE.as_bytes(), &ssid, AP, OWN, ApOptions::default());
    handshake.start();
    let found = Resolution::Found(vec![Ipv4Addr::new(203, 0, 113, 77)]);

    let secret_id = SecretId::wifi(&ssid);
    let (card, card_handle) = tourmaline_sim::SimWifi::new(
        OWN,
        vec![AccessPoint::new(
            bss.clone(),
            Some(PHRASE.as_bytes()),
            Lan::new(LanConfig::default()),
        )],
    );
    // Un réseau simulé qui a vu une trame de notre carte : il la garde
    // (`Lan::captured`), adresses et nom compris.
    let seen = [&[0xff; 6][..], &OWN.0, &[0x08, 0x00], NAME].concat();
    let mut lan = Lan::new(LanConfig::default());
    lan.handle(&seen);
    let mut wired = Lan::new(LanConfig::default());
    wired.handle(&seen);
    let (cable, cable_handle) = SimEthernet::new(OWN, wired);
    let request = PassphraseRequest {
        ssid,
        reason: PromptReason::Missing,
    };
    let profile = Profile::wifi(ssid, Security::Wpa2Personal);
    let config = Ipv4Config {
        address: Ipv4Addr::new(10, 0, 2, 15),
        prefix_len: 24,
        gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
        dns_servers: vec![Ipv4Addr::new(10, 0, 2, 3)],
    };
    let acquired = AddressEvent::Acquired(config.clone());
    let values: Vec<(&str, &dyn Debug)> = vec![
        ("Lan", &lan),
        ("SimEthernet", &cable),
        ("EthernetHandle", &cable_handle),
        ("PassphraseRequest", &request),
        ("Profile", &profile),
        ("Ipv4Config", &config),
        ("AddressEvent", &acquired),
        ("Ssid", &ssid),
        ("MacAddress", &AP),
        ("Bss", &bss),
        ("Profiles", &profiles),
        ("SecretId", &secret_id),
        ("Passphrase", &passphrase),
        ("VolatileSecrets", &store),
        ("Pmk", &pmk),
        ("Ptk", &ptk),
        ("KeyData", &parsed),
        ("KeyFrame", &frame),
        ("Resolution", &found),
        ("AccessPoint", &access_point),
        ("ApHandshake", &handshake),
        ("SimWifi", &card),
        ("WifiHandle", &card_handle),
    ];
    let status = Status {
        phase: Phase::Connected,
        ssid: Some(ssid),
        address: None,
        announcement: Announcement::Unverifiable,
    };
    let events = [
        Event::PhaseChanged(Phase::Connected),
        Event::ScanCompleted,
        Event::PassphraseRequired(PassphraseRequest {
            ssid,
            reason: PromptReason::Rejected,
        }),
        Event::Connected(config.clone()),
        Event::GaveUp {
            ssid: Some(ssid),
            failure: Failure::Authentication,
        },
    ];
    // Un événement de chaque sorte : ce `match` sans joker ne compile
    // plus le jour où `Event` gagne une sorte, qu'il faut alors ajouter
    // ci-dessus.
    for event in &events {
        match event {
            Event::PhaseChanged(_)
            | Event::ScanCompleted
            | Event::PassphraseRequired(_)
            | Event::Connected(_)
            | Event::GaveUp { .. } => {}
        }
    }
    let mut all = values;
    all.push(("Status", &status));
    all.push(("Event", &events));

    let tried: Vec<&str> = all.iter().map(|(name, _)| *name).collect();
    assert_eq!(tried, SHOWN, "la liste SHOWN suit ce qui est essayé");

    let mut hidden: Vec<(&str, Vec<String>)> = vec![
        ("le nom du réseau", leaks_of(NAME)),
        ("l'adresse du point d'accès", leaks_of(&AP.0[2..])),
        ("notre adresse", leaks_of(&OWN.0[2..])),
        ("la phrase", leaks_of(PHRASE.as_bytes())),
        ("la clé maîtresse", leaks_of(&[0xa7; 4])),
        ("la clé donnée telle quelle", leaks_of(&[0xc9; 4])),
        ("l'ANonce", leaks_of(&anonce)),
        ("le SNonce", leaks_of(&snonce)),
        ("la clé de groupe", leaks_of(&gtk)),
        ("le MIC", leaks_of(&[0xe9; 4])),
        (
            "le compteur de la clé de groupe",
            leaks_of(&[0xf1, 0xf2, 0xf3, 0xf4]),
        ),
        (
            "la clé de groupe du point d'accès",
            leaks_of(&handshake.gtk()),
        ),
        ("l'ANonce du point d'accès", leaks_of(&handshake.anonce())),
        ("la KCK", leaks_of(ptk.kck())),
        ("la KEK", leaks_of(ptk.kek())),
        ("la TK", leaks_of(ptk.tk())),
        (
            "l'adresse résolue",
            vec!["203.0.113.77".into(), "203,0,113,77".into()],
        ),
    ];
    // La phrase en texte (suite de « c9 ») et ses octets ASCII.
    hidden.push(("la phrase, en clair", vec![PHRASE[..8].into()]));
    let mut leaks = Vec::new();
    for (name, value) in all {
        let shown = shown(value);
        assert!(!shown.is_empty());
        for (what, forms) in &hidden {
            for form in forms {
                if shown.contains(form.as_str()) {
                    leaks.push(format!("{name} montre {what} ({form})"));
                }
            }
        }
    }
    assert!(leaks.is_empty(), "{leaks:#?}");
    // Ce qui reste lisible suffit à un journal.
    assert!(shown(&ssid).contains("Ssid(<12octets>)"));
    assert!(shown(&found).contains("Found(<1adresses>)"));
    assert!(shown(&frame).contains("replay:3"));
    assert!(shown(&lan).contains("captured:<1trames>"));
    // Les adresses IPv4 du bail restent lisibles : elles ne disent ni
    // qui est la machine ni où elle va (les adresses d'un nom résolu,
    // elles, sont cachées).
    assert!(shown(&config).contains("10.0.2.15"));
}

/// Les types essayés ci-dessus, dans l'ordre.
const SHOWN: [&str; 25] = [
    "Lan",
    "SimEthernet",
    "EthernetHandle",
    "PassphraseRequest",
    "Profile",
    "Ipv4Config",
    "AddressEvent",
    "Ssid",
    "MacAddress",
    "Bss",
    "Profiles",
    "SecretId",
    "Passphrase",
    "VolatileSecrets",
    "Pmk",
    "Ptk",
    "KeyData",
    "KeyFrame",
    "Resolution",
    "AccessPoint",
    "ApHandshake",
    "SimWifi",
    "WifiHandle",
    "Status",
    "Event",
];

/// Les types qui ont un `Debug` et ne sont pas essayés ici, avec la
/// raison : rien de privé dedans, ou essayés ailleurs.
const PLAIN: [(&str, &str); 44] = [
    ("Instant", "une heure"),
    ("SsidError", "une erreur sans donnée"),
    ("Security", "une sorte de sécurité"),
    ("LinkKind", "une sorte de lien"),
    ("LinkError", "une erreur sans donnée"),
    ("Association", "un état"),
    ("Phase", "un état"),
    ("PromptReason", "une raison"),
    ("Failure", "une raison"),
    ("Input", "un événement de l'automate, sans donnée"),
    ("Action", "une action de l'automate, sans donnée"),
    ("Timeouts", "des durées"),
    ("Machine", "l'automate : états et compteurs"),
    ("AuthStatus", "un état"),
    ("OpenOnly", "vide"),
    ("ConnectError", "une erreur sans donnée"),
    ("Announcement", "un état"),
    ("PassphraseError", "une erreur sans donnée"),
    ("SecretError", "une erreur sans donnée"),
    ("KeyInfo", "les drapeaux d'une trame"),
    ("FrameError", "une erreur sans donnée"),
    ("PmkError", "une erreur sans donnée"),
    ("Rsne", "l'élément RSN, diffusé en clair par toute balise"),
    ("ResolveError", "une erreur sans donnée"),
    ("QueryId", "un rang et un numéro de série"),
    ("TcpId", "un rang et un numéro de série"),
    ("TcpState", "un état"),
    ("TcpError", "une erreur sans donnée"),
    ("SecondsClock", "un pointeur de fonction"),
    ("Crypto", "le fournisseur cryptographique, sans clé"),
    ("RevocationPolicy", "un réglage"),
    ("CrlError", "une erreur sans donnée privée"),
    ("CrlRefusal", "un rang et une raison"),
    ("RevocationLists", "des listes publiques"),
    ("TlsError", "une erreur sans donnée"),
    ("TlsState", "un état"),
    ("TlsSession", "essayé dans tourmaline-tls (tests/https.rs)"),
    ("TlsStream", "essayé dans tourmaline-tls (tests/https.rs)"),
    ("ApOptions", "réglage du simulateur"),
    ("CounterNonces", "simulateur : un compteur"),
    (
        "LanConfig",
        "réglage du simulateur, adresses de ses serveurs",
    ),
    ("Counters", "des compteurs"),
    ("SeededEntropy", "simulateur : une graine d'essai"),
    ("Mute", "vide"),
];

/// Types que d'autres montrent : jugés à travers eux.
const INSIDE: [(&str, &str); 4] = [
    ("Lingering", "vide"),
    ("Echo", "vide"),
    ("TcpServer", "dans Lan"),
    ("Air", "dans SimWifi et WifiHandle"),
];

/// Les types publics des six crates qui ont un `Debug`, dérivé ou écrit,
/// lus dans les sources.
fn debug_types() -> Vec<String> {
    let mut found = Vec::new();
    for name in ["link", "manager", "wpa", "stack", "tls", "sim"] {
        let root = format!("{}/../tourmaline-{name}/src", env!("CARGO_MANIFEST_DIR"));
        let mut files = vec![std::path::PathBuf::from(root)];
        while let Some(path) = files.pop() {
            if path.is_dir() {
                files.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            let mut derived = false;
            for line in source.lines().map(str::trim) {
                if line.starts_with("#[derive(") {
                    derived = line.contains("Debug");
                } else if let Some(rest) = line
                    .strip_prefix("pub struct ")
                    .or_else(|| line.strip_prefix("pub enum "))
                {
                    if derived {
                        found.push(word(rest));
                    }
                    derived = false;
                } else if let Some((_, rest)) = line.split_once("Debug for ")
                    && line.starts_with("impl")
                {
                    found.push(word(rest));
                } else if !line.starts_with("#[") && !line.starts_with("//") {
                    derived = false;
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Le premier mot de `text`.
fn word(text: &str) -> String {
    text.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

#[test]
fn every_type_with_a_debug_output_is_tried_or_excused() {
    // N4 : « toutes les structures » n'était tenu par rien. Un type public
    // qui gagne un `Debug` dans l'une des six crates doit être essayé
    // ci-dessus (SHOWN) ou excusé, raison à l'appui (PLAIN, INSIDE) :
    // sinon cet essai rougit.
    let mut listed: Vec<String> = SHOWN
        .iter()
        .copied()
        .chain(PLAIN.iter().chain(&INSIDE).map(|(name, _)| *name))
        .map(String::from)
        .collect();
    listed.sort();
    let twice: Vec<&String> = listed
        .windows(2)
        .filter(|w| w[0] == w[1])
        .map(|w| &w[0])
        .collect();
    assert!(twice.is_empty(), "listés deux fois : {twice:?}");
    assert_eq!(debug_types(), listed);
    for (name, reason) in PLAIN.iter().chain(&INSIDE) {
        assert!(!reason.is_empty(), "{name}");
    }
}
