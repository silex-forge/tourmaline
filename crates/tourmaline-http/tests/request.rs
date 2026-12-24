//! L'en-tête d'une demande : ce qui est écrit, ce qui est refusé, ce qui
//! ne se montre pas.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use tourmaline_http::{Origin, Request, RequestError};

fn origin() -> Origin<'static> {
    Origin::https("api.exemple.test", 443).unwrap()
}

fn post() -> Request<'static> {
    Request {
        method: "POST",
        target: "/v1/messages",
        origin: origin(),
        headers: &[
            ("content-type", "application/json"),
            ("x-api-key", "clé d'essai"),
        ],
        body: Some(1 << 20),
    }
}

fn text(request: &Request<'_>) -> String {
    String::from_utf8(request.encode_head().unwrap().to_vec()).unwrap()
}

#[test]
fn a_request_head_is_written_as_rfc_9112_says() {
    assert_eq!(
        text(&post()),
        "POST /v1/messages HTTP/1.1\r\n\
         Host: api.exemple.test\r\n\
         content-type: application/json\r\n\
         x-api-key: clé d'essai\r\n\
         Content-Length: 1048576\r\n\
         \r\n"
    );
    let get = Request {
        method: "GET",
        target: "/",
        origin: Origin::https("10.0.2.2", 8443).unwrap(),
        headers: &[],
        body: None,
    };
    assert_eq!(
        get.encode_head().unwrap().as_bytes(),
        b"GET / HTTP/1.1\r\nHost: 10.0.2.2:8443\r\n\r\n"
    );
}

#[test]
fn every_body_length_is_written_in_full() {
    for length in [0, 9, 10, 99, 1_000_000, u64::MAX] {
        let text = text(&Request {
            body: Some(length),
            ..post()
        });
        assert!(
            text.contains(&format!("\r\nContent-Length: {length}\r\n\r\n")),
            "{text}"
        );
    }
}

#[test]
fn a_method_that_carries_a_body_announces_an_empty_one() {
    // RFC 9110, § 8.6 : sans corps, POST, PUT et PATCH disent
    // `Content-Length: 0` ; les autres ne disent rien.
    for (method, announced) in [
        ("POST", true),
        ("PUT", true),
        ("PATCH", true),
        ("GET", false),
        ("HEAD", false),
        ("DELETE", false),
        ("OPTIONS", false),
    ] {
        let text = text(&Request {
            method,
            body: None,
            ..post()
        });
        assert_eq!(
            text.contains("\r\nContent-Length: 0\r\n\r\n"),
            announced,
            "{method} : {text}"
        );
        assert_eq!(text.contains("Content-Length"), announced, "{method}");
    }
    assert!(post().encode_head().is_ok());
    assert!(
        Request {
            method: "HEAD",
            ..post()
        }
        .is_head()
    );
    assert!(!post().is_head());
}

#[test]
fn the_host_header_and_the_name_tls_verifies_come_from_one_value() {
    // Un seul paramètre : ce que TLS vérifie est ce que `Host` nomme. Le
    // port par défaut ne s'écrit pas, un autre si.
    let default = Origin::https("site.test", 443).unwrap();
    assert_eq!(default.server_name(), "site.test");
    assert_eq!(default.port(), 443);
    let head = text(&Request {
        origin: default,
        ..post()
    });
    assert!(head.contains("\r\nHost: site.test\r\n"), "{head}");
    let other = Origin::https("site.test", 8443).unwrap();
    assert_eq!(other.server_name(), "site.test");
    let head = text(&Request {
        origin: other,
        ..post()
    });
    assert!(head.contains("\r\nHost: site.test:8443\r\n"), "{head}");
    for port in [1, 80, 65_535] {
        let origin = Origin::https("site.test", port).unwrap();
        let head = text(&Request { origin, ..post() });
        assert!(head.contains(&format!("\r\nHost: site.test:{port}\r\n")));
    }
}

#[test]
fn a_host_is_a_name_or_an_ipv4_address_nothing_else() {
    let long_label = "a".repeat(63);
    let longest = [long_label.as_str(); 3].join(".") + "." + &"b".repeat(61);
    assert_eq!(longest.len(), 253);
    for host in [
        "a",
        "site.test",
        "API.Exemple.TEST",
        "xn--caf-dma.test",
        "a-b.c-d.e",
        "10.0.2.2",
        "1.2.3.4",
        "0.0.0.0",
        "255.255.255.255",
        "123.test",
        "1.2.3.4.test",
        "a.b4",
        "0xyz",
        long_label.as_str(),
        longest.as_str(),
    ] {
        assert!(Origin::https(host, 443).is_ok(), "{host}");
    }
    let too_long_label = "a".repeat(64);
    let too_long = longest.clone() + "c";
    for host in [
        "",
        ".",
        "a..b",
        ".a",
        "a.",
        "-a.test",
        "a-.test",
        "a.-b",
        "a b",
        "a\r\nX: 1",
        "a/b",
        "a:99",
        ":",
        "]:[::",
        "[::1]",
        "utilisateur@site.test",
        "é.test",
        "a_b.test",
        // N7 : ce qui finit par un nombre est une adresse IPv4, entière
        // et valable, ou rien.
        "1.2.3.999",
        "999",
        "1.2.3",
        "1.2.3.4.5",
        "256.1.1.1",
        "01.2.3.4",
        "1.2.3.04",
        "site.123",
        "0x7f.1",
        "0x7f000001",
        "1.2.3.0x4",
        "0X7F.1",
        "0x",
        too_long_label.as_str(),
        too_long.as_str(),
    ] {
        assert_eq!(
            Origin::https(host, 443).err(),
            Some(RequestError::Host),
            "{host:?}"
        );
    }
    assert_eq!(
        Origin::https("site.test", 0).err(),
        Some(RequestError::Host)
    );
}

#[test]
fn nothing_that_would_change_the_request_is_written() {
    let with = |name: &'static str, value: &'static str| {
        let headers = [("accept", "*/*"), (name, value)];
        Request {
            headers: &headers,
            ..post()
        }
        .encode_head()
        .map(|head| head.to_vec())
    };
    // Une fin de ligne dans une valeur ajouterait un en-tête, ou une
    // seconde demande.
    for value in [
        "a\r\nX-Injecte: 1",
        "a\nb",
        "a\rb",
        "a\0b",
        "a\x7f",
        " a",
        "a ",
        "\ta",
    ] {
        assert_eq!(
            with("x-essai", value),
            Err(RequestError::HeaderValue(1)),
            "{value:?}"
        );
    }
    assert!(with("x-essai", "").is_ok());
    assert!(with("x-essai", "a \t b").is_ok());
    for name in ["", "x essai", "x:essai", "x-essai\r\n", "é"] {
        assert_eq!(
            with(name, "1"),
            Err(RequestError::HeaderName(1)),
            "{name:?}"
        );
    }
    for name in ["Host", "content-length", "Transfer-Encoding"] {
        assert_eq!(
            with(name, "1"),
            Err(RequestError::ReservedHeader(1)),
            "{name}"
        );
    }
    let refused = |request: Request<'_>| request.encode_head().err();
    // `CONNECT` : ce client n'ouvre pas de tunnel.
    for method in ["", "get", "GE T", "GET\r\n", "CONNECT"] {
        assert_eq!(
            refused(Request { method, ..post() }),
            Some(RequestError::Method),
            "{method:?}"
        );
    }
    // Un fragment ne part jamais au serveur ; `*` est pour `OPTIONS`.
    for target in [
        "",
        "v1",
        "/a b",
        "/a\r\nHost: autre",
        "/é",
        "http://autre/",
        "/a#frag",
        "/#",
        "*",
        "**",
    ] {
        assert_eq!(
            refused(Request { target, ..post() }),
            Some(RequestError::Target),
            "{target:?}"
        );
    }
    assert_eq!(
        refused(Request {
            target: "*",
            method: "GET",
            ..post()
        }),
        Some(RequestError::Target)
    );
    let options = Request {
        target: "*",
        method: "OPTIONS",
        ..post()
    };
    assert!(text(&options).starts_with("OPTIONS * HTTP/1.1\r\n"));
    assert!(
        text(&Request {
            target: "/a?b=c&d=%23",
            ..post()
        })
        .starts_with("POST /a?b=c&d=%23 ")
    );
}

#[test]
fn debug_shows_neither_a_header_value_nor_the_target_nor_the_host() {
    // M2 : la clé d'API d'une demande ne doit jamais partir dans un
    // journal par `{:?}`.
    let headers = [
        ("x-api-key", "sk-cle-tres-secrete"),
        ("authorization", "Bearer jeton-secret"),
    ];
    let request = Request {
        target: "/v1/messages?jeton=dans-la-cible",
        headers: &headers,
        ..post()
    };
    let head = request.encode_head().unwrap();
    for shown in [
        format!("{request:?}"),
        format!("{request:#?}"),
        format!("{head:?}"),
        format!("{:?}", request.origin),
    ] {
        for hidden in [
            "sk-cle",
            "secrete",
            "Bearer",
            "jeton",
            "dans-la-cible",
            "v1/messages",
            "exemple",
            "115, 107",
        ] {
            assert!(!shown.contains(hidden), "{hidden} dans {shown}");
        }
    }
    let shown = format!("{request:?}");
    assert!(shown.contains("\"x-api-key\""), "{shown}");
    assert!(shown.contains("<19 octets>"), "{shown}");
    assert!(shown.contains("POST"), "{shown}");
    assert_eq!(format!("{:?}", request.origin), "Origin(<16 octets>:443)");
    assert_eq!(
        format!("{head:?}"),
        format!("EncodedHead(<{} octets>)", head.len())
    );
}

/// Suite pseudo-aléatoire à graine fixe (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn word(&mut self, alphabet: &[u8], max: usize) -> String {
        let len = 1 + self.below(max);
        (0..len)
            .map(|_| char::from(alphabet[self.below(alphabet.len())]))
            .collect()
    }
}

#[test]
fn any_request_is_written_exactly_in_a_block_of_its_size() {
    // M2 : la taille est comptée avant d'écrire ; l'en-tête tient dans un
    // bloc de cette taille exacte, rempli sans reste. Une taille comptée
    // trop courte tronquerait la demande, trop longue laisserait des
    // zéros : l'essai compare à une écriture indépendante.
    let mut rng = Rng(0x0110_e7a7);
    for _ in 0..(if cfg!(miri) { 20 } else { 2_000 }) {
        let method = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"][rng.below(6)];
        let target = format!("/{}", rng.word(b"abc/?=&%-_.~019", 40));
        let host = rng.word(b"abcxyz019", 20) + "." + &rng.word(b"abcxyz", 6);
        let port = [443, 80, 8443, 1, 65_535][rng.below(5)];
        let pairs: Vec<(String, String)> = (0..rng.below(6))
            .map(|_| {
                let value = rng.word(b"abc 019\t;=,/", 60);
                (rng.word(b"abcxyz-", 16), value.trim().to_string())
            })
            .collect();
        let headers: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let body = match rng.below(4) {
            0 => None,
            1 => Some(0),
            2 => Some(rng.next() % 100_000),
            _ => Some(rng.next()),
        };
        let request = Request {
            method,
            target: &target,
            origin: Origin::https(&host, port).unwrap(),
            headers: &headers,
            body,
        };
        let mut expected = format!("{method} {target} HTTP/1.1\r\nHost: {host}");
        if port != 443 {
            expected += &format!(":{port}");
        }
        expected += "\r\n";
        for (name, value) in &pairs {
            expected += &format!("{name}: {value}\r\n");
        }
        let announced = body.or(matches!(method, "POST" | "PUT" | "PATCH").then_some(0));
        if let Some(length) = announced {
            expected += &format!("Content-Length: {length}\r\n");
        }
        expected += "\r\n";
        let head = request.encode_head().unwrap();
        assert_eq!(head.as_bytes(), expected.as_bytes());
        assert_eq!(head.len(), expected.len());
    }
}
