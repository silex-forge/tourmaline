//! Les trames, le client et la table : tout ce qui arrive est hostile.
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

use tourmaline_policy::{AppId, AppPolicy, Engine, Limits, parse_list};
use tourmaline_sockets::{
    ADDRESSES_MAX, Addresses, BACKLOG_MAX, Client, ClientError, Code, DATAGRAM_MAX, FRAME_MAX,
    Failure, HEADER, Half, ManifestError, NAME_MAX, PROTOCOL, Protocol, Reason, Reply, Request,
    SocketId, SocketState, Status, Table, Unsupported, VERSION, WireError, check_manifest,
};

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
    if cfg!(miri) { host / 200 } else { host }
}

const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);

fn request_bytes(request: &Request<'_>) -> Vec<u8> {
    let mut out = [0xa5; FRAME_MAX];
    let length = request.encode(&mut out).unwrap();
    out[..length].to_vec()
}

fn reply_bytes(reply: &Reply) -> Vec<u8> {
    let mut out = [0xa5; FRAME_MAX];
    let length = reply.encode(&mut out).unwrap();
    out[..length].to_vec()
}

fn addresses(count: usize) -> Addresses {
    let list: Vec<Ipv4Addr> = (0..count as u8)
        .map(|i| Ipv4Addr::new(10, 0, 0, i))
        .collect();
    Addresses::new(&list).unwrap()
}

/// Une demande de chaque sorte, avec ses octets : le fil est figé.
fn requests() -> Vec<(Request<'static>, Vec<u8>)> {
    let socket = SocketId(0x0102_0304);
    vec![
        (
            Request::Resolve { name: "a.test" },
            [&[1, 1, 0, 0, 0, 0, 0, 0][..], b"a.test"].concat(),
        ),
        (
            Request::Open {
                protocol: Protocol::Tcp,
            },
            vec![2, 1, 0, 0, 1, 0, 0, 0],
        ),
        (
            Request::Open {
                protocol: Protocol::Udp,
            },
            vec![2, 1, 0, 0, 2, 0, 0, 0],
        ),
        (
            Request::Connect {
                socket,
                address: PEER,
                port: 0x1234,
            },
            vec![3, 1, 0, 0, 4, 3, 2, 1, 192, 168, 1, 20, 0x34, 0x12],
        ),
        (
            Request::Listen {
                socket,
                port: 22,
                backlog: 8,
            },
            vec![4, 1, 0, 0, 4, 3, 2, 1, 22, 0, 8, 0],
        ),
        (Request::Accept { socket }, vec![5, 1, 0, 0, 4, 3, 2, 1]),
        (
            Request::SendTo {
                socket,
                address: PEER,
                port: 53,
                length: 0x0201,
            },
            vec![6, 1, 0, 0, 4, 3, 2, 1, 192, 168, 1, 20, 53, 0, 1, 2],
        ),
        (
            Request::Shutdown {
                socket,
                half: Half::Read,
            },
            vec![7, 1, 0, 0, 4, 3, 2, 1, 1],
        ),
        (
            Request::Shutdown {
                socket,
                half: Half::Write,
            },
            vec![7, 1, 0, 0, 4, 3, 2, 1, 2],
        ),
        (Request::Close { socket }, vec![8, 1, 0, 0, 4, 3, 2, 1]),
        (Request::Info, vec![9, 1, 0, 0, 0, 0, 0, 0]),
        (Request::Status { socket }, vec![10, 1, 0, 0, 4, 3, 2, 1]),
    ]
}

/// Une réponse de chaque sorte, avec ses octets.
fn replies() -> Vec<(Reply, Vec<u8>)> {
    let socket = SocketId(0x0102_0304);
    vec![
        (Reply::Done, vec![0x80, 1, 0, 0, 0, 0, 0, 0]),
        (
            Reply::Resolved {
                addresses: addresses(2),
                ttl_s: 300,
            },
            vec![0x81, 1, 0, 0, 0x2c, 1, 0, 0, 10, 0, 0, 0, 10, 0, 0, 1],
        ),
        (Reply::Opened { socket }, vec![0x82, 1, 0, 0, 4, 3, 2, 1]),
        (
            Reply::Accepted {
                socket,
                address: PEER,
                port: 0x1234,
            },
            vec![0x83, 1, 0, 0, 4, 3, 2, 1, 192, 168, 1, 20, 0x34, 0x12],
        ),
        (Reply::WouldBlock, vec![0x84, 1, 0, 0, 0, 0, 0, 0]),
        (
            Reply::Info {
                address: Some(PEER),
                link_up: true,
            },
            vec![0x85, 1, 0, 0, 3, 0, 0, 0, 192, 168, 1, 20],
        ),
        (
            Reply::Info {
                address: None,
                link_up: true,
            },
            vec![0x85, 1, 0, 0, 1, 0, 0, 0],
        ),
        (
            Reply::Info {
                address: Some(PEER),
                link_up: false,
            },
            vec![0x85, 1, 0, 0, 2, 0, 0, 0, 192, 168, 1, 20],
        ),
        (
            Reply::Info {
                address: None,
                link_up: false,
            },
            vec![0x85, 1, 0, 0, 0, 0, 0, 0],
        ),
        (Reply::Refused(Code::Port), vec![0x86, 1, 0, 0, 1, 0, 0, 0]),
        (
            Reply::Refused(Code::Revoked),
            vec![0x86, 1, 0, 0, 8, 0, 0, 0],
        ),
        (
            Reply::Failed(Failure::BadSocket),
            vec![0x87, 1, 0, 0, 1, 0, 0, 0],
        ),
        (
            Reply::Failed(Failure::Malformed),
            vec![0x87, 1, 0, 0, 6, 0, 0, 0],
        ),
        (Reply::Refused(Code::InUse), vec![0x86, 1, 0, 0, 9, 0, 0, 0]),
        (
            Reply::State(Status::Connecting),
            vec![0x88, 1, 0, 0, 1, 0, 0, 0],
        ),
        (
            Reply::State(Status::Connected),
            vec![0x88, 1, 0, 0, 2, 0, 0, 0],
        ),
        (
            Reply::State(Status::Failed(Reason::Refused)),
            vec![0x88, 1, 0, 0, 3, 0, 0, 0, 1],
        ),
        (
            Reply::State(Status::Failed(Reason::TimedOut)),
            vec![0x88, 1, 0, 0, 3, 0, 0, 0, 2],
        ),
        (
            Reply::State(Status::Failed(Reason::Unreachable)),
            vec![0x88, 1, 0, 0, 3, 0, 0, 0, 3],
        ),
        (
            Reply::State(Status::Closed),
            vec![0x88, 1, 0, 0, 4, 0, 0, 0],
        ),
    ]
}

#[test]
fn the_wire_is_frozen() {
    assert_eq!((FRAME_MAX, HEADER, VERSION, NAME_MAX), (256, 8, 1, 248));
    assert_eq!((BACKLOG_MAX, ADDRESSES_MAX, DATAGRAM_MAX), (8, 8, 1_472));
    assert_eq!(Reason::ALL.map(Reason::number), [1, 2, 3]);
    for reason in Reason::ALL {
        assert_eq!(Reason::from_number(reason.number()), Some(reason));
    }
    assert_eq!(
        (Reason::from_number(0), Reason::from_number(4)),
        (None, None)
    );
    assert_eq!(PROTOCOL.to_le_bytes(), *b"NET1");
    for (request, bytes) in requests() {
        assert_eq!(request_bytes(&request), bytes, "{request:?}");
        assert_eq!(Request::decode(&bytes), Ok(request));
    }
    for (reply, bytes) in replies() {
        assert_eq!(reply_bytes(&reply), bytes, "{reply:?}");
        assert_eq!(Reply::decode(&bytes), Ok(reply));
    }
    let numbers = Failure::ALL.map(Failure::number);
    assert_eq!(numbers, [1, 2, 3, 4, 5, 6]);
    for failure in Failure::ALL {
        assert_eq!(Failure::from_number(failure.number()), Some(failure));
    }
    assert_eq!(Failure::from_number(0), None);
    assert_eq!(Failure::from_number(7), None);
}

#[test]
fn a_request_and_a_reply_are_never_taken_for_each_other() {
    for (_, bytes) in requests() {
        assert_eq!(Reply::decode(&bytes), Err(WireError::Code));
    }
    for (_, bytes) in replies() {
        assert_eq!(Request::decode(&bytes), Err(WireError::Code));
    }
}

/// `bytes` avec l'octet `at` remplacé.
fn with(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] = value;
    out
}

#[test]
fn every_frame_is_refused_when_its_frame_is_wrong() {
    use WireError::{Body, Code, Long, Reserved, Short, Version};
    let check = |bytes: &[u8], both: &dyn Fn(&[u8]) -> Option<WireError>| {
        for cut in 0..HEADER {
            assert_eq!(both(&bytes[..cut]), Some(Short));
        }
        for version in [0, 2, 255] {
            assert_eq!(both(&with(bytes, 1, version)), Some(Version));
        }
        for at in [2, 3] {
            assert_eq!(both(&with(bytes, at, 1)), Some(Reserved));
        }
        for code in [0, 11, 0x7f, 0x89, 0xff] {
            assert_eq!(both(&with(bytes, 0, code)), Some(Code));
        }
        // Un octet de plus ou de moins dans le corps n'est jamais lu.
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(matches!(both(&longer), Some(Body)), "{bytes:?}");
        if bytes.len() > HEADER {
            let shorter = &bytes[..bytes.len() - 1];
            // (un nom plus court reste un nom, quatre octets de moins
            // restent des adresses : ce sont d'autres trames valables)
            let still_sound = bytes[0] == 1;
            assert_eq!(both(shorter).is_none(), still_sound, "{bytes:?}");
        }
        let mut huge = bytes.to_vec();
        huge.resize(FRAME_MAX + 1, 0);
        assert_eq!(both(&huge), Some(Long));
    };
    for (_, bytes) in requests() {
        check(&bytes, &|frame| Request::decode(frame).err());
    }
    for (_, bytes) in replies() {
        check(&bytes, &|frame| Reply::decode(frame).err());
    }
}

#[test]
fn values_out_of_bounds_are_refused_both_ways() {
    use WireError::{Argument, Body};
    let request = |bytes: &[u8]| Request::decode(bytes).err();
    let reply = |bytes: &[u8]| Reply::decode(bytes).err();
    // Demandes.
    assert_eq!(request(&[1, 1, 0, 0, 0, 0, 0, 0]), Some(Body), "nom vide");
    assert_eq!(request(&[1, 1, 0, 0, 1, 0, 0, 0, b'a']), Some(Argument));
    for name in [
        &b"a..b"[..],
        b"-a",
        b"a b",
        b"a\0",
        b"\xff\xfe",
        b"a/b",
        b".",
    ] {
        let frame = [&[1, 1, 0, 0, 0, 0, 0, 0][..], name].concat();
        assert_eq!(request(&frame), Some(Body), "{name:?}");
    }
    for protocol in [0, 3, 6, 17, 256, u32::MAX] {
        let [a, b, c, d] = protocol.to_le_bytes();
        assert_eq!(request(&[2, 1, 0, 0, a, b, c, d]), Some(Argument));
    }
    assert_eq!(
        request(&[3, 1, 0, 0, 1, 0, 0, 0, 10, 0, 0, 1, 0, 0]),
        Some(Body),
        "port 0"
    );
    assert_eq!(
        request(&[4, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0]),
        Some(Body),
        "port 0"
    );
    assert_eq!(
        request(&[4, 1, 0, 0, 1, 0, 0, 0, 22, 0, 0, 0]),
        Some(Body),
        "attente 0"
    );
    assert_eq!(
        request(&[4, 1, 0, 0, 1, 0, 0, 0, 22, 0, 9, 0]),
        Some(Body),
        "attente 9"
    );
    assert_eq!(
        request(&[4, 1, 0, 0, 1, 0, 0, 0, 22, 0, 8, 1]),
        Some(Body),
        "bourrage"
    );
    assert_eq!(request(&[4, 1, 0, 0, 1, 0, 0, 0, 22, 0, 1, 0]), None);
    assert_eq!(
        request(&[6, 1, 0, 0, 1, 0, 0, 0, 10, 0, 0, 1, 0, 0, 5, 0]),
        Some(Body),
        "port 0"
    );
    for half in [0, 3, 255] {
        assert_eq!(request(&[7, 1, 0, 0, 1, 0, 0, 0, half]), Some(Body));
    }
    assert_eq!(request(&[9, 1, 0, 0, 1, 0, 0, 0]), Some(Argument));
    // Réponses.
    assert_eq!(reply(&[0x80, 1, 0, 0, 1, 0, 0, 0]), Some(Argument));
    assert_eq!(reply(&[0x84, 1, 0, 0, 1, 0, 0, 0]), Some(Argument));
    assert_eq!(
        reply(&[0x81, 1, 0, 0, 9, 0, 0, 0]),
        Some(Body),
        "aucune adresse"
    );
    assert_eq!(reply(&[0x81, 1, 0, 0, 9, 0, 0, 0, 1, 2, 3]), Some(Body));
    assert_eq!(
        reply(&[0x81, 1, 0, 0, 9, 0, 0, 0, 1, 2, 3, 4, 5]),
        Some(Body)
    );
    let nine = [&[0x81, 1, 0, 0, 9, 0, 0, 0][..], &[7; 36]].concat();
    assert_eq!(reply(&nine), Some(Body), "neuf adresses");
    assert_eq!(reply(&nine[..HEADER + 32]), None, "huit passent");
    assert_eq!(
        reply(&[0x83, 1, 0, 0, 1, 0, 0, 0, 10, 0, 0, 1, 0, 0]),
        Some(Body),
        "port 0"
    );
    for flags in [4, 5, 8, 0x100, u32::MAX] {
        let [a, b, c, d] = flags.to_le_bytes();
        assert_eq!(reply(&[0x85, 1, 0, 0, a, b, c, d]), Some(Argument));
    }
    assert_eq!(
        reply(&[0x85, 1, 0, 0, 2, 0, 0, 0]),
        Some(Body),
        "adresse annoncée, absente"
    );
    assert_eq!(
        reply(&[0x85, 1, 0, 0, 1, 0, 0, 0, 1, 2, 3, 4]),
        Some(Body),
        "adresse en trop"
    );
    for code in [0x86, 0x87, 0x88] {
        for number in [0_u32, 10, 255, 256, 0x0100_0001, u32::MAX] {
            let [a, b, c, d] = number.to_le_bytes();
            assert_eq!(reply(&[code, 1, 0, 0, a, b, c, d]), Some(Argument));
        }
    }
    assert_eq!(reply(&[0x87, 1, 0, 0, 7, 0, 0, 0]), Some(Argument));
    assert_eq!(reply(&[0x87, 1, 0, 0, 9, 0, 0, 0]), Some(Argument));
    assert_eq!(reply(&[0x86, 1, 0, 0, 8, 0, 0, 0]), None);
    assert_eq!(reply(&[0x86, 1, 0, 0, 9, 0, 0, 0]), None);
    // L'état d'une prise : quatre états, trois raisons, rien d'autre.
    assert_eq!(reply(&[0x88, 1, 0, 0, 5, 0, 0, 0]), Some(Argument));
    assert_eq!(
        reply(&[0x88, 1, 0, 0, 3, 0, 0, 0]),
        Some(Body),
        "sans raison"
    );
    for reason in [0, 4, 255] {
        assert_eq!(reply(&[0x88, 1, 0, 0, 3, 0, 0, 0, reason]), Some(Body));
    }
    assert_eq!(reply(&[0x88, 1, 0, 0, 3, 0, 0, 0, 1, 1]), Some(Body));
    for state in [1, 2, 4] {
        assert_eq!(reply(&[0x88, 1, 0, 0, state, 0, 0, 0, 1]), Some(Body));
    }
    // S6 : un datagramme ne dépasse pas ce qu'une trame Ethernet porte.
    let send_to = |length: u16| {
        let [l0, l1] = length.to_le_bytes();
        Request::decode(&[6, 1, 0, 0, 4, 3, 2, 1, 192, 168, 1, 20, 53, 0, l0, l1]).err()
    };
    assert_eq!(send_to(0), None);
    assert_eq!(send_to(DATAGRAM_MAX), None);
    assert_eq!(send_to(DATAGRAM_MAX + 1), Some(Body));
    assert_eq!(send_to(u16::MAX), Some(Body));
    let mut out = [0; FRAME_MAX];
    let written = |length| Request::SendTo {
        socket: SocketId(1),
        address: PEER,
        port: 53,
        length,
    };
    assert!(written(DATAGRAM_MAX).encode(&mut out).is_ok());
    assert_eq!(written(DATAGRAM_MAX + 1).encode(&mut out), Err(Body));
}

#[test]
fn nothing_is_written_that_would_be_refused() {
    let mut out = [0; FRAME_MAX];
    let socket = SocketId(1);
    let long = "a.".repeat(124) + "b";
    assert_eq!(long.len(), 249);
    for request in [
        Request::Resolve { name: "" },
        Request::Resolve { name: "a..b" },
        Request::Resolve { name: &long },
        Request::Connect {
            socket,
            address: PEER,
            port: 0,
        },
        Request::Listen {
            socket,
            port: 0,
            backlog: 1,
        },
        Request::Listen {
            socket,
            port: 22,
            backlog: 0,
        },
        Request::Listen {
            socket,
            port: 22,
            backlog: 9,
        },
        Request::SendTo {
            socket,
            address: PEER,
            port: 0,
            length: 1,
        },
    ] {
        assert_eq!(
            request.encode(&mut out),
            Err(WireError::Body),
            "{request:?}"
        );
    }
    // Le plus long nom qui tienne dans une trame passe, et la remplit.
    let fits = "a.".repeat(123) + "bc";
    let fits = fits.as_str();
    assert_eq!(fits.len(), NAME_MAX);
    assert_eq!(
        Request::Resolve { name: fits }.encode(&mut out),
        Ok(FRAME_MAX)
    );
    assert_eq!(Request::decode(&out), Ok(Request::Resolve { name: fits }));
    let accepted = Reply::Accepted {
        socket,
        address: PEER,
        port: 0,
    };
    assert_eq!(accepted.encode(&mut out), Err(WireError::Body));
    assert_eq!(Addresses::new(&[]), None);
    assert_eq!(Addresses::new(&[PEER; 9]), None);
    assert_eq!(Addresses::new(&[PEER; 8]).unwrap().as_slice(), &[PEER; 8]);
    assert_eq!(
        reply_bytes(&Reply::Resolved {
            addresses: addresses(8),
            ttl_s: 0
        })
        .len(),
        40
    );
}

#[test]
fn a_reply_answers_one_kind_of_request_only() {
    let socket = SocketId(1);
    let asked = [
        Request::Resolve { name: "a.test" },
        Request::Open {
            protocol: Protocol::Tcp,
        },
        Request::Connect {
            socket,
            address: PEER,
            port: 22,
        },
        Request::Listen {
            socket,
            port: 22,
            backlog: 1,
        },
        Request::Accept { socket },
        Request::SendTo {
            socket,
            address: PEER,
            port: 53,
            length: 9,
        },
        Request::Shutdown {
            socket,
            half: Half::Write,
        },
        Request::Close { socket },
        Request::Info,
        Request::Status { socket },
    ];
    let table: [(Reply, [u8; 10]); 10] = [
        (
            Reply::State(Status::Connected),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ),
        (
            Reply::State(Status::Failed(Reason::TimedOut)),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ),
        (Reply::Done, [0, 0, 1, 1, 0, 1, 1, 1, 0, 0]),
        (
            Reply::Resolved {
                addresses: addresses(1),
                ttl_s: 1,
            },
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
        (Reply::Opened { socket }, [0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
        (
            Reply::Accepted {
                socket,
                address: PEER,
                port: 1,
            },
            [0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
        ),
        (Reply::WouldBlock, [0, 0, 0, 0, 1, 0, 0, 0, 0, 0]),
        (
            Reply::Info {
                address: None,
                link_up: false,
            },
            [0, 0, 0, 0, 0, 0, 0, 0, 1, 0],
        ),
        (Reply::Refused(Code::Scope), [1; 10]),
        (Reply::Failed(Failure::BadState), [1; 10]),
    ];
    for (reply, expected) in table {
        for (request, answers) in asked.iter().zip(expected) {
            assert_eq!(
                reply.answers(request),
                answers == 1,
                "{reply:?} à {request:?}"
            );
            // Le client juge de même.
            let mut client = Client::new();
            let mut out = [0; FRAME_MAX];
            client.send(request, &mut out).unwrap();
            let got = client.receive(&reply_bytes(&reply));
            let wanted = if answers == 1 {
                Ok(reply)
            } else {
                Err(ClientError::Unrelated)
            };
            assert_eq!(got, wanted);
            assert!(!client.is_waiting());
        }
    }
}

#[test]
fn the_client_takes_one_answer_to_one_request() {
    let mut client = Client::new();
    let mut out = [0; FRAME_MAX];
    let done = reply_bytes(&Reply::Done);
    assert!(!client.is_waiting());
    assert_eq!(
        client.receive(&done),
        Err(ClientError::Idle),
        "rien n'était demandé"
    );
    let close = Request::Close {
        socket: SocketId(3),
    };
    assert_eq!(client.send(&close, &mut out), Ok(8));
    assert_eq!(&out[..8], &[8, 1, 0, 0, 3, 0, 0, 0]);
    assert!(client.is_waiting());
    assert_eq!(
        client.send(&Request::Info, &mut out),
        Err(ClientError::Busy)
    );
    assert!(client.is_waiting(), "la demande en cours attend toujours");
    assert_eq!(client.receive(&done), Ok(Reply::Done));
    assert_eq!(
        client.receive(&done),
        Err(ClientError::Idle),
        "une réponse, une fois"
    );
    // Une demande impossible à écrire n'attend rien.
    let bad = Request::Resolve { name: "" };
    assert_eq!(
        client.send(&bad, &mut out),
        Err(ClientError::Wire(WireError::Body))
    );
    assert!(!client.is_waiting());
    // Une réponse mal formée ou sans rapport clôt l'échange.
    client.send(&close, &mut out).unwrap();
    assert_eq!(
        client.receive(&[0x80, 1, 0]),
        Err(ClientError::Wire(WireError::Short))
    );
    assert!(!client.is_waiting());
    client.send(&close, &mut out).unwrap();
    assert_eq!(
        client.receive(&reply_bytes(&Reply::WouldBlock)),
        Err(ClientError::Unrelated)
    );
    assert!(!client.is_waiting());
    // Le service a disparu : l'échange est abandonné.
    client.send(&close, &mut out).unwrap();
    client.abandon();
    assert!(!client.is_waiting());
    assert_eq!(client.send(&Request::Info, &mut out), Ok(8));
    assert!(Client::default().receive(&done).is_err());
}

fn random_request<'a>(rng: &mut Rng, names: &'a [String]) -> Request<'a> {
    let socket = SocketId(rng.next() as u32);
    let address = Ipv4Addr::from(rng.next() as u32);
    let port = 1 + (rng.next() % 65_535) as u16;
    match rng.below(10) {
        9 => Request::Status { socket },
        0 => Request::Resolve {
            name: &names[rng.below(names.len())],
        },
        1 => Request::Open {
            protocol: rng.pick(&[Protocol::Tcp, Protocol::Udp]),
        },
        2 => Request::Connect {
            socket,
            address,
            port,
        },
        3 => Request::Listen {
            socket,
            port,
            backlog: 1 + rng.below(8) as u8,
        },
        4 => Request::Accept { socket },
        5 => Request::SendTo {
            socket,
            address,
            port,
            length: (rng.next() % (u64::from(DATAGRAM_MAX) + 1)) as u16,
        },
        6 => Request::Shutdown {
            socket,
            half: rng.pick(&[Half::Read, Half::Write]),
        },
        7 => Request::Close { socket },
        _ => Request::Info,
    }
}

fn random_reply(rng: &mut Rng) -> Reply {
    let socket = SocketId(rng.next() as u32);
    let address = Ipv4Addr::from(rng.next() as u32);
    let port = 1 + (rng.next() % 65_535) as u16;
    match rng.below(9) {
        8 => Reply::State(match rng.below(4) {
            0 => Status::Connecting,
            1 => Status::Connected,
            2 => Status::Failed(rng.pick(&Reason::ALL)),
            _ => Status::Closed,
        }),
        0 => Reply::Done,
        1 => {
            let list: Vec<Ipv4Addr> = (0..1 + rng.below(8))
                .map(|_| Ipv4Addr::from(rng.next() as u32))
                .collect();
            Reply::Resolved {
                addresses: Addresses::new(&list).unwrap(),
                ttl_s: rng.next() as u32,
            }
        }
        2 => Reply::Opened { socket },
        3 => Reply::Accepted {
            socket,
            address,
            port,
        },
        4 => Reply::WouldBlock,
        5 => Reply::Info {
            address: (rng.below(2) == 0).then_some(address),
            link_up: rng.below(2) == 0,
        },
        6 => Reply::Refused(rng.pick(&Code::ALL)),
        _ => Reply::Failed(rng.pick(&Failure::ALL)),
    }
}

#[test]
fn what_is_written_is_read_back_the_same() {
    let names: Vec<String> = [
        "a",
        "a.test",
        "Git.Exemple.ORG",
        "x-1.y-2.z",
        "exemple.org.",
    ]
    .map(String::from)
    .to_vec();
    let mut rng = Rng(0x736f_636b_6574_0001);
    for _ in 0..rounds(100_000) {
        let request = random_request(&mut rng, &names);
        let bytes = request_bytes(&request);
        assert!(bytes.len() <= FRAME_MAX);
        assert_eq!(Request::decode(&bytes), Ok(request));
        let reply = random_reply(&mut rng);
        let bytes = reply_bytes(&reply);
        assert_eq!(Reply::decode(&bytes), Ok(reply));
    }
}

#[test]
fn hostile_frames_never_panic_and_have_one_writing() {
    // Graine fixe : des trames valables abîmées (octets changés, coupées,
    // allongées) et des suites d'octets au hasard, dans les deux sens.
    // Jamais de panique ; et ce qui est accepté se réécrit à l'identique —
    // une trame n'a qu'une écriture, rien n'y est ignoré.
    let names = vec![String::from("a.test"), "b".repeat(63)];
    let mut rng = Rng(0x736f_636b_6574_0002);
    let (mut taken, mut refused) = (0_u32, 0_u32);
    let mut out = [0; FRAME_MAX];
    for _ in 0..rounds(300_000) {
        let mut frame = match rng.below(5) {
            0 => (0..rng.below(FRAME_MAX + 8))
                .map(|_| rng.next() as u8)
                .collect(),
            1 | 2 => request_bytes(&random_request(&mut rng, &names)),
            _ => reply_bytes(&random_reply(&mut rng)),
        };
        for _ in 0..rng.below(3) {
            match rng.below(4) {
                0 if !frame.is_empty() => {
                    let at = rng.below(frame.len());
                    let any = rng.next() as u8;
                    frame[at] = rng.pick(&[0, 1, 2, 8, 9, 0x80, 0x87, 0xff, any]);
                }
                1 => frame.truncate(rng.below(frame.len() + 1)),
                2 => frame.extend((0..rng.below(6)).map(|_| rng.next() as u8)),
                _ => {}
            }
        }
        match Request::decode(&frame) {
            Ok(request) => {
                taken += 1;
                let length = request.encode(&mut out).unwrap();
                assert_eq!(&out[..length], &frame[..], "{request:?}");
            }
            Err(_) => refused += 1,
        }
        match Reply::decode(&frame) {
            Ok(reply) => {
                taken += 1;
                let length = reply.encode(&mut out).unwrap();
                assert_eq!(&out[..length], &frame[..], "{reply:?}");
            }
            Err(_) => refused += 1,
        }
    }
    if !cfg!(miri) {
        assert!(taken > 50_000 && refused > 300_000, "{taken} {refused}");
    }
}

const ANNE: u32 = 7;
const BRUNO: u32 = 8;

#[test]
fn the_table_gives_each_client_its_own_sockets() {
    let mut table = Table::new(3);
    let tcp = table.open(ANNE, Protocol::Tcp).unwrap();
    let udp = table.open(ANNE, Protocol::Udp).unwrap();
    let other = table.open(BRUNO, Protocol::Tcp).unwrap();
    assert!(tcp != udp && udp != other && tcp != other);
    assert_eq!(table.open(ANNE, Protocol::Tcp), None, "pleine");
    assert_eq!(
        (table.count(ANNE), table.count(BRUNO), table.count(99)),
        (2, 1, 0)
    );
    assert_eq!(
        table.state(ANNE, tcp),
        Some((Protocol::Tcp, SocketState::Fresh))
    );
    assert_eq!(
        table.state(ANNE, udp),
        Some((Protocol::Udp, SocketState::Fresh))
    );
    // La prise d'un autre ne désigne rien : ni lue, ni changée, ni fermée.
    assert_eq!(table.state(BRUNO, tcp), None);
    assert_eq!(
        table.set(BRUNO, tcp, SocketState::Listening),
        Err(Failure::BadSocket)
    );
    assert_eq!(table.status(BRUNO, tcp), Err(Failure::BadSocket));
    assert_eq!(table.accept(BRUNO, tcp), Err(Failure::BadSocket));
    assert!(!table.close(BRUNO, tcp));
    assert_eq!(
        table.admit(BRUNO, &Request::Close { socket: tcp }).err(),
        Some(Failure::BadSocket)
    );
    assert_eq!(
        table.state(ANNE, tcp),
        Some((Protocol::Tcp, SocketState::Fresh))
    );
    // Fermée, une prise ne désigne plus rien, même sa place redonnée.
    assert!(table.close(ANNE, tcp));
    assert!(!table.close(ANNE, tcp));
    assert_eq!(table.state(ANNE, tcp), None);
    let again = table.open(ANNE, Protocol::Udp).unwrap();
    assert_ne!(again, tcp, "la place est la même, pas le numéro");
    assert_eq!(again.0 % 256, tcp.0 % 256);
    assert_eq!(table.state(ANNE, tcp), None);
    assert_eq!(
        table.state(ANNE, again),
        Some((Protocol::Udp, SocketState::Fresh))
    );
    assert_eq!(
        table.state(ANNE, SocketId(again.0 + 256)),
        None,
        "génération à venir"
    );
    assert_eq!(table.state(ANNE, SocketId(u32::MAX)), None);
    assert_eq!(table.state(ANNE, SocketId(3)), None, "hors de la table");
    // Tout rendre : les prises de ce client seulement.
    let mut closed = table.close_all(ANNE);
    closed.sort_by_key(|id| id.0);
    let mut expected = vec![udp, again];
    expected.sort_by_key(|id| id.0);
    assert_eq!(closed, expected);
    assert_eq!((table.count(ANNE), table.count(BRUNO)), (0, 1));
    assert_eq!(table.state(ANNE, udp), None);
    assert_eq!(
        table.state(BRUNO, other),
        Some((Protocol::Tcp, SocketState::Fresh))
    );
    assert_eq!(table.close_all(ANNE), vec![]);
    let fresh = table.open(ANNE, Protocol::Tcp).unwrap();
    assert!(fresh != udp && fresh != again && fresh != tcp);
    // Jamais plus de 256 places.
    let mut large = Table::new(1_000);
    let ids: Vec<SocketId> = (0..256)
        .map(|_| large.open(ANNE, Protocol::Tcp).unwrap())
        .collect();
    assert_eq!(large.open(ANNE, Protocol::Tcp), None);
    assert_eq!(ids[255].0, 255);
    assert!(Table::new(0).open(ANNE, Protocol::Tcp).is_none());
}

/// Une table avec une prise TCP de ANNE amenée à `state` par les seuls
/// passages permis.
fn tcp_in(state: SocketState) -> (Table, SocketId) {
    use SocketState::{Closed, Connected, Connecting, Failed, Fresh, Listening};
    let mut table = Table::new(8);
    let tcp = table.open(ANNE, Protocol::Tcp).unwrap();
    let path: &[SocketState] = match state {
        Fresh => &[],
        Connecting => &[Connecting],
        Connected => &[Connecting, Connected],
        Listening => &[Listening],
        Failed(_) => &[Connecting, state],
        Closed => &[Connecting, Connected, Closed],
    };
    for step in path {
        assert_eq!(table.set(ANNE, tcp, *step), Ok(()), "{step:?}");
    }
    assert_eq!(table.state(ANNE, tcp), Some((Protocol::Tcp, state)));
    (table, tcp)
}

const STATES: [SocketState; 8] = [
    SocketState::Fresh,
    SocketState::Connecting,
    SocketState::Connected,
    SocketState::Listening,
    SocketState::Failed(Reason::Refused),
    SocketState::Failed(Reason::TimedOut),
    SocketState::Failed(Reason::Unreachable),
    SocketState::Closed,
];

#[test]
fn a_request_is_admitted_only_in_the_state_it_supposes() {
    use SocketState::{Closed, Connected, Connecting, Failed, Fresh, Listening};
    let on = |socket| {
        [
            Request::Connect {
                socket,
                address: PEER,
                port: 22,
            },
            Request::Listen {
                socket,
                port: 22,
                backlog: 1,
            },
            Request::Accept { socket },
            Request::SendTo {
                socket,
                address: PEER,
                port: 53,
                length: 1,
            },
            Request::Shutdown {
                socket,
                half: Half::Write,
            },
            Request::Close { socket },
            Request::Status { socket },
        ]
    };
    // Par état de la prise TCP : connecter, écouter, accepter, envoyer un
    // datagramme, fermer une moitié, rendre, demander l'état.
    for (state, admitted) in [
        (Fresh, [1, 1, 0, 0, 0, 1, 0]),
        (Connecting, [0, 0, 0, 0, 0, 1, 1]),
        (Connected, [0, 0, 0, 0, 1, 1, 1]),
        (Listening, [0, 0, 1, 0, 0, 1, 0]),
        // S1 : échouée ou finie, il ne reste qu'à le savoir et à rendre.
        (Failed(Reason::Refused), [0, 0, 0, 0, 0, 1, 1]),
        (Failed(Reason::TimedOut), [0, 0, 0, 0, 0, 1, 1]),
        (Failed(Reason::Unreachable), [0, 0, 0, 0, 0, 1, 1]),
        (Closed, [0, 0, 0, 0, 0, 1, 1]),
    ] {
        let (table, tcp) = tcp_in(state);
        for (request, admitted) in on(tcp).iter().zip(admitted) {
            let wanted = if admitted == 1 {
                Ok(())
            } else {
                Err(Failure::BadState)
            };
            let got = table.admit(ANNE, request);
            if let Ok(token) = &got {
                assert_eq!((token.owner(), token.request()), (ANNE, request));
            }
            assert_eq!(got.map(|_| ()), wanted, "{state:?} {request:?}");
            assert_eq!(table.admit(BRUNO, request).err(), Some(Failure::BadSocket));
        }
    }
    // Une prise UDP n'envoie que des datagrammes.
    let mut table = Table::new(8);
    let udp = table.open(ANNE, Protocol::Udp).unwrap();
    for (request, admitted) in on(udp).iter().zip([0, 0, 0, 1, 0, 1, 0]) {
        let wanted = if admitted == 1 {
            Ok(())
        } else {
            Err(Failure::BadState)
        };
        assert_eq!(
            table.admit(ANNE, request).map(|_| ()),
            wanted,
            "{request:?}"
        );
    }
    // Ce qui ne désigne aucune prise est toujours admis par la table.
    for request in [
        Request::Resolve { name: "a.test" },
        Request::Open {
            protocol: Protocol::Tcp,
        },
        Request::Info,
    ] {
        assert!(table.admit(99, &request).is_ok());
    }
    for request in on(SocketId(77)) {
        assert_eq!(table.admit(ANNE, &request).err(), Some(Failure::BadSocket));
    }
}

#[test]
fn a_socket_only_moves_along_the_paths_that_exist() {
    // S7 : `set` acceptait tout passage (une prise UDP « en écoute »).
    use SocketState::{Closed, Connected, Connecting, Failed, Fresh, Listening};
    let allowed = |from: SocketState, to: SocketState| {
        matches!(
            (from, to),
            (Fresh, Connecting | Listening)
                | (Connecting, Connected | Failed(_))
                | (Connected, Closed)
        )
    };
    let mut moved = 0;
    for from in STATES {
        for to in STATES {
            let (mut table, tcp) = tcp_in(from);
            let wanted = if allowed(from, to) {
                moved += 1;
                Ok(())
            } else {
                Err(Failure::BadState)
            };
            assert_eq!(table.set(ANNE, tcp, to), wanted, "{from:?} → {to:?}");
            let now = if wanted.is_ok() { to } else { from };
            assert_eq!(table.state(ANNE, tcp), Some((Protocol::Tcp, now)));
        }
    }
    assert_eq!(moved, 2 + 4 + 1);
    // Une prise UDP n'a aucun passage.
    let mut table = Table::new(2);
    let udp = table.open(ANNE, Protocol::Udp).unwrap();
    for to in STATES {
        assert_eq!(table.set(ANNE, udp, to), Err(Failure::BadState), "{to:?}");
    }
    assert_eq!(
        table.state(ANNE, udp),
        Some((Protocol::Udp, SocketState::Fresh))
    );
    assert_eq!(
        table.set(ANNE, SocketId(99), Connecting),
        Err(Failure::BadSocket)
    );
}

#[test]
fn the_state_of_a_connection_is_read_back() {
    // S1 : le client ne pouvait pas savoir si `Connect` avait réussi.
    for (state, status) in [
        (SocketState::Fresh, Err(Failure::BadState)),
        (SocketState::Listening, Err(Failure::BadState)),
        (SocketState::Connecting, Ok(Status::Connecting)),
        (SocketState::Connected, Ok(Status::Connected)),
        (SocketState::Closed, Ok(Status::Closed)),
        (
            SocketState::Failed(Reason::Refused),
            Ok(Status::Failed(Reason::Refused)),
        ),
        (
            SocketState::Failed(Reason::TimedOut),
            Ok(Status::Failed(Reason::TimedOut)),
        ),
        (
            SocketState::Failed(Reason::Unreachable),
            Ok(Status::Failed(Reason::Unreachable)),
        ),
    ] {
        let (table, tcp) = tcp_in(state);
        assert_eq!(table.status(ANNE, tcp), status, "{state:?}");
        assert_eq!(table.status(BRUNO, tcp), Err(Failure::BadSocket));
    }
    let mut table = Table::new(2);
    let udp = table.open(ANNE, Protocol::Udp).unwrap();
    assert_eq!(table.status(ANNE, udp), Err(Failure::BadState));
    // Le fil : une demande `Status`, une réponse `State`, de bout en bout.
    let (mut table, tcp) = tcp_in(SocketState::Connecting);
    let mut client = Client::new();
    let mut frame = [0; FRAME_MAX];
    let ask = |client: &mut Client, table: &Table, frame: &mut [u8; FRAME_MAX]| {
        let length = client
            .send(&Request::Status { socket: tcp }, frame)
            .unwrap();
        let request = Request::decode(&frame[..length]).unwrap();
        let admitted = table.admit(ANNE, &request).unwrap();
        let Request::Status { socket } = *admitted.request() else {
            panic!("{request:?}");
        };
        let reply = Reply::State(table.status(admitted.owner(), socket).unwrap());
        client.receive(&reply_bytes(&reply)).unwrap()
    };
    assert_eq!(
        ask(&mut client, &table, &mut frame),
        Reply::State(Status::Connecting)
    );
    table
        .set(ANNE, tcp, SocketState::Failed(Reason::Refused))
        .unwrap();
    assert_eq!(
        ask(&mut client, &table, &mut frame),
        Reply::State(Status::Failed(Reason::Refused))
    );
}

#[test]
fn an_accepted_connection_is_born_connected() {
    let (mut table, listening) = tcp_in(SocketState::Listening);
    let accepted = table.accept(ANNE, listening).unwrap().unwrap();
    assert_ne!(accepted, listening);
    assert_eq!(
        table.state(ANNE, accepted),
        Some((Protocol::Tcp, SocketState::Connected))
    );
    assert_eq!(table.status(ANNE, accepted), Ok(Status::Connected));
    assert_eq!(table.count(ANNE), 2);
    // Seule une prise qui écoute en donne.
    for state in STATES {
        if state == SocketState::Listening {
            continue;
        }
        let (mut table, tcp) = tcp_in(state);
        assert_eq!(table.accept(ANNE, tcp), Err(Failure::BadState), "{state:?}");
        assert_eq!(table.count(ANNE), 1);
    }
    let mut udp_table = Table::new(2);
    let udp = udp_table.open(ANNE, Protocol::Udp).unwrap();
    assert_eq!(udp_table.accept(ANNE, udp), Err(Failure::BadState));
    // Table pleine : rien, et l'écoute tient.
    let mut full = Table::new(1);
    let only = full.open(ANNE, Protocol::Tcp).unwrap();
    full.set(ANNE, only, SocketState::Listening).unwrap();
    assert_eq!(full.accept(ANNE, only), Ok(None));
    assert_eq!(
        full.state(ANNE, only),
        Some((Protocol::Tcp, SocketState::Listening))
    );
}

/// Un moteur avec la politique `list` pour ANNE.
fn engine(list: &str) -> Engine {
    let mut engine = Engine::new(Limits::DEFAULT);
    engine
        .add(0, AppId(ANNE), AppPolicy::new(parse_list(list).unwrap()))
        .unwrap();
    engine
}

#[test]
fn a_request_reaches_the_stack_only_through_the_table_and_the_policy() {
    // S3 : l'ordre décodage → table → politique → pile n'était tenu que
    // par une note. Le jeton de la table est ce que la politique juge ;
    // le jeton de la politique est ce que le service exige. (Aucun des
    // deux ne se construit autrement : leurs champs sont privés.)
    let public = Ipv4Addr::new(93, 184, 216, 34);
    let mut engine =
        engine("[connect tcp 22 internet, connect udp 53 internet, listen tcp 8022 local]");
    let mut table = Table::new(4);
    let mut out = [0; FRAME_MAX];
    let mut through = |engine: &mut Engine, table: &Table, request: Request<'_>| {
        // Le fil d'abord : ce que le service reçoit.
        let length = request.encode(&mut out).unwrap();
        let decoded = Request::decode(&out[..length]).unwrap();
        let admitted = table.admit(ANNE, &decoded).map_err(Reply::Failed)?;
        let judged = admitted.judge(engine, 0).map_err(Reply::Refused)?;
        assert_eq!((judged.owner(), *judged.request()), (ANNE, decoded));
        Ok::<_, Reply>(judged.name().map(|name| name.as_str().to_owned()))
    };
    // Ouvrir : jugé par le moteur (quota compté), puis la table.
    let open = Request::Open {
        protocol: Protocol::Tcp,
    };
    assert_eq!(through(&mut engine, &table, open), Ok(None));
    assert_eq!(engine.open_sockets(AppId(ANNE)), 1);
    let tcp = table.open(ANNE, Protocol::Tcp).unwrap();
    // Connecter : port et portée jugés.
    let connect = |address, port| Request::Connect {
        socket: tcp,
        address,
        port,
    };
    assert_eq!(through(&mut engine, &table, connect(public, 22)), Ok(None));
    assert_eq!(
        through(&mut engine, &table, connect(public, 80)),
        Err(Reply::Refused(Code::Port))
    );
    assert_eq!(
        through(&mut engine, &table, connect(PEER, 22)),
        Err(Reply::Refused(Code::Scope))
    );
    // La table d'abord : une prise qui n'est pas la sienne n'atteint pas
    // le moteur, donc rien au journal.
    let before = engine.journal().count();
    let stray = Request::Connect {
        socket: SocketId(99),
        address: public,
        port: 80,
    };
    assert_eq!(
        through(&mut engine, &table, stray),
        Err(Reply::Failed(Failure::BadSocket))
    );
    assert_eq!(engine.journal().count(), before);
    // Écouter : jugé (port), et l'écoute tient une prise ouverte.
    let listen = |port| Request::Listen {
        socket: tcp,
        port,
        backlog: 1,
    };
    assert_eq!(
        through(&mut engine, &table, listen(22)),
        Err(Reply::Refused(Code::Port))
    );
    assert_eq!(through(&mut engine, &table, listen(8022)), Ok(None));
    assert_eq!(
        through(&mut engine, &table, listen(8022)),
        Err(Reply::Refused(Code::InUse))
    );
    // Un datagramme : jugé à chaque envoi.
    assert_eq!(
        through(
            &mut engine,
            &table,
            Request::Open {
                protocol: Protocol::Udp
            }
        ),
        Ok(None)
    );
    let udp = table.open(ANNE, Protocol::Udp).unwrap();
    let send = |port| Request::SendTo {
        socket: udp,
        address: public,
        port,
        length: 12,
    };
    for _ in 0..3 {
        assert_eq!(through(&mut engine, &table, send(53)), Ok(None));
        assert_eq!(
            through(&mut engine, &table, send(54)),
            Err(Reply::Refused(Code::Port))
        );
    }
    // Résoudre : jugé, et le nom normalisé est rendu pour dire la fin.
    assert_eq!(
        through(&mut engine, &table, Request::Resolve { name: "A.Test." }),
        Ok(Some("a.test".to_owned()))
    );
    assert_eq!(engine.resolutions(AppId(ANNE)), 1);
    // Le quota : la troisième prise est refusée par le moteur.
    assert_eq!(
        through(&mut engine, &table, open),
        Err(Reply::Refused(Code::Quota))
    );
    // Ce qui n'atteint aucun pair nouveau passe sans le moteur.
    let before = (engine.journal().count(), engine.open_sockets(AppId(ANNE)));
    table.set(ANNE, tcp, SocketState::Connecting).unwrap();
    for request in [
        Request::Status { socket: tcp },
        Request::Close { socket: tcp },
        Request::Info,
    ] {
        assert_eq!(through(&mut engine, &table, request), Ok(None));
    }
    assert_eq!(
        (engine.journal().count(), engine.open_sockets(AppId(ANNE))),
        before
    );
    // Une application sans politique : admise par la table, refusée par
    // le moteur.
    let admitted = table.admit(BRUNO, &open).unwrap();
    assert_eq!(admitted.judge(&mut engine, 0).err(), Some(Code::Direction));
}

#[test]
fn the_policy_judges_at_the_instant_it_is_given() {
    // Mutation survivante de la seconde relecture : `judge` donnait
    // l'heure 0 au moteur sans qu'un essai rougisse — les noms
    // n'expiraient plus, les taux ne se refaisaient plus, le journal
    // datait tout de 0. Chaque geste jugé est ici daté.
    let public = Ipv4Addr::new(93, 184, 216, 34);
    let id = AppId(ANNE);
    let mut engine = engine(
        "[connect tcp 22 hosts(a.test), connect udp 53 hosts(a.test), listen tcp 8022 local]",
    );
    let mut table = Table::new(4);
    let judge = |engine: &mut Engine, table: &Table, now: u64, request: Request<'_>| {
        let admitted = table.admit(ANNE, &request).unwrap();
        admitted
            .judge(engine, now)
            .map(|judged| judged.name().cloned())
    };
    let last = |engine: &Engine| engine.journal().last().map(|record| record.at_ms);
    let open = |protocol| Request::Open { protocol };
    assert!(judge(&mut engine, &table, 1_000, open(Protocol::Tcp)).is_ok());
    let tcp = table.open(ANNE, Protocol::Tcp).unwrap();
    assert!(judge(&mut engine, &table, 1_000, open(Protocol::Udp)).is_ok());
    let udp = table.open(ANNE, Protocol::Udp).unwrap();
    let name = judge(
        &mut engine,
        &table,
        1_000,
        Request::Resolve { name: "a.test" },
    )
    .unwrap()
    .unwrap();
    // Le nom vit une minute (la durée la plus courte), à partir de 1 000.
    assert!(engine.resolved(1_000, id, &name, &[public], None));
    let connect = Request::Connect {
        socket: tcp,
        address: public,
        port: 22,
    };
    let send = Request::SendTo {
        socket: udp,
        address: public,
        port: 53,
        length: 12,
    };
    assert!(judge(&mut engine, &table, 61_000, connect).is_ok());
    assert!(judge(&mut engine, &table, 61_000, send).is_ok());
    assert_eq!(last(&engine), None);
    // Passé la minute, le nom n'ouvre plus rien, et le refus est daté.
    assert_eq!(
        judge(&mut engine, &table, 62_000, connect).err(),
        Some(Code::Scope)
    );
    assert_eq!(last(&engine), Some(62_000));
    assert_eq!(
        judge(&mut engine, &table, 63_000, send).err(),
        Some(Code::Scope)
    );
    assert_eq!(last(&engine), Some(63_000));
    let listen = Request::Listen {
        socket: tcp,
        port: 22,
        backlog: 1,
    };
    assert_eq!(
        judge(&mut engine, &table, 64_000, listen).err(),
        Some(Code::Port)
    );
    assert_eq!(last(&engine), Some(64_000));
    assert_eq!(
        judge(
            &mut engine,
            &table,
            65_000,
            Request::Resolve { name: "b.test" }
        )
        .err(),
        Some(Code::Name)
    );
    assert_eq!(last(&engine), Some(65_000));
    assert_eq!(
        judge(&mut engine, &table, 66_000, open(Protocol::Tcp)).err(),
        Some(Code::Quota)
    );
    assert_eq!(last(&engine), Some(66_000));
    // Le taux des résolutions se refait avec le temps donné : huit
    // d'affilée, puis deux par seconde.
    let ask = |engine: &mut Engine, now: u64| {
        let verdict = judge(engine, &table, now, Request::Resolve { name: "a.test" });
        if let Ok(Some(name)) = &verdict {
            engine.unresolved(id, name);
        }
        verdict.map(|_| ())
    };
    let granted = (0..20)
        .filter(|_| ask(&mut engine, 100_000).is_ok())
        .count();
    assert_eq!(granted, 8);
    assert_eq!(ask(&mut engine, 100_000), Err(Code::Rate));
    assert_eq!(ask(&mut engine, 100_500), Ok(()));
    assert_eq!(ask(&mut engine, 100_500), Err(Code::Rate));
}

#[test]
fn a_closed_listen_is_told_to_the_policy_before_its_socket_is_given_back() {
    // Seconde relecture, N4 : le moteur ne sait pas quelle prise écoute
    // quel port. Rendre une prise sans dire quelle écoute finit fait
    // cesser la plus RÉCENTE : avec 22 puis 80, fermer 22 tuait 80.
    let id = AppId(ANNE);
    let listening = |engine: &mut Engine, port| {
        engine
            .inbound(0, id, Protocol::Tcp, port, PEER, false)
            .is_ok()
    };
    let both = || {
        let mut engine = engine("[listen tcp 22 80 local]");
        let mut table = Table::new(4);
        for port in [22, 80] {
            let open = Request::Open {
                protocol: Protocol::Tcp,
            };
            let admitted = table.admit(ANNE, &open).unwrap();
            assert_eq!(admitted.judge(&mut engine, 0).unwrap().owner(), ANNE);
            let socket = table.open(ANNE, Protocol::Tcp).unwrap();
            let listen = Request::Listen {
                socket,
                port,
                backlog: 1,
            };
            let admitted = table.admit(ANNE, &listen).unwrap();
            assert_eq!(admitted.judge(&mut engine, 0).unwrap().owner(), ANNE);
            table.set(ANNE, socket, SocketState::Listening).unwrap();
        }
        engine
    };
    // Le devoir du service : `unlisten` du port de la prise, puis
    // `release`.
    let mut engine = both();
    engine.unlisten(id, Protocol::Tcp, 22);
    engine.release(id);
    assert!(!listening(&mut engine, 22));
    assert!(listening(&mut engine, 80), "l'autre écoute vit toujours");
    // Sans lui, c'est l'autre écoute qui meurt : le danger, tel qu'il est.
    let mut engine = both();
    engine.release(id);
    assert!(listening(&mut engine, 22));
    assert!(!listening(&mut engine, 80));
    // Une écoute accordée que la pile refuse : `unlisten` aussi, sinon le
    // port reste pris (`InUse`) sans que rien n'écoute.
    let mut engine = both();
    engine.unlisten(id, Protocol::Tcp, 80);
    assert_eq!(engine.listen(0, id, Protocol::Tcp, 80), Ok(()));
    assert_eq!(engine.listen(0, id, Protocol::Tcp, 22), Err(Code::InUse));
}

#[test]
fn a_manifest_promises_nothing_the_wire_cannot_do() {
    // S2 : `listen udp` était accordé par la politique mais impossible
    // sur le fil. S9 : un nom de 249 à 253 octets était accepté au
    // manifeste mais ne pouvait pas être demandé.
    let check = |list: &str| check_manifest(&parse_list(list).unwrap());
    assert_eq!(check("[]"), Ok(()));
    assert_eq!(
        check("[connect tcp 22 internet, listen tcp 22 local, connect udp 53 internet]"),
        Ok(())
    );
    assert_eq!(
        check("[connect tcp 22 internet, listen udp 5353 local]"),
        Err(ManifestError {
            index: 1,
            reason: Unsupported::ListenUdp
        })
    );
    let label = "a".repeat(61);
    let name = |length: usize| {
        let name = format!(
            "{}.{}",
            [label.as_str(); 4].join("."),
            "b".repeat(length - 248)
        );
        assert_eq!(name.len(), length);
        name
    };
    assert_eq!(NAME_MAX, 248);
    let fits = [label.as_str(); 4].join(".");
    assert_eq!(fits.len(), 247);
    let longest = format!("{fits}c");
    assert_eq!(longest.len(), NAME_MAX);
    assert_eq!(check(&format!("[connect tcp 22 hosts({longest})]")), Ok(()));
    let mut out = [0; FRAME_MAX];
    assert!(Request::Resolve { name: &longest }.encode(&mut out).is_ok());
    for length in [250, 253] {
        let long = name(length);
        // Le manifeste le lit, le fil ne peut pas le porter.
        assert!(Request::Resolve { name: &long }.encode(&mut out).is_err());
        assert_eq!(
            check(&format!(
                "[connect tcp 22 internet, connect tcp 22 hosts(a.test, {long})]"
            )),
            Err(ManifestError {
                index: 1,
                reason: Unsupported::NameTooLong
            }),
            "{length}"
        );
    }
}
