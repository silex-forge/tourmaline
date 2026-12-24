//! La lecture d'une réponse : tout ce qui vient du serveur est hostile.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use tourmaline_http::{BodyKind, Event, Head, HttpError, Limits, Response};

/// Ce qu'une lecture a donné.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Read {
    head: Option<Head>,
    body: Vec<u8>,
    ended: bool,
    /// Octets consommés en tout.
    used: usize,
    /// Le plus d'octets gardés par l'analyseur.
    held: usize,
}

/// Donne `piece` à l'analyseur comme le ferait un appelant : le reste est
/// redonné tant qu'un événement sort. Vérifie l'ordre des événements.
fn give(parser: &mut Response, piece: &[u8], read: &mut Read) -> Result<(), HttpError> {
    let mut rest = piece;
    // Chaque tour consomme un octet ou rend un événement ; trois
    // événements au plus ne consomment rien (en-tête, fin).
    for _ in 0..piece.len() + 4 {
        let (used, event) = parser.feed(rest)?;
        assert!(used <= rest.len());
        read.used += used;
        read.held = read.held.max(parser.held());
        rest = &rest[used..];
        match event {
            Some(Event::Head(head)) => {
                assert!(read.head.is_none(), "deux en-têtes");
                read.head = Some(head);
            }
            Some(Event::Data(data)) => {
                assert!(read.head.is_some() && !read.ended && !data.is_empty());
                read.body.extend_from_slice(data);
            }
            Some(Event::End) => {
                assert!(read.head.is_some() && !read.ended);
                assert!(parser.is_done());
                read.ended = true;
            }
            None => {
                assert!(rest.is_empty() || parser.is_done());
                return Ok(());
            }
        }
    }
    panic!("l'analyseur n'avance pas");
}

/// Lit `wire` coupé aux positions `cuts` (croissantes), puis la fin de la
/// connexion si `close`.
fn read_cut(
    limits: Limits,
    head_request: bool,
    wire: &[u8],
    cuts: &[usize],
    close: bool,
) -> Result<Read, HttpError> {
    read_closed(limits, head_request, wire, cuts, close.then_some(true))
}

/// Comme [`read_cut`] ; `close` dit si la connexion finit, et proprement
/// ou non.
fn read_closed(
    limits: Limits,
    head_request: bool,
    wire: &[u8],
    cuts: &[usize],
    close: Option<bool>,
) -> Result<Read, HttpError> {
    let mut parser = Response::new(limits, head_request);
    let mut read = Read::default();
    let mut from = 0;
    for cut in cuts.iter().copied().chain([wire.len()]) {
        give(&mut parser, &wire[from..cut], &mut read)?;
        from = cut;
    }
    if let Some(clean) = close {
        match parser.end_of_stream(clean)? {
            Some(Event::End) => {
                assert!(!read.ended);
                read.ended = true;
            }
            Some(other) => panic!("{other:?}"),
            None => assert!(read.ended),
        }
    }
    Ok(read)
}

fn read(wire: &[u8]) -> Result<Read, HttpError> {
    read_cut(Limits::DEFAULT, false, wire, &[], false)
}

const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\n\
    Content-Type: text/event-stream\r\n\
    Transfer-Encoding: chunked\r\n\
    \r\n\
    5\r\nevent\r\n\
    1a;nom=valeur\r\n: message_start\ndata: {}\n\n\r\n\
    0\r\n\
    X-Fin: 1\r\n\
    \r\n";

const CHUNKED_BODY: &[u8] = b"event: message_start\ndata: {}\n\n";

#[test]
fn a_response_with_a_length_is_read() {
    let got =
        read(b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\nX-Vide:\r\n\r\nabsent").unwrap();
    let head = got.head.unwrap();
    assert_eq!(head.status, 404);
    assert!(!head.http_1_0);
    assert_eq!(head.body, BodyKind::Length(5));
    assert_eq!(head.header("content-length"), Some(&b"5"[..]));
    assert_eq!(head.header_str("X-VIDE"), Some(""));
    assert_eq!(head.header("absent"), None);
    assert_eq!(got.body, b"absent"[..5]);
    assert!(got.ended);
}

#[test]
fn a_chunked_response_is_read() {
    let got = read(CHUNKED).unwrap();
    let head = got.head.unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(head.body, BodyKind::Chunked);
    assert_eq!(head.header_str("content-type"), Some("text/event-stream"));
    // Les en-têtes de fin sont lus et jetés.
    assert_eq!(head.headers.len(), 2);
    assert_eq!(got.body, CHUNKED_BODY);
    assert!(got.ended);
    assert_eq!(got.used, CHUNKED.len());
}

#[test]
fn header_values_are_trimmed_and_names_lowercased() {
    let got =
        read(b"HTTP/1.1 200\r\nX-A: \t un  deux \t\r\nx-b:\xe9t\xe9\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    let head = got.head.unwrap();
    assert_eq!(head.headers[0].name, "x-a");
    assert_eq!(head.header("x-a"), Some(&b"un  deux"[..]));
    // Pas de l'UTF-8 : rendu en octets.
    assert_eq!(head.header("x-b"), Some(&b"\xe9t\xe9"[..]));
    assert_eq!(head.header_str("x-b"), None);
    assert!(got.ended);
}

#[test]
fn a_body_until_close_ends_with_the_connection() {
    let wire = b"HTTP/1.0 200 OK\r\nServer: vieux\r\n\r\ntout le reste";
    let mut got = read_cut(Limits::DEFAULT, false, wire, &[], false).unwrap();
    assert!(!got.ended);
    let head = got.head.take().unwrap();
    assert!(head.http_1_0);
    assert_eq!(head.body, BodyKind::UntilClose);
    assert_eq!(got.body, b"tout le reste");
    let got = read_cut(Limits::DEFAULT, false, wire, &[20, 40], true).unwrap();
    assert!(got.ended);
    assert_eq!(got.body, b"tout le reste");
}

#[test]
fn responses_without_a_body_end_at_once() {
    for (head_request, wire) in [
        (
            true,
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"[..],
        ),
        (
            true,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        ),
        (false, b"HTTP/1.1 204 No Content\r\n\r\n"),
        // N8 : `205` n'a pas de contenu non plus (RFC 9110, § 15.3.6) ;
        // sans cadrage, elle attendait la fermeture.
        (false, b"HTTP/1.1 205 Reset Content\r\n\r\n"),
        (
            false,
            b"HTTP/1.1 205 Reset Content\r\nContent-Length: 7\r\n\r\n",
        ),
        (
            false,
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n",
        ),
        (false, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    ] {
        let mut longer = wire.to_vec();
        longer.extend_from_slice(b"HTTP/1.1 500 la suivante");
        let got = read_cut(Limits::DEFAULT, head_request, &longer, &[], false).unwrap();
        assert!(got.ended, "{}", String::from_utf8_lossy(wire));
        assert!(got.body.is_empty());
        // Ce qui suit la réponse n'est pas consommé.
        assert_eq!(got.used, wire.len());
    }
}

#[test]
fn interim_responses_are_skipped_but_not_without_end() {
    let interim = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
    let mut wire = interim.to_vec();
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    let got = read(&wire).unwrap();
    assert_eq!(got.head.unwrap().status, 200);
    assert_eq!(got.body, b"ok");
    // Quatre réponses provisoires passent, la cinquième est de trop.
    let mut most = Vec::new();
    for _ in 0..4 {
        most.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    most.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(read(&most).unwrap().head.unwrap().status, 200);
    let mut flood = Vec::new();
    for _ in 0..5 {
        flood.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    flood.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(read(&flood), Err(HttpError::TooManyInterim));
    assert_eq!(
        read(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: autre\r\n\r\n"),
        Err(HttpError::UnsupportedStatus)
    );
}

#[test]
fn what_strays_from_the_grammar_is_refused() {
    use HttpError::{
        AmbiguousLength, BadChunk, BadHeader, BadLength, BadStatusLine, UnsupportedEncoding,
    };
    let cases: &[(&[u8], HttpError)] = &[
        (b"HTTP/2 200 OK\r\n\r\n", BadStatusLine),
        (b"HTTP/1.2 200 OK\r\n\r\n", BadStatusLine),
        (b"http/1.1 200 OK\r\n\r\n", BadStatusLine),
        (b" HTTP/1.1 200 OK\r\n\r\n", BadStatusLine),
        (b"HTTP/1.1  200 OK\r\n\r\n", BadStatusLine),
        (b"HTTP/1.1 20 OK\r\n\r\n", BadStatusLine),
        (b"HTTP/1.1 2000 OK\r\n\r\n", BadStatusLine),
        (b"HTTP/1.1 099 OK\r\n\r\n", BadStatusLine),
        (b"HTTP/1.1 600 OK\r\n\r\n", BadStatusLine),
        (b"HTTP/1.1 +20 OK\r\n\r\n", BadStatusLine),
        (b"HTTP/1.1 200 O\x00K\r\n\r\n", BadStatusLine),
        (b"HTTP/1.1 200 OK\n\r\n\r\n", BadStatusLine),
        (b"\r\n\r\n", BadStatusLine),
        // Un saut de ligne nu dans une ligne de fin : jamais une fin de
        // ligne (la ligne « X\n » fait deux octets, comme une ligne vide).
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX\n",
            BadHeader,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\n\n",
            BadHeader,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\nevent\r\n0\r\n\r\n",
            BadChunk,
        ),
        (b"HTTP/1.1 200 OK\r\nA: b\nC: d\r\n\r\n", BadHeader),
        (b"HTTP/1.1 200 OK\r\nsans deux-points\r\n\r\n", BadHeader),
        (b"HTTP/1.1 200 OK\r\n: valeur\r\n\r\n", BadHeader),
        (b"HTTP/1.1 200 OK\r\nX A: 1\r\n\r\n", BadHeader),
        (b"HTTP/1.1 200 OK\r\nX-A : 1\r\n\r\n", BadHeader),
        (
            b"HTTP/1.1 200 OK\r\nX-A: 1\r\n repli\xe9\r\n\r\n",
            BadHeader,
        ),
        (b"HTTP/1.1 200 OK\r\nX-A: a\x00b\r\n\r\n", BadHeader),
        (b"HTTP/1.1 200 OK\r\nX-A: a\rb\r\n\r\n", BadHeader),
        (b"HTTP/1.1 200 OK\r\nX-A: a\nX-B: b\r\n\r\n", BadHeader),
        (b"HTTP/1.1 200 OK\r\nX-A: a\x7f\r\n\r\n", BadHeader),
        (b"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n", BadLength),
        (b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", BadLength),
        (b"HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n", BadLength),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0x10\r\n\r\n",
            BadLength,
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1 2\r\n\r\n", BadLength),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
            BadLength,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
            BadLength,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 3, 4\r\n\r\n",
            BadLength,
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 3,\r\n\r\n", BadLength),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            AmbiguousLength,
        ),
        (
            b"HTTP/1.1 204 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
            AmbiguousLength,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            UnsupportedEncoding,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            UnsupportedEncoding,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
            UnsupportedEncoding,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            UnsupportedEncoding,
        ),
        (
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            UnsupportedEncoding,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\n",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\nabcde",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nabcde",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5 \r\nabcde",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nabcde",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nabcde",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n;a\r\n",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;a\x00\r\nabcde",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcdef\r\n",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\n0\r\n",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r0\r\n",
            BadChunk,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nsans deux-points\r\n\r\n",
            BadHeader,
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: a\nb\r\n\r\n",
            BadHeader,
        ),
    ];
    for (wire, expected) in cases {
        let text = String::from_utf8_lossy(wire);
        assert_eq!(read(wire), Err(*expected), "{text:?}");
        // Octet par octet : le même verdict.
        let cuts: Vec<usize> = (1..wire.len()).collect();
        assert_eq!(
            read_cut(Limits::DEFAULT, false, wire, &cuts, false),
            Err(*expected),
            "{text:?}, octet par octet"
        );
    }
}

#[test]
fn an_error_is_final() {
    let mut parser = Response::new(Limits::DEFAULT, false);
    assert_eq!(
        parser.feed(b"HTTP/3 200\r\n\r\n"),
        Err(HttpError::BadStatusLine)
    );
    assert_eq!(
        parser.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        Err(HttpError::BadStatusLine)
    );
    assert_eq!(parser.end_of_stream(true), Err(HttpError::BadStatusLine));
    assert!(!parser.is_done());
    assert_eq!(parser.held(), 0);
}

fn padded_header(value_len: usize) -> Vec<u8> {
    let mut wire = b"HTTP/1.1 200 OK\r\nX-Grand: ".to_vec();
    wire.resize(wire.len() + value_len, b'a');
    wire.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
    wire
}

#[test]
fn a_line_that_can_no_longer_end_is_refused_at_once() {
    // Une ligne pleine sans fin de ligne ne peut plus finir : le refus
    // n'attend pas l'octet suivant (un serveur qui s'arrête là ne tient
    // pas l'appelant).
    let limits = Limits {
        head: 32,
        chunk_line: 8,
        ..Limits::DEFAULT
    };
    let mut parser = Response::new(limits, false);
    assert_eq!(parser.feed(&[b'H'; 31]), Ok((31, None)));
    assert_eq!(parser.feed(b"T"), Err(HttpError::HeadTooLarge));
    let mut parser = Response::new(limits, false);
    assert_eq!(parser.feed(&[b'H'; 32]), Err(HttpError::HeadTooLarge));
    for cut in [7, 8] {
        let mut parser = Response::new(Limits { head: 64, ..limits }, false);
        let mut read = Read::default();
        give(
            &mut parser,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            &mut read,
        )
        .unwrap();
        let line = b"11111111";
        let first = parser.feed(&line[..cut]);
        if cut == 8 {
            assert_eq!(first, Err(HttpError::ChunkLineTooLong));
        } else {
            assert_eq!(first, Ok((7, None)));
            assert_eq!(parser.feed(&line[7..]), Err(HttpError::ChunkLineTooLong));
        }
    }
}

#[test]
fn what_is_held_is_told() {
    // `held` est la mesure sur laquelle reposent les bornes de mémoire :
    // elle doit dire ce qui est gardé, pas zéro.
    let mut parser = Response::new(Limits::DEFAULT, false);
    let piece = b"HTTP/1.1 200 OK\r\nX-Long: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert_eq!(parser.feed(piece), Ok((piece.len(), None)));
    assert!(parser.held() >= piece.len(), "{}", parser.held());
}

#[test]
fn a_giant_head_is_refused_and_never_held() {
    let limits = Limits {
        head: 1024,
        ..Limits::DEFAULT
    };
    // Juste à la borne : accepté ; un octet de plus : refusé.
    let fits = padded_header(1024 - padded_header(0).len());
    assert_eq!(fits.len(), 1024);
    assert!(read_cut(limits, false, &fits, &[], false).unwrap().ended);
    let over = padded_header(1025 - padded_header(0).len());
    assert_eq!(
        read_cut(limits, false, &over, &[], false),
        Err(HttpError::HeadTooLarge)
    );
    // Un en-tête sans fin, donné par petits bouts : refusé dès la borne,
    // et jamais plus de deux fois la borne en mémoire.
    let mut parser = Response::new(limits, false);
    let mut fed = 0;
    let verdict = loop {
        match parser.feed(b"HTTP/1.1 200 OK\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
            Ok((used, None)) => fed += used,
            Ok(other) => panic!("{other:?}"),
            Err(error) => break error,
        }
        assert!(parser.held() <= 2 * 1024, "{}", parser.held());
        assert!(fed <= 1024);
    };
    assert_eq!(verdict, HttpError::HeadTooLarge);
    assert_eq!(parser.held(), 0);
    // La borne par défaut tient un en-tête de 16 Kio, pas un de 1 Mio.
    assert!(read(&padded_header(15 << 10)).unwrap().ended);
    assert_eq!(read(&padded_header(1 << 20)), Err(HttpError::HeadTooLarge));
}

#[test]
fn too_many_headers_are_refused() {
    let wire = |count: usize| {
        let mut wire = b"HTTP/1.1 200 OK\r\n".to_vec();
        for n in 0..count {
            wire.extend_from_slice(format!("X-{n}: {n}\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        wire
    };
    let limits = Limits {
        headers: 8,
        ..Limits::DEFAULT
    };
    let got = read_cut(limits, false, &wire(8), &[], true).unwrap();
    assert_eq!(got.head.unwrap().headers.len(), 8);
    assert_eq!(
        read_cut(limits, false, &wire(9), &[], true),
        Err(HttpError::TooManyHeaders)
    );
    assert!(read_cut(Limits::DEFAULT, false, &wire(64), &[], true).is_ok());
    assert_eq!(
        read_cut(Limits::DEFAULT, false, &wire(65), &[], true),
        Err(HttpError::TooManyHeaders)
    );
}

const CHUNKED_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

fn chunked(tail: &[u8]) -> Vec<u8> {
    [CHUNKED_HEAD, tail].concat()
}

#[test]
fn chunk_lines_chunks_and_trailers_are_bounded() {
    let limits = Limits {
        chunk_line: 16,
        chunk: 8,
        trailers: 32,
        ..Limits::DEFAULT
    };
    let go = |tail: &[u8]| read_cut(limits, false, &chunked(tail), &[], false);
    // Une ligne de 16 octets, fin de ligne comprise : acceptée.
    assert!(go(b"1;aaaaaaaaaaaa\r\nx\r\n0\r\n\r\n").unwrap().ended);
    assert_eq!(
        go(b"1;aaaaaaaaaaaaa\r\nx\r\n0\r\n\r\n"),
        Err(HttpError::ChunkLineTooLong)
    );
    // Des zéros sans fin devant la taille.
    assert_eq!(go(&[b'0'; 4096]), Err(HttpError::ChunkLineTooLong));
    assert!(go(b"8\r\n12345678\r\n0\r\n\r\n").unwrap().ended);
    assert_eq!(
        go(b"9\r\n123456789\r\n0\r\n\r\n"),
        Err(HttpError::ChunkTooLarge)
    );
    assert_eq!(
        go(b"ffffffffffffffff\r\n"),
        Err(HttpError::ChunkLineTooLong)
    );
    assert_eq!(
        read(&chunked(b"ffffffffffffffff\r\n")),
        Err(HttpError::ChunkTooLarge)
    );
    // 32 octets d'en-têtes de fin, ligne vide comprise : acceptés.
    assert!(
        go(b"0\r\nX-Fin: aaaaaaaaaaaaaaaaaaaaa\r\n\r\n")
            .unwrap()
            .ended
    );
    assert_eq!(
        go(b"0\r\nX-Fin: aaaaaaaaaaaaaaaaaaaaaa\r\n\r\n"),
        Err(HttpError::TrailersTooLarge)
    );
    // Des en-têtes de fin sans fin, par petites lignes.
    let mut parser = Response::new(limits, false);
    parser.feed(CHUNKED_HEAD).unwrap();
    assert_eq!(parser.feed(b"0\r\n").unwrap(), (3, None));
    let mut verdict = Ok(());
    for _ in 0..8 {
        verdict = parser.feed(b"X: 1\r\n").map(|_| ());
        assert!(parser.held() <= 64);
    }
    assert_eq!(verdict, Err(HttpError::TrailersTooLarge));
}

#[test]
fn the_whole_body_is_bounded_when_asked() {
    let limits = Limits {
        body: 10,
        ..Limits::DEFAULT
    };
    let go = |wire: &[u8]| read_cut(limits, false, wire, &[], true);
    assert!(
        go(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789")
            .unwrap()
            .ended
    );
    assert_eq!(
        go(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n"),
        Err(HttpError::BodyTooLarge)
    );
    assert!(
        go(&chunked(b"5\r\n01234\r\n5\r\n56789\r\n0\r\n\r\n"))
            .unwrap()
            .ended
    );
    assert_eq!(
        go(&chunked(b"5\r\n01234\r\n6\r\n567890\r\n0\r\n\r\n")),
        Err(HttpError::BodyTooLarge)
    );
    assert!(go(b"HTTP/1.1 200 OK\r\n\r\n0123456789").unwrap().ended);
    assert_eq!(
        go(b"HTTP/1.1 200 OK\r\n\r\n01234567890"),
        Err(HttpError::BodyTooLarge)
    );
}

#[test]
fn a_response_cut_short_is_truncated_wherever_it_is_cut() {
    for wire in [
        CHUNKED,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde",
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
    ] {
        for cut in 0..wire.len() {
            assert_eq!(
                read_cut(Limits::DEFAULT, false, &wire[..cut], &[], true),
                Err(HttpError::Truncated),
                "coupée à {cut}"
            );
        }
        assert!(
            read_cut(Limits::DEFAULT, false, wire, &[], true)
                .unwrap()
                .ended
        );
    }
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

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// Une réponse valable tirée au hasard, et son corps.
fn random_response(rng: &mut Rng) -> (Vec<u8>, Vec<u8>, bool) {
    let mut wire = Vec::new();
    for _ in 0..rng.below(3) {
        wire.extend_from_slice(b"HTTP/1.1 100 Continue\r\nX-Attente: 1\r\n\r\n");
    }
    wire.extend_from_slice(format!("HTTP/1.1 {} Raison\r\n", 200 + rng.below(300)).as_bytes());
    // Jamais 204, 205 ni 304 : ils n'ont pas de corps.
    if [&b"204 Raison\r\n"[..], b"205 Raison\r\n", b"304 Raison\r\n"]
        .iter()
        .any(|end| wire.ends_with(end))
    {
        wire.truncate(wire.len() - 12);
        wire.extend_from_slice(b"200 Raison\r\n");
    }
    for n in 0..rng.below(6) {
        let value: Vec<u8> = (0..rng.below(40))
            .map(|_| b' ' + rng.below(95) as u8)
            .collect();
        wire.extend_from_slice(format!("X-{n}:").as_bytes());
        wire.extend_from_slice(&value);
        wire.extend_from_slice(b"\r\n");
    }
    let body_len = rng.below(3000);
    let body = rng.bytes(body_len);
    let mut close = false;
    match rng.below(3) {
        0 => {
            wire.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            wire.extend_from_slice(&body);
        }
        1 => {
            wire.extend_from_slice(b"transfer-encoding: Chunked\r\n\r\n");
            let mut rest = &body[..];
            while !rest.is_empty() {
                let size = 1 + rng.below(rest.len().min(700));
                let extension = if rng.below(4) == 0 { ";ext=1" } else { "" };
                wire.extend_from_slice(format!("{size:x}{extension}\r\n").as_bytes());
                wire.extend_from_slice(&rest[..size]);
                wire.extend_from_slice(b"\r\n");
                rest = &rest[size..];
            }
            wire.extend_from_slice(b"0\r\n");
            if rng.below(2) == 0 {
                wire.extend_from_slice(b"X-Somme: abc\r\n");
            }
            wire.extend_from_slice(b"\r\n");
        }
        _ => {
            wire.extend_from_slice(b"\r\n");
            wire.extend_from_slice(&body);
            close = true;
        }
    }
    (wire, body, close)
}

fn rounds(host: usize) -> usize {
    if cfg!(miri) { host / 200 } else { host }
}

#[test]
fn any_cutting_of_a_response_reads_the_same() {
    // Graine fixe : des réponses valables (longueur, morceaux, jusqu'à la
    // fermeture ; réponses provisoires, extensions, en-têtes de fin),
    // coupées à des positions au hasard, puis octet par octet : toujours
    // le même en-tête et le même corps qu'en un seul bloc.
    let mut rng = Rng(0x7e57_ab1e_c0de_0001);
    for round in 0..rounds(2_000) {
        let (wire, body, close) = random_response(&mut rng);
        let whole = read_cut(Limits::DEFAULT, false, &wire, &[], close).unwrap();
        assert_eq!(whole.body, body, "tour {round}");
        assert!(whole.ended);
        assert_eq!(whole.used, wire.len());
        let mut cuts: Vec<usize> = (0..rng.below(12)).map(|_| rng.below(wire.len())).collect();
        cuts.sort_unstable();
        let pieces = read_cut(Limits::DEFAULT, false, &wire, &cuts, close).unwrap();
        assert_eq!(pieces.head, whole.head, "tour {round}, coupes {cuts:?}");
        assert_eq!(pieces.body, body, "tour {round}, coupes {cuts:?}");
        assert!(pieces.ended);
        if round % 20 == 0 {
            let every: Vec<usize> = (1..wire.len()).collect();
            let crumbs = read_cut(Limits::DEFAULT, false, &wire, &every, close).unwrap();
            assert_eq!(crumbs.head, whole.head);
            assert_eq!(crumbs.body, body);
            assert!(crumbs.ended);
        }
        // La mémoire gardée ne dépend pas du corps.
        assert!(pieces.held <= 2 * Limits::DEFAULT.head);
    }
}

#[test]
fn a_damaged_response_never_panics_loops_nor_grows() {
    // Graine fixe : des réponses valables abîmées (octet changé, coupe,
    // répétition, insertion, retrait), lues coupées au hasard. Aucune
    // panique, aucune boucle (`give` compte ses tours), jamais plus de
    // mémoire que la borne, des événements dans l'ordre (vérifié par
    // `give`), et le même verdict en un bloc ou coupée.
    let limits = Limits {
        head: 512,
        headers: 8,
        chunk_line: 32,
        chunk: 1024,
        chunk_padding: 16,
        trailers: 64,
        interim: 2,
        body: 4096,
    };
    let mut rng = Rng(0x0bad_5e12_f00d_0002);
    let (mut refused, mut read_whole) = (0_u32, 0_u32);
    for round in 0..rounds(60_000) {
        let (mut wire, _, close) = random_response(&mut rng);
        for _ in 0..=rng.below(4) {
            if wire.is_empty() {
                break;
            }
            let at = rng.below(wire.len());
            match rng.below(7) {
                0 => wire[at] = rng.next() as u8,
                1 => wire[at] ^= 1 << rng.below(8),
                2 => wire[at] = *b"\r\n:;0 f".get(rng.below(7)).unwrap(),
                3 => wire.truncate(at),
                4 => {
                    let piece = wire[at..wire.len().min(at + 64)].to_vec();
                    wire.splice(at..at, piece);
                }
                5 => wire.insert(at, rng.next() as u8),
                _ => {
                    wire.remove(at);
                }
            }
        }
        let whole = read_cut(limits, false, &wire, &[], close);
        let mut cuts: Vec<usize> = (0..rng.below(8))
            .map(|_| rng.below(wire.len().max(1)).min(wire.len()))
            .collect();
        cuts.sort_unstable();
        let pieces = read_cut(limits, false, &wire, &cuts, close);
        match (&whole, &pieces) {
            (Ok(a), Ok(b)) => {
                assert_eq!((&a.head, &a.body, a.ended), (&b.head, &b.body, b.ended));
                assert!(a.body.len() <= 4096 && b.held <= 2 * 512, "tour {round}");
                read_whole += 1;
            }
            (Err(a), Err(b)) => {
                assert_eq!(a, b, "tour {round}");
                refused += 1;
            }
            other => panic!("tour {round} : verdicts différents {other:?}"),
        }
    }
    // Le générateur atteint bien les deux issues.
    if !cfg!(miri) {
        assert!(
            refused > 5_000 && read_whole > 5_000,
            "{refused} {read_whole}"
        );
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x5eed_0000_0000_0003);
    for _ in 0..rounds(40_000) {
        let len = rng.below(400);
        let mut wire = rng.bytes(len);
        // Deux fois sur trois, un début juste : le hasard atteint le corps.
        let prefix: &[u8] = match rng.below(3) {
            0 => CHUNKED_HEAD,
            1 => b"HTTP/1.1 200 OK\r\n",
            _ => b"",
        };
        wire.splice(0..0, prefix.iter().copied());
        let cut = rng.below(wire.len().max(1)).min(wire.len());
        let _ = read_cut(Limits::DEFAULT, false, &wire, &[cut], rng.below(2) == 0);
    }
}

#[test]
fn a_long_stream_passes_without_the_memory_growing() {
    // Un flux d'événements de longue durée : 64 Mio en morceaux de 1 à
    // 4 Kio, lus par tranches de 1 500 octets. L'analyseur ne garde que
    // la ligne de taille en cours.
    let total: usize = if cfg!(miri) { 256 << 10 } else { 64 << 20 };
    let mut parser = Response::new(Limits::DEFAULT, false);
    let mut read = Read::default();
    give(&mut parser, CHUNKED_HEAD, &mut read).unwrap();
    let after_head = parser.held();
    assert!(after_head <= 2 * Limits::DEFAULT.head);
    let payload = vec![b'e'; 4096];
    let mut sent = 0;
    let mut seen = 0;
    let mut n = 0_usize;
    while sent < total {
        let size = 1024 + (n * 37) % 3073;
        n += 1;
        let mut wire = format!("{size:x}\r\n").into_bytes();
        wire.extend_from_slice(&payload[..size]);
        wire.extend_from_slice(b"\r\n");
        for piece in wire.chunks(1500) {
            read.body.clear();
            give(&mut parser, piece, &mut read).unwrap();
            seen += read.body.len();
            assert!(parser.held() <= 512, "{}", parser.held());
        }
        sent += size;
    }
    assert_eq!(seen, sent);
    give(&mut parser, b"0\r\n\r\n", &mut read).unwrap();
    assert!(read.ended);
    assert_eq!(parser.held(), 0);
}

#[test]
fn a_body_without_framing_is_whole_only_after_a_clean_close() {
    // M1 : sans `Content-Length` ni morceaux, seule la fermeture propre
    // (le `close_notify` de TLS) dit que le corps est entier. Une coupure
    // TCP, que quiconque sur le chemin peut provoquer, donnait `End`.
    let wire = b"HTTP/1.1 200 OK\r\nServer: vieux\r\n\r\nvirement de 1000";
    let clean = read_closed(Limits::DEFAULT, false, wire, &[], Some(true)).unwrap();
    assert!(clean.ended);
    assert_eq!(clean.body, b"virement de 1000");
    for cuts in [&[][..], &[20, 40]] {
        assert_eq!(
            read_closed(Limits::DEFAULT, false, wire, cuts, Some(false)),
            Err(HttpError::Truncated)
        );
    }
    // L'erreur est définitive, même si l'appelant se ravise.
    let mut parser = Response::new(Limits::DEFAULT, false);
    parser.feed(wire).unwrap();
    assert_eq!(parser.end_of_stream(false), Err(HttpError::Truncated));
    assert_eq!(parser.end_of_stream(true), Err(HttpError::Truncated));
    assert!(!parser.is_done());
    // Une réponse cadrée et entière ne dépend pas de la façon dont la
    // connexion finit ; cadrée et incomplète, elle est tronquée dans les
    // deux cas.
    for clean in [true, false] {
        let whole = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let got = read_closed(Limits::DEFAULT, false, whole, &[], Some(clean)).unwrap();
        assert!(got.ended);
        let got = read_closed(Limits::DEFAULT, false, CHUNKED, &[], Some(clean)).unwrap();
        assert_eq!(got.body, CHUNKED_BODY);
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok";
        assert_eq!(
            read_closed(Limits::DEFAULT, false, short, &[], Some(clean)),
            Err(HttpError::Truncated)
        );
    }
}

#[test]
fn a_bare_line_feed_in_the_head_is_refused_at_once() {
    // m9 : l'en-tête n'attend pas une ligne vide qui ne viendra pas (16 Kio
    // ou la fermeture) : le premier saut de ligne nu est un refus.
    let mut parser = Response::new(Limits::DEFAULT, false);
    assert_eq!(
        parser.feed(b"HTTP/1.1 200 OK\n"),
        Err(HttpError::BadStatusLine)
    );
    let mut parser = Response::new(Limits::DEFAULT, false);
    assert_eq!(parser.feed(b"HTTP/1.1 200 OK\r\nA: b"), Ok((21, None)));
    assert_eq!(parser.feed(b"\n"), Err(HttpError::BadHeader));
    let mut parser = Response::new(Limits::DEFAULT, false);
    assert_eq!(parser.feed(b"HTTP/1.1 200 OK\r"), Ok((16, None)));
    assert_eq!(parser.feed(b"\nA: b\r\n"), Ok((7, None)));
    assert_eq!(parser.feed(b"C: d\n"), Err(HttpError::BadHeader));
}

/// Une réponse par morceaux dont chaque ligne de taille est `line`.
fn padded_chunks(count: usize, line: &str, last: &str) -> Vec<u8> {
    let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..count {
        wire.extend_from_slice(line.as_bytes());
        wire.extend_from_slice(b"\r\nx\r\n");
    }
    wire.extend_from_slice(last.as_bytes());
    wire.extend_from_slice(b"\r\n\r\n");
    wire
}

#[test]
fn chunk_padding_is_bounded_over_the_whole_response() {
    // m2 : chaque ligne de morceau était bornée, pas leur somme : 259 000
    // octets reçus pour 1 000 octets de corps, réponse acceptée.
    let extension = format!("1;{}", "e".repeat(250));
    let flood = padded_chunks(1_000, &extension, "0");
    assert!(flood.len() > 250_000);
    assert_eq!(read(&flood), Err(HttpError::ChunkPadding));
    // Des zéros de tête sans fin ne sont plus une taille (seize chiffres
    // au plus) : refusés à la première ligne.
    let zeros = format!("{}1", "0".repeat(250));
    assert_eq!(
        read(&padded_chunks(1_000, &zeros, "0")),
        Err(HttpError::BadChunk)
    );
    // Sans remplissage, mille morceaux d'un octet passent : c'est le
    // rythme d'un flux d'événements.
    let got = read(&padded_chunks(1_000, "1", "0")).unwrap();
    assert_eq!(got.body.len(), 1_000);
    // N5 : la borne de 1 Kio sur toute la réponse coupait un flux long et
    // légitime — un serveur qui écrit ses tailles sur huit chiffres était
    // refusé au 171e morceau. Les quinze premiers octets de remplissage
    // de chaque ligne (une taille écrite sur seize chiffres) ne comptent
    // pas : un flux à largeur fixe passe, si long soit-il.
    for line in [
        "00000001",
        "0000000000000001",
        "01",
        "1;a=b",
        "1;quinze-octets.",
    ] {
        let got = read(&padded_chunks(5_000, line, "0")).unwrap();
        assert_eq!(got.body.len(), 5_000, "{line}");
    }
    let mut wide = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..5_000 {
        wide.extend_from_slice(b"00000010\r\ndata: seize oct\n\r\n");
    }
    wide.extend_from_slice(b"00000000\r\n\r\n");
    assert_eq!(read(&wide).unwrap().body.len(), 80_000);
    // Une taille de plus de seize chiffres n'en est pas une.
    assert_eq!(
        read(&padded_chunks(1, "00000000000000001", "0")),
        Err(HttpError::BadChunk)
    );
    // La borne exacte, au-delà des quinze octets de chaque ligne :
    // « 1;dix-sept-octets.. » en porte deux de trop, le dernier chiffre
    // d'une taille n'est jamais du remplissage.
    let limits = |chunk_padding| Limits {
        chunk_padding,
        ..Limits::DEFAULT
    };
    let read_with = |padding, wire: &[u8]| {
        let seen = |cuts: &[usize]| {
            read_cut(limits(padding), false, wire, cuts, false).map(|got| got.body.len())
        };
        let cuts: Vec<usize> = (1..wire.len()).collect();
        assert_eq!(seen(&cuts), seen(&[]), "octet par octet");
        seen(&[])
    };
    let seventeen = "1;dix-sept-octets..";
    assert_eq!(seventeen.len() - 1, 18);
    let wire = padded_chunks(4, seventeen, "0");
    assert_eq!(read_with(12, &wire), Ok(4));
    assert_eq!(read_with(11, &wire), Err(HttpError::ChunkPadding));
    let wire = padded_chunks(2, seventeen, "0;dix-sept-octets..");
    assert_eq!(read_with(9, &wire), Ok(2));
    assert_eq!(read_with(8, &wire), Err(HttpError::ChunkPadding));
    assert_eq!(
        read_with(0, &padded_chunks(3, "1;quinze-octets.", "0")),
        Ok(3)
    );
    assert_eq!(
        read_with(0, &padded_chunks(3, "1;seize-octets...", "0")),
        Err(HttpError::ChunkPadding)
    );
}

#[test]
fn what_is_read_before_a_body_too_large_does_not_depend_on_the_cutting() {
    // m3 : borne de 10, corps de 11 octets : rien n'était rendu en un
    // bloc, 5 octets si l'entrée était coupée 5 + 6. Les octets permis
    // sont rendus, puis l'erreur, quelle que soit la découpe.
    let limits = Limits {
        body: 10,
        ..Limits::DEFAULT
    };
    let delivered = |wire: &[u8], cuts: &[usize]| {
        let mut parser = Response::new(limits, false);
        let mut read = Read::default();
        let mut from = 0;
        let mut verdict = Ok(());
        for cut in cuts.iter().copied().chain([wire.len()]) {
            verdict = give(&mut parser, &wire[from..cut], &mut read);
            if verdict.is_err() {
                break;
            }
            from = cut;
        }
        (read.body, verdict)
    };
    let until_close = b"HTTP/1.0 200 OK\r\n\r\n0123456789A";
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
        5\r\n01234\r\n6\r\n56789A\r\n0\r\n\r\n";
    for (wire, expected) in [(&until_close[..], &b"0123456789"[..]), (chunked, b"01234")] {
        let whole = delivered(wire, &[]);
        assert_eq!(whole, (expected.to_vec(), Err(HttpError::BodyTooLarge)));
        for cut in 1..wire.len() {
            assert_eq!(delivered(wire, &[cut]), whole, "coupé à {cut}");
        }
        let every: Vec<usize> = (1..wire.len()).collect();
        assert_eq!(delivered(wire, &every), whole, "octet par octet");
    }
    // Juste à la borne : tout passe.
    let fits = b"HTTP/1.0 200 OK\r\n\r\n0123456789";
    assert_eq!(delivered(fits, &[]), (b"0123456789".to_vec(), Ok(())));
}

#[test]
fn debug_shows_neither_a_header_value_nor_the_body() {
    // M2 : `Set-Cookie`, un jeton rendu par le serveur, le corps.
    let wire = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=secret-de-session\r\n\
        Content-Length: 12\r\n\r\ncorps-secret";
    let mut parser = Response::new(Limits::DEFAULT, false);
    let (used, head) = parser.feed(wire).unwrap();
    let head = head.unwrap();
    let during = format!("{parser:?}");
    let (_, data) = parser.feed(&wire[used..]).unwrap();
    let data = data.unwrap();
    assert_eq!(data, Event::Data(b"corps-secret"));
    let mut half = Response::new(Limits::DEFAULT, false);
    half.feed(&wire[..40]).unwrap();
    for shown in [
        format!("{head:?}"),
        format!("{head:#?}"),
        format!("{data:?}"),
        format!("{half:?}"),
        during,
    ] {
        for hidden in ["secret", "session=", "corps", "115, 101", "99, 111"] {
            assert!(!shown.contains(hidden), "{hidden} dans {shown}");
        }
    }
    let shown = format!("{head:?}");
    assert!(shown.contains("set-cookie"), "{shown}");
    assert!(shown.contains("<25 octets>"), "{shown}");
    assert_eq!(format!("{data:?}"), "Data(<12 octets>)");
}

#[test]
fn the_parser_of_an_answer_knows_the_request_was_head() {
    // m7 : le cadrage dépend de la méthode de la demande ; l'analyseur la
    // lit dans la demande même, au lieu d'un booléen redit à la main.
    use tourmaline_http::{Origin, Request};
    let request = |method| Request {
        method,
        target: "/",
        origin: Origin::https("site.test", 443).unwrap(),
        headers: &[],
        body: None,
    };
    let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    let mut parser = Response::answering(&request("HEAD"), Limits::DEFAULT);
    let mut read = Read::default();
    give(&mut parser, wire, &mut read).unwrap();
    assert!(read.ended, "la réponse à HEAD n'a pas de corps");
    let mut parser = Response::answering(&request("GET"), Limits::DEFAULT);
    let mut read = Read::default();
    give(&mut parser, wire, &mut read).unwrap();
    assert!(!read.ended);
    assert_eq!(read.head.unwrap().body, BodyKind::Length(5));
}
