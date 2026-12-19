//! HTTPS de bout en bout dans le réseau simulé : le gestionnaire obtient
//! son bail, résout `site.test`, ouvre une connexion TCP sur la pile
//! `smoltcp` de Tourmaline et y mène TLS 1.3 avec `tourmaline-tls` contre
//! un serveur `rustls` posé derrière le port 443 de la passerelle simulée.
//!
//! Les certificats (autorité et serveur) et la clé Ed25519 du serveur sont
//! fabriqués pendant l'essai, depuis `/dev/urandom` : rien n'est écrit sur
//! disque, rien n'est commité. L'horloge du client est fixée au
//! 2026-12-19 : les validités se jugent contre elle.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::Arc;

use ed25519_dalek::Signer as _;
use onyx_crypto::RandomError;
use onyx_rustls::SharedEntropy;
use rustls::pki_types::CertificateDer;
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, ServerConnection, SignatureAlgorithm,
    SignatureScheme,
};
use tourmaline_link::{Instant, MacAddress};
use tourmaline_manager::machine::{Phase, Timeouts};
use tourmaline_manager::{Manager, OpenOnly, VolatileSecrets};
use tourmaline_sim::{Lan, LanConfig, SimEthernet, TcpService};
use tourmaline_stack::{Resolution, Stack};
use tourmaline_tls::{SecondsClock, TlsError, TlsState, TlsStream, client_config, public_roots};

const MAC: MacAddress = MacAddress([0x52, 0x54, 0, 0x12, 0x34, 0x56]);
/// 2026-12-19 à 0 h UTC, en secondes depuis 1970.
const NOW: u64 = 1_797_638_400;
/// Le corps de la page servie.
const BODY: &str = "bonjour de site.test\n";

// --- Entropie et horloge de l'essai ----------------------------------------

#[derive(Debug)]
struct Urandom;

impl SharedEntropy for Urandom {
    fn fill(&self, out: &mut [u8]) -> Result<(), RandomError> {
        let mut file = File::open("/dev/urandom").map_err(|_| RandomError)?;
        file.read_exact(out).map_err(|_| RandomError)
    }
}

static URANDOM: Urandom = Urandom;

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    URANDOM.fill(&mut out).unwrap();
    out
}

fn now() -> Option<u64> {
    Some(NOW)
}

// --- Clé du serveur, Ed25519, pour l'essai seulement ------------------------

#[derive(Clone)]
struct Key(ed25519_dalek::SigningKey);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(Ed25519)")
    }
}

impl Key {
    fn new() -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&random::<32>()))
    }
}

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

impl rustls::sign::Signer for Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

// --- Certificats d'essai : un encodeur DER réduit (X.509 v3, RFC 5280) -----

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
const OID_EXT_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn name(common_name: &str) -> Vec<u8> {
    let attribute = seq(&[OID_COMMON_NAME, &der(0x0c, common_name.as_bytes())]);
    seq(&[&der(0x31, &attribute)])
}

fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[0x01, 0x01, 0xff] } else { &[] };
    seq(&[oid, critical, &der(0x04, value)])
}

/// Certificat de `subject` (clé `key`) signé par `issuer_key` au nom
/// `issuer`, valable de 2020 jusqu'à `not_after` (UTCTime, `AAMMJJhhmmssZ`).
fn certificate(
    subject: &str,
    key: &Key,
    issuer: &str,
    issuer_key: &Key,
    not_after: &[u8],
    extensions: &[Vec<u8>],
) -> CertificateDer<'static> {
    let mut serial = random::<16>();
    serial[0] = (serial[0] & 0x7f) | 0x01;
    let algorithm = seq(&[OID_ED25519]);
    let public = der(
        0x03,
        &[&[0u8][..], key.0.verifying_key().as_bytes()].concat(),
    );
    let tbs = seq(&[
        &der(0xa0, &der(0x02, &[2])),
        &der(0x02, &serial),
        &algorithm,
        &name(issuer),
        &seq(&[&der(0x17, b"200101000000Z"), &der(0x17, not_after)]),
        &name(subject),
        &seq(&[&algorithm, &public]),
        &der(
            0xa3,
            &seq(&extensions.iter().map(Vec::as_slice).collect::<Vec<_>>()),
        ),
    ]);
    let signature = der(
        0x03,
        &[&[0u8][..], &issuer_key.0.sign(&tbs).to_bytes()].concat(),
    );
    CertificateDer::from(seq(&[&tbs, &algorithm, &signature]))
}

/// Une autorité d'essai et un certificat de serveur signé par elle.
struct Pki {
    root: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: Key,
}

/// Nom de l'autorité d'essai.
const AUTHORITY: &str = "Autorite d'essai Tourmaline";

/// Le certificat du serveur porte le nom `dns_name` et expire à
/// `not_after`.
fn pki(dns_name: &str, not_after: &[u8]) -> Pki {
    pki_under(AUTHORITY, dns_name, not_after)
}

/// Comme [`pki`], sous une autorité nommée `authority_name`.
fn pki_under(authority_name: &str, dns_name: &str, not_after: &[u8]) -> Pki {
    let authority = Key::new();
    let key = Key::new();
    let root = certificate(
        authority_name,
        &authority,
        authority_name,
        &authority,
        b"491231235959Z",
        &[extension(
            OID_BASIC_CONSTRAINTS,
            true,
            &seq(&[&[0x01, 0x01, 0xff]]),
        )],
    );
    let leaf = certificate(
        dns_name,
        &key,
        authority_name,
        &authority,
        not_after,
        &[
            extension(
                OID_SUBJECT_ALT_NAME,
                false,
                &seq(&[&der(0x82, dns_name.as_bytes())]),
            ),
            extension(OID_EXT_KEY_USAGE, false, &seq(&[OID_SERVER_AUTH])),
        ],
    );
    Pki {
        root: root.clone(),
        chain: vec![leaf, root],
        key,
    }
}

fn valid() -> Pki {
    pki("site.test", b"301231235959Z")
}

fn roots_of(pki: &Pki) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(pki.root.clone()).unwrap();
    roots
}

// --- Le serveur HTTPS du réseau simulé --------------------------------------

/// Un serveur HTTPS d'une page : il lit la requête, envoie la réponse et
/// `close_notify`.
struct Https {
    conn: ServerConnection,
    body: String,
    request: Vec<u8>,
    answered: bool,
}

impl Https {
    fn new(pki: &Pki, body: &str) -> Self {
        let key: Arc<dyn SigningKey> = Arc::new(pki.key.clone());
        let certified = CertifiedKey::new(pki.chain.clone(), key);
        let config = ServerConfig::builder_with_provider(Arc::new(onyx_rustls::provider(&URANDOM)))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        Self {
            conn: ServerConnection::new(Arc::new(config)).unwrap(),
            body: body.to_owned(),
            request: Vec::new(),
            answered: false,
        }
    }
}

impl TcpService for Https {
    fn exchange(&mut self, received: &[u8]) -> Vec<u8> {
        let mut input = received;
        while !input.is_empty() {
            if self.conn.read_tls(&mut input).is_err() {
                break;
            }
            if self.conn.process_new_packets().is_err() {
                break;
            }
        }
        let mut plain = Vec::new();
        let _ = self.conn.reader().read_to_end(&mut plain);
        self.request.extend_from_slice(&plain);
        if !self.answered && self.request.windows(4).any(|w| w == b"\r\n\r\n") {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                self.body.len(),
                self.body
            );
            self.conn.writer().write_all(response.as_bytes()).unwrap();
            self.conn.send_close_notify();
            self.answered = true;
        }
        let mut out = Vec::new();
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut out).is_err() {
                break;
            }
        }
        out
    }

    fn finished(&self) -> bool {
        self.answered && !self.conn.wants_write()
    }
}

// --- Le client : gestionnaire, pile, TLS ------------------------------------

fn config(roots: RootCertStore) -> Arc<ClientConfig> {
    client_config(&URANDOM, Arc::new(SecondsClock(now)), roots).unwrap()
}

/// Ce que le client a obtenu : la réponse entière, ou l'échec de TLS.
fn fetch(served: &Pki, client: Arc<ClientConfig>, server_name: &str) -> Result<String, TlsError> {
    fetch_body(served, client, server_name, BODY)
}

/// Comme [`fetch`], la page servie portant `body`.
fn fetch_body(
    served: &Pki,
    client: Arc<ClientConfig>,
    server_name: &str,
    body: &str,
) -> Result<String, TlsError> {
    let gateway = Ipv4Addr::new(10, 0, 2, 2);
    let lan = Lan::new(LanConfig::default().with_host(server_name, gateway))
        .with_tcp_service(443, Box::new(Https::new(served, body)));
    let (link, _handle) = SimEthernet::new(MAC, lan);
    let mut manager = Manager::new(
        link,
        OpenOnly,
        Stack::new(MAC, 0x5eed),
        VolatileSecrets::default(),
        Timeouts::default(),
    );
    let mut query = None;
    let mut stream: Option<TlsStream> = None;
    let mut response = Vec::new();
    for step in 0..6_000_u64 {
        manager.poll(Instant::from_millis(step * 10));
        while manager.next_event().is_some() {}
        if manager.status().phase != Phase::Connected {
            continue;
        }
        let stack = manager.ip_mut();
        if let Some(tls) = stream.as_mut() {
            tls.poll(stack);
            let mut buffer = [0u8; 1024];
            loop {
                let n = tls.read(&mut buffer);
                if n == 0 {
                    break;
                }
                response.extend_from_slice(&buffer[..n]);
            }
            match tls.state() {
                TlsState::Failed(error) => return Err(error),
                TlsState::Closed => return Ok(String::from_utf8(response).unwrap()),
                _ => continue,
            }
        }
        let id = *query.get_or_insert_with(|| stack.resolve(server_name).unwrap());
        if let Resolution::Found(addresses) = stack.resolution(id) {
            let mut tls =
                TlsStream::connect(stack, addresses[0], 443, client.clone(), server_name).unwrap();
            tls.write(
                format!("GET / HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
            stream = Some(tls);
        }
    }
    panic!("ni réponse ni échec en 60 s simulées");
}

#[test]
fn https_end_to_end_through_the_simulated_network() {
    let served = valid();
    let response = fetch(&served, config(roots_of(&served)), "site.test").unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.ends_with(BODY), "{response}");
}

#[test]
fn a_page_of_several_records_arrives_whole() {
    let served = valid();
    let body: String = (0..40 * 1024)
        .map(|i| char::from(b'a' + u8::try_from(i % 26).unwrap()))
        .collect();
    let response = fetch_body(&served, config(roots_of(&served)), "site.test", &body).unwrap();
    assert!(response.ends_with(&body), "{} octets", response.len());
}

#[test]
fn an_expired_certificate_is_refused() {
    let served = pki("site.test", b"250101000000Z");
    let error = fetch(&served, config(roots_of(&served)), "site.test").unwrap_err();
    assert_eq!(error, TlsError::CertificateExpired);
}

#[test]
fn a_certificate_from_an_unknown_authority_is_refused() {
    // Le client ne connaît qu'une autre autorité, d'un autre nom.
    let served = valid();
    let stranger = pki_under("Autre autorite", "site.test", b"301231235959Z");
    let error = fetch(&served, config(roots_of(&stranger)), "site.test").unwrap_err();
    assert_eq!(error, TlsError::UnknownIssuer);
}

#[test]
fn an_impostor_authority_of_the_same_name_is_refused() {
    // Une autorité qui prend le nom de la vraie, sans sa clé : la
    // signature du certificat ne tient pas.
    let served = valid();
    let impostor = valid();
    let error = fetch(&served, config(roots_of(&impostor)), "site.test").unwrap_err();
    assert_eq!(error, TlsError::BadCertificate);
}

#[test]
fn a_certificate_for_another_name_is_refused() {
    let served = pki("autre.test", b"301231235959Z");
    let error = fetch(&served, config(roots_of(&served)), "site.test").unwrap_err();
    assert_eq!(error, TlsError::WrongName);
}

#[test]
fn the_public_roots_do_not_know_the_test_authority() {
    let served = valid();
    let error = fetch(&served, config(public_roots()), "site.test").unwrap_err();
    assert_eq!(error, TlsError::UnknownIssuer);
}
