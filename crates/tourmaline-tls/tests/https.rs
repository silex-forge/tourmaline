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
use std::sync::{Arc, Mutex};

use ed25519_dalek::Signer as _;
use onyx_crypto::RandomError;
use onyx_rustls::SharedEntropy;
use rustls::pki_types::CertificateDer;
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::{
    AlertDescription, ClientConfig, RootCertStore, ServerConfig, ServerConnection,
    SignatureAlgorithm, SignatureScheme,
};
use tourmaline_link::{Instant, MacAddress};
use tourmaline_manager::machine::{Phase, Timeouts};
use tourmaline_manager::{Manager, OpenOnly, VolatileSecrets};
use tourmaline_sim::{Lan, LanConfig, SimEthernet, TcpService};
use tourmaline_stack::{Resolution, Stack};
use tourmaline_tls::{
    CrlError, MAX_CRL_LEN, MAX_CRLS, MAX_CRLS_TOTAL, MissingStatus, PLAIN_BACKLOG, RevocationLists,
    SecondsClock, TlsError, TlsSession, TlsState, TlsStream, client_config,
    client_config_with_revocation, public_roots,
};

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

/// Un numéro de série tiré au hasard, entier DER positif sans zéro de tête.
fn serial() -> [u8; 16] {
    let mut serial = random::<16>();
    serial[0] = (serial[0] & 0x7f) | 0x01;
    serial
}

/// Certificat numéro `serial` de `subject` (clé `key`) signé par
/// `issuer_key` au nom `issuer`, valable de 2020 jusqu'à `not_after`
/// (UTCTime, `AAMMJJhhmmssZ`).
fn certificate(
    serial: &[u8],
    subject: &str,
    key: &Key,
    issuer: &str,
    issuer_key: &Key,
    not_after: &[u8],
    extensions: &[Vec<u8>],
) -> CertificateDer<'static> {
    let algorithm = seq(&[OID_ED25519]);
    let public = der(
        0x03,
        &[&[0u8][..], key.0.verifying_key().as_bytes()].concat(),
    );
    let tbs = seq(&[
        &der(0xa0, &der(0x02, &[2])),
        &der(0x02, serial),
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
    /// La clé de l'émetteur du certificat du serveur : elle signe ses CRL.
    issuer_key: Key,
    /// Le nom de cet émetteur.
    issuer_name: String,
    /// Le numéro de série du certificat du serveur.
    leaf_serial: [u8; 16],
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
    let root = authority_certificate(
        &serial(),
        authority_name,
        &authority,
        authority_name,
        &authority,
    );
    let (leaf, key, leaf_serial) = leaf(dns_name, authority_name, &authority, not_after);
    Pki {
        root: root.clone(),
        chain: vec![leaf, root],
        key,
        issuer_key: authority,
        issuer_name: authority_name.to_owned(),
        leaf_serial,
    }
}

/// Le certificat d'une autorité `subject` (clé `key`), signé par
/// `issuer_key` au nom `issuer`.
fn authority_certificate(
    serial: &[u8],
    subject: &str,
    key: &Key,
    issuer: &str,
    issuer_key: &Key,
) -> CertificateDer<'static> {
    certificate(
        serial,
        subject,
        key,
        issuer,
        issuer_key,
        b"491231235959Z",
        &[extension(
            OID_BASIC_CONSTRAINTS,
            true,
            &seq(&[&[0x01, 0x01, 0xff]]),
        )],
    )
}

/// Le certificat d'un serveur `dns_name`, sa clé et son numéro de série.
fn leaf(
    dns_name: &str,
    issuer: &str,
    issuer_key: &Key,
    not_after: &[u8],
) -> (CertificateDer<'static>, Key, [u8; 16]) {
    let key = Key::new();
    let number = serial();
    let leaf = certificate(
        &number,
        dns_name,
        &key,
        issuer,
        issuer_key,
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
    (leaf, key, number)
}

/// Une autorité intermédiaire entre la racine et le serveur.
struct Intermediate {
    root_key: Key,
    serial: [u8; 16],
}

/// Racine → intermédiaire → `site.test` ; le [`Pki`] rendu a pour
/// émetteur l'intermédiaire.
fn pki_with_intermediate() -> (Pki, Intermediate) {
    let root_key = Key::new();
    let middle_key = Key::new();
    let middle_serial = serial();
    let root = authority_certificate(&serial(), AUTHORITY, &root_key, AUTHORITY, &root_key);
    let middle = authority_certificate(&middle_serial, MIDDLE, &middle_key, AUTHORITY, &root_key);
    let (leaf, key, leaf_serial) = leaf("site.test", MIDDLE, &middle_key, b"301231235959Z");
    (
        Pki {
            root: root.clone(),
            chain: vec![leaf, middle, root],
            key,
            issuer_key: middle_key,
            issuer_name: MIDDLE.to_owned(),
            leaf_serial,
        },
        Intermediate {
            root_key,
            serial: middle_serial,
        },
    )
}

/// Nom de l'autorité intermédiaire d'essai.
const MIDDLE: &str = "Intermediaire d'essai Tourmaline";

const OID_CRL_NUMBER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x14];
/// 2026-12-01 à 0 h UTC : la date d'émission des listes d'essai et des
/// révocations qu'elles portent.
const THIS_UPDATE: &[u8] = b"261201000000Z";
/// Une prochaine mise à jour après [`NOW`] : liste fraîche.
const FRESH: &[u8] = b"261226000000Z";
/// Une prochaine mise à jour avant [`NOW`] : liste périmée.
const STALE: &[u8] = b"261218000000Z";

/// Une CRL v2 (RFC 5280, § 5) de l'émetteur `issuer`, signée par `key`,
/// valable jusqu'à `next_update`, qui révoque les numéros `revoked`.
fn crl(issuer: &str, key: &Key, next_update: &[u8], revoked: &[&[u8]]) -> Vec<u8> {
    let algorithm = seq(&[OID_ED25519]);
    let entries: Vec<Vec<u8>> = revoked
        .iter()
        .map(|number| seq(&[&der(0x02, number), &der(0x17, THIS_UPDATE)]))
        .collect();
    let mut tbs: Vec<Vec<u8>> = vec![
        der(0x02, &[1]),
        algorithm.clone(),
        name(issuer),
        der(0x17, THIS_UPDATE),
        der(0x17, next_update),
    ];
    if !entries.is_empty() {
        tbs.push(seq(&entries.iter().map(Vec::as_slice).collect::<Vec<_>>()));
    }
    tbs.push(der(
        0xa0,
        &seq(&[&extension(OID_CRL_NUMBER, false, &der(0x02, &[1]))]),
    ));
    let tbs = seq(&tbs.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let signature = der(0x03, &[&[0u8][..], &key.0.sign(&tbs).to_bytes()].concat());
    seq(&[&tbs, &algorithm, &signature])
}

/// La CRL de l'émetteur de `pki`, fraîche, qui révoque `revoked`.
fn crl_of(pki: &Pki, revoked: &[&[u8]]) -> Vec<u8> {
    crl(&pki.issuer_name, &pki.issuer_key, FRESH, revoked)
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

/// La configuration du serveur : la chaîne et la clé de `pki`.
fn server_config(pki: &Pki) -> Arc<ServerConfig> {
    let key: Arc<dyn SigningKey> = Arc::new(pki.key.clone());
    let certified = CertifiedKey::new(pki.chain.clone(), key);
    let config = ServerConfig::builder_with_provider(Arc::new(onyx_rustls::provider(&URANDOM)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    Arc::new(config)
}

/// L'alerte reçue du client par le serveur, s'il en a reçu une.
type AlertSlot = Arc<Mutex<Option<AlertDescription>>>;

/// Un serveur HTTPS d'une page : il lit la requête, envoie la réponse et
/// `close_notify` ; il garde l'alerte que le client lui envoie.
struct Https {
    conn: ServerConnection,
    body: String,
    request: Vec<u8>,
    answered: bool,
    alert: AlertSlot,
}

impl Https {
    fn new(pki: &Pki, body: &str, alert: AlertSlot) -> Self {
        let mut conn = ServerConnection::new(server_config(pki)).unwrap();
        // Toute la page d'un coup, même grande : le réseau en règle le pas.
        conn.set_buffer_limit(None);
        Self {
            conn,
            body: body.to_owned(),
            request: Vec::new(),
            answered: false,
            alert,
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
            if let Err(error) = self.conn.process_new_packets() {
                if let rustls::Error::AlertReceived(alert) = error {
                    *self.alert.lock().unwrap() = Some(alert);
                }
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
    run(served, client, server_name, body, 0).result
}

/// Un refus : l'échec du client et l'alerte que le serveur a reçue.
fn refused(
    served: &Pki,
    client: Arc<ClientConfig>,
    server_name: &str,
) -> (TlsError, Option<AlertDescription>) {
    let outcome = run(served, client, server_name, BODY, 0);
    (outcome.result.unwrap_err(), outcome.alert)
}

/// Ce qu'un échange a donné.
struct Outcome {
    /// La réponse entière, ou l'échec de TLS.
    result: Result<String, TlsError>,
    /// L'alerte reçue par le serveur.
    alert: Option<AlertDescription>,
    /// Le plus de texte clair reçu et pas encore lu, vu par le client.
    most_pending: usize,
}

/// Mène l'échange ; le client ne lit rien pendant les `hold` premiers tours
/// après l'ouverture de la connexion. Après un échec, le réseau tourne
/// encore jusqu'à 3 s simulées pour que l'alerte du client arrive au
/// serveur.
fn run(
    served: &Pki,
    client: Arc<ClientConfig>,
    server_name: &str,
    body: &str,
    hold: u64,
) -> Outcome {
    let gateway = Ipv4Addr::new(10, 0, 2, 2);
    let alert = AlertSlot::default();
    let lan = Lan::new(LanConfig::default().with_host(server_name, gateway))
        .with_tcp_service(443, Box::new(Https::new(served, body, alert.clone())));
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
    let mut failure: Option<(TlsError, u64)> = None;
    let mut opened: Option<u64> = None;
    let mut most_pending = 0;
    for step in 0..6_000_u64 {
        manager.poll(Instant::from_millis(step * 10));
        while manager.next_event().is_some() {}
        if let Some((error, since)) = failure
            && (alert.lock().unwrap().is_some() || step > since + 300)
        {
            return Outcome {
                result: Err(error),
                alert: *alert.lock().unwrap(),
                most_pending,
            };
        }
        if manager.status().phase != Phase::Connected {
            continue;
        }
        let stack = manager.ip_mut();
        if let Some(tls) = stream.as_mut() {
            tls.poll(stack);
            most_pending = most_pending.max(tls.pending());
            let since = *opened.get_or_insert(step);
            let mut buffer = [0u8; 1024];
            if step >= since + hold {
                loop {
                    let n = tls.read(&mut buffer);
                    if n == 0 {
                        break;
                    }
                    response.extend_from_slice(&buffer[..n]);
                }
            }
            match tls.state() {
                TlsState::Failed(error) => {
                    failure.get_or_insert((error, step));
                }
                // Fermée : la réponse est entière une fois tout lu.
                TlsState::Closed if step >= since + hold => {
                    return Outcome {
                        result: Ok(String::from_utf8(response).unwrap()),
                        alert: *alert.lock().unwrap(),
                        most_pending,
                    };
                }
                _ => {}
            }
            continue;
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
fn a_server_that_floods_an_idle_reader_is_held_back_by_tcp() {
    // 512 Kio servis à un client qui ne lit rien pendant 10 s simulées : la
    // session ne garde pas plus de PLAIN_BACKLOG octets de texte clair (et
    // ce qu'un tour de lecture ajoute), le reste attend dans le réseau
    // (fenêtre TCP fermée), puis tout arrive.
    let served = valid();
    let body: String = (0..512 * 1024)
        .map(|i| char::from(b'a' + u8::try_from(i % 26).unwrap()))
        .collect();
    let outcome = run(
        &served,
        config(roots_of(&served)),
        "site.test",
        &body,
        1_000,
    );
    let response = outcome.result.unwrap();
    assert!(response.ends_with(&body), "{} octets", response.len());
    assert!(
        outcome.most_pending <= PLAIN_BACKLOG + 32 * 1024,
        "{} octets en attente",
        outcome.most_pending
    );
}

#[test]
fn an_expired_certificate_is_refused() {
    let served = pki("site.test", b"250101000000Z");
    let (error, alert) = refused(&served, config(roots_of(&served)), "site.test");
    assert_eq!(error, TlsError::CertificateExpired);
    assert_eq!(alert, Some(AlertDescription::CertificateExpired));
}

#[test]
fn a_certificate_from_an_unknown_authority_is_refused() {
    // Le client ne connaît qu'une autre autorité, d'un autre nom.
    let served = valid();
    let stranger = pki_under("Autre autorite", "site.test", b"301231235959Z");
    let (error, alert) = refused(&served, config(roots_of(&stranger)), "site.test");
    assert_eq!(error, TlsError::UnknownIssuer);
    assert_eq!(alert, Some(AlertDescription::UnknownCA));
}

#[test]
fn an_impostor_authority_of_the_same_name_is_refused() {
    // Une autorité qui prend le nom de la vraie, sans sa clé : la
    // signature du certificat ne tient pas.
    let served = valid();
    let impostor = valid();
    let (error, alert) = refused(&served, config(roots_of(&impostor)), "site.test");
    assert_eq!(error, TlsError::BadCertificate);
    // Signature fausse : `decrypt_error` (RFC 8446, § 6.2).
    assert_eq!(alert, Some(AlertDescription::DecryptError));
}

#[test]
fn a_certificate_for_another_name_is_refused() {
    let served = pki("autre.test", b"301231235959Z");
    let (error, alert) = refused(&served, config(roots_of(&served)), "site.test");
    assert_eq!(error, TlsError::WrongName);
    assert_eq!(alert, Some(AlertDescription::BadCertificate));
}

#[test]
fn the_public_roots_do_not_know_the_test_authority() {
    let served = valid();
    let (error, alert) = refused(&served, config(public_roots()), "site.test");
    assert_eq!(error, TlsError::UnknownIssuer);
    assert_eq!(alert, Some(AlertDescription::UnknownCA));
}

/// La session ouverte vers `site.test` reçoit `input` d'un faux serveur ;
/// rend son état et ce qu'elle envoie ensuite.
fn hostile(input: &[u8]) -> (TlsState, Vec<u8>) {
    let mut session = TlsSession::new(config(public_roots()), "site.test").unwrap();
    let _hello = session.take_outgoing();
    session.received(input);
    (session.state(), session.take_outgoing())
}

/// Vrai si `sent` finit par une alerte fatale en clair : en-tête
/// d'enregistrement de type 21 (5 octets), niveau 2, description.
fn ends_with_fatal_alert(sent: &[u8]) -> bool {
    sent.len() >= 7 && sent[sent.len() - 7] == 21 && sent[sent.len() - 2] == 2
}

#[test]
fn lying_record_headers_end_in_a_fatal_alert() {
    for input in [
        // Enregistrement de 65 535 octets annoncés (au-delà du maximum).
        &[0x16, 0x03, 0x03, 0xff, 0xff, 0x00][..],
        // Type d'enregistrement inconnu.
        &[0x42, 0x03, 0x03, 0x00, 0x01, 0x00],
        // Un message de poignée de main d'un type qui n'existe pas.
        &[0x16, 0x03, 0x03, 0x00, 0x04, 0xfe, 0x00, 0x00, 0x00],
    ] {
        let (state, sent) = hostile(input);
        assert!(matches!(state, TlsState::Failed(_)), "{input:02x?}");
        assert!(ends_with_fatal_alert(&sent), "{input:02x?} : {sent:02x?}");
    }
}

#[test]
fn an_oversized_handshake_message_fails_the_session() {
    // Un ServerHello qui annonce 16 Mio : `rustls` refuse au-delà de
    // 64 Kio, sans alerte (son désencadreur rend l'erreur telle quelle) ;
    // limite connue, notée dans docs/audit/2026-12-19-tls-wpa.md.
    let (state, _) = hostile(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0xff, 0xff, 0xff]);
    assert_eq!(state, TlsState::Failed(TlsError::Protocol));
}

#[test]
fn random_bytes_never_panic() {
    for _ in 0..500 {
        let len = usize::from(random::<1>()[0]) + 1;
        let mut input = vec![0u8; len];
        URANDOM.fill(&mut input).unwrap();
        let (state, sent) = hostile(&input);
        match state {
            // Pas assez d'octets pour juger : la session attend.
            TlsState::Handshaking => assert!(sent.is_empty()),
            TlsState::Failed(_) => {
                assert!(
                    sent.is_empty() || ends_with_fatal_alert(&sent),
                    "{input:02x?} : {sent:02x?}"
                );
            }
            other => panic!("{input:02x?} : {other:?}"),
        }
    }
}

// --- Révocation : des CRL données par l'appelant ---------------------------

/// Les listes `crls`, toutes acceptées, sous la politique `missing`.
fn lists(missing: MissingStatus, crls: &[Vec<u8>]) -> RevocationLists {
    let mut lists = RevocationLists::new(missing);
    for crl in crls {
        lists.add(crl).unwrap();
    }
    lists
}

/// Un client qui croit la racine de `pki` et juge la révocation par `crls`.
fn config_revoking(pki: &Pki, missing: MissingStatus, crls: &[Vec<u8>]) -> Arc<ClientConfig> {
    client_config_with_revocation(
        &URANDOM,
        Arc::new(SecondsClock(now)),
        roots_of(pki),
        lists(missing, crls),
    )
    .unwrap()
}

/// Une poignée de main en mémoire, sans réseau, entre `client` et le
/// serveur de `served` : l'état où elle finit.
fn handshake(served: &Pki, client: Arc<ClientConfig>) -> TlsState {
    let mut server = ServerConnection::new(server_config(served)).unwrap();
    let mut session = TlsSession::new(client, "site.test").unwrap();
    for _ in 0..16 {
        let sent = session.take_outgoing();
        let mut input = &sent[..];
        while !input.is_empty() {
            if server.read_tls(&mut input).is_err() || server.process_new_packets().is_err() {
                break;
            }
        }
        let mut back = Vec::new();
        while server.wants_write() {
            if server.write_tls(&mut back).is_err() {
                break;
            }
        }
        session.received(&back);
        if session.state() != TlsState::Handshaking {
            break;
        }
    }
    session.state()
}

#[test]
fn a_certificate_absent_from_a_fresh_list_is_accepted() {
    let served = valid();
    // Même en refusant tout statut inconnu : la liste couvre l'émetteur.
    for crl in [crl_of(&served, &[]), crl_of(&served, &[&serial()])] {
        let client = config_revoking(&served, MissingStatus::Refuse, &[crl]);
        let response = fetch(&served, client, "site.test").unwrap();
        assert!(response.ends_with(BODY), "{response}");
    }
}

#[test]
fn a_revoked_certificate_is_refused_with_certificate_revoked() {
    let served = valid();
    let crls = [crl_of(&served, &[&serial(), &served.leaf_serial])];
    let client = config_revoking(&served, MissingStatus::Accept, &crls);
    let (error, alert) = refused(&served, client, "site.test");
    assert_eq!(error, TlsError::Revoked);
    assert_eq!(alert, Some(AlertDescription::CertificateRevoked));
}

#[test]
fn a_chain_covered_at_every_level_is_accepted() {
    let (served, middle) = pki_with_intermediate();
    let crls = [
        crl(AUTHORITY, &middle.root_key, FRESH, &[]),
        crl_of(&served, &[]),
    ];
    let client = config_revoking(&served, MissingStatus::Refuse, &crls);
    assert_eq!(handshake(&served, client), TlsState::Open);
}

#[test]
fn a_revoked_intermediate_is_refused() {
    let (served, middle) = pki_with_intermediate();
    let crls = [
        crl(AUTHORITY, &middle.root_key, FRESH, &[&middle.serial]),
        crl_of(&served, &[]),
    ];
    let client = config_revoking(&served, MissingStatus::Accept, &crls);
    let (error, alert) = refused(&served, client, "site.test");
    assert_eq!(error, TlsError::Revoked);
    assert_eq!(alert, Some(AlertDescription::CertificateRevoked));
}

#[test]
fn a_stale_list_is_refused() {
    // Même sous la politique qui accepte l'inconnu : une liste donnée et
    // périmée dit que sa mise à jour a cassé.
    let served = valid();
    let crls = [crl(&served.issuer_name, &served.issuer_key, STALE, &[])];
    let client = config_revoking(&served, MissingStatus::Accept, &crls);
    let (error, alert) = refused(&served, client, "site.test");
    assert_eq!(error, TlsError::RevocationListExpired);
    assert_eq!(alert, Some(AlertDescription::UnknownCA));
}

#[test]
fn a_list_signed_by_another_key_is_refused() {
    // Le nom de l'émetteur, pas sa clé : la signature de la liste ne tient
    // pas, la liste ne vaut rien et le certificat n'est pas jugé bon.
    let served = valid();
    let crls = [crl(&served.issuer_name, &Key::new(), FRESH, &[])];
    let client = config_revoking(&served, MissingStatus::Accept, &crls);
    let (error, alert) = refused(&served, client, "site.test");
    assert_eq!(error, TlsError::BadRevocationList);
    assert_eq!(alert, Some(AlertDescription::HandshakeFailure));
}

#[test]
fn without_a_list_for_the_issuer_the_policy_decides() {
    // La liste d'une autre autorité, qui révoque le même numéro : elle ne
    // fait pas autorité pour ce certificat.
    let served = valid();
    let stranger = pki_under("Autre autorite", "site.test", b"301231235959Z");
    let crls = [crl_of(&stranger, &[&served.leaf_serial])];

    let lenient = config_revoking(&served, MissingStatus::Accept, &crls);
    assert!(
        fetch(&served, lenient, "site.test")
            .unwrap()
            .ends_with(BODY)
    );

    let strict = config_revoking(&served, MissingStatus::Refuse, &crls);
    let (error, alert) = refused(&served, strict, "site.test");
    assert_eq!(error, TlsError::RevocationUnknown);
    assert_eq!(alert, Some(AlertDescription::UnknownCA));
}

#[test]
fn the_default_policy_accepts_an_issuer_without_a_list() {
    assert_eq!(MissingStatus::default(), MissingStatus::Accept);
    assert_eq!(RevocationLists::default().missing(), MissingStatus::Accept);
}

#[test]
fn refusing_the_unknown_without_any_list_is_a_configuration_error() {
    // Sinon rustls ne jugerait rien, et tout serait accepté.
    let refused = client_config_with_revocation(
        &URANDOM,
        Arc::new(SecondsClock(now)),
        roots_of(&valid()),
        RevocationLists::new(MissingStatus::Refuse),
    );
    assert_eq!(refused.unwrap_err(), TlsError::Config);
}

#[test]
fn without_any_list_nothing_changes() {
    let served = valid();
    let client = client_config_with_revocation(
        &URANDOM,
        Arc::new(SecondsClock(now)),
        roots_of(&served),
        RevocationLists::default(),
    )
    .unwrap();
    assert_eq!(handshake(&served, client), TlsState::Open);
}

#[test]
fn a_list_is_judged_when_it_is_given() {
    let served = valid();
    let good = crl_of(&served, &[]);
    let mut lists = RevocationLists::new(MissingStatus::Accept);
    for len in 0..good.len() {
        assert_eq!(lists.add(&good[..len]), Err(CrlError::Malformed), "{len}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(lists.add(&trailing), Err(CrlError::Malformed));
    assert!(lists.is_empty());
    assert_eq!(lists.add(&good), Ok(()));
    // Même émetteur, même point de distribution : laquelle croire ?
    assert_eq!(
        lists.add(&crl_of(&served, &[&serial()])),
        Err(CrlError::Duplicate)
    );
    assert_eq!(lists.len(), 1);
}

/// Une CRL d'environ `size` octets : des révocations sans importance.
fn crl_sized(issuer: &str, key: &Key, size: usize) -> Vec<u8> {
    let numbers: Vec<[u8; 16]> = (0..size / 35).map(|_| serial()).collect();
    let refs: Vec<&[u8]> = numbers.iter().map(|n| &n[..]).collect();
    crl(issuer, key, FRESH, &refs)
}

#[test]
fn lists_are_bounded_in_size_and_count() {
    let key = Key::new();
    let mut lists = RevocationLists::new(MissingStatus::Accept);
    // Trop grande : refusée avant toute analyse.
    let big = crl_sized("Grande", &key, MAX_CRL_LEN + 64);
    assert!(big.len() > MAX_CRL_LEN);
    assert_eq!(lists.add(&big), Err(CrlError::TooLarge));
    // Le total : des listes presque pleines jusqu'à la borne.
    let mut total = 0;
    let mut index = 0;
    loop {
        let crl = crl_sized(&format!("Lourde {index}"), &key, MAX_CRL_LEN - 1024);
        index += 1;
        if total + crl.len() > MAX_CRLS_TOTAL {
            assert_eq!(lists.add(&crl), Err(CrlError::Full));
            break;
        }
        assert_eq!(lists.add(&crl), Ok(()));
        total += crl.len();
    }
    // Le nombre : des listes minuscules jusqu'à la borne.
    let mut lists = RevocationLists::new(MissingStatus::Accept);
    for index in 0..MAX_CRLS {
        lists
            .add(&crl(&format!("Autorite {index}"), &key, FRESH, &[]))
            .unwrap();
    }
    assert_eq!(
        lists.add(&crl("Une de trop", &key, FRESH, &[])),
        Err(CrlError::Full)
    );
}

#[test]
fn hostile_lists_never_panic() {
    let mut lists = RevocationLists::new(MissingStatus::Accept);
    // Octets au hasard.
    for _ in 0..2_000 {
        let len = usize::from(u16::from_le_bytes(random::<2>()) % 2048);
        let mut input = vec![0u8; len];
        URANDOM.fill(&mut input).unwrap();
        let _ = lists.add(&input);
    }
    // Une imbrication profonde de SEQUENCE : refusée, sans débordement de
    // pile.
    let mut nested = Vec::new();
    for _ in 0..2_000 {
        nested = der(0x30, &nested);
    }
    assert_eq!(lists.add(&nested), Err(CrlError::Malformed));
    // Des longueurs qui mentent : annoncées plus grandes que l'entrée.
    for header in [
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff][..],
        &[0x30, 0x83, 0xff, 0xff, 0xff, 0x30, 0x00],
        &[0x30, 0x80, 0x00, 0x00],
    ] {
        assert_eq!(lists.add(header), Err(CrlError::Malformed));
    }
    // Chaque octet d'une vraie liste, retourné, puis remplacé au hasard.
    let served = valid();
    let good = crl_of(&served, &[&served.leaf_serial]);
    for position in 0..good.len() {
        for flip in [0xff, random::<1>()[0] | 1] {
            let mut mutated = good.clone();
            mutated[position] ^= flip;
            let mut fresh = RevocationLists::new(MissingStatus::Accept);
            let _ = fresh.add(&mutated);
        }
    }
}

#[test]
fn no_altered_revoking_list_lets_the_certificate_through() {
    // Sous la politique stricte, une liste qui révoque le certificat, puis
    // altérée d'un bit en chaque octet : soit refusée à l'entrée, soit la
    // poignée de main échoue — jamais ouverte.
    let served = valid();
    let revoking = crl_of(&served, &[&served.leaf_serial]);
    let mut handshakes = 0;
    for position in 0..revoking.len() {
        let mut mutated = revoking.clone();
        mutated[position] ^= 0x01;
        let mut lists = RevocationLists::new(MissingStatus::Refuse);
        if lists.add(&mutated).is_err() {
            continue;
        }
        let client = client_config_with_revocation(
            &URANDOM,
            Arc::new(SecondsClock(now)),
            roots_of(&served),
            lists,
        )
        .unwrap();
        handshakes += 1;
        assert!(
            matches!(handshake(&served, client), TlsState::Failed(_)),
            "octet {position}"
        );
    }
    // Les altérations de la signature et des dates passent l'analyse : la
    // vérification de la signature les arrête.
    assert!(handshakes > 64, "{handshakes}");
}
