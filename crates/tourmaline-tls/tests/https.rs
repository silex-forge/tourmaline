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
    CRL_CLOCK_SKEW, CrlError, CrlRefusal, MAX_CRL_LEN, MAX_CRLS, MAX_CRLS_TOTAL, PLAIN_BACKLOG,
    RevocationLists, RevocationPolicy, SecondsClock, TlsError, TlsSession, TlsState, TlsStream,
    client_config, client_config_with_revocation, public_roots, revocation_heap_peak,
};
use tourmaline_tls::{
    Crypto, HANDSHAKE_TIMEOUT_MS, INCOMING_LIMIT, SESSION_HEAP_MAX, SESSION_HEAP_TYPICAL,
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

/// La cryptographie du client, faite une fois (voir [`Crypto`]).
static CRYPTO: std::sync::LazyLock<Crypto> = std::sync::LazyLock::new(|| Crypto::new(&URANDOM));
/// Le fournisseur du serveur d'essai, fait une fois lui aussi.
static SERVER_CRYPTO: std::sync::LazyLock<Arc<rustls::crypto::CryptoProvider>> =
    std::sync::LazyLock::new(|| Arc::new(onyx_rustls::provider(&URANDOM)));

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

/// Ce qu'une liste d'essai porte hors de l'ordinaire.
#[derive(Default, Clone)]
struct CrlForm {
    /// Le nom DER de l'émetteur, à la place de `name(issuer)`.
    issuer: Option<Vec<u8>>,
    /// Sa date d'émission (UTCTime), à la place de [`THIS_UPDATE`].
    this_update: Option<&'static [u8]>,
    /// Ses extensions, après le numéro de liste.
    extensions: Vec<Vec<u8>>,
    /// Les extensions de chacune de ses entrées.
    entry_extensions: Vec<Vec<u8>>,
}

/// Une CRL v2 (RFC 5280, § 5) de l'émetteur `issuer`, signée par `key`,
/// valable jusqu'à `next_update`, qui révoque les numéros `revoked`.
fn crl(issuer: &str, key: &Key, next_update: &[u8], revoked: &[&[u8]]) -> Vec<u8> {
    crl_with(issuer, key, next_update, revoked, &CrlForm::default())
}

/// Comme [`crl`], avec ce que `form` change.
fn crl_with(
    issuer: &str,
    key: &Key,
    next_update: &[u8],
    revoked: &[&[u8]],
    form: &CrlForm,
) -> Vec<u8> {
    let algorithm = seq(&[OID_ED25519]);
    let entry_extensions: Vec<&[u8]> = form.entry_extensions.iter().map(Vec::as_slice).collect();
    let entries: Vec<Vec<u8>> = revoked
        .iter()
        .map(|number| {
            let mut entry = vec![der(0x02, number), der(0x17, THIS_UPDATE)];
            if !entry_extensions.is_empty() {
                entry.push(seq(&entry_extensions));
            }
            seq(&entry.iter().map(Vec::as_slice).collect::<Vec<_>>())
        })
        .collect();
    let mut tbs: Vec<Vec<u8>> = vec![
        der(0x02, &[1]),
        algorithm.clone(),
        form.issuer.clone().unwrap_or_else(|| name(issuer)),
        der(0x17, form.this_update.unwrap_or(THIS_UPDATE)),
        der(0x17, next_update),
    ];
    if !entries.is_empty() {
        tbs.push(seq(&entries.iter().map(Vec::as_slice).collect::<Vec<_>>()));
    }
    let mut extensions = vec![extension(OID_CRL_NUMBER, false, &der(0x02, &[1]))];
    extensions.extend(form.extensions.iter().cloned());
    tbs.push(der(
        0xa0,
        &seq(&extensions.iter().map(Vec::as_slice).collect::<Vec<_>>()),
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
    let config = ServerConfig::builder_with_provider(SERVER_CRYPTO.clone())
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
    client_config(&CRYPTO, Arc::new(SecondsClock(now)), roots).unwrap()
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
    /// La plus longue sortie `Debug` du flux, et si elle a dit que des
    /// octets attendaient de partir.
    longest_debug: usize,
    unsent_said: bool,
}

/// [`run_padded`] sans bourrage.
fn run(
    served: &Pki,
    client: Arc<ClientConfig>,
    server_name: &str,
    body: &str,
    hold: u64,
) -> Outcome {
    run_padded(served, client, server_name, body, hold, 0)
}

/// Mène l'échange ; le client ne lit rien pendant les `hold` premiers tours
/// après l'ouverture de la connexion. Après un échec, le réseau tourne
/// encore jusqu'à 3 s simulées pour que l'alerte du client arrive au
/// serveur.
fn run_padded(
    served: &Pki,
    client: Arc<ClientConfig>,
    server_name: &str,
    body: &str,
    hold: u64,
    padding: usize,
) -> Outcome {
    let gateway = Ipv4Addr::new(10, 0, 2, 2);
    let alert = AlertSlot::default();
    let lan = Lan::new(LanConfig::default().with_host(server_name, gateway))
        .with_tcp_service(443, Box::new(Https::new(served, body, alert.clone())));
    let (link, _handle) = SimEthernet::new(MAC, lan);
    let mut manager = Manager::new(
        link,
        OpenOnly,
        Stack::new(MAC, tourmaline_sim::SeededEntropy::boxed(0x5eed)),
        VolatileSecrets::default(),
        Timeouts::default(),
    );
    let mut query = None;
    let mut stream: Option<TlsStream> = None;
    let mut response = Vec::new();
    let mut failure: Option<(TlsError, u64)> = None;
    let mut opened: Option<u64> = None;
    let mut most_pending = 0;
    let (mut longest_debug, mut unsent_said) = (0, false);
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
                longest_debug,
                unsent_said,
            };
        }
        if manager.status().phase != Phase::Connected {
            continue;
        }
        let stack = manager.ip_mut();
        if let Some(tls) = stream.as_mut() {
            tls.poll(stack);
            let shown = format!("{tls:?}");
            longest_debug = longest_debug.max(shown.len());
            unsent_said |= shown.contains("unsent: <") && !shown.contains("unsent: <0 octets>");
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
                        longest_debug,
                        unsent_said,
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
                format!(
                    "GET / HTTP/1.1\r\nHost: {server_name}\r\nX-Bourre: {}\r\nConnection: close\r\n\r\n",
                    "a".repeat(padding)
                )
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
fn a_stream_debug_says_how_much_waits_never_the_bytes() {
    // N4 : `TlsStream` dérivait `Debug` et montrait `unsent`, les octets
    // (chiffrés) que TCP n'a pas encore pris. Une demande plus grosse que
    // le tampon TCP les fait attendre : `Debug` en dit le nombre.
    let pki = valid();
    let outcome = run_padded(&pki, config(roots_of(&pki)), "site.test", BODY, 0, 60_000);
    assert!(outcome.result.unwrap().ends_with(BODY));
    assert!(outcome.unsent_said, "des octets ont attendu");
    assert!(outcome.longest_debug < 400, "{}", outcome.longest_debug);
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
fn lists(missing: RevocationPolicy, crls: &[Vec<u8>]) -> RevocationLists {
    let mut lists = RevocationLists::new(missing);
    for crl in crls {
        lists.add(crl).unwrap();
    }
    lists
}

/// Un client qui croit la racine de `pki` et juge la révocation par `crls`.
fn config_revoking(pki: &Pki, missing: RevocationPolicy, crls: &[Vec<u8>]) -> Arc<ClientConfig> {
    client_config_with_revocation(
        &CRYPTO,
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
        let client = config_revoking(&served, RevocationPolicy::Strict, &[crl]);
        let response = fetch(&served, client, "site.test").unwrap();
        assert!(response.ends_with(BODY), "{response}");
    }
}

#[test]
fn a_revoked_certificate_is_refused_with_certificate_revoked() {
    let served = valid();
    let crls = [crl_of(&served, &[&serial(), &served.leaf_serial])];
    let client = config_revoking(&served, RevocationPolicy::Lenient, &crls);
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
    let client = config_revoking(&served, RevocationPolicy::Strict, &crls);
    assert_eq!(handshake(&served, client), TlsState::Open);
}

#[test]
fn a_revoked_intermediate_is_refused() {
    let (served, middle) = pki_with_intermediate();
    let crls = [
        crl(AUTHORITY, &middle.root_key, FRESH, &[&middle.serial]),
        crl_of(&served, &[]),
    ];
    let client = config_revoking(&served, RevocationPolicy::Lenient, &crls);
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
    let client = config_revoking(&served, RevocationPolicy::Lenient, &crls);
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
    let client = config_revoking(&served, RevocationPolicy::Lenient, &crls);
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

    let lenient = config_revoking(&served, RevocationPolicy::Lenient, &crls);
    assert!(
        fetch(&served, lenient, "site.test")
            .unwrap()
            .ends_with(BODY)
    );

    let strict = config_revoking(&served, RevocationPolicy::Strict, &crls);
    let (error, alert) = refused(&served, strict, "site.test");
    assert_eq!(error, TlsError::RevocationUnknown);
    assert_eq!(alert, Some(AlertDescription::UnknownCA));
}

#[test]
fn the_policy_is_the_one_the_caller_chose() {
    // Aucune politique par défaut : l'appelant choisit, et c'est écrit.
    for policy in [RevocationPolicy::Lenient, RevocationPolicy::Strict] {
        assert_eq!(RevocationLists::new(policy).policy(), policy);
    }
}

#[test]
fn refusing_the_unknown_without_any_list_is_a_configuration_error() {
    // Sinon rustls ne jugerait rien, et tout serait accepté.
    let refused = client_config_with_revocation(
        &CRYPTO,
        Arc::new(SecondsClock(now)),
        roots_of(&valid()),
        RevocationLists::new(RevocationPolicy::Strict),
    );
    assert_eq!(refused.unwrap_err(), TlsError::Config);
}

#[test]
fn without_any_list_nothing_changes() {
    let served = valid();
    let client = client_config_with_revocation(
        &CRYPTO,
        Arc::new(SecondsClock(now)),
        roots_of(&served),
        RevocationLists::new(RevocationPolicy::Lenient),
    )
    .unwrap();
    assert_eq!(handshake(&served, client), TlsState::Open);
}

#[test]
fn a_list_is_judged_when_it_is_given() {
    let served = valid();
    let good = crl_of(&served, &[]);
    let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
    for len in 0..good.len() {
        assert_eq!(
            lists.add(&good[..len]).map_err(|refusal| refusal.reason),
            Err(CrlError::Malformed),
            "{len}"
        );
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        lists.add(&trailing),
        Err(CrlRefusal {
            index: good.len(),
            reason: CrlError::Malformed
        })
    );
    assert!(lists.is_empty());
    let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
    assert_eq!(lists.add(&good), Ok(()));
    assert_eq!(lists.len(), 1);
}

/// La raison d'un refus, sans son rang.
fn reason(result: Result<(), CrlRefusal>) -> Result<(), CrlError> {
    result.map_err(|refusal| refusal.reason)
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
    let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
    // Trop grande : refusée avant toute analyse.
    let big = crl_sized("Grande", &key, MAX_CRL_LEN + 64);
    assert!(big.len() > MAX_CRL_LEN);
    assert_eq!(reason(lists.add(&big)), Err(CrlError::TooLarge));
    // Le total : des listes presque pleines jusqu'à la borne.
    let mut total = 0;
    let mut index = 0;
    loop {
        let crl = crl_sized(&format!("Lourde {index}"), &key, MAX_CRL_LEN - 1024);
        index += 1;
        if total + crl.len() > MAX_CRLS_TOTAL {
            assert_eq!(reason(lists.add(&crl)), Err(CrlError::Full));
            break;
        }
        assert_eq!(reason(lists.add(&crl)), Ok(()));
        total += crl.len();
    }
    // Le nombre : des listes minuscules jusqu'à la borne.
    let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
    for index in 0..MAX_CRLS {
        lists
            .add(&crl(&format!("Autorite {index}"), &key, FRESH, &[]))
            .unwrap();
    }
    assert_eq!(
        reason(lists.add(&crl("Une de trop", &key, FRESH, &[]))),
        Err(CrlError::Full)
    );
}

#[test]
fn hostile_lists_never_panic() {
    let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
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
    assert_eq!(reason(lists.add(&nested)), Err(CrlError::Malformed));
    // Des longueurs qui mentent : annoncées plus grandes que l'entrée.
    for header in [
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff][..],
        &[0x30, 0x83, 0xff, 0xff, 0xff, 0x30, 0x00],
        &[0x30, 0x80, 0x00, 0x00],
    ] {
        assert_eq!(reason(lists.add(header)), Err(CrlError::Malformed));
    }
    // Chaque octet d'une vraie liste, retourné, puis remplacé au hasard.
    let served = valid();
    let good = crl_of(&served, &[&served.leaf_serial]);
    for position in 0..good.len() {
        for flip in [0xff, random::<1>()[0] | 1] {
            let mut mutated = good.clone();
            mutated[position] ^= flip;
            let mut fresh = RevocationLists::new(RevocationPolicy::Lenient);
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
        let mut lists = RevocationLists::new(RevocationPolicy::Strict);
        if lists.add(&mutated).is_err() {
            continue;
        }
        let client = client_config_with_revocation(
            &CRYPTO,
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

// --- Révocation durcie (0.9.0) ----------------------------------------------

const OID_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
const OID_DELTA_CRL_INDICATOR: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x1b];
const OID_ISSUING_DISTRIBUTION_POINT: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x1c];
const OID_REASON_CODE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x15];
const OID_CERTIFICATE_ISSUER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x1d];
/// 1.3.6.1.4.1.99999.1 : une extension que personne ne connaît.
const OID_UNKNOWN: &[u8] = &[
    0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01,
];

/// Un point de distribution (IDP, RFC 5280, § 5.2.5) au nom complet `uri`,
/// suivi des champs `more` (déjà codés, étiquettes implicites).
fn idp(uri: &str, more: &[&[u8]]) -> Vec<u8> {
    let full_name = der(0xa0, &der(0xa0, &der(0x86, uri.as_bytes())));
    let mut parts: Vec<&[u8]> = vec![&full_name];
    parts.extend_from_slice(more);
    extension(OID_ISSUING_DISTRIBUTION_POINT, true, &seq(&parts))
}

/// Une liste de l'émetteur de `pki`, fraîche, sous la forme `form`.
fn crl_form_of(pki: &Pki, revoked: &[&[u8]], form: &CrlForm) -> Vec<u8> {
    crl_with(&pki.issuer_name, &pki.issuer_key, FRESH, revoked, form)
}

/// La configuration faite de `crls`, ou son refus.
fn configured(
    pki: &Pki,
    policy: RevocationPolicy,
    crls: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, TlsError> {
    let mut lists = RevocationLists::new(policy);
    for crl in crls {
        let _ = lists.add(crl);
    }
    client_config_with_revocation(&CRYPTO, Arc::new(SecondsClock(now)), roots_of(pki), lists)
}

#[test]
fn a_refused_list_fails_the_whole_configuration() {
    // M1 : une liste écartée ne laisse pas son émetteur « sans liste ».
    let served = valid();
    let good = crl_of(&served, &[]);
    let mut truncated = crl_of(&served, &[&served.leaf_serial]);
    truncated.pop();
    for policy in [RevocationPolicy::Lenient, RevocationPolicy::Strict] {
        let mut lists = RevocationLists::new(policy);
        assert_eq!(lists.add(&good), Ok(()));
        let refusal = CrlRefusal {
            index: 1,
            reason: CrlError::Malformed,
        };
        assert_eq!(lists.add(&truncated), Err(refusal));
        // La suivante est encore jugée, mais le premier refus reste.
        assert_eq!(
            reason(lists.add(&vec![0u8; MAX_CRL_LEN + 1])),
            Err(CrlError::TooLarge)
        );
        assert_eq!(lists.refusal(), Some(refusal));
        let built = client_config_with_revocation(
            &CRYPTO,
            Arc::new(SecondsClock(now)),
            roots_of(&served),
            lists,
        );
        assert_eq!(built.unwrap_err(), TlsError::RevocationListRefused(refusal));
    }
}

#[test]
fn forms_the_verifier_would_refuse_are_named_at_entry() {
    let served = valid();
    let revoked: &[&[u8]] = &[&served.leaf_serial];
    let cases: Vec<(&str, CrlForm, CrlError)> = vec![
        (
            "liste delta",
            CrlForm {
                extensions: vec![extension(OID_DELTA_CRL_INDICATOR, true, &der(0x02, &[1]))],
                ..CrlForm::default()
            },
            CrlError::DeltaCrl,
        ),
        (
            "extension critique inconnue",
            CrlForm {
                extensions: vec![extension(OID_UNKNOWN, true, &der(0x05, &[]))],
                ..CrlForm::default()
            },
            CrlError::UnsupportedCriticalExtension,
        ),
        (
            "point de distribution partitionné par raisons",
            CrlForm {
                extensions: vec![idp("http://crl.test/a.crl", &[&[0x83, 0x02, 0x07, 0x80]])],
                ..CrlForm::default()
            },
            CrlError::UnsupportedScope,
        ),
        (
            "point de distribution indirect",
            CrlForm {
                extensions: vec![idp("http://crl.test/a.crl", &[&[0x84, 0x01, 0xff]])],
                ..CrlForm::default()
            },
            CrlError::UnsupportedScope,
        ),
        (
            "entrée d'un autre émetteur (liste indirecte)",
            CrlForm {
                entry_extensions: vec![extension(
                    OID_CERTIFICATE_ISSUER,
                    true,
                    &seq(&[&der(0xa4, &name("Autre autorite"))]),
                )],
                ..CrlForm::default()
            },
            CrlError::UnsupportedScope,
        ),
        (
            "motif de révocation inconnu",
            CrlForm {
                entry_extensions: vec![extension(OID_REASON_CODE, false, &der(0x0a, &[7]))],
                ..CrlForm::default()
            },
            CrlError::UnsupportedRevocationReason,
        ),
    ];
    for (what, form, expected) in cases {
        let list = crl_form_of(&served, revoked, &form);
        let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
        assert_eq!(reason(lists.add(&list)), Err(expected), "{what}");
        assert_eq!(
            configured(&served, RevocationPolicy::Lenient, &[list]).unwrap_err(),
            TlsError::RevocationListRefused(CrlRefusal {
                index: 0,
                reason: expected
            }),
            "{what}"
        );
    }
    // Témoins : une extension inconnue non critique, et un point de
    // distribution simple, sont pris ; la liste révoque alors bien.
    for form in [
        CrlForm {
            extensions: vec![extension(OID_UNKNOWN, false, &der(0x05, &[]))],
            ..CrlForm::default()
        },
        CrlForm {
            extensions: vec![idp("http://crl.test/a.crl", &[])],
            ..CrlForm::default()
        },
    ] {
        let list = crl_form_of(&served, revoked, &form);
        let client = configured(&served, RevocationPolicy::Lenient, &[list]).unwrap();
        assert_eq!(
            handshake(&served, client),
            TlsState::Failed(TlsError::Revoked)
        );
    }
}

#[test]
fn two_lists_of_the_same_scope_fail_the_configuration() {
    // m1 : ni « la première gagne », ni « la dernière gagne » : refus, quel
    // que soit l'ordre, qui nomme les deux.
    let served = valid();
    let old = crl_of(&served, &[]);
    let new = crl_of(&served, &[&served.leaf_serial]);
    let sharded = crl_form_of(
        &served,
        &[],
        &CrlForm {
            extensions: vec![idp("http://crl.test/1.crl", &[])],
            ..CrlForm::default()
        },
    );
    let sharded_again = crl_form_of(
        &served,
        &[&served.leaf_serial],
        &CrlForm {
            extensions: vec![idp("http://crl.test/1.crl", &[])],
            ..CrlForm::default()
        },
    );
    // Même champ (deux listes complètes, ou deux fois le même point de
    // distribution) : Duplicate. Une liste complète et une découpée du même
    // émetteur : leurs champs se recouvrent, `rustls-webpki` jugerait par la
    // première dans l'ordre (crl/mod.rs:133-136) : Overlapping. Même raison
    // dans les deux ordres.
    for (pair, expected) in [
        ([&old, &new], CrlError::Duplicate { first: 0 }),
        ([&new, &old], CrlError::Duplicate { first: 0 }),
        ([&sharded, &sharded_again], CrlError::Duplicate { first: 0 }),
        ([&old, &sharded], CrlError::Overlapping { first: 0 }),
        ([&sharded, &old], CrlError::Overlapping { first: 0 }),
    ] {
        let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
        assert_eq!(lists.add(pair[0]), Ok(()));
        assert_eq!(
            lists.add(pair[1]),
            Err(CrlRefusal {
                index: 1,
                reason: expected
            })
        );
        let pair = [pair[0].clone(), pair[1].clone()];
        assert!(matches!(
            configured(&served, RevocationPolicy::Lenient, &pair),
            Err(TlsError::RevocationListRefused(_))
        ));
    }
    // Deux points de distribution différents du même émetteur (listes
    // découpées) : les deux sont gardées.
    let other = crl_form_of(
        &served,
        &[],
        &CrlForm {
            extensions: vec![idp("http://crl.test/2.crl", &[])],
            ..CrlForm::default()
        },
    );
    let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
    assert_eq!(lists.add(&sharded), Ok(()));
    assert_eq!(lists.add(&other), Ok(()));
    assert_eq!(lists.len(), 2);
}

/// Racine → intermédiaire dont le certificat porte l'usage de clé `usage`
/// (BIT STRING) → `site.test` ; et la liste de la racine, fraîche et vide.
fn pki_with_usage(usage: &[u8]) -> (Pki, Vec<u8>) {
    let root_key = Key::new();
    let middle_key = Key::new();
    let root = authority_certificate(&serial(), AUTHORITY, &root_key, AUTHORITY, &root_key);
    let middle = certificate(
        &serial(),
        MIDDLE,
        &middle_key,
        AUTHORITY,
        &root_key,
        b"491231235959Z",
        &[
            extension(OID_BASIC_CONSTRAINTS, true, &seq(&[&[0x01, 0x01, 0xff]])),
            extension(OID_KEY_USAGE, true, usage),
        ],
    );
    let (leaf, key, leaf_serial) = leaf("site.test", MIDDLE, &middle_key, b"301231235959Z");
    let root_list = crl(AUTHORITY, &root_key, FRESH, &[]);
    (
        Pki {
            root: root.clone(),
            chain: vec![leaf, middle, root],
            key,
            issuer_key: middle_key,
            issuer_name: MIDDLE.to_owned(),
            leaf_serial,
        },
        root_list,
    )
}

#[test]
fn an_issuer_without_the_crl_sign_right_is_refused() {
    // keyCertSign seul (bit 5) : l'intermédiaire n'a pas le droit de signer
    // des listes. (Une racine, elle, n'est pas jugée là-dessus : `webpki`
    // ne garde pas l'usage de clé d'une ancre ; limite écrite.)
    let (served, root_list) = pki_with_usage(&[0x03, 0x02, 0x02, 0x04]);
    let crls = [root_list, crl_of(&served, &[])];
    let client = configured(&served, RevocationPolicy::Lenient, &crls).unwrap();
    let (error, alert) = refused(&served, client, "site.test");
    assert_eq!(error, TlsError::BadRevocationList);
    assert_eq!(alert, Some(AlertDescription::HandshakeFailure));
    // Témoin : keyCertSign et cRLSign (bits 5 et 6).
    let (served, root_list) = pki_with_usage(&[0x03, 0x02, 0x01, 0x06]);
    let crls = [root_list, crl_of(&served, &[])];
    let client = configured(&served, RevocationPolicy::Strict, &crls).unwrap();
    assert_eq!(handshake(&served, client), TlsState::Open);
}

#[test]
fn an_impossible_issue_date_is_refused_at_entry() {
    // Le 31 février : `rustls-webpki` lit thisUpdate (et nextUpdate) jour
    // par mois ; la liste est refusée avant toute lecture de Tourmaline.
    let served = valid();
    for date in [&b"260231000000Z"[..], b"250229000000Z", b"261301000000Z"] {
        let list = crl_form_of(
            &served,
            &[],
            &CrlForm {
                this_update: Some(date),
                ..CrlForm::default()
            },
        );
        let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
        assert_eq!(
            reason(lists.add(&list)),
            Err(CrlError::Malformed),
            "{date:?}"
        );
    }
    let mut lists = RevocationLists::new(RevocationPolicy::Lenient);
    let list = crl(
        &served.issuer_name,
        &served.issuer_key,
        b"260231000000Z",
        &[],
    );
    assert_eq!(reason(lists.add(&list)), Err(CrlError::Malformed));
}

#[test]
fn a_list_issued_in_the_future_is_refused() {
    // m2 : NOW est le 2026-12-19 à 0 h ; la tolérance est de 600 s.
    assert_eq!(CRL_CLOCK_SKEW, 600);
    let served = valid();
    let dated = |this_update: &'static [u8]| {
        crl_form_of(
            &served,
            &[],
            &CrlForm {
                this_update: Some(this_update),
                ..CrlForm::default()
            },
        )
    };
    for (this_update, open) in [
        (&b"261219001000Z"[..], true),
        (b"261219001001Z", false),
        (b"261219010000Z", false),
        (b"491231235959Z", false),
    ] {
        for policy in [RevocationPolicy::Lenient, RevocationPolicy::Strict] {
            let client = configured(&served, policy, &[dated(this_update)]).unwrap();
            if open {
                assert_eq!(handshake(&served, client), TlsState::Open);
            } else {
                let (error, alert) = refused(&served, client, "site.test");
                assert_eq!(error, TlsError::RevocationListNotYetValid);
                assert_eq!(alert, Some(AlertDescription::AccessDenied));
            }
        }
    }
    // La liste future d'un autre émetteur ne touche pas ce site.
    let stranger = pki_under("Autre autorite", "site.test", b"301231235959Z");
    let future = crl_form_of(
        &stranger,
        &[],
        &CrlForm {
            this_update: Some(b"261219010000Z"),
            ..CrlForm::default()
        },
    );
    let client = configured(&served, RevocationPolicy::Lenient, &[future]).unwrap();
    assert_eq!(handshake(&served, client), TlsState::Open);
}

#[test]
fn a_cross_signed_intermediate_escapes_the_lenient_policy_not_the_strict_one() {
    // M2 : l'intermédiaire, révoqué par la liste de sa racine, est aussi
    // présenté signé par une seconde racine, sans liste.
    let root_key = Key::new();
    let other_key = Key::new();
    let middle_key = Key::new();
    let middle_serial = serial();
    const OTHER: &str = "Seconde racine d'essai";
    let root = authority_certificate(&serial(), AUTHORITY, &root_key, AUTHORITY, &root_key);
    let other = authority_certificate(&serial(), OTHER, &other_key, OTHER, &other_key);
    let middle = authority_certificate(&middle_serial, MIDDLE, &middle_key, AUTHORITY, &root_key);
    let cross = authority_certificate(&serial(), MIDDLE, &middle_key, OTHER, &other_key);
    let (leaf, key, leaf_serial) = leaf("site.test", MIDDLE, &middle_key, b"301231235959Z");
    let crls = [
        crl(AUTHORITY, &root_key, FRESH, &[&middle_serial]),
        crl(MIDDLE, &middle_key, FRESH, &[]),
    ];
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    roots.add(other).unwrap();
    let served = |chain: Vec<CertificateDer<'static>>| Pki {
        root: root.clone(),
        chain,
        key: key.clone(),
        issuer_key: middle_key.clone(),
        issuer_name: MIDDLE.to_owned(),
        leaf_serial,
    };
    let client = |policy| {
        client_config_with_revocation(
            &CRYPTO,
            Arc::new(SecondsClock(now)),
            roots.clone(),
            lists(policy, &crls),
        )
        .unwrap()
    };
    let direct = served(vec![leaf.clone(), middle.clone()]);
    let crossed = served(vec![leaf, middle, cross]);
    // Témoin : sans le croisé, l'intermédiaire révoqué est refusé.
    for policy in [RevocationPolicy::Lenient, RevocationPolicy::Strict] {
        assert_eq!(
            handshake(&direct, client(policy)),
            TlsState::Failed(TlsError::Revoked)
        );
    }
    // Limite écrite de Lenient : le chemin par la seconde racine passe.
    assert_eq!(
        handshake(&crossed, client(RevocationPolicy::Lenient)),
        TlsState::Open
    );
    // Strict : ce chemin a un maillon sans liste, refusé lui aussi.
    assert!(matches!(
        handshake(&crossed, client(RevocationPolicy::Strict)),
        TlsState::Failed(TlsError::Revoked | TlsError::RevocationUnknown)
    ));
}

#[test]
fn a_name_encoded_otherwise_escapes_the_lenient_policy_not_the_strict_one() {
    // M2 : la liste nomme l'émetteur en PrintableString, le certificat en
    // UTF8String : mêmes lettres, autres octets.
    let served = valid();
    let printable = seq(&[&der(
        0x31,
        &seq(&[OID_COMMON_NAME, &der(0x13, served.issuer_name.as_bytes())]),
    )]);
    let list = crl_form_of(
        &served,
        &[&served.leaf_serial],
        &CrlForm {
            issuer: Some(printable),
            ..CrlForm::default()
        },
    );
    let lenient = configured(
        &served,
        RevocationPolicy::Lenient,
        std::slice::from_ref(&list),
    )
    .unwrap();
    assert_eq!(handshake(&served, lenient), TlsState::Open);
    let strict = configured(&served, RevocationPolicy::Strict, &[list]).unwrap();
    assert_eq!(
        handshake(&served, strict),
        TlsState::Failed(TlsError::RevocationUnknown)
    );
}

/// Une poignée de main en mémoire où le serveur a écrit `BODY` avant
/// d'avoir reçu quoi que ce soit (données à 0,5 aller-retour) et le client
/// sa requête avant la fin : l'état du client, le texte clair qu'il a
/// reçu, et celui que le serveur a reçu.
fn exchange_early(served: &Pki, client: Arc<ClientConfig>) -> (TlsState, Vec<u8>, Vec<u8>) {
    let mut server = ServerConnection::new(server_config(served)).unwrap();
    server.writer().write_all(BODY.as_bytes()).unwrap();
    let mut session = TlsSession::new(client, "site.test").unwrap();
    session.write(b"GET / HTTP/1.1\r\n\r\n");
    let mut server_plain = Vec::new();
    for _ in 0..16 {
        let sent = session.take_outgoing();
        let mut input = &sent[..];
        while !input.is_empty() {
            if server.read_tls(&mut input).is_err() || server.process_new_packets().is_err() {
                break;
            }
        }
        let mut buffer = [0u8; 256];
        while let Ok(n) = server.reader().read(&mut buffer) {
            if n == 0 {
                break;
            }
            server_plain.extend_from_slice(&buffer[..n]);
        }
        let mut back = Vec::new();
        while server.wants_write() {
            if server.write_tls(&mut back).is_err() {
                break;
            }
        }
        session.received(&back);
        if matches!(session.state(), TlsState::Failed(_)) {
            break;
        }
    }
    let mut client_plain = vec![0u8; session.pending()];
    let n = session.read(&mut client_plain);
    client_plain.truncate(n);
    (session.state(), client_plain, server_plain)
}

#[test]
fn no_application_data_crosses_before_the_verdict() {
    // Point 7 : ni la page envoyée tôt par le serveur, ni la requête écrite
    // tôt par le client ne passent avant le jugement du certificat.
    let served = valid();
    let revoking = configured(
        &served,
        RevocationPolicy::Lenient,
        &[crl_of(&served, &[&served.leaf_serial])],
    )
    .unwrap();
    let (state, client_plain, server_plain) = exchange_early(&served, revoking);
    assert_eq!(state, TlsState::Failed(TlsError::Revoked));
    assert!(client_plain.is_empty(), "{client_plain:?}");
    assert!(server_plain.is_empty(), "{server_plain:?}");
    // Témoin : certificat accepté, les deux passent.
    let fine = configured(&served, RevocationPolicy::Lenient, &[crl_of(&served, &[])]).unwrap();
    let (state, client_plain, server_plain) = exchange_early(&served, fine);
    assert_eq!(state, TlsState::Open);
    assert_eq!(client_plain, BODY.as_bytes());
    assert_eq!(server_plain, b"GET / HTTP/1.1\r\n\r\n");
}

// --- Mémoire : ce que coûtent au tas la configuration et la session ---------

/// Un allocateur qui compte, fil par fil, les octets demandés et le plus
/// haut atteint, puis délègue à celui du système. Seul `unsafe` du dépôt,
/// dans ce fichier d'essai : `GlobalAlloc` est un trait `unsafe`, et aucun
/// autre moyen stable ne mesure le pic d'allocation. Les compteurs sont des
/// `thread_local!` à initialisation constante et sans destructeur : y
/// toucher n'alloue pas. Chaque essai tourne sur son fil : la mesure d'un
/// essai ne voit pas les autres.
#[allow(unsafe_code)]
mod counting {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static NOW: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }

    pub struct Counting;

    fn grow(size: usize) {
        let size = isize::try_from(size).unwrap_or(isize::MAX);
        let now = NOW.get().saturating_add(size);
        NOW.set(now);
        if now > PEAK.get() {
            PEAK.set(now);
        }
    }

    // SAFETY : chaque appel est transmis tel quel à `System`, avec le même
    // contrat ; seuls des compteurs du fil sont touchés en plus.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            grow(layout.size());
            // SAFETY : contrat de l'appelant, inchangé.
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            grow(layout.size());
            // SAFETY : contrat de l'appelant, inchangé.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let size = isize::try_from(layout.size()).unwrap_or(isize::MAX);
            NOW.set(NOW.get().saturating_sub(size));
            // SAFETY : contrat de l'appelant, inchangé.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    /// Repart d'ici : le pic devient l'état présent ; rend l'état présent.
    pub fn start() -> isize {
        PEAK.set(NOW.get());
        NOW.get()
    }

    /// Depuis `start` : (gardé, plus haut), en octets.
    pub fn since(start: isize) -> (usize, usize) {
        let at = |v: isize| usize::try_from(v.saturating_sub(start)).unwrap_or(0);
        (at(NOW.get()), at(PEAK.get()))
    }
}

#[global_allocator]
static COUNTING: counting::Counting = counting::Counting;

/// Ce que tient au tas la construction entière (`add` de chaque liste puis
/// `client_config_with_revocation`) : (gardé, plus haut, plus haut pendant
/// les seuls `add`), les listes d'entrée étant déjà faites.
fn construction_cost(roots: RootCertStore, crls: &[Vec<u8>]) -> (usize, usize, usize) {
    let start = counting::start();
    let mut lists = RevocationLists::new(RevocationPolicy::Strict);
    for crl in crls {
        lists.add(crl).unwrap();
    }
    let (_, adding) = counting::since(start);
    let config =
        client_config_with_revocation(&CRYPTO, Arc::new(SecondsClock(now)), roots, lists).unwrap();
    let (kept, peak) = counting::since(start);
    drop(config);
    (kept, peak, adding)
}

/// Une liste d'environ `size` octets dont les numéros ont `serial_len`
/// octets, distincts (de `base` en montant).
fn crl_of_serials(issuer: &str, key: &Key, size: usize, serial_len: usize, base: u64) -> Vec<u8> {
    let entry = seq(&[&der(0x02, &vec![1; serial_len]), &der(0x17, THIS_UPDATE)]).len();
    let numbers: Vec<Vec<u8>> = (0..(size - 512) as u64 / entry as u64)
        .map(|n| {
            let mut serial = vec![0x01; serial_len];
            let bytes = (base + n).to_be_bytes();
            let tail = serial_len.min(8);
            serial[serial_len - tail..].copy_from_slice(&bytes[8 - tail..]);
            serial
        })
        .collect();
    let refs: Vec<&[u8]> = numbers.iter().map(Vec::as_slice).collect();
    crl(issuer, key, FRESH, &refs)
}

#[test]
fn the_construction_is_measured_whole() {
    // Mesure écrite dans le README et `revocation.rs` ; les bornes ici sont
    // ces chiffres arrondis : une mise à jour de `rustls-webpki` qui les
    // dépasse fait échouer l'essai, et la doc est à refaire.
    let key = Key::new();
    let served = valid();
    // (cas, listes, taille de chacune, octets d'un numéro, bornes du gardé
    // et du plus haut, en fois la taille des listes).
    let cases: [(&str, usize, usize, usize, f64, f64); 4] = [
        ("128 Kio, numéros de 16 octets", 1, 128 << 10, 16, 4.8, 8.5),
        ("128 Kio, numéros de 3 octets", 1, 128 << 10, 3, 5.5, 12.5),
        ("4 Mio, numéros de 16 octets", 4, MAX_CRL_LEN, 16, 4.8, 6.5),
        ("4 Mio, numéros de 3 octets", 4, MAX_CRL_LEN, 3, 5.5, 8.0),
    ];
    for (what, count, size, serial_len, kept_bound, peak_bound) in cases {
        let crls: Vec<Vec<u8>> = (0..count)
            .map(|i| {
                crl_of_serials(
                    &format!("Autorite {i}"),
                    &key,
                    size,
                    serial_len,
                    (i as u64) << 32,
                )
            })
            .collect();
        let bytes: usize = crls.iter().map(Vec::len).sum();
        let (kept, peak, adding) = construction_cost(roots_of(&served), &crls);
        let kept_ratio = kept as f64 / bytes as f64;
        let peak_ratio = peak as f64 / bytes as f64;
        println!(
            "MESURE {what} : {bytes} octets de listes ; gardé {kept} ({kept_ratio:.2}×), \
             plus haut {peak} ({peak_ratio:.2}×), dont pendant les add {adding} ({:.2}×)",
            adding as f64 / bytes as f64
        );
        assert!(kept_ratio <= kept_bound, "{what} : gardé {kept_ratio:.2}×");
        assert!(
            peak_ratio <= peak_bound,
            "{what} : plus haut {peak_ratio:.2}×"
        );
    }
}

/// Une liste de `count` entrées aux numéros de `serial_len` octets,
/// distincts tant que la longueur le permet (un octet : 126 valeurs).
fn crl_of_count(issuer: &str, key: &Key, count: usize, serial_len: usize) -> Vec<u8> {
    let numbers: Vec<Vec<u8>> = (0..count as u64)
        .map(|n| {
            if serial_len == 1 {
                return vec![1 + u8::try_from(n % 126).unwrap()];
            }
            let mut serial = vec![0x01; serial_len];
            let tail = (serial_len - 1).min(8);
            serial[serial_len - tail..].copy_from_slice(&n.to_be_bytes()[8 - tail..]);
            if serial_len == 2 {
                serial[0] = 1 + u8::try_from((n >> 8) % 126).unwrap();
            }
            serial
        })
        .collect();
    let refs: Vec<&[u8]> = numbers.iter().map(Vec::as_slice).collect();
    crl(issuer, key, FRESH, &refs)
}

/// Le plus haut du tas pour ces listes données dans cet ordre (`add` de
/// chacune, refusée ou non, puis la configuration si aucune n'est
/// refusée), ce que la règle garantit pour elles, et combien sont gardées.
fn rule_cost(roots: RootCertStore, crls: &[Vec<u8>]) -> (usize, usize, usize) {
    let total: usize = crls.iter().map(Vec::len).sum();
    let largest = crls.iter().map(Vec::len).max().unwrap_or(0);
    let start = counting::start();
    let mut lists = RevocationLists::new(RevocationPolicy::Strict);
    let mut kept = 0;
    for crl in crls {
        kept += usize::from(lists.add(crl).is_ok());
    }
    let config = client_config_with_revocation(&CRYPTO, Arc::new(SecondsClock(now)), roots, lists);
    let (_, peak) = counting::since(start);
    drop(config);
    (peak, revocation_heap_peak(crls.len(), total, largest), kept)
}

#[test]
fn the_heap_rule_holds_for_every_shape() {
    let key = Key::new();
    let served = valid();
    // (cas, listes, nombre de listes refusées attendu).
    let mut cases: Vec<(String, Vec<Vec<u8>>, usize)> = Vec::new();
    // Une liste : chaque longueur de numéro, et les nombres d'entrées
    // autour de chaque doublement du `Vec` de `rustls-webpki` (2^k et
    // 2^k + 1), jusqu'à 128 Kio puis jusqu'à 1 Mio.
    for serial_len in [1usize, 2, 3, 16, 20] {
        let entry = 19 + serial_len;
        let mut counts = vec![0usize, 1, 2, 3, 5];
        let mut power = 4usize;
        while power * entry < MAX_CRL_LEN - 1024 {
            counts.extend([power, power + 1]);
            power *= 2;
        }
        counts.push(((128 << 10) - 512) / entry);
        counts.push((MAX_CRL_LEN - 1024) / entry);
        for count in counts {
            cases.push((
                format!("1 liste, {count} entrées de {serial_len} o"),
                vec![crl_of_count("Autorite", &key, count, serial_len)],
                0,
            ));
        }
    }
    // Plusieurs listes : le plus grand nombre, les plus grandes, inégales.
    let many = |n: usize, count: usize, serial_len: usize| -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| crl_of_count(&format!("Autorite {i}"), &key, count, serial_len))
            .collect()
    };
    cases.push(("64 listes vides".into(), many(MAX_CRLS, 0, 3), 0));
    let small = (1..=24).map(|count| (count, 1));
    for (count, serial_len) in small.chain([
        (33, 1),
        (65, 1),
        (126, 1),
        (129, 2),
        (257, 2),
        (2049, 2),
        (2049, 3),
    ]) {
        cases.push((
            format!("64 listes de {count} entrées de {serial_len} o"),
            many(MAX_CRLS, count, serial_len),
            0,
        ));
    }
    cases.push(("4 listes d'1 Mio, 3 o".into(), many(4, 47_000, 3), 0));
    cases.push(("4 listes d'1 Mio, 1 o".into(), many(4, 52_000, 1), 0));
    let mut uneven = many(8, 17, 3);
    uneven.push(crl_of_count("Grande", &key, 4097, 1));
    cases.push(("8 petites puis une grande".into(), uneven.clone(), 0));
    uneven.rotate_right(1);
    cases.push(("une grande puis 8 petites".into(), uneven, 0));
    // Une liste refusée compte comme donnée : un doublon bien plus grand
    // que la liste gardée, et une grande liste à la dernière entrée fausse.
    cases.push((
        "une petite puis son doublon de 4097 entrées".into(),
        vec![
            crl_of_count("Autorite", &key, 1, 3),
            crl_of_count("Autorite", &key, 4097, 1),
        ],
        1,
    ));
    let mut broken = crl_of_count("Autorite", &key, 4097, 1);
    let at = broken.len() - 120;
    broken[at] ^= 0xff;
    cases.push((
        "une liste de 4097 entrées, la fin fausse".into(),
        vec![broken],
        1,
    ));
    // Une liste faite surtout du nom de son émetteur.
    // (`rustls-webpki` refuse un élément intérieur de plus de 64 Kio).
    cases.push((
        "un émetteur au nom de 60 Kio".into(),
        vec![crl_of_count(&"a".repeat(60 << 10), &key, 1, 3)],
        0,
    ));
    let mut worst = (0.0f64, String::new());
    let mut failures = Vec::new();
    for (what, crls, refused) in &cases {
        let bytes: usize = crls.iter().map(Vec::len).sum();
        let (peak, bound, kept) = rule_cost(roots_of(&served), crls);
        assert_eq!(crls.len() - kept, *refused, "{what}");
        let used = peak as f64 / bound.max(1) as f64;
        println!(
            "RÈGLE {what} : {bytes} o de listes, plus haut {peak}, garanti {bound} ({used:.3})"
        );
        if used > worst.0 {
            worst = (used, what.clone());
        }
        if peak > bound {
            failures.push(format!("{what} : {peak} > {bound}"));
        }
    }
    println!("RÈGLE au plus près : {:.3} ({})", worst.0, worst.1);
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Le plus haut du tas d'une session qui reçoit `wire` d'un faux serveur,
/// par morceaux de 4 Kio comme `TlsStream` les donne, et son état final.
fn hostile_cost(wire: &[u8]) -> (usize, TlsState) {
    let client = config(public_roots());
    let start = counting::start();
    let mut session = TlsSession::new(client, "site.test").unwrap();
    drop(session.take_outgoing());
    for chunk in wire.chunks(4096) {
        session.received(chunk);
        drop(session.take_outgoing());
    }
    let (_, peak) = counting::since(start);
    (peak, session.state())
}

/// Un message de poignée de main de type `kind` qui annonce `len` octets,
/// découpé en enregistrements en clair de `fragment` octets.
fn fragmented_handshake(kind: u8, len: usize, fragment: usize) -> Vec<u8> {
    let mut message = vec![kind];
    message.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes()[1..]);
    message.resize(4 + len, 0);
    let mut wire = Vec::new();
    for part in message.chunks(fragment) {
        wire.extend_from_slice(&[0x16, 0x03, 0x03]);
        wire.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(part);
    }
    wire
}

#[test]
fn a_handshake_in_crumbs_is_cut_short() {
    // Un message de 64 Kio annoncé, livré octet par octet : 393 Kio
    // d'enregistrements que `rustls` garde tous jusqu'au dernier. La
    // session échoue dès qu'elle en tient plus d'INCOMING_LIMIT.
    let mut wire = fragmented_handshake(2, 0xffff, 1);
    wire.pop();
    let (peak, state) = hostile_cost(&wire);
    println!("MESURE poignée en miettes : plus haut {peak}, {state:?}");
    assert_eq!(state, TlsState::Failed(TlsError::Protocol));
    assert!(peak <= SESSION_HEAP_MAX, "{peak}");
}

#[test]
fn the_largest_handshake_message_is_held_within_the_bound() {
    // Le plus grand message que `rustls` accepte (64 Kio), en
    // enregistrements pleins ou petits : tenu en entier, sans échec, sous
    // la borne. Sans son dernier octet, la session attend encore.
    for fragment in [16_384, 1_024, 64] {
        let mut wire = fragmented_handshake(2, 0xffff, fragment);
        wire.pop();
        assert!(wire.len() <= INCOMING_LIMIT, "{fragment}");
        let (peak, state) = hostile_cost(&wire);
        println!("MESURE message de 64 Kio par {fragment} o : plus haut {peak}, {state:?}");
        assert_eq!(state, TlsState::Handshaking, "{fragment}");
        assert!(peak <= SESSION_HEAP_MAX, "{fragment} : {peak}");
    }
    // Ce que `rustls` refuse seul, bien avant la borne.
    let empty: Vec<u8> = [0x16, 0x03, 0x03, 0, 0].repeat(100_000);
    let ccs: Vec<u8> = [0x14, 0x03, 0x03, 0, 1, 1].repeat(100_000);
    let mut warnings = fragmented_handshake(2, 0xffff, 16_384);
    warnings.truncate(60_000);
    warnings.extend([0x15, 0x03, 0x03, 0, 2, 1, 0].repeat(50_000));
    for (what, wire) in [("vides", empty), ("CCS", ccs), ("avertissements", warnings)] {
        let (peak, state) = hostile_cost(&wire);
        println!("MESURE {what} : plus haut {peak}, {state:?}");
        assert!(matches!(state, TlsState::Failed(_)), "{what}");
        assert!(peak <= SESSION_HEAP_MAX, "{what} : {peak}");
    }
}

/// Un tuyau entre deux fils, réservé d'avance : y écrire n'alloue pas tant
/// qu'il tient, et chaque fil ne libère que ce qu'il a alloué lui-même.
type Pipe = Arc<Mutex<Vec<u8>>>;

/// Le coût au tas, du côté du client seul, d'une session complète : la
/// poignée de main sous `client`, la page reçue, la session gardée ouverte.
/// (gardé session ouverte, plus haut, gardé après la fin de la session).
fn session_cost(served: &Pki, client: Arc<ClientConfig>) -> (usize, usize, usize, TlsState) {
    session_cost_of(served, client, BODY, true)
}

/// Comme [`session_cost`], la page servie portant `body` ; si `read` est
/// faux, le client ne lit rien, et, comme `TlsStream`, ne prend plus
/// d'octets du serveur (par morceaux de 4 Kio) dès que `PLAIN_BACKLOG`
/// octets de texte clair attendent.
fn session_cost_of(
    served: &Pki,
    client: Arc<ClientConfig>,
    body: &str,
    read: bool,
) -> (usize, usize, usize, TlsState) {
    const ROUNDS: usize = 8;
    let body = body.to_owned();
    let to_server: Pipe = Arc::new(Mutex::new(Vec::with_capacity(1 << 20)));
    let to_client: Pipe = Arc::new(Mutex::new(Vec::with_capacity(1 << 20)));
    let turn = Arc::new(std::sync::Barrier::new(2));
    let server_side = {
        let (to_server, to_client, turn) = (to_server.clone(), to_client.clone(), turn.clone());
        let mut server = ServerConnection::new(server_config(served)).unwrap();
        std::thread::spawn(move || {
            server.set_buffer_limit(None);
            server.writer().write_all(body.as_bytes()).unwrap();
            for _ in 0..ROUNDS {
                turn.wait();
                {
                    let mut input = to_server.lock().unwrap();
                    let mut slice = &input[..];
                    while !slice.is_empty() {
                        if server.read_tls(&mut slice).is_err()
                            || server.process_new_packets().is_err()
                        {
                            break;
                        }
                    }
                    input.clear();
                }
                let mut sink = [0u8; 256];
                while matches!(server.reader().read(&mut sink), Ok(n) if n > 0) {}
                let mut back = Vec::new();
                while server.wants_write() {
                    if server.write_tls(&mut back).is_err() {
                        break;
                    }
                }
                to_client.lock().unwrap().extend_from_slice(&back);
                turn.wait();
            }
        })
    };
    let start = counting::start();
    let mut session = TlsSession::new(client, "site.test").unwrap();
    session.write(b"GET / HTTP/1.1\r\n\r\n");
    let mut page = [0u8; 256];
    for _ in 0..ROUNDS {
        let sent = session.take_outgoing();
        to_server.lock().unwrap().extend_from_slice(&sent);
        drop(sent);
        turn.wait();
        turn.wait();
        {
            let mut input = to_client.lock().unwrap();
            let mut taken = 0;
            for chunk in input.chunks(4096) {
                if session.pending() >= PLAIN_BACKLOG {
                    break;
                }
                session.received(chunk);
                taken += chunk.len();
            }
            input.drain(..taken);
        }
        while read && session.read(&mut page) > 0 {}
    }
    let state = session.state();
    let (open, peak) = counting::since(start);
    drop(session);
    let (after, _) = counting::since(start);
    server_side.join().unwrap();
    (open, peak, after, state)
}

#[test]
fn a_strict_session_is_measured() {
    // Racine → intermédiaire → site.test, une liste pour chaque émetteur,
    // politique stricte : toute la chaîne jugée.
    let (served, middle) = pki_with_intermediate();
    let crls = [
        crl(AUTHORITY, &middle.root_key, FRESH, &[&serial()]),
        crl_of(&served, &[&serial()]),
    ];
    let strict = config_revoking(&served, RevocationPolicy::Strict, &crls);
    let (open, peak, after, state) = session_cost(&served, strict);
    assert_eq!(state, TlsState::Open);
    println!("MESURE session stricte : gardé ouverte {open}, plus haut {peak}, après {after}");
    // Témoin, sans listes.
    let plain = config(roots_of(&served));
    let (open_plain, peak_plain, _, state) = session_cost(&served, plain);
    assert_eq!(state, TlsState::Open);
    println!("MESURE session sans listes : gardé ouverte {open_plain}, plus haut {peak_plain}");
    // Bornes écrites dans le README (chiffres arrondis au-dessus).
    assert!(peak <= SESSION_HEAP_TYPICAL, "{peak}");
    assert!(peak_plain <= SESSION_HEAP_TYPICAL, "{peak_plain}");
    assert!(open <= 16 << 10, "{open}");
    assert!(after <= 1 << 10, "{after}");
}

#[test]
fn a_flooded_idle_session_is_measured() {
    // 512 Kio servis à un client qui ne lit rien : la session garde
    // PLAIN_BACKLOG octets de texte clair et ce qu'un tour ajoute.
    let served = valid();
    let body = "a".repeat(512 << 10);
    let (open, peak, after, state) =
        session_cost_of(&served, config(roots_of(&served)), &body, false);
    assert_eq!(state, TlsState::Open);
    println!("MESURE session inondée : gardé ouverte {open}, plus haut {peak}, après {after}");
    assert!(open >= PLAIN_BACKLOG, "{open}");
    assert!(peak <= SESSION_HEAP_MAX, "{peak}");
    assert!(after <= 1 << 10, "{after}");
}

// --- Audit du 2026-12-24 : une session finie rend son emplacement TCP -------

type Online = Manager<SimEthernet, OpenOnly, Stack, VolatileSecrets>;

/// Un client connecté au réseau `lan`, et l'instant atteint (ms).
fn online(lan: Lan) -> (Online, u64) {
    let (link, _handle) = SimEthernet::new(MAC, lan);
    let mut manager = Manager::new(
        link,
        OpenOnly,
        Stack::new(MAC, tourmaline_sim::SeededEntropy::boxed(0x5eed)),
        VolatileSecrets::default(),
        Timeouts::default(),
    );
    for step in 0..500_u64 {
        manager.poll(Instant::from_millis(step * 10));
        if manager.status().phase == Phase::Connected {
            return (manager, step * 10);
        }
    }
    panic!("pas d'adresse");
}

/// Fait tourner `manager` et `streams` de `from` pendant `span` ms au
/// plus, jusqu'à ce que `done` soit vrai ; rend l'instant atteint.
fn drive(
    manager: &mut Online,
    streams: &mut [TlsStream],
    from: u64,
    span: u64,
    done: impl Fn(&[TlsStream]) -> bool,
) -> u64 {
    let mut now = from;
    while now < from + span {
        manager.poll(Instant::from_millis(now));
        for stream in streams.iter_mut() {
            stream.poll(manager.ip_mut());
        }
        now += 10;
        if done(streams) {
            break;
        }
    }
    now
}

const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

fn failed(streams: &[TlsStream]) -> bool {
    streams
        .iter()
        .all(|stream| matches!(stream.state(), TlsState::Failed(_)))
}

#[test]
fn refused_connections_give_their_slot_back() {
    // T1 : rien n'écoute sur le port 443 (le serveur simulé répond RST).
    // Cinq connexions de suite, chacune menée jusqu'à l'échec : la
    // cinquième doit encore trouver un emplacement TCP.
    let lan = Lan::new(LanConfig::default()).with_tcp_service(444, Box::new(tourmaline_sim::Echo));
    let (mut manager, mut now) = online(lan);
    let client = config(public_roots());
    for attempt in 0..5 {
        let stream =
            TlsStream::connect(manager.ip_mut(), GATEWAY, 443, client.clone(), "site.test")
                .unwrap_or_else(|error| panic!("connexion {attempt} : {error:?}"));
        let mut streams = [stream];
        now = drive(&mut manager, &mut streams, now, 5_000, failed);
        assert!(
            failed(&streams),
            "connexion {attempt} : {:?}",
            streams[0].state()
        );
        // Encore quelques tours, comme un appelant qui finit son travail.
        now = drive(&mut manager, &mut streams, now, 200, |_| false);
    }
}

#[test]
fn a_mute_server_does_not_hold_a_session_forever() {
    // T2 : le serveur accepte la connexion TCP puis se tait. La poignée de
    // main échoue à son échéance et l'emplacement est rendu.
    let lan = Lan::new(LanConfig::default()).with_tcp_service(443, Box::new(tourmaline_sim::Mute));
    let (mut manager, now) = online(lan);
    let client = config(public_roots());
    let stream =
        TlsStream::connect(manager.ip_mut(), GATEWAY, 443, client.clone(), "site.test").unwrap();
    let mut streams = [stream];
    let before = now;
    let now = drive(&mut manager, &mut streams, now, 40_000, failed);
    assert_eq!(streams[0].state(), TlsState::Failed(TlsError::TimedOut));
    assert!(streams[0].is_released());
    let waited = now - before;
    assert!(
        (HANDSHAKE_TIMEOUT_MS..HANDSHAKE_TIMEOUT_MS + 100).contains(&waited),
        "{waited} ms"
    );
    drive(&mut manager, &mut streams, now, 200, |_| false);
    assert_eq!(manager.ip_mut().tcp_in_use(), 0);
    for _ in 0..4 {
        TlsStream::connect(manager.ip_mut(), GATEWAY, 443, client.clone(), "site.test").unwrap();
    }
}

#[test]
fn an_aborted_stream_gives_its_slot_back_at_once() {
    // T1, T2 : l'appelant a sa propre échéance ; `abort` rend la place,
    // que la connexion TCP s'ouvre encore (aucun serveur : SYN sans
    // réponse) ou que la poignée de main attende (serveur muet).
    for lan in [
        Lan::new(LanConfig::default()),
        Lan::new(LanConfig::default()).with_tcp_service(443, Box::new(tourmaline_sim::Mute)),
    ] {
        let (mut manager, mut now) = online(lan);
        let client = config(public_roots());
        for _ in 0..6 {
            let stream =
                TlsStream::connect(manager.ip_mut(), GATEWAY, 443, client.clone(), "site.test")
                    .unwrap();
            let mut streams = [stream];
            now = drive(&mut manager, &mut streams, now, 2_000, |_| false);
            assert_eq!(manager.ip_mut().tcp_in_use(), 1);
            streams[0].abort(manager.ip_mut());
            assert_eq!(streams[0].state(), TlsState::Failed(TlsError::Protocol));
            assert!(streams[0].is_released());
            now = drive(&mut manager, &mut streams, now, 50, |_| false);
            assert_eq!(manager.ip_mut().tcp_in_use(), 0);
        }
    }
}

// --- HTTP/1.1 par `tourmaline-http`, de bout en bout -------------------------

/// Un serveur HTTPS qui lit une demande entière (en-tête, puis corps de la
/// longueur annoncée) et la renvoie **par morceaux** de tailles inégales,
/// avec un en-tête de fin, puis `close_notify`.
struct HttpsEcho {
    conn: ServerConnection,
    request: Vec<u8>,
    answered: bool,
    framing: Framing,
}

/// Comment le serveur d'essai cadre et finit sa réponse.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// Par morceaux, puis `close_notify`.
    Chunked,
    /// Sans cadrage (jusqu'à la fermeture), puis `close_notify`.
    UntilCleanClose,
    /// Sans cadrage, et la connexion TCP finit **sans** `close_notify` :
    /// ce que voit le client quand quelqu'un coupe en route.
    UntilCut,
}

impl HttpsEcho {
    fn new(pki: &Pki) -> Self {
        Self::framed(pki, Framing::Chunked)
    }

    fn framed(pki: &Pki, framing: Framing) -> Self {
        let mut conn = ServerConnection::new(server_config(pki)).unwrap();
        conn.set_buffer_limit(None);
        Self {
            conn,
            request: Vec::new(),
            answered: false,
            framing,
        }
    }

    /// Le corps de la demande, une fois entière.
    fn body(&self) -> Option<&[u8]> {
        let end = self.request.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
        let head = std::str::from_utf8(&self.request[..end]).ok()?;
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))?
            .parse()
            .ok()?;
        self.request.get(end..end + length)
    }
}

impl TcpService for HttpsEcho {
    fn exchange(&mut self, received: &[u8]) -> Vec<u8> {
        let mut input = received;
        while !input.is_empty() {
            // Le clair est vidé à chaque tour : `rustls` refuse de lire
            // tant que son tampon de clair (16 Kio) est plein, et un octet
            // chiffré perdu ici fausserait toute la suite.
            self.conn
                .read_tls(&mut input)
                .expect("le serveur lit ce que le client envoie");
            if let Err(error) = self.conn.process_new_packets() {
                panic!(
                    "le serveur refuse ce que le client envoie : {error:?}, après {} octets de \
                     demande déchiffrés",
                    self.request.len()
                );
            }
            let mut plain = Vec::new();
            let _ = self.conn.reader().read_to_end(&mut plain);
            self.request.extend_from_slice(&plain);
        }
        if !self.answered
            && self.framing != Framing::Chunked
            && let Some(body) = self.body().map(<[u8]>::to_vec)
        {
            let mut response = b"HTTP/1.1 200 OK\r\nServer: sans-cadrage\r\n\r\n".to_vec();
            response.extend_from_slice(&body);
            self.conn.writer().write_all(&response).unwrap();
            if self.framing == Framing::UntilCleanClose {
                self.conn.send_close_notify();
            }
            self.answered = true;
        }
        if !self.answered
            && let Some(body) = self.body().map(<[u8]>::to_vec)
        {
            let mut response = b"HTTP/1.1 100 Continue\r\n\r\n\
                HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                Transfer-Encoding: chunked\r\n\r\n"
                .to_vec();
            let mut rest = &body[..];
            let mut n = 0_usize;
            while !rest.is_empty() {
                let size = (1 + (n * 7919) % 9000).min(rest.len());
                n += 1;
                // Quelques extensions, pas à chaque morceau : leur total
                // est borné par l'analyseur (`Limits::chunk_padding`).
                let extension = if n <= 8 {
                    format!(";n={n}")
                } else {
                    String::new()
                };
                response.extend_from_slice(format!("{size:x}{extension}\r\n").as_bytes());
                response.extend_from_slice(&rest[..size]);
                response.extend_from_slice(b"\r\n");
                rest = &rest[size..];
            }
            response
                .extend_from_slice(format!("0\r\nX-Longueur: {}\r\n\r\n", body.len()).as_bytes());
            self.conn.writer().write_all(&response).unwrap();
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

/// Poste un corps de `length` octets et vérifie qu'il revient entier, par
/// morceaux que TLS et TCP coupent où ils veulent ; le client ne garde
/// jamais le corps de la réponse dans l'analyseur.
fn post_and_read_back(length: usize) {
    use tourmaline_http::{BodyKind, Event, Limits, Origin, Request, RequestError, Response};
    let pki = valid();
    let lan = Lan::new(LanConfig::default()).with_tcp_service(443, Box::new(HttpsEcho::new(&pki)));
    let (mut manager, mut now) = online(lan);
    let body: Vec<u8> = (0..length)
        .map(|i| u8::try_from((i * 31 + i / 251) % 256).unwrap())
        .collect();
    // Une seule origine : le nom que TLS vérifie et l'en-tête `Host`.
    let origin = Origin::https("site.test", 443).unwrap();
    let request = Request {
        method: "POST",
        target: "/v1/messages",
        origin,
        headers: &[("content-type", "application/octet-stream")],
        body: Some(u64::try_from(body.len()).unwrap()),
    };
    let mut tls =
        TlsStream::https(manager.ip_mut(), GATEWAY, origin, config(roots_of(&pki))).unwrap();
    // N6 : la session sait à qui elle parle ; une demande pour une autre
    // origine (autre nom, autre port) n'est pas écrite.
    for other in [
        Origin::https("autre.test", 443).unwrap(),
        Origin::https("site.test", 8443).unwrap(),
        Origin::https("site.test.autre.test", 443).unwrap(),
    ] {
        let stranger = Request {
            origin: other,
            ..request
        };
        assert_eq!(tls.send_head(&stranger), Err(RequestError::OtherOrigin));
    }
    // Une demande mal formée non plus, et la casse du nom ne compte pas.
    let bad = Request {
        target: "sans barre",
        ..request
    };
    assert_eq!(tls.send_head(&bad), Err(RequestError::Target));
    let same = Request {
        origin: Origin::https("SITE.test", 443).unwrap(),
        ..request
    };
    assert_eq!(tls.send_head(&same), Ok(()));
    let mut to_send = &body[..];
    let mut parser = Response::answering(&request, Limits::DEFAULT);
    let mut status = None;
    let mut echoed = Vec::with_capacity(body.len());
    let mut ended = false;
    let mut most_held = 0;
    let mut buffer = [0_u8; 4096];
    for _ in 0..200_000 {
        manager.poll(Instant::from_millis(now));
        tls.poll(manager.ip_mut());
        now += 10;
        // Le corps part à son rythme, 16 Kio par tour.
        let (piece, rest) = to_send.split_at(to_send.len().min(16 << 10));
        tls.write(piece);
        to_send = rest;
        loop {
            let n = tls.read(&mut buffer);
            if n == 0 {
                break;
            }
            let mut input = &buffer[..n];
            loop {
                let (used, event) = parser.feed(input).unwrap();
                input = &input[used..];
                most_held = most_held.max(parser.held());
                match event {
                    Some(Event::Head(head)) => {
                        assert_eq!(head.body, BodyKind::Chunked);
                        status = Some(head.status);
                    }
                    Some(Event::Data(data)) => echoed.extend_from_slice(data),
                    Some(Event::End) => ended = true,
                    None => break,
                }
            }
            assert!(input.is_empty());
        }
        match tls.state() {
            TlsState::Closed if tls.pending() == 0 => break,
            TlsState::Failed(error) => panic!("{error:?}"),
            _ => {}
        }
    }
    assert_eq!(status, Some(200));
    assert!(ended);
    assert!(tls.peer_closed());
    assert_eq!(parser.end_of_stream(tls.peer_closed()), Ok(None));
    assert_eq!(echoed.len(), body.len());
    assert!(echoed == body, "corps rendu différent");
    assert!(most_held <= 2 * Limits::DEFAULT.head, "{most_held}");
}

#[test]
fn a_small_body_is_posted_and_read_back_in_chunks_over_tls() {
    post_and_read_back(1_000);
}

#[test]
fn a_megabyte_is_posted_and_read_back_in_chunks_over_tls() {
    // Jalon J1 de la conception du client : une demande au corps de 1 Mo.
    post_and_read_back(1 << 20);
}

#[test]
fn an_empty_body_is_posted_and_an_empty_chunked_answer_read() {
    post_and_read_back(0);
}

/// Poste un mot à un serveur qui répond **sans cadrage** et finit comme
/// `framing` le dit ; rend le corps lu, ce que la session dit de la
/// fermeture, et le verdict de l'analyseur une fois la connexion finie.
fn read_until_the_connection_ends(
    framing: Framing,
) -> (
    Vec<u8>,
    bool,
    Result<Option<tourmaline_http::Event<'static>>, tourmaline_http::HttpError>,
) {
    use tourmaline_http::{BodyKind, Event, Limits, Origin, Request, Response};
    let pki = valid();
    let server = HttpsEcho::framed(&pki, framing);
    let lan = Lan::new(LanConfig::default()).with_tcp_service(443, Box::new(server));
    let (mut manager, mut now) = online(lan);
    let origin = Origin::https("site.test", 443).unwrap();
    let request = Request {
        method: "POST",
        target: "/",
        origin,
        headers: &[],
        body: Some(16),
    };
    let mut tls =
        TlsStream::https(manager.ip_mut(), GATEWAY, origin, config(roots_of(&pki))).unwrap();
    tls.send_head(&request).unwrap();
    tls.write(b"virement de 1000");
    let mut parser = Response::answering(&request, Limits::DEFAULT);
    let mut body = Vec::new();
    let mut buffer = [0_u8; 512];
    for _ in 0..6_000 {
        manager.poll(Instant::from_millis(now));
        tls.poll(manager.ip_mut());
        now += 10;
        loop {
            let n = tls.read(&mut buffer);
            if n == 0 {
                break;
            }
            let mut input = &buffer[..n];
            while !input.is_empty() {
                let (used, event) = parser.feed(input).unwrap();
                input = &input[used..];
                match event {
                    Some(Event::Head(head)) => assert_eq!(head.body, BodyKind::UntilClose),
                    Some(Event::Data(data)) => body.extend_from_slice(data),
                    Some(Event::End) => panic!("fin dite avant la fermeture"),
                    None => {}
                }
            }
        }
        // La session finie et vidée : la connexion a fini.
        if matches!(tls.state(), TlsState::Closed | TlsState::Failed(_)) && tls.pending() == 0 {
            let clean = tls.peer_closed();
            return (body, clean, parser.end_of_stream(clean));
        }
    }
    panic!("la connexion ne finit pas : {:?}", tls.state());
}

#[test]
fn a_body_without_framing_is_whole_when_the_server_said_its_end() {
    use tourmaline_http::Event;
    let (body, clean, verdict) = read_until_the_connection_ends(Framing::UntilCleanClose);
    assert_eq!(body, b"virement de 1000");
    assert!(clean);
    assert_eq!(verdict, Ok(Some(Event::End)));
}

#[test]
fn a_body_without_framing_is_truncated_when_the_connection_is_cut() {
    // M1 de la relecture d'HTTP : TCP finit sans `close_notify`. Tous les
    // octets sont pourtant arrivés : rien, sinon la fermeture propre, ne
    // distingue ce cas d'une coupure au milieu.
    let (body, clean, verdict) = read_until_the_connection_ends(Framing::UntilCut);
    assert_eq!(body, b"virement de 1000");
    assert!(!clean);
    assert_eq!(verdict, Err(tourmaline_http::HttpError::Truncated));
}

#[test]
fn a_session_we_closed_does_not_say_the_server_closed() {
    // `TlsState::Closed` dit « le serveur a fermé, ou nous » : fermer de
    // notre côté ne doit pas valoir un `close_notify` du serveur, sinon
    // une réponse sans cadrage passerait pour entière.
    let pki = valid();
    let server = HttpsEcho::framed(&pki, Framing::UntilCleanClose);
    let lan = Lan::new(LanConfig::default()).with_tcp_service(443, Box::new(server));
    let (mut manager, mut now) = online(lan);
    let mut tls = TlsStream::connect(
        manager.ip_mut(),
        GATEWAY,
        443,
        config(roots_of(&pki)),
        "site.test",
    )
    .unwrap();
    let mut closed = false;
    for _ in 0..6_000 {
        manager.poll(Instant::from_millis(now));
        tls.poll(manager.ip_mut());
        now += 10;
        match tls.state() {
            // Ouverte : on ferme sans rien demander, le serveur ne dit rien.
            TlsState::Open if !closed => {
                assert!(!tls.peer_closed());
                tls.close();
                closed = true;
            }
            TlsState::Closed => {
                assert!(closed);
                assert!(!tls.peer_closed(), "notre fermeture prise pour la sienne");
                return;
            }
            TlsState::Failed(error) => panic!("{error:?}"),
            _ => {}
        }
    }
    panic!("la session ne se ferme pas : {:?}", tls.state());
}
