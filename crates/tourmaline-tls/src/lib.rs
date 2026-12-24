//! Client TLS 1.3 de Tourmaline, `no_std` + `alloc`.
//!
//! - [`client_config`] : la configuration d'un client — TLS 1.3 seulement,
//!   le fournisseur cryptographique d'Onyx (`onyx-rustls`), la source
//!   d'entropie et l'horloge de l'appelant, un magasin de racines ;
//! - [`client_config_with_revocation`] et [`RevocationLists`] : la même,
//!   qui juge en plus la révocation des certificats de la chaîne (feuille
//!   et intermédiaires) par des CRL que l'appelant fournit, sous une
//!   politique qu'il choisit ([`RevocationPolicy`]) : sous
//!   [`RevocationPolicy::Strict`], chaque maillon doit être jugé par une
//!   liste ; sous [`RevocationPolicy::Lenient`], seuls le sont ceux dont
//!   l'émetteur a une liste installée ;
//! - [`public_roots`] : les racines publiques (liste de Mozilla, par la
//!   CCADB, crate `webpki-roots`) ;
//! - [`SecondsClock`] : une horloge en secondes depuis 1970 vue par
//!   `rustls` ;
//! - [`TlsSession`] : une session sans entrée-sortie autour de
//!   `UnbufferedClientConnection` — octets chiffrés reçus et à envoyer,
//!   texte clair lu et écrit ;
//! - [`TlsStream`] : une session portée par une connexion TCP de
//!   `tourmaline-stack`, menée à chaque tour du gestionnaire.
//!
//! Le certificat du serveur est vérifié par `rustls-webpki` contre les
//! racines données, à l'heure de l'horloge donnée, pour le nom demandé ;
//! les signatures, l'échange de clés et le chiffrement sont ceux d'Onyx.
//! Ni TLS 1.2, ni certificat client, ni reprise de session, ni OCSP (une
//! réponse agrafée est ignorée).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod plain;
mod revocation;
mod session;
mod stream;
mod verifier;

use alloc::sync::Arc;
use core::time::Duration;

use onyx_rustls::SharedEntropy;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::UnixTime;
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, RootCertStore};

pub use revocation::{
    CRL_CLOCK_SKEW, CRL_HEAP_BASE, CRL_HEAP_PER_BYTE, CRL_HEAP_PER_LARGEST_BYTE, CRL_HEAP_PER_LIST,
    CrlError, CrlRefusal, MAX_CRL_LEN, MAX_CRLS, MAX_CRLS_TOTAL, RevocationLists, RevocationPolicy,
    revocation_heap_peak,
};
pub use session::{
    INCOMING_LIMIT, PLAIN_BACKLOG, SESSION_HEAP_MAX, SESSION_HEAP_TYPICAL, TlsError, TlsSession,
    TlsState,
};
pub use stream::{HANDSHAKE_TIMEOUT_MS, TlsStream};

/// Une horloge en secondes depuis le 1er janvier 1970 (UTC), `None` si
/// l'heure n'est pas connue : alors tout certificat est refusé.
#[derive(Debug, Clone, Copy)]
pub struct SecondsClock(pub fn() -> Option<u64>);

impl TimeProvider for SecondsClock {
    fn current_time(&self) -> Option<UnixTime> {
        (self.0)().map(|secs| UnixTime::since_unix_epoch(Duration::from_secs(secs)))
    }
}

/// La cryptographie d'Onyx pour TLS, tirée d'une source d'entropie. **À
/// faire une fois par processus**, puis à partager (`Clone` ne coûte
/// qu'un compteur) : `rustls` veut l'accord de clés et l'aléa `'static`,
/// si bien qu'`onyx-rustls` les alloue pour toute la vie du processus à
/// chaque fournisseur fait (32 octets). Jusqu'à la 0.9.2, chaque
/// configuration en faisait un neuf : une fuite par configuration, vue
/// par Miri.
#[derive(Debug, Clone)]
pub struct Crypto(Arc<rustls::crypto::CryptoProvider>);

impl Crypto {
    /// Le fournisseur d'Onyx (TLS 1.3, X25519), son aléa tiré de
    /// `entropy`.
    ///
    /// Ce que `entropy` doit être est le contrat de
    /// [`SharedEntropy`] d'`onyx-rustls` : la sortie d'un générateur
    /// cryptographique, imprévisible, jamais rejouée, ou un refus. Sa
    /// documentation dit ce qui est conforme (un générateur persistant du
    /// système, ensemencé par plusieurs sources) et ce qui n'est que toléré
    /// faute de mieux (`RDRAND` seul) : la force de toutes les connexions
    /// TLS est celle de cette source. Tourmaline ne peut pas le vérifier.
    #[must_use]
    pub fn new(entropy: &'static dyn SharedEntropy) -> Self {
        Self(Arc::new(onyx_rustls::provider(entropy)))
    }
}

/// Les racines publiques de `webpki-roots` (liste de Mozilla).
#[must_use]
pub fn public_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Une configuration de client : TLS 1.3 seulement, la cryptographie
/// d'Onyx de `crypto`, l'heure de `clock`, les certificats jugés
/// contre `roots`, sans certificat client.
///
/// # Errors
/// [`TlsError::Config`] si `rustls` refuse la combinaison (ne devrait
/// pas arriver : Onyx fournit TLS 1.3).
pub fn client_config(
    crypto: &Crypto,
    clock: Arc<dyn TimeProvider>,
    roots: RootCertStore,
) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = crypto.0.clone();
    let config = ClientConfig::builder_with_details(provider, clock)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TlsError::Config)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Comme [`client_config`], la révocation des certificats de la chaîne
/// (feuille et intermédiaires) jugée par les listes de `revocation`, à
/// l'heure de `clock` : certificat listé refusé ([`TlsError::Revoked`]),
/// liste périmée refusée ([`TlsError::RevocationListExpired`]), liste
/// émise dans le futur refusée ([`TlsError::RevocationListNotYetValid`]),
/// liste mal signée ou d'un émetteur sans le droit `cRLSign` refusée
/// ([`TlsError::BadRevocationList`]). Quand aucune liste ne fait autorité
/// pour un maillon, la politique [`RevocationLists::policy`] décide :
/// [`RevocationPolicy::Strict`] le refuse ([`TlsError::RevocationUnknown`]),
/// [`RevocationPolicy::Lenient`] le laisse passer sans le juger. Sans
/// aucune liste et sous [`RevocationPolicy::Lenient`], c'est
/// [`client_config`].
///
/// Les deux politiques vérifient l'échéance (`nextUpdate`) de toute liste
/// qui fait autorité (`ExpirationPolicy::Enforce` de `rustls-webpki`) et
/// cherchent une liste pour chaque maillon, intermédiaires compris
/// (`RevocationCheckDepth::Chain`, la racine exceptée). Seule
/// [`RevocationPolicy::Strict`] juge ainsi toute la chaîne retenue ; sous
/// [`RevocationPolicy::Lenient`], ne sont jugés que les maillons dont
/// l'émetteur a une liste installée (au même nom octet pour octet et au
/// même point de distribution).
///
/// # Errors
/// [`TlsError::RevocationListRefused`] si une liste a été refusée à son
/// entrée (le premier refus : rang et raison) ; [`TlsError::Config`] si
/// `rustls` refuse la combinaison, si `roots` est vide alors que des listes
/// sont données, ou sous [`RevocationPolicy::Strict`] sans aucune liste
/// (`rustls` ne jugerait alors rien, et tout passerait).
pub fn client_config_with_revocation(
    crypto: &Crypto,
    clock: Arc<dyn TimeProvider>,
    roots: RootCertStore,
    revocation: RevocationLists,
) -> Result<Arc<ClientConfig>, TlsError> {
    if let Some(refusal) = revocation.refusal() {
        return Err(TlsError::RevocationListRefused(refusal));
    }
    let policy = revocation.policy();
    if revocation.is_empty() {
        return match policy {
            RevocationPolicy::Lenient => client_config(crypto, clock, roots),
            RevocationPolicy::Strict => Err(TlsError::Config),
        };
    }
    let (lists, issued) = revocation.into_parts();
    let provider = crypto.0.clone();
    let builder = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .with_crls(lists)
        // Une liste donnée et périmée : sa mise à jour a cassé.
        .enforce_revocation_expiration();
    let builder = match policy {
        RevocationPolicy::Lenient => builder.allow_unknown_revocation_status(),
        RevocationPolicy::Strict => builder,
    };
    let inner = builder.build().map_err(|_| TlsError::Config)?;
    let verifier = Arc::new(verifier::RevocationVerifier { inner, issued });
    let config = ClientConfig::builder_with_details(provider, clock)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TlsError::Config)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_roots_are_not_empty() {
        assert!(public_roots().roots.len() > 100);
    }

    #[test]
    fn an_unknown_time_is_none_and_a_known_one_is_kept() {
        fn unknown() -> Option<u64> {
            None
        }
        fn known() -> Option<u64> {
            Some(1_797_638_400)
        }
        assert!(SecondsClock(unknown).current_time().is_none());
        assert_eq!(
            SecondsClock(known).current_time().map(|t| t.as_secs()),
            Some(1_797_638_400)
        );
    }
}
