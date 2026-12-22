//! Client TLS 1.3 de Tourmaline, `no_std` + `alloc`.
//!
//! - [`client_config`] : la configuration d'un client — TLS 1.3 seulement,
//!   le fournisseur cryptographique d'Onyx (`onyx-rustls`), la source
//!   d'entropie et l'horloge de l'appelant, un magasin de racines ;
//! - [`client_config_with_revocation`] et [`RevocationLists`] : la même,
//!   qui juge en plus la révocation de toute la chaîne par des CRL que
//!   l'appelant fournit, sous une politique explicite ([`MissingStatus`]) ;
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

mod revocation;
mod session;
mod stream;

use alloc::sync::Arc;
use core::time::Duration;

use onyx_rustls::SharedEntropy;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::UnixTime;
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, RootCertStore};

pub use revocation::{
    CrlError, MAX_CRL_LEN, MAX_CRLS, MAX_CRLS_TOTAL, MissingStatus, RevocationLists,
};
pub use session::{PLAIN_BACKLOG, TlsError, TlsSession, TlsState};
pub use stream::TlsStream;

/// Une horloge en secondes depuis le 1er janvier 1970 (UTC), `None` si
/// l'heure n'est pas connue : alors tout certificat est refusé.
#[derive(Debug, Clone, Copy)]
pub struct SecondsClock(pub fn() -> Option<u64>);

impl TimeProvider for SecondsClock {
    fn current_time(&self) -> Option<UnixTime> {
        (self.0)().map(|secs| UnixTime::since_unix_epoch(Duration::from_secs(secs)))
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
/// d'Onyx tirée de `entropy`, l'heure de `clock`, les certificats jugés
/// contre `roots`, sans certificat client.
///
/// # Errors
/// [`TlsError::Config`] si `rustls` refuse la combinaison (ne devrait
/// pas arriver : Onyx fournit TLS 1.3).
pub fn client_config(
    entropy: &'static dyn SharedEntropy,
    clock: Arc<dyn TimeProvider>,
    roots: RootCertStore,
) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = Arc::new(onyx_rustls::provider(entropy));
    let config = ClientConfig::builder_with_details(provider, clock)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TlsError::Config)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Comme [`client_config`], la révocation de chaque certificat de la
/// chaîne (feuille et intermédiaires) jugée par les listes de
/// `revocation`, à l'heure de `clock` : certificat listé refusé
/// ([`TlsError::Revoked`]), liste périmée refusée
/// ([`TlsError::RevocationListExpired`]), liste mal signée refusée
/// ([`TlsError::BadRevocationList`]) ; sans liste qui fasse autorité, la
/// politique [`RevocationLists::missing`] décide. Sans aucune liste et
/// sous [`MissingStatus::Accept`], c'est [`client_config`].
///
/// # Errors
/// [`TlsError::Config`] si `rustls` refuse la combinaison, si `roots` est
/// vide alors que des listes sont données, ou sous
/// [`MissingStatus::Refuse`] sans aucune liste (`rustls` ne jugerait
/// alors rien, et tout passerait).
pub fn client_config_with_revocation(
    entropy: &'static dyn SharedEntropy,
    clock: Arc<dyn TimeProvider>,
    roots: RootCertStore,
    revocation: RevocationLists,
) -> Result<Arc<ClientConfig>, TlsError> {
    let missing = revocation.missing();
    if revocation.is_empty() {
        return match missing {
            MissingStatus::Accept => client_config(entropy, clock, roots),
            MissingStatus::Refuse => Err(TlsError::Config),
        };
    }
    let provider = Arc::new(onyx_rustls::provider(entropy));
    let builder = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .with_crls(revocation.into_lists())
        // Une liste donnée et périmée : sa mise à jour a cassé.
        .enforce_revocation_expiration();
    let builder = match missing {
        MissingStatus::Accept => builder.allow_unknown_revocation_status(),
        MissingStatus::Refuse => builder,
    };
    let verifier = builder.build().map_err(|_| TlsError::Config)?;
    let config = ClientConfig::builder_with_details(provider, clock)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TlsError::Config)?
        .with_webpki_verifier(verifier)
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
