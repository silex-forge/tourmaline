//! Le vérificateur de certificats quand des listes sont données : celui de
//! `rustls` (`WebPkiServerVerifier`, listes jugées par `rustls-webpki`),
//! précédé du seul contrôle que `rustls-webpki` ne fait pas : une liste
//! émise dans le futur (`thisUpdate` au-delà de l'heure de la poignée de
//! main et de [`CRL_CLOCK_SKEW`]).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::iter;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::revocation::{CRL_CLOCK_SKEW, Issued};

/// `WebPkiServerVerifier` et les dates d'émission des listes qu'il tient.
#[derive(Debug)]
pub(crate) struct RevocationVerifier {
    pub(crate) inner: Arc<WebPkiServerVerifier>,
    pub(crate) issued: Vec<Issued>,
}

impl RevocationVerifier {
    /// Vrai si une liste d'un émetteur de la chaîne présentée est émise
    /// après `now` et la tolérance. Le nom de l'émetteur de chaque
    /// certificat présenté (feuille et intermédiaires) est lu par
    /// `rustls-webpki` ; un certificat qu'il ne lit pas ne sera pas non
    /// plus dans un chemin.
    fn issued_in_the_future(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> bool {
        let limit = now.as_secs().saturating_add(CRL_CLOCK_SKEW);
        iter::once(end_entity)
            .chain(intermediates)
            .filter_map(|der| webpki::EndEntityCert::try_from(der).ok())
            .any(|cert| {
                self.issued
                    .iter()
                    .any(|list| list.this_update > limit && list.issuer == cert.issuer())
            })
    }
}

impl ServerCertVerifier for RevocationVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.issued_in_the_future(end_entity, intermediates, now) {
            // Seule source de cette erreur dans Tourmaline : lue comme
            // `TlsError::RevocationListNotYetValid` (alerte access_denied).
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}
