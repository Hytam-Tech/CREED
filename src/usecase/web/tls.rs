use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::domain::web::finding::Severity;

/// What a certificate-verification failure means. `None` means the certificate
/// verified, or the failure was not about the certificate.
pub fn classify_cert_error(error: &rustls::Error) -> Option<(Severity, &'static str)> {
    match error {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Expired) => {
            Some((Severity::Medium, "TLS certificate expired"))
        }
        rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet) => {
            Some((Severity::Medium, "TLS certificate not yet valid"))
        }
        rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName) => {
            Some((Severity::Medium, "TLS certificate not valid for this host"))
        }
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer) => Some((
            Severity::Medium,
            "TLS certificate not trusted (self-signed or unknown CA)",
        )),
        _ => None,
    }
}

fn tls_connector() -> &'static tokio_rustls::TlsConnector {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let roots = tokio_rustls::rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
    })
}

/// A verifying TLS handshake to `host:port`. Returns the classified certificate
/// problem, or `None` when the certificate validates or the connection never
/// reached the handshake. The main scan transport accepts a bad certificate and
/// reports the fetch as a generic network error; this re-probes with verification
/// on to name the cause.
pub async fn probe_problem(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Option<(Severity, &'static str)> {
    let server_name =
        tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string()).ok()?;
    let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port)))
        .await
        .ok()?
        .ok()?;
    match tokio::time::timeout(timeout, tls_connector().connect(server_name, stream)).await {
        Ok(Err(error)) => {
            let inner = error
                .get_ref()
                .and_then(|source| source.downcast_ref::<rustls::Error>())?;
            classify_cert_error(inner)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_certificate_failures() {
        use rustls::CertificateError as C;
        assert_eq!(
            classify_cert_error(&rustls::Error::InvalidCertificate(C::Expired)),
            Some((Severity::Medium, "TLS certificate expired"))
        );
        assert_eq!(
            classify_cert_error(&rustls::Error::InvalidCertificate(C::NotValidYet)),
            Some((Severity::Medium, "TLS certificate not yet valid"))
        );
        assert_eq!(
            classify_cert_error(&rustls::Error::InvalidCertificate(C::NotValidForName)),
            Some((Severity::Medium, "TLS certificate not valid for this host"))
        );
        assert_eq!(
            classify_cert_error(&rustls::Error::InvalidCertificate(C::UnknownIssuer)),
            Some((
                Severity::Medium,
                "TLS certificate not trusted (self-signed or unknown CA)"
            ))
        );
        assert_eq!(
            classify_cert_error(&rustls::Error::InvalidCertificate(C::BadEncoding)),
            None
        );
        assert_eq!(
            classify_cert_error(&rustls::Error::HandshakeNotComplete),
            None
        );
    }
}
