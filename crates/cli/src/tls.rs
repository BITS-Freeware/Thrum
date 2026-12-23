//! The CLI's TLS configuration (decision 0023).
//!
//! Every HTTPS request and WebSocket the CLI opens uses one rustls
//! configuration on the `aws-lc-rs` provider. It offers the hybrid key
//! exchange `X25519MLKEM768` first, so a connection to a proxy that
//! supports it is protected against a future break of X25519, and falls
//! back to classical groups for a proxy that does not. Server certificates
//! are checked against the Mozilla roots that `webpki-roots` carries.

use std::sync::{Arc, OnceLock};

use rustls::ClientConfig;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};

/// The provider: `aws-lc-rs` with the key exchange groups in Thrum's
/// order, hybrid first. Named explicitly rather than taken from the
/// provider's defaults, so a change of defaults cannot reorder them.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// The configuration every connection of this process shares.
pub fn config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            Arc::new(with_roots(roots))
        })
        .clone()
}

/// A configuration on [`provider`] that trusts `roots`.
fn with_roots(roots: rustls::RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .expect("the aws-lc-rs provider supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConnection, NamedGroup, ServerConfig, ServerConnection};

    #[test]
    fn the_hybrid_group_is_offered_first() {
        let groups: Vec<NamedGroup> = config()
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups[0], NamedGroup::X25519MLKEM768);
        assert_eq!(groups[1], NamedGroup::X25519);
    }

    /// Run a handshake in memory between the CLI's configuration and a
    /// server offering `server_groups`; return the group they agreed on.
    fn handshake(server_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> NamedGroup {
        let certified = rcgen::generate_simple_self_signed(vec!["thrum.test".into()]).unwrap();
        let cert = CertificateDer::from(certified.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let client_config = Arc::new(with_roots(roots));
        let server_provider = CryptoProvider {
            kx_groups: server_groups,
            ..aws_lc_rs::default_provider()
        };
        let server_config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(server_provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let mut client =
            ClientConnection::new(client_config, ServerName::try_from("thrum.test").unwrap())
                .unwrap();
        let mut server = ServerConnection::new(server_config).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            let mut buffer = Vec::new();
            client.write_tls(&mut buffer).unwrap();
            server.read_tls(&mut buffer.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut buffer = Vec::new();
            server.write_tls(&mut buffer).unwrap();
            client.read_tls(&mut buffer.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        client
            .negotiated_key_exchange_group()
            .expect("a key exchange group")
            .name()
    }

    #[test]
    fn a_proxy_that_offers_the_hybrid_group_gets_it() {
        let group = handshake(vec![kx_group::X25519MLKEM768, kx_group::X25519]);
        assert_eq!(group, NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn a_classical_proxy_still_connects() {
        assert_eq!(handshake(vec![kx_group::X25519]), NamedGroup::X25519);
    }
}
