//! The embedded iroh relay (README §5.6): the encrypted fallback path when
//! two devices cannot reach each other directly. It carries only end-to-end
//! encrypted QUIC packets. By default only devices registered on this server
//! may use it, and on a server that charges (ADR 0083) only while their
//! account's trial or subscription lasts.

use std::{net::SocketAddr, sync::Arc};

use iroh_relay::server::{
    self as rs, Access, AccessControl, CertConfig, ClientRequest, ConnectionId,
};

use crate::{
    billing,
    config::{BillingConfig, RelayConfig, TlsFiles},
    gateway::Gateways,
    store::Store,
};

/// A running relay.
#[derive(Debug)]
pub struct Relay {
    server: rs::Server,
}

#[derive(Debug)]
struct RegisteredOnly(Store, BillingConfig, Option<Arc<Gateways>>);

impl AccessControl for RegisteredOnly {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let key = request.endpoint_id();
        let device = match self.0.device_by_key(&key.to_string()).await {
            // A phone's app has a key of its own; it counts as its gateway's
            // device (ADR 0095).
            Ok(None) => match self.2.as_ref().and_then(|g| g.device_of_phone(&key)) {
                Some(id) => self
                    .0
                    .device(&id)
                    .await
                    .map(|d| d.filter(|d| d.revoked_at.is_none())),
                None => Ok(None),
            },
            r => r,
        };
        match device {
            Ok(Some(d)) => {
                match billing::access(&self.0, &self.1, &d.account_id, crate::now()).await {
                    Ok(a) if a.allowed() => Access::Allow,
                    Ok(_) => Access::Deny {
                        reason: Some("this account's trial or subscription has ended".into()),
                    },
                    Err(e) => {
                        tracing::warn!(error = %e, "relay plan check failed");
                        Access::Deny { reason: None }
                    }
                }
            }
            Ok(None) => Access::Deny {
                reason: Some("not a device of this server".into()),
            },
            Err(e) => {
                tracing::warn!(error = %e, "relay access check failed");
                Access::Deny { reason: None }
            }
        }
    }

    fn on_disconnect(&self, _: iroh_base::EndpointId, _: ConnectionId) {}
}

fn load_tls(files: &TlsFiles) -> Result<rustls::ServerConfig, String> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
    let certs = CertificateDer::pem_file_iter(&files.cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{}: {e}", files.cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(&files.key)
        .map_err(|e| format!("{}: {e}", files.key.display()))?;
    rustls::ServerConfig::builder_with_provider(crate::tls_provider())
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_no_client_auth().with_single_cert(certs, key))
        .map_err(|e| e.to_string())
}

impl Relay {
    /// Starts the relay described by `c`.
    pub async fn start(
        c: &RelayConfig,
        store: Store,
        billing: BillingConfig,
        phones: Option<Arc<Gateways>>,
    ) -> Result<Self, String> {
        let mut relay = rs::RelayConfig::new(c.http_bind);
        if c.registered_devices_only {
            relay.access = Arc::new(RegisteredOnly(store, billing, phones));
        }
        let mut cfg = rs::ServerConfig::default();
        if let Some(t) = &c.tls {
            let tls = load_tls(&t.files)?;
            relay.tls = Some(rs::TlsConfig::new(
                t.https_bind,
                CertConfig::Manual {
                    server_config: tls.clone(),
                },
            ));
            if let Some(q) = t.quic_bind {
                let mut quic = rs::QuicConfig::new(q);
                quic.server_config = Some(tls);
                cfg.quic = Some(quic);
            }
        }
        if let Some(q) = &c.quic {
            let mut quic = rs::QuicConfig::new(q.bind);
            quic.server_config = Some(load_tls(&q.files)?);
            cfg.quic = Some(quic);
        }
        cfg.relay = Some(relay);
        let server = rs::Server::spawn(cfg).await.map_err(|e| e.to_string())?;
        tracing::info!(http = ?server.http_addr(), https = ?server.https_addr(), quic = ?server.quic_addr(), "relay started");
        Ok(Self { server })
    }

    /// The plain-HTTP address (relay traffic when no TLS is configured).
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.server.http_addr()
    }

    /// The UDP address of QUIC address discovery, if it runs.
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.server.quic_addr()
    }

    /// Stops the relay.
    pub async fn shutdown(self) {
        let _ = self.server.shutdown().await;
    }
}
