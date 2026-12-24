//! QUIC address discovery beside a relay that serves plain HTTP, as behind
//! nginx or Caddy (`[relay.quic]`, ADR 0094).

#![allow(clippy::unwrap_used)]

mod support;

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use hopdir_coordinator::{
    Store,
    config::{BillingConfig, RelayConfig, RelayQuic, TlsFiles},
    relay::Relay,
};
use iroh::{Endpoint, RelayMap, RelayMode, endpoint::presets, tls::CaTlsConfig};
use iroh_relay::RelayQuicConfig;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn relay_config(quic: Option<RelayQuic>) -> RelayConfig {
    RelayConfig {
        enabled: true,
        http_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        quic,
        ..RelayConfig::default()
    }
}

/// A certificate for `localhost` written to `dir`, and the files' setting.
fn certificate(dir: &Path) -> (rustls::pki_types::CertificateDer<'static>, TlsFiles) {
    let c = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let files = TlsFiles {
        cert: dir.join("cert.pem"),
        key: dir.join("key.pem"),
    };
    std::fs::write(&files.cert, c.cert.pem()).unwrap();
    std::fs::write(&files.key, c.signing_key.serialize_pem()).unwrap();
    (c.cert.der().clone(), files)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_learns_its_address_beside_a_plain_http_relay() {
    let db = support::sqlite();
    let store = Store::open(&db.url).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (cert, files) = certificate(dir.path());
    let quic = RelayQuic {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        files,
    };
    let relay = Relay::start(
        &relay_config(Some(quic)),
        store,
        BillingConfig::default(),
        None,
    )
    .await
    .unwrap();
    let http = relay.http_addr().unwrap();
    let quic = relay.quic_addr().unwrap();

    // The relay itself still answers plain HTTP.
    let mut tcp = tokio::net::TcpStream::connect(http).await.unwrap();
    tcp.write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");

    // A real device endpoint, checking the certificate. The device reaches
    // the relay over loopback, so the address it learns is a loopback one;
    // its own interfaces are never announced as loopback addresses.
    let url = format!("http://localhost:{}", http.port()).parse().unwrap();
    let map = RelayMap::empty();
    let cfg = iroh::RelayConfig::new(url, Some(RelayQuicConfig::new(quic.port())));
    map.insert(cfg.url.clone(), Arc::new(cfg));
    let device = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(map))
        .ca_tls_config(CaTlsConfig::custom_roots([cert]))
        .bind()
        .await
        .unwrap();
    let port = device
        .bound_sockets()
        .iter()
        .find(|a| a.is_ipv4())
        .unwrap()
        .port();
    let learned = SocketAddr::from(([127, 0, 0, 1], port));
    let found = tokio::time::timeout(Duration::from_secs(20), async {
        while !device.addr().ip_addrs().any(|a| *a == learned) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(found.is_ok(), "only learned {:?}", device.addr());
    device.close().await;
    relay.shutdown().await;
}

#[tokio::test]
async fn off_by_default_and_a_missing_certificate_is_an_error() {
    let db = support::sqlite();
    let store = Store::open(&db.url).await.unwrap();
    let relay = Relay::start(
        &relay_config(None),
        store.clone(),
        BillingConfig::default(),
        None,
    )
    .await
    .unwrap();
    assert!(relay.http_addr().is_some());
    assert_eq!(relay.quic_addr(), None);
    relay.shutdown().await;

    let dir = tempfile::tempdir().unwrap();
    let quic = RelayQuic {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        files: TlsFiles {
            cert: dir.path().join("none.pem"),
            key: dir.path().join("none.key"),
        },
    };
    let e = Relay::start(
        &relay_config(Some(quic)),
        store,
        BillingConfig::default(),
        None,
    )
    .await
    .unwrap_err();
    assert!(e.contains("none.pem"), "{e}");
}
