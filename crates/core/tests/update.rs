#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! Updates end to end (ADR 0038): a release site on loopback, a signed
//! manifest, an archive install in a temporary folder, and fake restarts.

use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use hopdir_core::{
    Home,
    update::{self, FILES, FileRef, Manifest, Outcome, Pending, Plan, UpdateError},
};
use http_body_util::Full;
use hyper::{Response, StatusCode, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use sha2::Digest as _;

type Site = Arc<Mutex<HashMap<String, Bytes>>>;

async fn serve(site: Site) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let site = Arc::clone(&site);
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let body = site.lock().unwrap().get(req.uri().path()).cloned();
                    async move {
                        Ok::<_, Infallible>(match body {
                            Some(b) => Response::new(Full::new(b)),
                            None => {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::NOT_FOUND;
                                r
                            }
                        })
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

fn exe(dir: &Path, name: &str) -> std::path::PathBuf {
    dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

fn read(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(exe(dir, name)).unwrap()
}

/// Publishes version `v` whose files say `<name> <v>`, signed with `sk`.
fn publish(site: &Site, base: &str, v: &str, sk: &minisign::SecretKey, corrupt: bool) {
    let mut files = BTreeMap::new();
    let mut s = site.lock().unwrap();
    for f in FILES {
        let body = format!("{f} {v}");
        let path = format!("/{v}/{f}");
        let served = if corrupt {
            format!("{f} evil")
        } else {
            body.clone()
        };
        s.insert(path.clone(), Bytes::from(served));
        files.insert(
            f.to_owned(),
            FileRef {
                url: format!("{base}{path}"),
                size: body.len() as u64,
                sha256: hex::encode(sha2::Sha256::digest(body.as_bytes())),
            },
        );
    }
    let m = Manifest {
        version: v.into(),
        notes: format!("Hopdir {v}"),
        pub_date: String::new(),
        min_protocol: 1,
        platforms: BTreeMap::new(),
        artifacts: [(update::TARGET.to_owned(), files)].into(),
    };
    let json = serde_json::to_vec(&m).unwrap();
    let sig = minisign::sign(None, sk, json.as_slice(), None, None)
        .unwrap()
        .into_string();
    let name = update::manifest_name("stable");
    s.insert(format!("/{name}"), Bytes::from(json));
    s.insert(format!("/{name}.minisig"), Bytes::from(sig));
}

#[tokio::test]
async fn updates_check_install_and_roll_back() {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let site: Site = Arc::default();
    let base = serve(Arc::clone(&site)).await;
    let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();

    let d = tempfile::tempdir().unwrap();
    let bin = d.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for f in FILES {
        std::fs::write(exe(&bin, f), format!("{f} 1.0.0")).unwrap();
    }
    let home = Home::at(d.path().join("home"));
    let plan = Plan {
        home: home.clone(),
        dir: bin.clone(),
        base: base.clone(),
        channel: "stable".into(),
        key: kp.pk.to_base64(),
        version: "1.0.0".into(),
        target: update::TARGET.into(),
        health_wait: Duration::from_secs(2),
    };
    let restarts = Arc::new(AtomicU32::new(0));
    let restart = || {
        let r = Arc::clone(&restarts);
        async move {
            r.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    };
    // The new daemon marks itself healthy, as Daemon::start does after 10 s.
    let healthy_home = home.clone();
    let healthy = |to: String| {
        let h = healthy_home.clone();
        async move {
            let p = Pending::load(&h).unwrap();
            assert_eq!(p.to, to);
            Pending::clear(&h);
            true
        }
    };
    let never = |_: String| async { false };

    // Nothing published yet.
    let e = update::run(&plan, true, restart, never).await.unwrap_err();
    assert!(matches!(e, UpdateError::Fetch(..)), "{e}");

    // Up to date, then a newer version to check.
    publish(&site, &base, "1.0.0", &kp.sk, false);
    assert_eq!(
        update::run(&plan, true, restart, never).await.unwrap(),
        Outcome::UpToDate("1.0.0".into())
    );
    publish(&site, &base, "1.1.0", &kp.sk, false);
    assert_eq!(
        update::run(&plan, true, restart, never).await.unwrap(),
        Outcome::Available {
            version: "1.1.0".into(),
            notes: "Hopdir 1.1.0".into()
        }
    );

    // Signed with another key: refused, nothing changed.
    publish(&site, &base, "1.1.0", &other.sk, false);
    let e = update::run(&plan, false, restart, healthy)
        .await
        .unwrap_err();
    assert!(matches!(e, UpdateError::Signature(_)), "{e}");
    // Files that do not match the signed hashes: refused, nothing left.
    publish(&site, &base, "1.1.0", &kp.sk, true);
    let e = update::run(&plan, false, restart, healthy)
        .await
        .unwrap_err();
    assert!(matches!(e, UpdateError::Mismatch(_)), "{e}");
    assert_eq!(read(&bin, "hopdird"), "hopdird 1.0.0");
    assert_eq!(std::fs::read_dir(&bin).unwrap().count(), 2);
    assert_eq!(restarts.load(Ordering::SeqCst), 0);

    // A package install is only told what to do.
    publish(&site, &base, "1.1.0", &kp.sk, false);
    std::fs::write(bin.join("install-source"), "homebrew").unwrap();
    let Outcome::Advice { advice, .. } = update::run(&plan, false, restart, healthy).await.unwrap()
    else {
        panic!()
    };
    assert!(advice.contains("brew upgrade"));
    std::fs::remove_file(bin.join("install-source")).unwrap();

    // Installed and healthy.
    assert_eq!(
        update::run(&plan, false, restart, healthy).await.unwrap(),
        Outcome::Updated {
            from: "1.0.0".into(),
            to: "1.1.0".into()
        }
    );
    assert_eq!(read(&bin, "hopdir"), "hopdir 1.1.0");
    assert_eq!(read(&bin, "hopdird"), "hopdird 1.1.0");
    let mut old = exe(&bin, "hopdird").into_os_string();
    old.push(".old");
    assert_eq!(std::fs::read_to_string(old).unwrap(), "hopdird 1.0.0");
    assert_eq!(restarts.load(Ordering::SeqCst), 1);

    // A version that never reports healthy is rolled back.
    let plan = Plan {
        version: "1.1.0".into(),
        ..plan
    };
    publish(&site, &base, "1.2.0", &kp.sk, false);
    assert_eq!(
        update::run(&plan, false, restart, never).await.unwrap(),
        Outcome::RolledBack { to: "1.2.0".into() }
    );
    assert_eq!(read(&bin, "hopdird"), "hopdird 1.1.0");
    assert!(Pending::load(&home).is_none());
    assert_eq!(restarts.load(Ordering::SeqCst), 3);
}
