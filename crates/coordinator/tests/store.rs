#![allow(clippy::unwrap_used)]

//! The storage interface on SQLite and PostgreSQL.

mod support;

use hopdir_coordinator::{Store, secret};

async fn exercise(store: &Store) {
    let now = 1_000;
    // Accounts and identities.
    let a = store
        .account_for_email("You@Example.com ", now)
        .await
        .unwrap();
    assert_eq!(a.email, "you@example.com");
    assert_eq!(
        store
            .account_for_email("you@example.com", now)
            .await
            .unwrap(),
        a
    );
    let via_github = store
        .account_for_identity("github", "42", "you@example.com", now)
        .await
        .unwrap();
    assert_eq!(via_github, a);
    let again = store
        .account_for_identity("github", "42", "changed@example.com", now)
        .await
        .unwrap();
    assert_eq!(again, a, "a linked identity keeps its account");
    store.set_password(&a.id, "phc1").await.unwrap();
    store.set_password(&a.id, "phc2").await.unwrap();
    assert_eq!(
        store
            .password_for("YOU@example.com")
            .await
            .unwrap()
            .unwrap()
            .1,
        "phc2"
    );
    assert!(
        store
            .password_for("nobody@example.com")
            .await
            .unwrap()
            .is_none()
    );

    // Sign-in requests.
    let code = secret::user_code();
    store
        .create_login(
            &code,
            &secret::hash("poll"),
            "k1",
            "laptop",
            "linux",
            "ch",
            now + 600,
        )
        .await
        .unwrap();
    assert!(
        store
            .create_login(&code, "other", "k", "n", "o", "c", now + 600)
            .await
            .is_err()
    );
    let l = store.login_by_code(&code, now).await.unwrap().unwrap();
    assert_eq!((l.status.as_str(), l.name.as_str()), ("pending", "laptop"));
    assert!(
        store
            .login_by_code(&code, now + 601)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.decide_login(&code, &a.id, true, now).await.unwrap());
    assert!(!store.decide_login(&code, &a.id, false, now).await.unwrap());
    let l = store
        .login_by_poll(&secret::hash("poll"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(l.status, "approved");
    assert_eq!(l.account_id.as_deref(), Some(a.id.as_str()));
    assert!(store.finish_login(&code).await.unwrap());
    assert!(!store.finish_login(&code).await.unwrap());

    // Devices: names unique, keys unique, re-registration keeps the device.
    let d1 = store
        .register_device(&a.id, "laptop", "linux", "k1", "device", now)
        .await
        .unwrap();
    let d2 = store
        .register_device(&a.id, "laptop", "macos", "k2", "device", now)
        .await
        .unwrap();
    assert_eq!(d2.name, "laptop-2");
    let d1b = store
        .register_device(&a.id, "other", "linux", "k1", "device", now)
        .await
        .unwrap();
    assert_eq!(
        (d1b.id.as_str(), d1b.name.as_str()),
        (d1.id.as_str(), "laptop")
    );
    let names: Vec<_> = store
        .devices(&a.id)
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(names, ["laptop", "laptop-2"]);

    // Tokens follow the device.
    let tok = secret::hash("t1");
    store.add_device_token(&d2.id, &tok).await.unwrap();
    assert_eq!(
        store.device_for_token(&tok, now).await.unwrap().unwrap().id,
        d2.id
    );
    assert!(store.revoke_device(&d2.id, now).await.unwrap());
    assert!(!store.revoke_device(&d2.id, now).await.unwrap());
    assert!(store.device_for_token(&tok, now).await.unwrap().is_none());
    assert!(
        store
            .device(&d2.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    // The name and key are free again.
    let d3 = store
        .register_device(&a.id, "laptop", "macos", "k2", "device", now)
        .await
        .unwrap();
    assert_eq!(d3.name, "laptop-2");
    assert_ne!(d3.id, d2.id);

    // A key moving to another account is revoked in the first.
    let b = store.account_for_email("b@example.com", now).await.unwrap();
    let moved = store
        .register_device(&b.id, "laptop", "linux", "k1", "device", now)
        .await
        .unwrap();
    assert_eq!(moved.account_id, b.id);
    assert!(
        store
            .device(&d1.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    store.touch_device(&moved.id, now + 5).await.unwrap();
    assert_eq!(
        store
            .device_by_key("k1")
            .await
            .unwrap()
            .unwrap()
            .last_seen_at,
        Some(now + 5)
    );

    // Sessions and links.
    store.add_session("s", &a.id, now + 10).await.unwrap();
    assert_eq!(store.session_account("s", now).await.unwrap().unwrap(), a);
    assert!(
        store
            .session_account("s", now + 10)
            .await
            .unwrap()
            .is_none()
    );
    store.delete_session("s").await.unwrap();
    assert!(store.session_account("s", now).await.unwrap().is_none());
    store
        .add_magic_link("m", "X@example.com", now + 10)
        .await
        .unwrap();
    assert_eq!(
        store.take_magic_link("m", now).await.unwrap().as_deref(),
        Some("x@example.com")
    );
    assert!(
        store.take_magic_link("m", now).await.unwrap().is_none(),
        "links work once"
    );
    store
        .add_magic_link("m2", "x@example.com", now + 10)
        .await
        .unwrap();
    assert!(
        store
            .take_magic_link("m2", now + 11)
            .await
            .unwrap()
            .is_none()
    );
    store.purge_expired(now + 10_000).await.unwrap();
    assert!(
        store
            .login_by_poll(&secret::hash("poll"))
            .await
            .unwrap()
            .is_none()
    );

    // Deleting an account takes all it has with it, and nothing of others.
    store
        .account_for_identity("apple", "sub-1", "you@example.com", now)
        .await
        .unwrap();
    assert_eq!(store.identities(&a.id, "apple").await.unwrap(), ["sub-1"]);
    store.set_password(&a.id, "hash").await.unwrap();
    store.add_session("s3", &a.id, now + 10).await.unwrap();
    store
        .add_magic_link("m3", "you@example.com", now + 10)
        .await
        .unwrap();
    let tok = secret::hash("t3");
    store.add_device_token(&d3.id, &tok).await.unwrap();
    assert!(store.delete_account(&a.id).await.unwrap());
    assert!(!store.delete_account(&a.id).await.unwrap());
    assert!(store.account(&a.id).await.unwrap().is_none());
    assert!(store.identities(&a.id, "apple").await.unwrap().is_empty());
    assert!(
        store
            .password_for("you@example.com")
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.session_account("s3", now).await.unwrap().is_none());
    assert!(store.take_magic_link("m3", now).await.unwrap().is_none());
    assert!(store.device_for_token(&tok, now).await.unwrap().is_none());
    for id in [&d1.id, &d2.id, &d3.id] {
        assert!(store.device(id).await.unwrap().is_none());
    }
    assert_eq!(store.devices(&b.id).await.unwrap().len(), 1);
    // The same person starts afresh.
    let again = store
        .account_for_identity("apple", "sub-1", "you@example.com", now)
        .await
        .unwrap();
    assert_ne!(again.id, a.id);
}

#[tokio::test]
async fn storage_works_on_every_backend() {
    let dbs = support::all();
    for db in &dbs {
        let store = Store::open(&db.url).await.unwrap();
        exercise(&store).await;
        // Opening again re-runs no migration.
        drop(store);
        Store::open(&db.url).await.unwrap();
    }
}
