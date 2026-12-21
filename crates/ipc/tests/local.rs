#![allow(clippy::unwrap_used)] // Test helpers fail loudly by design.

//! The local API end to end: token check, requests, events, cancellation.

use std::{sync::Arc, time::Duration};

use hopdir_ipc::{
    ApiError, Client, ClientError, Endpoint, Event, Events, Handler, Listener, Request, Response,
    frame,
    msg::{ClientMsg, ServerMsg},
    serve, transport,
};

struct Test {
    cancelled: tokio::sync::mpsc::UnboundedSender<()>,
}

struct Guard(tokio::sync::mpsc::UnboundedSender<()>);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

impl Handler for Test {
    async fn handle(&self, request: Request, events: Events) -> Result<Response, ApiError> {
        match request {
            Request::Status => Ok(Response::Done),
            Request::Copy { remote, .. } => {
                for done in [1, 2, 3] {
                    events.send(Event::CopyProgress {
                        file: remote.clone(),
                        done,
                        total: 3,
                    });
                }
                Ok(Response::Removed { existed: true })
            }
            Request::Subscribe => {
                let _guard = Guard(self.cancelled.clone());
                std::future::pending::<()>().await;
                Ok(Response::Done)
            }
            _ => Err(ApiError::new("nope")),
        }
    }
}

async fn start(dir: &std::path::Path) -> (Endpoint, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let endpoint = Endpoint::generate(dir);
    let listener = Listener::bind(&endpoint.address).await.unwrap();
    endpoint.save(dir).unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(serve(
        listener,
        endpoint.clone(),
        Arc::new(Test { cancelled: tx }),
    ));
    (endpoint, rx)
}

fn copy(remote: &str) -> Request {
    Request::Copy {
        remote: remote.into(),
        local: "/x".into(),
        recursive: false,
        resume: true,
        in_flight: None,
        chunk: None,
    }
}

#[tokio::test]
async fn requests_events_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let _ = start(dir.path()).await;
    let c = Client::connect(dir.path()).await.unwrap();
    assert!(c.daemon_version().starts_with("hopdir "));
    assert_eq!(c.call(Request::Status).await.unwrap(), Response::Done);

    let mut seen = vec![];
    let r = c
        .call_with_events(copy("a/b/c"), |e| {
            if let Event::CopyProgress { done, .. } = e {
                seen.push(done);
            }
        })
        .await
        .unwrap();
    assert_eq!(r, Response::Removed { existed: true });
    assert_eq!(seen, [1, 2, 3], "every event arrives before the reply");

    match c.call(Request::Shares).await {
        Err(ClientError::Api(e)) => assert_eq!(e.message, "nope"),
        other => panic!("{other:?}"),
    }

    // Concurrent calls on one connection.
    let (a, b) = tokio::join!(c.call(Request::Status), c.call(copy("x")));
    assert!(a.is_ok() && b.is_ok());
}

#[tokio::test]
async fn a_wrong_token_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (endpoint, _) = start(dir.path()).await;
    let stream = transport::connect(&endpoint.address).await.unwrap();
    let (mut r, mut w) = tokio::io::split(stream);
    for request in [
        Request::Status,
        Request::Hello {
            api: hopdir_ipc::API_VERSION,
            token: "0".repeat(64),
        },
    ] {
        frame::write(&mut w, &ClientMsg { id: 1, request })
            .await
            .unwrap();
        let reply: Option<ServerMsg> = frame::read(&mut r).await.unwrap_or(None);
        assert!(
            matches!(reply, Some(ServerMsg::Reply { result: Err(_), .. }) | None),
            "{reply:?}"
        );
        // The connection is closed after a refusal.
        let next: Option<ServerMsg> = frame::read(&mut r).await.unwrap_or(None);
        assert!(next.is_none());
        let stream = transport::connect(&endpoint.address).await.unwrap();
        (r, w) = tokio::io::split(stream);
    }
}

#[tokio::test]
async fn a_disconnecting_client_cancels_its_requests() {
    let dir = tempfile::tempdir().unwrap();
    let (_, mut cancelled) = start(dir.path()).await;
    let c = Client::connect(dir.path()).await.unwrap();
    let call = tokio::spawn(async move { c.call(Request::Subscribe).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    call.abort(); // drops the client, closing the connection
    tokio::time::timeout(Duration::from_secs(5), cancelled.recv())
        .await
        .expect("the subscription was cancelled");
}

#[tokio::test]
async fn no_daemon_is_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let err = Client::connect(dir.path()).await.unwrap_err();
    assert!(matches!(err, ClientError::NotRunning(_)), "{err}");
    // A stale endpoint file from a daemon that is gone.
    let (endpoint, _) = {
        let e = Endpoint::generate(dir.path());
        e.save(dir.path()).unwrap();
        (e, ())
    };
    let err = Client::connect(dir.path()).await.unwrap_err();
    assert!(matches!(err, ClientError::NotRunning(_)), "{err}");
    // A second daemon on the same folder cannot take over a live one.
    let _ = endpoint;
    let (live, _) = start(dir.path()).await;
    assert!(Listener::bind(&live.address).await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (endpoint, _) = start(dir.path()).await;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&Endpoint::file(dir.path())), 0o600);
    assert_eq!(mode(std::path::Path::new(&endpoint.address)), 0o600);
    assert_eq!(mode(dir.path()), 0o700);
}
