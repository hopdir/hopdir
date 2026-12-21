#![allow(clippy::unwrap_used)] // Test helpers fail loudly by design.

//! Serving tests: every operation against a real folder, the path-safety
//! attacks over the protocol, the rights of each device, and one end-to-end
//! run over iroh connections on this machine.

use std::{num::NonZeroUsize, path::Path, time::Duration};

use bytes::Bytes;
use hopdir_proto::{
    Body, ErrorBody, ErrorCode, Frame, MessageKind,
    fs::{
        AttrReply, Changed, Close, DirPage, GetAttr, ListShares, Lookup, NodeKind, NodePath, Open,
        Opened, Read, ReadDirPlus, SharesList, Watch,
    },
    write::{Access, Create, Done, MkDir, Rename, SetAttr, Trash, Trashed, WRITE_MAX_LEN, Write},
};
use hopdir_serve::{ServeSession, Server, ShareEntry, ShareRegistry, TrashBin};
use tokio::sync::mpsc;

struct Fixture {
    _outer: tempfile::TempDir,
    server: Server,
    data: Vec<u8>,
}

/// outer/secret.txt (outside), outer/share/{a.txt, big.bin, sub/{1..=n}, …}
fn fixture() -> Fixture {
    let outer = tempfile::tempdir().unwrap();
    std::fs::write(outer.path().join("secret.txt"), b"secret").unwrap();
    let share = outer.path().join("share");
    std::fs::create_dir_all(share.join("sub")).unwrap();
    std::fs::write(share.join("a.txt"), b"hello").unwrap();
    let data: Vec<u8> = (0..(5 << 20) + 123).map(|i: u32| (i % 253) as u8).collect();
    std::fs::write(share.join("big.bin"), &data).unwrap();
    for i in 0..25 {
        std::fs::write(share.join("sub").join(format!("{i:02}.txt")), [i as u8]).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("../secret.txt", share.join("escape")).unwrap();
        symlink("/", share.join("root")).unwrap();
        symlink("a.txt", share.join("alias")).unwrap();
    }
    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "S".into(),
        path: share,
    }])
    .unwrap();
    let bin = TrashBin::Folder(outer.path().join("bin"));
    let server = Server::with_trash(shares, NonZeroUsize::new(2).unwrap(), bin).unwrap();
    Fixture {
        _outer: outer,
        server,
        data,
    }
}

fn session(f: &Fixture) -> (ServeSession, mpsc::UnboundedReceiver<Frame>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (f.server.session(tx), rx)
}

fn node(path: &[&str]) -> NodePath {
    NodePath {
        share: "S".into(),
        path: path.iter().map(|s| (*s).to_owned()).collect(),
    }
}

async fn call<T: Body>(s: &ServeSession, req: &T) -> Frame {
    let reply = s.handle(&Frame::request(9, req).unwrap()).await;
    assert_eq!(reply.request_id, 9);
    assert!(reply.kind.is_response());
    reply
}

async fn ok<T: Body, R: Body>(s: &ServeSession, req: &T) -> R {
    let reply = call(s, req).await;
    assert_ne!(
        reply.kind.request(),
        MessageKind::ERROR,
        "{:?}",
        reply.decode_body::<ErrorBody>()
    );
    reply.decode_body().unwrap()
}

async fn err<T: Body>(s: &ServeSession, req: &T) -> ErrorBody {
    let reply = call(s, req).await;
    assert_eq!(reply.kind.request(), MessageKind::ERROR);
    reply.decode::<ErrorBody>().unwrap()
}

async fn read(s: &ServeSession, handle: u64, offset: u64, len: u32) -> Result<Vec<u8>, ErrorCode> {
    let frame = Frame::request(
        0,
        &Read {
            handle,
            offset,
            len,
        },
    )
    .unwrap();
    let mut out = Vec::new();
    s.handle_data(&frame, &mut out).await.map(|()| out)
}

#[tokio::test]
async fn list_getattr_lookup() {
    let f = fixture();
    let (s, _) = session(&f);
    let list: SharesList = ok(&s, &ListShares {}).await;
    assert_eq!(list.shares.len(), 1);
    assert_eq!(list.shares[0].name, "S");
    assert_eq!(list.shares[0].attr.kind, NodeKind::Dir);

    let a: AttrReply = ok(
        &s,
        &GetAttr {
            node: node(&["a.txt"]),
        },
    )
    .await;
    assert_eq!(a.attr.kind, NodeKind::File);
    assert_eq!(a.attr.size, 5);
    assert_ne!(a.attr.version, 0);

    let reply = call(
        &s,
        &Lookup {
            dir: node(&[]),
            name: "a.txt".into(),
        },
    )
    .await;
    assert_eq!(reply.kind, MessageKind::LOOKUP.response());
    assert_eq!(reply.decode_body::<AttrReply>().unwrap(), a);

    let e = err(
        &s,
        &GetAttr {
            node: node(&["nope"]),
        },
    )
    .await;
    assert_eq!(e.code, ErrorCode::NOT_FOUND);
    let e = err(
        &s,
        &GetAttr {
            node: NodePath::root("Other"),
        },
    )
    .await;
    assert_eq!(e.code, ErrorCode::NOT_FOUND);
}

#[tokio::test]
async fn readdirplus_pages_in_name_order() {
    let f = fixture();
    let (s, _) = session(&f);
    let mut names = Vec::new();
    let mut cookie = 0;
    let mut pages = 0;
    loop {
        let page: DirPage = ok(
            &s,
            &ReadDirPlus {
                dir: node(&["sub"]),
                cookie,
                max_entries: 10,
            },
        )
        .await;
        pages += 1;
        assert!(page.entries.len() <= 10);
        names.extend(page.entries.into_iter().map(|e| {
            assert_eq!(e.attr.size, 1);
            e.name
        }));
        match page.next {
            Some(n) => cookie = n,
            None => break,
        }
    }
    assert_eq!(pages, 3);
    let want: Vec<String> = (0..25).map(|i| format!("{i:02}.txt")).collect();
    assert_eq!(names, want);

    let e = err(
        &s,
        &ReadDirPlus {
            dir: node(&["a.txt"]),
            cookie: 0,
            max_entries: 10,
        },
    )
    .await;
    assert_eq!(e.code, ErrorCode::NOT_A_DIRECTORY);
}

#[cfg(unix)]
#[tokio::test]
async fn listing_hides_links_that_leave_the_share() {
    let f = fixture();
    let (s, _) = session(&f);
    let page: DirPage = ok(
        &s,
        &ReadDirPlus {
            dir: node(&[]),
            cookie: 0,
            max_entries: 100,
        },
    )
    .await;
    let names: Vec<_> = page.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a.txt", "alias", "big.bin", "sub"]);
}

#[tokio::test]
async fn open_read_close() {
    let f = fixture();
    let (s, _) = session(&f);
    let o: Opened = ok(
        &s,
        &Open {
            node: node(&["big.bin"]),
        },
    )
    .await;
    assert_eq!(o.attr.size, f.data.len() as u64);

    // Whole file in one read (several disk reads in flight underneath).
    let all = read(&s, o.handle, 0, 64 << 20).await.unwrap();
    assert_eq!(all, f.data);
    // A range in the middle, crossing chunk boundaries.
    let mid = read(&s, o.handle, 1_000_000, 3_000_000).await.unwrap();
    assert_eq!(mid, f.data[1_000_000..4_000_000]);
    // Past the end.
    assert!(read(&s, o.handle, 1 << 40, 10).await.unwrap().is_empty());
    // Too long a read.
    assert_eq!(read(&s, o.handle, 0, u32::MAX).await, Err(ErrorCode::LIMIT));

    let _: hopdir_proto::fs::Closed = ok(&s, &Close { handle: o.handle }).await;
    assert_eq!(read(&s, o.handle, 0, 1).await, Err(ErrorCode::BAD_HANDLE));
    assert_eq!(
        err(&s, &Close { handle: o.handle }).await.code,
        ErrorCode::BAD_HANDLE
    );

    let e = err(
        &s,
        &Open {
            node: node(&["sub"]),
        },
    )
    .await;
    assert_eq!(e.code, ErrorCode::IS_A_DIRECTORY);
}

#[tokio::test]
async fn unsharing_stops_access_at_once() {
    let f = fixture();
    let (s, _) = session(&f);
    let o: Opened = ok(
        &s,
        &Open {
            node: node(&["a.txt"]),
        },
    )
    .await;
    assert_eq!(read(&s, o.handle, 0, 5).await.unwrap(), b"hello");

    // Same name, another folder: the open file belongs to the old one.
    let other = tempfile::tempdir().unwrap();
    std::fs::write(other.path().join("a.txt"), b"other").unwrap();
    f.server.set_shares(
        ShareRegistry::from_entries([ShareEntry {
            name: "S".into(),
            path: other.path().to_owned(),
        }])
        .unwrap(),
    );
    assert_eq!(read(&s, o.handle, 0, 5).await, Err(ErrorCode::NOT_FOUND));
    let fresh: Opened = ok(
        &s,
        &Open {
            node: node(&["a.txt"]),
        },
    )
    .await;
    assert_eq!(read(&s, fresh.handle, 0, 5).await.unwrap(), b"other");

    // Unshared entirely.
    f.server.set_shares(ShareRegistry::default());
    assert_eq!(
        read(&s, fresh.handle, 0, 5).await,
        Err(ErrorCode::NOT_FOUND)
    );
    let e = err(
        &s,
        &GetAttr {
            node: node(&["a.txt"]),
        },
    )
    .await;
    assert_eq!(e.code, ErrorCode::NOT_FOUND);
    let list: SharesList = ok(&s, &ListShares {}).await;
    assert!(list.shares.is_empty());
}

#[tokio::test]
async fn path_attacks_are_refused_over_the_protocol() {
    let f = fixture();
    let (s, _) = session(&f);
    let mut attacks: Vec<Vec<&str>> = vec![
        vec![".."],
        vec!["..", "secret.txt"],
        vec!["sub", "..", "..", "secret.txt"],
        vec!["."],
        vec![""],
        vec!["/etc/passwd"],
        vec!["sub/../../secret.txt"],
        vec!["a.txt\0"],
    ];
    if cfg!(windows) {
        attacks.extend([
            vec!["C:"],
            vec!["C:\\Windows\\win.ini"],
            vec!["\\\\server\\share"],
            vec!["..\\secret.txt"],
            vec!["a.txt:stream"],
            vec!["a.txt::$DATA"],
            vec!["CON"],
            vec!["a.txt."],
        ]);
    }
    if cfg!(unix) {
        attacks.extend([vec!["escape"], vec!["root", "etc", "passwd"], vec!["root"]]);
    }
    for path in attacks {
        for req in [
            Frame::request(1, &GetAttr { node: node(&path) }).unwrap(),
            Frame::request(1, &Open { node: node(&path) }).unwrap(),
            Frame::request(
                1,
                &ReadDirPlus {
                    dir: node(&path),
                    cookie: 0,
                    max_entries: 10,
                },
            )
            .unwrap(),
        ] {
            let reply = s.handle(&req).await;
            assert_eq!(
                reply.kind.request(),
                MessageKind::ERROR,
                "{path:?} via {} was served",
                req.kind.name()
            );
            let code = reply.decode::<ErrorBody>().unwrap().code;
            assert!(
                [
                    ErrorCode::BAD_REQUEST,
                    ErrorCode::PERMISSION_DENIED,
                    ErrorCode::NOT_FOUND
                ]
                .contains(&code),
                "{path:?}: {code:?}"
            );
        }
    }
    // A link inside the share still works.
    #[cfg(unix)]
    {
        let a: AttrReply = ok(
            &s,
            &GetAttr {
                node: node(&["alias"]),
            },
        )
        .await;
        assert_eq!(a.attr.size, 5);
    }
}

#[tokio::test]
async fn a_read_only_device_can_change_nothing() {
    let f = fixture();
    let peer = hopdir_net::DeviceKey::generate().public();
    let (tx, _rx) = mpsc::unbounded_channel();
    let s = f.server.session_for(Some(peer), tx);
    let before = snapshot(f.server.shares().get("S").unwrap().root.path());
    // Every number in the write range, with an empty body, a plausible body
    // and garbage. None may do anything but answer READ_ONLY.
    // With and without the response bit.
    for n in (0x0200u16..=0x02FF).chain(0x8200..=0x82FF) {
        let kind = MessageKind(n);
        for body in [
            Bytes::new(),
            Bytes::from_static(b"\x01\x01S\x01\x05a.txt"),
            Bytes::from(vec![0xFF; 64]),
        ] {
            let frame = Frame {
                kind,
                request_id: 5,
                body: body.clone(),
            };
            let reply = s.handle(&frame).await;
            assert_eq!(reply.kind, MessageKind::ERROR.response());
            assert_eq!(
                reply.decode::<ErrorBody>().unwrap().code,
                ErrorCode::READ_ONLY,
                "{n:#x}"
            );
            let mut out = Vec::new();
            assert_eq!(
                s.handle_data(&frame, &mut out).await,
                Err(ErrorCode::READ_ONLY)
            );
            assert!(out.is_empty());
            assert_eq!(
                s.write(&frame, Bytes::from_static(b"x")).await,
                Err(ErrorCode::READ_ONLY)
            );
        }
    }
    for kind in MessageKind::WRITE_OPS {
        assert!(kind.is_write());
    }
    assert_eq!(
        before,
        snapshot(f.server.shares().get("S").unwrap().root.path())
    );
}

async fn write(
    s: &ServeSession,
    path: &[&str],
    offset: u64,
    data: &[u8],
) -> Result<Done, ErrorCode> {
    let req = Frame::request(
        0,
        &Write {
            node: node(path),
            offset,
            len: data.len() as u32,
        },
    )
    .unwrap();
    let body = s.write(&req, Bytes::copy_from_slice(data)).await?;
    Ok(Done::from_stream(&body).unwrap())
}

#[tokio::test]
async fn create_write_move_and_delete() {
    let f = fixture();
    let (s, _) = session(&f);
    let root = f.server.shares().get("S").unwrap().root.path().to_owned();
    let _: Done = ok(
        &s,
        &MkDir {
            node: node(&["new"]),
        },
    )
    .await;
    let _: Done = ok(
        &s,
        &Create {
            node: node(&["new", "f"]),
            exclusive: true,
            mode: None,
        },
    )
    .await;
    let d = write(&s, &["new", "f"], 0, b"hello").await.unwrap();
    assert_eq!(d.attr.size, 5);
    let cut: Done = ok(
        &s,
        &SetAttr {
            node: node(&["new", "f"]),
            size: Some(2),
            mtime_ns: None,
            mode: None,
        },
    )
    .await;
    assert_eq!(cut.attr.size, 2);
    let _: Done = ok(
        &s,
        &Rename {
            from: node(&["new"]),
            to: node(&["sub", "moved"]),
            replace: false,
        },
    )
    .await;
    assert_eq!(std::fs::read(root.join("sub/moved/f")).unwrap(), b"he");
    let _: Trashed = ok(
        &s,
        &Trash {
            node: node(&["sub"]),
            empty_dir_only: false,
        },
    )
    .await;
    assert!(!root.join("sub").exists());
    assert_eq!(
        std::fs::read_dir(f._outer.path().join("bin"))
            .unwrap()
            .count(),
        1
    );
    // Unfinished uploads are not listed.
    std::fs::write(root.join(".hopdir-part-x"), b"half").unwrap();
    let page: DirPage = ok(
        &s,
        &ReadDirPlus {
            dir: node(&[]),
            cookie: 0,
            max_entries: 100,
        },
    )
    .await;
    assert!(page.entries.iter().all(|e| !e.name.starts_with(".hopdir")));
}

#[tokio::test]
async fn writes_must_be_whole_and_within_limits() {
    let f = fixture();
    let (s, _) = session(&f);
    let claim = |len| {
        Frame::request(
            0,
            &Write {
                node: node(&["a.txt"]),
                offset: 0,
                len,
            },
        )
        .unwrap()
    };
    let x = Bytes::from_static(b"xx");
    assert_eq!(
        s.write(&claim(3), x.clone()).await,
        Err(ErrorCode::BAD_REQUEST)
    );
    assert_eq!(
        s.write(&claim(WRITE_MAX_LEN + 1), x).await,
        Err(ErrorCode::LIMIT)
    );
    // Without its bytes it is refused.
    let reply = s.handle(&claim(0)).await;
    assert_eq!(
        reply.decode::<ErrorBody>().unwrap().code,
        ErrorCode::BAD_REQUEST
    );
    assert_eq!(
        write(&s, &["..", "secret.txt"], 0, b"x").await.unwrap_err(),
        ErrorCode::BAD_REQUEST
    );
    let root = f.server.shares().get("S").unwrap().root.path().to_owned();
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"hello");
}

#[tokio::test]
async fn unknown_and_malformed_requests_get_errors() {
    let f = fixture();
    let (s, _) = session(&f);
    let unknown = Frame {
        kind: MessageKind(0x01FE),
        request_id: 3,
        body: Bytes::new(),
    };
    let reply = s.handle(&unknown).await;
    assert_eq!(
        reply.decode::<ErrorBody>().unwrap().code,
        ErrorCode::UNSUPPORTED
    );
    let garbage = Frame {
        kind: MessageKind::GETATTR,
        request_id: 3,
        body: Bytes::from_static(&[0xFF, 0xFF, 0xFF]),
    };
    let reply = s.handle(&garbage).await;
    assert_eq!(
        reply.decode::<ErrorBody>().unwrap().code,
        ErrorCode::BAD_REQUEST
    );
    let read_on_control = Frame::request(
        3,
        &Read {
            handle: 1,
            offset: 0,
            len: 1,
        },
    )
    .unwrap();
    let reply = s.handle(&read_on_control).await;
    assert_eq!(
        reply.decode::<ErrorBody>().unwrap().code,
        ErrorCode::BAD_REQUEST
    );
}

/// Every file below `root` with its contents.
fn snapshot(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).unwrap() {
            let e = e.unwrap();
            let t = e.file_type().unwrap();
            if t.is_dir() {
                stack.push(e.path());
            } else if t.is_file() {
                out.push((e.path(), std::fs::read(e.path()).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[tokio::test]
async fn end_to_end_over_iroh() {
    use hopdir_net::{DeviceKey, NetConfig, Node, RelaySetting};

    let f = fixture();
    let config = || {
        let mut c = NetConfig::new(DeviceKey::generate());
        c.relay = RelaySetting::Disabled;
        c.lan_discovery = false;
        c
    };
    let owner = Node::bind(config()).await.unwrap();
    let client = Node::bind(config()).await.unwrap();
    owner.allow().insert(client.id());
    client.allow().insert(owner.id());
    client.add_peer_addr(owner.addr());

    let owner_id = owner.id();
    let server = f.server.clone();
    let accept = tokio::spawn(async move {
        let conn = owner.accept().await.unwrap().unwrap();
        server.serve(conn).await;
        owner
    });
    let conn = tokio::time::timeout(Duration::from_secs(20), client.connect(owner_id))
        .await
        .unwrap()
        .unwrap();

    let list: SharesList = conn
        .request(Frame::request(0, &ListShares {}).unwrap())
        .await
        .unwrap()
        .decode()
        .unwrap();
    assert_eq!(list.shares[0].name, "S");

    // Only reading by default, and told so; then allowed to write.
    let access = async || {
        let ev = tokio::time::timeout(Duration::from_secs(10), conn.next_request())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ev.frame.kind, MessageKind::ACCESS);
        ev.frame.decode::<Access>().unwrap().write
    };
    assert!(!access().await);
    f.server.set_writers([client.id()].into());
    assert!(access().await);
    let put = async |data: &[u8]| {
        let req = Frame::request(
            0,
            &Write {
                node: node(&["a.txt"]),
                offset: 0,
                len: data.len() as u32,
            },
        )
        .unwrap();
        let (mut send, mut recv) = conn.open_data(&req).await.unwrap();
        let _ = send.write_all(data).await;
        let _ = send.finish();
        recv.read_to_end(1000).await
    };
    put(b"HELLO").await.unwrap();
    let on_disk = || {
        let root = f.server.shares().get("S").unwrap().root.path().to_owned();
        std::fs::read(root.join("a.txt")).unwrap()
    };
    assert_eq!(on_disk(), b"HELLO");
    // Read only from now on, on the open connection.
    f.server.set_writers([].into());
    assert!(!access().await);
    let e = put(b"again").await.unwrap_err();
    assert!(e.to_string().contains('1'), "{e}");
    assert_eq!(on_disk(), b"HELLO");
    match conn
        .request(
            Frame::request(
                0,
                &MkDir {
                    node: node(&["no"]),
                },
            )
            .unwrap(),
        )
        .await
    {
        Err(hopdir_net::ConnError::Remote { code, .. }) => assert_eq!(code, ErrorCode::READ_ONLY),
        other => panic!("write not refused: {other:?}"),
    }

    let opened: Opened = conn
        .request(
            Frame::request(
                0,
                &Open {
                    node: node(&["big.bin"]),
                },
            )
            .unwrap(),
        )
        .await
        .unwrap()
        .decode()
        .unwrap();
    // Pipelined reads on parallel data streams.
    let chunk = 1 << 20;
    let mut reads = Vec::new();
    for i in 0..6u64 {
        let conn = conn.clone();
        reads.push(tokio::spawn(async move {
            let req = Frame::request(
                0,
                &Read {
                    handle: opened.handle,
                    offset: i * chunk,
                    len: chunk as u32,
                },
            )
            .unwrap();
            let (_send, mut recv) = conn.open_data(&req).await.unwrap();
            recv.read_to_end(2 * chunk as usize).await.unwrap()
        }));
    }
    let mut got = Vec::new();
    for r in reads {
        got.extend(r.await.unwrap());
    }
    assert_eq!(got, f.data);

    // A bad handle resets the stream with the error code.
    let req = Frame::request(
        0,
        &Read {
            handle: 999,
            offset: 0,
            len: 1,
        },
    )
    .unwrap();
    let (_send, mut recv) = conn.open_data(&req).await.unwrap();
    let e = recv.read_to_end(10).await.unwrap_err();
    assert!(
        e.to_string().contains(&ErrorCode::BAD_HANDLE.0.to_string()),
        "{e}"
    );

    // Change notifications.
    conn.request(
        Frame::request(
            0,
            &Watch {
                share: "S".into(),
                on: true,
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let root = f.server.shares().get("S").unwrap().root.path().to_owned();
    std::fs::write(root.join("a.txt"), b"changed").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let ev = tokio::time::timeout_at(deadline, conn.next_request())
            .await
            .expect("no CHANGED event")
            .unwrap();
        assert_eq!(ev.frame.kind, MessageKind::CHANGED);
        assert_eq!(ev.frame.request_id, 0);
        let c: Changed = ev.frame.decode().unwrap();
        if c.overflow || c.paths.contains(&vec!["a.txt".to_owned()]) {
            break;
        }
    }
    conn.close();
    drop(accept);
}
