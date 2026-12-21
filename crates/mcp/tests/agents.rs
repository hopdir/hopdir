#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! An MCP client talks to `hopdir mcp` (in process, over a pipe), which
//! talks to a daemon that reaches another device (milestone 08): devices
//! are listed and files read; folders not enabled for agents are invisible;
//! reads are capped; binary files return metadata; every call is logged.

use std::{sync::Arc, time::Duration, time::Instant};

use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{AgentAccess, Client, Request, Response},
};
use hopdir_mcp::HopdirMcp;
use rmcp::{
    ServiceExt as _,
    model::{CallToolRequestParams, CallToolResult},
    service::{RoleClient, RunningService},
};
use serde_json::{Value, json};

struct Running {
    daemon: Arc<Daemon>,
    home: Home,
}

async fn start(home: Home) -> (Running, Client) {
    Settings {
        lan_discovery: Some(false),
        // Named after its folder, as the test pairs it (ADR 0041).
        name: home
            .dir()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned()),
        cache_key_in_file: true,
        ..Settings::default()
    }
    .save(&home)
    .unwrap();
    let daemon = Daemon::start(home.clone(), None).await.unwrap();
    tokio::spawn(Arc::clone(&daemon).run(std::future::pending()));
    let deadline = Instant::now() + Duration::from_secs(10);
    let client = loop {
        match Client::connect(home.dir()).await {
            Ok(c) => break c,
            Err(e) if Instant::now() > deadline => panic!("daemon did not come up: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    (Running { daemon, home }, client)
}

fn id(r: Response) -> String {
    match r {
        Response::Status(s) => s.id,
        r => panic!("{r:?}"),
    }
}

type Mcp = RunningService<RoleClient, ()>;

/// Tool calls made, to compare with the log.
static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Calls `tool`; returns whether it failed and its text blocks.
async fn tool(mcp: &Mcp, tool: &'static str, args: Value) -> (bool, Vec<String>) {
    let Value::Object(args) = args else { panic!() };
    CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let r: CallToolResult = mcp
        .call_tool(CallToolRequestParams::new(tool).with_arguments(args))
        .await
        .unwrap();
    let v = serde_json::to_value(&r).unwrap();
    let texts = v["content"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["text"].as_str().unwrap_or_default().to_owned())
        .collect();
    (r.is_error == Some(true), texts)
}

async fn ok(mcp: &Mcp, name: &'static str, args: Value) -> Value {
    let (failed, texts) = tool(mcp, name, args).await;
    assert!(!failed, "{name}: {texts:?}");
    serde_json::from_str(&texts[0]).unwrap()
}

async fn fails(mcp: &Mcp, name: &'static str, args: Value) -> String {
    let (failed, texts) = tool(mcp, name, args).await;
    assert!(failed, "{name} should fail: {texts:?}");
    texts.join(" ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_see_only_what_the_user_allowed() {
    let dirs = tempfile::tempdir().unwrap();
    let docs = dirs.path().join("docs");
    let private = dirs.path().join("private");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::create_dir_all(&private).unwrap();
    std::fs::write(docs.join("notes.txt"), "héllo from the owner\n").unwrap();
    std::fs::write(docs.join("sub").join("deep.md"), "# deep\n").unwrap();
    let big: String = (0..40_000).map(|i| format!("line {i}\n")).collect();
    std::fs::write(docs.join("big.txt"), &big).unwrap();
    let photo: Vec<u8> = (0..100_000u32).map(|i| (i % 256) as u8).collect();
    std::fs::write(docs.join("photo.bin"), &photo).unwrap();
    std::fs::write(private.join("secret.txt"), "do not show").unwrap();
    let allowed_out = dirs.path().join("agent-out");
    std::fs::create_dir_all(&allowed_out).unwrap();

    let (owner, oc) = start(Home::at(dirs.path().join("owner"))).await;
    let (me, mc) = start(Home::at(dirs.path().join("me"))).await;
    let owner_id = id(oc.call(Request::Status).await.unwrap());
    let my_id = id(mc.call(Request::Status).await.unwrap());
    oc.call(Request::AddDevice {
        name: "me".into(),
        id: my_id,
        addrs: vec![],
    })
    .await
    .unwrap();
    mc.call(Request::AddDevice {
        name: "owner".into(),
        id: owner_id,
        addrs: owner
            .daemon
            .instance()
            .node()
            .addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect(),
    })
    .await
    .unwrap();
    for p in [&docs, &private] {
        oc.call(Request::Share {
            path: p.display().to_string(),
            name: None,
        })
        .await
        .unwrap();
    }

    // `hopdir mcp`, connected to this device's daemon through a pipe.
    let (server_io, client_io) = tokio::io::duplex(1 << 20);
    let server = HopdirMcp::new(Client::connect(me.home.dir()).await.unwrap());
    tokio::spawn(async move {
        let running = server.serve(server_io).await.unwrap();
        let _ = running.waiting().await;
    });
    let mcp: Mcp = ().serve(client_io).await.unwrap();
    let tools = mcp.list_all_tools().await.unwrap();
    assert_eq!(tools.len(), 7);

    // Off by default: nothing is visible.
    let off = fails(&mcp, "list_devices", json!({})).await;
    assert!(off.contains("agent access is off"), "{off}");

    // The user enables one share, a 64 KiB cap and one folder for copies.
    let Response::Agents { log, .. } = mc
        .call(Request::SetAgents {
            settings: AgentAccess {
                enabled: true,
                shares: vec!["owner/docs".into()],
                read_max: Some(64 * 1024),
                copy_dirs: vec![allowed_out.display().to_string()],
            },
        })
        .await
        .unwrap()
    else {
        panic!()
    };

    // Lists devices and reads a file.
    let (failed, texts) = tool(&mcp, "read_file", json!({"path": "owner/docs/notes.txt"})).await;
    assert!(!failed, "{texts:?}");
    assert_eq!(texts[0], "héllo from the owner\n");
    let meta: Value = serde_json::from_str(&texts[1]).unwrap();
    assert_eq!(meta["truncated"], json!(false));
    let devices = ok(&mcp, "list_devices", json!({})).await;
    assert_eq!(
        devices["devices"],
        json!([{"name": "owner", "online": true}])
    );

    // Folders not enabled are invisible, and look like missing ones.
    let shares = ok(&mcp, "list_shares", json!({})).await;
    assert_eq!(
        shares["shares"],
        json!([{"path": "owner/docs", "online": true}])
    );
    let listed = ok(&mcp, "list_dir", json!({"path": "owner"})).await;
    let names: Vec<_> = listed["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].clone())
        .collect();
    assert_eq!(names, vec![json!("docs")]);
    let hidden = fails(
        &mcp,
        "read_file",
        json!({"path": "owner/private/secret.txt"}),
    )
    .await;
    let missing = fails(
        &mcp,
        "read_file",
        json!({"path": "owner/nothing/secret.txt"}),
    )
    .await;
    assert_eq!(
        hidden.replace("private", "X"),
        missing.replace("nothing", "X"),
        "a hidden share must look like a missing one"
    );
    assert!(!hidden.contains("do not show"));
    fails(&mcp, "list_dir", json!({"path": "owner/private"})).await;
    fails(&mcp, "stat", json!({"path": "owner/private/secret.txt"})).await;
    let found = ok(&mcp, "search", json!({"pattern": "*secret*"})).await;
    assert_eq!(found["matches"], json!([]));
    fails(
        &mcp,
        "search",
        json!({"pattern": "*", "under": "owner/private"}),
    )
    .await;
    let found = ok(&mcp, "search", json!({"pattern": "*.MD"})).await;
    assert_eq!(found["matches"][0]["path"], json!("owner/docs/sub/deep.md"));
    assert_eq!(found["complete"], json!(true));

    // Reads are capped; the agent can continue from next_offset.
    let (_, texts) = tool(&mcp, "read_file", json!({"path": "owner/docs/big.txt"})).await;
    let meta: Value = serde_json::from_str(&texts[1]).unwrap();
    assert_eq!(texts[0].len(), 64 * 1024);
    assert_eq!(meta["truncated"], json!(true));
    assert_eq!(meta["next_offset"], json!(64 * 1024));
    let (_, texts) = tool(
        &mcp,
        "read_file",
        json!({"path": "owner/docs/big.txt", "offset": 64 * 1024, "length": 100}),
    )
    .await;
    assert_eq!(texts[0], big[64 * 1024..64 * 1024 + 100]);
    // A bigger length than the cap is still capped.
    let (_, texts) = tool(
        &mcp,
        "read_file",
        json!({"path": "owner/docs/big.txt", "length": 10_000_000}),
    )
    .await;
    assert_eq!(texts[0].len(), 64 * 1024);

    // Binary files return metadata, not bytes.
    let bin = ok(&mcp, "read_file", json!({"path": "owner/docs/photo.bin"})).await;
    assert_eq!(bin["type"], json!("binary"));
    assert_eq!(bin["entry"]["size"], json!(100_000));

    // Copies only into the allowed folder.
    let copied = ok(
        &mcp,
        "copy_to_local",
        json!({"path": "owner/docs/notes.txt", "dest": allowed_out.display().to_string()}),
    )
    .await;
    assert_eq!(copied["bytes"], json!(22));
    assert!(allowed_out.join("notes.txt").exists());
    let outside = fails(
        &mcp,
        "copy_to_local",
        json!({"path": "owner/docs/notes.txt", "dest": dirs.path().display().to_string()}),
    )
    .await;
    assert!(
        outside.contains("not inside a folder the user allowed"),
        "{outside}"
    );

    // Every call is in the log, refusals included.
    let lines: Vec<Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let tools_called = CALLS.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(lines.len(), tools_called, "{lines:#?}");
    assert!(lines.iter().any(|l| l["tool"] == "read_file"
        && l["path"] == "owner/private/secret.txt"
        && l["ok"] == json!(false)));
    assert!(
        lines
            .iter()
            .all(|l| l["time"].as_str().unwrap().ends_with('Z'))
    );
    println!("{} calls logged in {log}", lines.len());

    mcp.cancel().await.unwrap();
}
