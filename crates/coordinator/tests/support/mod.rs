//! Test databases: SQLite in a temporary folder, and a throw-away PostgreSQL
//! cluster started with `initdb`/`pg_ctl` when they are installed (or the
//! server at `HOPDIR_TEST_POSTGRES`).

#![allow(dead_code, clippy::unwrap_used, clippy::print_stderr)]

use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// A database for one test; dropped with it.
pub struct TestDb {
    pub url: String,
    _dir: tempfile::TempDir,
    pg: Option<PathBuf>,
}

impl Drop for TestDb {
    fn drop(&mut self) {
        if let Some(bin) = &self.pg {
            let _ = Command::new(bin.join("pg_ctl"))
                .args(["stop", "-m", "immediate", "-D"])
                .arg(self._dir.path().join("data"))
                .output();
        }
    }
}

pub fn sqlite() -> TestDb {
    let dir = tempfile::tempdir().unwrap();
    TestDb {
        url: format!("sqlite://{}", dir.path().join("c.db").display()),
        _dir: dir,
        pg: None,
    }
}

fn pg_bin() -> Option<PathBuf> {
    let on_path = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .find(|p| p.join("initdb").exists() || p.join("initdb.exe").exists())
    });
    on_path.or_else(|| {
        let mut found: Vec<PathBuf> = std::fs::read_dir("/usr/lib/postgresql")
            .ok()?
            .filter_map(|e| Some(e.ok()?.path().join("bin")))
            .filter(|p| p.join("initdb").exists())
            .collect();
        found.sort();
        found.pop()
    })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A fresh PostgreSQL database, or `None` (with a note) when PostgreSQL is
/// not installed. Set `HOPDIR_REQUIRE_POSTGRES=1` to fail instead.
pub fn postgres() -> Option<TestDb> {
    if let Ok(url) = std::env::var("HOPDIR_TEST_POSTGRES") {
        // A shared server: each test gets its own database.
        let name = format!("hopdir_test_{}", hopdir_coordinator::secret::id());
        let admin = Command::new("psql")
            .arg(&url)
            .args(["-c", &format!("CREATE DATABASE {name}")])
            .output()
            .unwrap();
        assert!(admin.status.success(), "{admin:?}");
        let base = url.rsplit_once('/').map_or(url.as_str(), |(b, _)| b);
        return Some(TestDb {
            url: format!("{base}/{name}"),
            _dir: tempfile::tempdir().unwrap(),
            pg: None,
        });
    }
    // initdb refuses to run as root; use HOPDIR_TEST_POSTGRES there.
    let root = Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|o| o.stdout.starts_with(b"0\n"));
    let Some(bin) = pg_bin().filter(|_| !root) else {
        assert!(
            std::env::var_os("HOPDIR_REQUIRE_POSTGRES").is_none(),
            "PostgreSQL (initdb) not found, or running as root without HOPDIR_TEST_POSTGRES"
        );
        eprintln!(
            "note: PostgreSQL not available (not installed, or running as root without \
             HOPDIR_TEST_POSTGRES); PostgreSQL half of this test skipped"
        );
        return None;
    };
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    run(&bin, "initdb", |c| {
        c.args([
            "-A",
            "trust",
            "-U",
            "hopdir",
            "--no-sync",
            "--no-locale",
            "-E",
            "UTF8",
            "-D",
        ])
        .arg(&data);
    });
    let port = free_port();
    let sock = dir.path();
    run(&bin, "pg_ctl", |c| {
        c.args(["start", "-w", "-D"])
            .arg(&data)
            .arg("-o")
            .arg(format!(
                "-p {port} -k {} -c listen_addresses=127.0.0.1 -c fsync=off",
                sock.display()
            ));
        c.arg("-l").arg(dir.path().join("log"));
    });
    Some(TestDb {
        url: format!("postgres://hopdir@127.0.0.1:{port}/postgres"),
        _dir: dir,
        pg: Some(bin),
    })
}

fn run(bin: &Path, tool: &str, f: impl FnOnce(&mut Command)) {
    let mut c = Command::new(bin.join(tool));
    // A fixed, valid locale. Without one, initdb refuses the user's (macOS
    // terminals set LC_CTYPE=UTF-8, which is not a locale name), and on
    // macOS the server stops with "postmaster became multithreaded during
    // startup".
    c.env("LC_ALL", "C");
    f(&mut c);
    let out = c.output().unwrap();
    assert!(
        out.status.success(),
        "{tool}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Every backend available here.
pub fn all() -> Vec<TestDb> {
    let mut v = vec![sqlite()];
    v.extend(postgres());
    v
}
