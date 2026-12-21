#![allow(clippy::unwrap_used)]

//! Sign-in links by e-mail, through a minimal fake SMTP server.

use hopdir_coordinator::{Config, Coordinator};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::TcpListener,
    sync::mpsc,
};

/// Accepts one message per connection and hands over its body.
async fn fake_smtp() -> (u16, mpsc::UnboundedReceiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut lines = BufReader::new(r).lines();
                w.write_all(b"220 fake ESMTP\r\n").await.unwrap();
                let mut body = String::new();
                let mut in_data = false;
                while let Ok(Some(line)) = lines.next_line().await {
                    if in_data {
                        if line == "." {
                            in_data = false;
                            tx.send(std::mem::take(&mut body)).unwrap();
                            w.write_all(b"250 queued\r\n").await.unwrap();
                        } else {
                            body.push_str(&line);
                            body.push('\n');
                        }
                        continue;
                    }
                    let verb = line.split(' ').next().unwrap_or("").to_uppercase();
                    let reply: &[u8] = match verb.as_str() {
                        "EHLO" | "HELO" => b"250 fake\r\n",
                        "DATA" => {
                            in_data = true;
                            b"354 go\r\n"
                        }
                        "QUIT" => {
                            w.write_all(b"221 bye\r\n").await.unwrap();
                            break;
                        }
                        _ => b"250 ok\r\n",
                    };
                    w.write_all(reply).await.unwrap();
                }
            });
        }
    });
    (port, rx)
}

#[tokio::test]
async fn email_links_sign_in_once() {
    let _ = std::sync::Arc::unwrap_or_clone(hopdir_coordinator::tls_provider()).install_default();
    let (smtp, mut mails) = fake_smtp().await;
    let dir = tempfile::tempdir().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let c = Coordinator::start(
        Config::parse(&format!(
            "public_url = \"http://127.0.0.1:{port}\"\nlisten = \"127.0.0.1:{port}\"\ndatabase = 'sqlite://{}'\n\
             [sign_in.email]\nsmtp_url = \"smtp://127.0.0.1:{smtp}\"\nfrom = \"Hopdir <no-reply@example.com>\"\n",
            dir.path().join("c.db").display()
        ))
        .unwrap(),
    )
    .await
    .unwrap();
    let base = format!("http://127.0.0.1:{port}");
    let b = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let r = b
        .post(format!("{base}/signin/email"))
        .form(&[("email", "New@Example.com"), ("return_to", "/devices")])
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let mail = tokio::time::timeout(std::time::Duration::from_secs(10), mails.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(mail.contains("Subject: Sign in to Hopdir"), "{mail}");
    // Undo quoted-printable (soft line breaks, `=3D`), as a mail client does.
    let mail = mail.replace("=\n", "").replace("=3D", "=");
    let link = mail
        .lines()
        .find(|l| l.starts_with(&format!("{base}/signin/link?token=")))
        .unwrap_or_else(|| panic!("no link in {mail}"))
        .trim()
        .to_owned();
    let page = b.get(&link).send().await.unwrap().text().await.unwrap();
    assert!(
        page.contains("Signed in as <!--email_off-->new@example.com<!--/email_off-->"),
        "{page}"
    );
    // A second use is refused.
    let r = reqwest::get(&link).await.unwrap();
    assert_eq!(r.status(), 410);
    c.shutdown().await;
}
