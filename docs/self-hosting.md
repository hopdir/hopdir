# Self-hosting the Hopdir server

`hopdir-server` is the coordinator (accounts, device list, presence) plus the relay, which is the encrypted fallback path between your devices. Files never go through it (ADR 0025). This guide runs it with Docker Compose behind Caddy, which gets the HTTPS certificate by itself.

## What you need

- A machine reachable from the internet (VPS, home server with port forwarding, NAS) with Docker and Docker Compose v2.
- A hostname pointing at it, e.g. `hopdir.example.com` (A/AAAA record). If the DNS is on Cloudflare, set it to **DNS only** (grey cloud): the relay does not work through Cloudflare's proxy.
- Ports **80** and **443** (TCP) open, and 443/UDP for HTTP/3 if you like.
- About 1 GB of RAM and disk to build the image the first time. A build from scratch took 2 min 47 s on a 4-core machine.

## Install (about 5 minutes)

```bash
git clone https://github.com/hopdir/hopdir.git
```

```bash
cd hopdir/deploy
```

Edit `hopdir-server.toml` if you want more than built-in accounts (see [Sign-in methods](#sign-in-methods)). The defaults work as they are. Then start it, using your hostname:

```bash
HOPDIR_DOMAIN=hopdir.example.com docker compose up -d --build
```

Put `HOPDIR_DOMAIN=hopdir.example.com` in a file named `.env` in the same folder so later `docker compose` commands pick it up.

Check it, from anywhere:

```bash
curl https://hopdir.example.com/.well-known/hopdir
```

The answer lists the server version, the relay and the sign-in methods.

## Create your account

With built-in accounts (`[sign_in] local = true`, the default), create one. The password is read from standard input and needs at least 10 characters. These two commands ask for it without echoing it or keeping it in the shell history:

```bash
read -rsp 'Password: ' PW; echo
```

```bash
printf '%s\n' "$PW" | docker compose exec -T hopdir-server hopdir-server user add you@example.com; unset PW
```

Run the same commands again to change a password.

## Sign in your devices

On each computer running Hopdir:

```bash
hopdir login --server https://hopdir.example.com --name laptop
```

It prints a code and a link. Open the link in any browser, sign in and approve. Then `hopdir devices` lists your other devices (marked `[account]`), and `hopdir ls <device>/<share>` works without `hopdir devices add`.

- From the second device on, a new one must also be approved on a device you already have: open Hopdir there, or run `hopdir approve` on both, and compare the code. Your devices check this themselves; the server cannot add one. `hopdir recovery-code` makes a code that approves a new device when you have lost all others; keep it safe.
- `https://hopdir.example.com/devices` lists your devices. **Remove** cuts a device off at once, and it signs itself out.
- `hopdir logout` signs a device out and removes it from the account.
- `https://hopdir.example.com/account/delete`, or **Settings › Delete account** in the phone app, deletes the account with its devices and signs them all out. Files on the computers stay. Your database backups still hold the account until you replace them.
- All devices of one account must use the same server. To move, `hopdir logout`, then `hopdir login --server …` again.

## Phones

The Hopdir phone and TV apps sign in to the same server and connect to your computers themselves, end-to-end encrypted, directly or through the relay (ADR 0106):

- The app makes its own key and keeps it on the phone. The server knows only the public half and tells your computers to accept it. Files and their names never pass through the server in a form it can read, and it has no call for them.
- The server does see your e-mail address, the names of your devices, when they are online, their IP addresses and how much data goes through the relay. It cannot add a device to an account: the devices check that themselves (ADR 0107). It can remove one, so keep it safe all the same.
- Without the relay (`[relay] enabled = false`), a phone reaches a computer only where a direct connection is possible.
- **Remove** on the devices page signs the phone out, and your computers stop accepting it.
- `[phones] enabled = false` lets no phone sign in; phones can then use only the home network.

**Updating to a version with approval of new devices (after 0.1.24):** update the server first, then the computers and the apps. Devices already in the account stay in it. An older version can no longer be signed in to an account that has an updated device.

**Updating from a version before 0.1.24:** update the server, the computers and the apps together. Older apps are told to update, and computers from 0.1.24 no longer accept the server's old keys for phones. The server deletes those keys at its first start (the folders with a `device.key` in `[gateway] dir`; the setting is needed only for that). Phones stay signed in, but give a phone full access again on each computer that had it (`hopdir access`). The UDP ports of `[gateway] udp_ports` can be closed in the firewall.

## Sign-in methods

Enable any of these in `hopdir-server.toml`, then run `docker compose restart hopdir-server`. Secrets can be written inline or as `"env:NAME"`; for the latter, add the variable under `environment:` in `docker-compose.yml`.

| Method | Section | Register this callback/redirect URL with the provider |
|---|---|---|
| Built-in accounts | `[sign_in] local = true` | none |
| E-mail link (needs SMTP) | `[sign_in.email]` `smtp_url`, `from` | none |
| Any OpenID Connect provider (Authelia, Authentik, Keycloak, Google, …) | `[[sign_in.oidc]]` `id`, `label`, `issuer`, `client_id`, `client_secret` | `https://hopdir.example.com/auth/<id>/callback` |
| GitHub | `[sign_in.github]` `client_id`, `client_secret` | `https://hopdir.example.com/auth/github/callback` |
| Apple | `[sign_in.apple]` `client_id`, `team_id`, `key_id`, `private_key_file`; optional `app_ids` | `https://hopdir.example.com/auth/apple/callback` |

An account is identified by its e-mail address, so the same person signing in by any method gets the same account. OIDC and GitHub accounts must have a verified e-mail.

For Google, in the Google Cloud Console (Google Auth Platform › Clients): create one client of type **Web application** with the redirect URL `https://hopdir.example.com/auth/google/callback`, and publish the app under Audience. Then:

```toml
[[sign_in.oidc]]
id = "google"          # the apps' Google button asks for this id
label = "Google"
issuer = "https://accounts.google.com"
client_id = "….apps.googleusercontent.com"
client_secret = "env:HOPDIR_GOOGLE_SECRET"
```

The apps' Google button opens the browser straight at Google on every system, so no iOS or Android client is needed.

For GitHub, in GitHub › Settings › Developer settings › OAuth Apps: create an OAuth app with the authorization callback URL `https://hopdir.example.com/auth/github/callback`, and generate a client secret. The apps' GitHub button opens the browser straight at GitHub. The server asks only for the e-mail addresses (`user:email`), uses the primary one, which must be verified, and does not keep GitHub's token.

For Apple, in the Apple Developer portal: create a Services ID (its `client_id`) with Sign in with Apple, your domain and the return URL above; and a key for Sign in with Apple (`key_id`, the `.p8` file). The apps also have an Apple button (ADR 0064): the desktop app and Android open the browser straight at Apple; the iPhone app uses Apple's own sheet and sends its token to `POST /v1/app/login/apple`. `app_ids` lists the app bundle ids whose tokens the server accepts (default `["com.hopdir.app"]`, the official app). When an account that uses Apple is deleted, Apple asks the user to confirm and the server revokes its access there; it stores no Apple tokens. For the iPhone app this needs a key of the team that owns the app, so on your own server its users see how to remove Hopdir in their Apple Account instead.

`docker compose exec hopdir-server hopdir-server check` validates the file and the database without starting anything.

## Notifications on phones

A phone can get a notification when a new device waits to be approved (ADR 0108). Apple and Google accept only the keys of whoever publishes the app, so your own server can send them only to **your own build** of the phone app. Without this section the official apps work as usual and show the waiting device when opened; the desktop apps show their own notifications.

```toml
[push.apple]                     # a key for Apple Push Notifications service
team_id = "…"
key_id = "…"
private_key_file = "/data/apns.p8"
app_id = "com.example.app"       # your build's bundle id

[push.google]                    # Firebase › Project settings › Service accounts
service_account_file = "/data/firebase.json"
```

The text is always the same and names neither the device nor the account.

## PostgreSQL instead of SQLite

SQLite (in the `hopdir-data` volume) is enough for a family or a team. For PostgreSQL, set the database URL, for example in `docker-compose.yml`:

```yaml
    environment:
      HOPDIR_DATABASE: "postgres://hopdir:secret@postgres/hopdir"
```

Then add a `postgres:17` service. The tables are created on first start.

## Backups and updates

- Back up the `hopdir-data` volume (it holds `hopdir.db`). It contains accounts, device names and keys, and hashed tokens; no files and no file names.
- Update: `git pull`, then `docker compose up -d --build`. Database migrations run on start. Clients check the server's API version and say which side to update if they no longer match.

## How the pieces fit

```
Internet ──443──▶ Caddy ──┬─ /relay, /ping, /generate_204 ─▶ hopdir-server :3340 (relay)
                          └─ everything else ─────────────▶ hopdir-server :8080 (API, web pages)
```

The relay uses the same hostname, so `relay.url` defaults to `public_url`. To run the relay elsewhere, set `[relay] url` (and `enabled = false` here if it is a separate relay). By default only devices signed in to this server may use the relay.

### More direct connections: QUIC address discovery

Two devices behind different routers can connect directly only if they know their public addresses. They learn them from the relay host over UDP port 7842 (QUIC address discovery, ADR 0094). A device whose router opens a port by itself (UPnP, NAT-PMP, PCP) or that has public IPv6 does not need it; the others then go through the relay. It is off by default, because a web proxy cannot forward it and the server needs a certificate of its own:

```toml
[relay.quic]
bind = "0.0.0.0:7842"
cert = "/certs/fullchain.pem"   # valid for the hostname in relay.url
key = "/certs/privkey.pem"
```

- The certificate must be one devices trust, e.g. from Let's Encrypt, for the relay's hostname. The server user must be able to read both files.
- Open UDP 7842 in the firewall (with Docker, also publish `7842:7842/udp`). Devices always ask this port.
- The files are read at start: restart `hopdir-server` when the certificate is renewed. If they are missing or invalid, the server does not start.
- `[relay.tls]` (the relay serving HTTPS itself, without a proxy) has its own `quic_bind`; set only one of the two.
- The log line `relay started … quic=Some(…)` shows that it runs.

## The hosted service (api.hopdir.com)

The same image runs the hosted service on the OVH VPS, with these differences:

- `public_url = "https://api.hopdir.com"`.
- `activate_url = "https://hopdir.com/activate"`. The website redirects that page to `https://api.hopdir.com/activate`, keeping the `?code=` query.
- `database = "sqlite:///var/projects/hopdir/data/hopdir.db"` for now (PostgreSQL later if needed).
- `[relay] url = "https://relay.hopdir.com"`.
- Sign-in through Google (OIDC), GitHub, Apple and e-mail, with `local = false`. Until those are registered, built-in accounts (`local = true`). Apple is set up: Services ID `com.hopdir.signin` (primary App ID `com.hopdir.app`, domain `api.hopdir.com`), key "Hopdir Sign in with Apple" (`2YP659YZGW`) at `/var/projects/hopdir/apple-signin.p8`.
- It runs without Docker: the VPS also hosts other sites behind nginx. `hopdir-server` is built on a Mac with `cargo zigbuild --release -p hopdir-coordinator --bin hopdir-server --target x86_64-unknown-linux-gnu.2.31` (the VPS has glibc 2.33) and copied to `/var/projects/hopdir`, with its config and `data/`. The systemd unit `hopdir-server` runs it, listening on `127.0.0.1` only.
- nginx (site `hopdir`) proxies `api.hopdir.com` to `:8080` and `relay.hopdir.com` to `:3340`, with a certbot certificate for both names. `api.hopdir.com` is proxied by Cloudflare (SSL mode Full (strict); nginx takes the visitor's address from `CF-Connecting-IP`); `relay.hopdir.com` is DNS only.
- `[relay.quic]` on `0.0.0.0:7842`, allowed in ufw: `sudo ufw allow 7842/udp`. systemd hands the certbot certificate to the service, so `/etc/letsencrypt` stays readable by root only: the drop-in `hopdir-server.service.d/relay-cert.conf` has `LoadCredential=relay-cert.pem:…/fullchain.pem` and `LoadCredential=relay-key.pem:…/privkey.pem`, and the config names them under `/run/credentials/hopdir-server.service/`. The daily timer `hopdir-relay-cert.timer` compares the running service's copy with certbot's and restarts `hopdir-server` only when they differ.
- To update: build as above, copy the binary over `/var/projects/hopdir/hopdir-server`, then `sudo systemctl restart hopdir-server`.
