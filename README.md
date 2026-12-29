<p align="center">
  <img src="docs/assets/logo.svg" width="96" alt="Hopdir logo">
</p>

<h1 align="center">Hopdir</h1>

<p align="center"><b>Every folder on every computer, in one place.</b></p>

<p align="center">
  <a href="https://hopdir.com">Website</a> ·
  <a href="docs/self-hosting.md">Self-hosting</a> ·
  <a href="docs/protocol.md">Protocol</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

Hopdir shows the folders of all your Windows, macOS and Linux computers as one drive. Files stay on the computer they live on. When you open one, it travels directly between your machines, encrypted, with no cloud copy in the middle.

This repository is Hopdir's engine: the background service, the command-line client, the virtual drive, the network protocol and the server. It is everything that touches your files, your keys and the network, so you can read it, build it and run it yourself, including your own server.

> **Status:** early access. Hopdir is in daily use on Windows and macOS. The protocol is versioned and negotiated between devices, but it may still change before 1.0.

## How it works

- **Direct, encrypted connections.** Devices talk over QUIC with TLS 1.3 ([iroh](https://github.com/n0-computer/iroh)). Each device has its own Ed25519 key and only accepts devices on its allow-list.
- **Nothing is uploaded.** The server only signs you in and tells your devices how to find each other. When two computers cannot connect directly, a relay passes their encrypted traffic along without being able to read it. Phones and TVs connect the same way, each with its own key ([details](docs/self-hosting.md#phones)).
- **A real drive.** Shared folders appear in Explorer, Finder or your file manager: a drive through [Dokany](https://github.com/dokan-dev/dokany) on Windows, a local NFS mount on macOS (nothing to install), FUSE on Linux.
- **Safe by default.** Other devices may only read until you allow more. Deleting moves files to the owner's Trash or Recycle Bin, never removes them for good.

The details are in the [protocol specification](docs/protocol.md).

## What is here

| Crate | What it does |
|---|---|
| [`proto`](crates/proto) | Wire protocol types, versioning and encoding ([spec](docs/protocol.md)) |
| [`net`](crates/net) | Peer-to-peer networking over QUIC: connections and streams |
| [`trust`](crates/trust) | The account's signed list of devices, and confirming a new one from an old one |
| [`server`](crates/server) | Serving shared folders: file access, path safety, watcher, leases |
| [`cache`](crates/cache) | The encrypted on-disk block cache and metadata index |
| [`vfs`](crates/vfs) | The virtual file system and the mount on each OS |
| [`core`](crates/core) | The core the daemon and the apps are built on |
| [`daemon`](crates/daemon) | `hopdird`, the background service on each computer |
| [`ipc`](crates/ipc) | The daemon's local API (Unix socket / named pipe) |
| [`cli`](crates/cli) | `hopdir`, the command-line client |
| [`mcp`](crates/mcp) | Read-only access for AI agents over MCP ([docs](docs/mcp.md)) |
| [`coordinator`](crates/coordinator) | `hopdir-server`: sign-in, discovery and the relay |
| [`testnet`](crates/testnet) | Network simulation tests with NATs and bad links (Linux only) |

The desktop app for Windows and macOS and the iPhone, Android and Apple TV apps are built on this engine. They are not in this repository: get them from [hopdir.com](https://hopdir.com).

## Build

You need [rustup](https://rustup.rs). The first `cargo` command installs the pinned toolchain from `rust-toolchain.toml`.

```bash
cargo build --release -p hopdir-cli -p hopdir-daemon   # hopdir and hopdird
cargo build --release -p hopdir-coordinator            # hopdir-server
```

To mount the drive, Linux needs the `fuse3` package and Windows needs Dokany.

## Quick start

On each computer, with `hopdir` and `hopdird` on your `PATH`:

```bash
hopdir service install          # run hopdird in the background (macOS, Linux)
hopdir login                    # sign in to hopdir.com; add --server <url> for your own server
hopdir share ~/Pictures         # share a folder with your other devices
hopdir mount                    # every device's shares in ~/Hopdir (a drive on Windows)
```

`hopdir --help` lists every command, such as `ls`, `cp`, `put` and `access`.

## Run your own server

`hopdir-server` runs in Docker with a few lines of configuration: see [docs/self-hosting.md](docs/self-hosting.md) and [`deploy/`](deploy). Self-hosting is fully supported and free.

## Counting installations

Official releases, the iPhone, Apple TV and Android apps included, send a random installation id, the system and the version to Hopdir's server once a day, so we know how many people use Hopdir. Nothing else is sent: no account, no names, no files, and the address is not kept. Turn it off with `hopdir stats off`, the switch in the app's Settings, or `HOPDIR_NO_STATS=1`. Builds from source never send it.

## Contributing

Bug reports, fixes and measurements are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to run the checks before sending a change.

## Contact

Questions and support: [support@hopdir.com](mailto:support@hopdir.com). Report a security problem privately, as [SECURITY.md](SECURITY.md) explains, not in a public issue.

## License

The engine is licensed under the [Apache License 2.0](LICENSE-APACHE). The server, [`crates/coordinator`](crates/coordinator), is licensed under the [GNU Affero General Public License v3.0](LICENSE-AGPL). See [LICENSE](LICENSE).

"Hopdir" and the Hopdir logo are trademarks of the project's owner. A fork or a service built on this code needs its own name and logo.
