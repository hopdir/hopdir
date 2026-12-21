<p align="center">
  <img src="https://hopdir.com/favicon.svg" width="96" alt="Hopdir logo">
</p>

<h1 align="center">Hopdir</h1>

<p align="center"><b>Every folder on every computer, in one place.</b></p>

<p align="center"><a href="https://hopdir.com">hopdir.com</a></p>

---

Hopdir joins the folders on your Windows, macOS and Linux machines into one place. Files stay on the computer they live on and travel directly between your machines, encrypted, with no cloud copy in the middle.

This repository is Hopdir's engine: everything that touches your files and the network. You can read it, build it and run it yourself, including your own server.

## What is here

| Crate | What it does |
|---|---|
| [`proto`](crates/proto) | Wire protocol types, versioning and encoding ([spec](docs/protocol.md)) |
| [`net`](crates/net) | Peer-to-peer networking over QUIC (iroh): connections and streams |
| [`server`](crates/server) | Serving shared folders: file access, path safety, watcher, leases |
| [`cache`](crates/cache) | The encrypted on-disk block cache and metadata index |
| [`vfs`](crates/vfs) | The virtual file system and the mount on each OS |
| [`core`](crates/core) | The core the daemon and the apps are built on |
| [`daemon`](crates/daemon) | `hopdird`, the background service on each computer |
| [`ipc`](crates/ipc) | The daemon's local API (Unix socket / named pipe) |
| [`cli`](crates/cli) | `hopdir`, the command-line client |
| [`mcp`](crates/mcp) | Access for AI agents over MCP ([docs](docs/mcp.md)) |
| [`coordinator`](crates/coordinator) | `hopdir-server`: sign-in, discovery, the relay and the phone gateway |
| [`testnet`](crates/testnet) | Network simulation tests (Linux only) |

The desktop app (Windows and macOS), the iPhone, Android and Apple TV apps are built on this engine. They are not in this repository. Get them from [hopdir.com](https://hopdir.com) and the app stores.

## Run your own server

`hopdir-server` runs in Docker with a few lines of configuration: see [docs/self-hosting.md](docs/self-hosting.md) and [`deploy/`](deploy). Then sign in with `hopdir login --server <your url>`, or point the apps at it.

## Build

```bash
cargo build --release -p hopdir-cli -p hopdir-daemon   # hopdir and hopdird
cargo build --release -p hopdir-coordinator            # hopdir-server
```

The first `cargo` command reads `rust-toolchain.toml` and installs the pinned toolchain. To run the checks and send changes, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

The engine is licensed under the [Apache License 2.0](LICENSE-APACHE). The server, [`crates/coordinator`](crates/coordinator), is licensed under the [GNU Affero General Public License v3.0](LICENSE-AGPL). See [LICENSE](LICENSE).

"Hopdir" and the Hopdir logo are trademarks of the project's owner. A fork or a service built on this code needs its own name and logo.
