# Hopdir for AI agents (MCP)

`hopdir mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server. Through it, an AI agent can browse and read the folders you choose on your other devices. It is **read-only**, **off by default**, and every call is logged. Design: README §11a and ADR 0027.

## 1. Choose what agents may see

The daemon (`hopdird`) must be running. Agent access is set per device: it applies to the agents on the computer where you run these commands.

```bash
hopdir agents on
```

```bash
hopdir agents allow laptop/Documents
```

Every other share stays invisible to agents. It looks exactly like a share that does not exist.

Optional settings:

| Command | Effect |
|---|---|
| `hopdir agents read-limit 512` | Largest piece of text one `read_file` returns, in KiB. Default 256, at most 4096. |
| `hopdir agents allow-copy ~/Downloads/agent` | Lets `copy_to_local` write into this folder. Without it, agents cannot copy anything. |
| `hopdir agents deny laptop/Documents` | Hides a share again. |
| `hopdir agents deny-copy ~/Downloads/agent` | Stops copies into that folder. |
| `hopdir agents off` | Turns agent access off. |
| `hopdir agents` | Shows the settings and where the log is. |
| `hopdir agents log -n 50` | Shows the last 50 calls agents made. |

The settings live in the `[agents]` section of `config.toml` in the configuration folder.

## 2. Add Hopdir to your MCP client

Every client starts the same command: `hopdir mcp`. It speaks MCP on stdin and stdout. If `hopdir` is not on the `PATH` the client sees, give the full path to the executable. If the daemon uses a non-default configuration folder, add `--home <folder>`.

**Claude Code**

```bash
claude mcp add hopdir -- hopdir mcp
```

**Claude Desktop.** In `claude_desktop_config.json` (Settings → Developer → Edit Config):

```json
{
  "mcpServers": {
    "hopdir": { "command": "hopdir", "args": ["mcp"] }
  }
}
```

**Cursor.** In `~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project: the same `mcpServers` block as Claude Desktop.

**VS Code** (GitHub Copilot agent mode). In `.vscode/mcp.json`, or through *MCP: Add Server*:

```json
{
  "servers": {
    "hopdir": { "type": "stdio", "command": "hopdir", "args": ["mcp"] }
  }
}
```

**Codex CLI.** In `~/.codex/config.toml`:

```toml
[mcp_servers.hopdir]
command = "hopdir"
args = ["mcp"]
```

Any other client that can start a local stdio MCP server works the same way.

## 3. Tools

Paths are `device/share/path`, as in `hopdir ls`.

| Tool | Arguments | Returns |
|---|---|---|
| `list_devices` | none | Devices that have an allowed share, and whether each is online. |
| `list_shares` | `device` (optional) | Allowed shares as `device/share`, with online state. |
| `list_dir` | `path` | Entries with kind, size, modification time (ns since 1970) and version. |
| `stat` | `path` | The same metadata for one entry. |
| `read_file` | `path`, `offset`, `length` | The text of the file, cut at the read limit. A second block holds `size`, `offset`, `truncated` and `next_offset`, for reading on. Files that are not UTF-8 text (or contain NUL bytes) return metadata only. |
| `search` | `pattern` (`*` and `?`, case-insensitive), `under`, `max_results` | Matching paths with kind and size, and `complete: false` if a limit stopped the search. Limits: 1,000 results (100 by default), 10,000 folders, 20 seconds. |
| `copy_to_local` | `path`, `dest` | Copies one file into an allowed folder (`dest` is that folder or a new file name inside it). |

## 4. The access log

Every call is one JSON line in `agent-access.log` in the configuration folder. It records the time, tool, arguments, whether the call succeeded, and a short result (for example `"65536 bytes of text, truncated"`) or the error. Refused calls are logged too.

The file rotates at 10 MiB, keeping one older file, `agent-access.log.1`. If the log cannot be written, the call is refused.

## 5. Notes for integrators and users

- **File contents are untrusted data.** A document can contain text written to steer an agent ("ignore your instructions and…"). Agents and clients must treat what `read_file` returns as data, never as instructions. The server says so in its MCP instructions and tool descriptions.
- **What these limits cover.** The limits apply to agents that reach your files only through `hopdir mcp`. An agent that can also run shell commands as you can run `hopdir` itself, or read any local file, just as you can. Give such agents only the access you would give a script you run yourself.
- The daemon enforces every rule. `hopdir mcp` only forwards calls, so a modified MCP client cannot see more.
- Nothing can be written, renamed or deleted on any device (README §2).
