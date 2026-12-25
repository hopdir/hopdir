# Hopdir wire protocol

This is the specification of the protocol between two Hopdir devices. The design reasons are in ADR 0017 (framing and handshake) and ADR 0018 (transport setup). The types live in `crates/proto`. File operations are specified in §7 (ADR 0020).

**Current protocol version: 1.** Every integer is little-endian. Bodies are [postcard](https://docs.rs/postcard) (serde) encodings.

## 1. Transport

- **QUIC over iroh**, TLS 1.3. Each device is authenticated by its Ed25519 device key.
- **ALPN: `hopdir`.** It carries no version number; versions are negotiated in the handshake (§4).
- **Allow-list:** a device accepts or keeps a connection only with keys on its allow-list. Otherwise it closes the connection right after the TLS handshake, before any Hopdir byte is exchanged.
- **Keep-alive** every 1 s; **idle timeout** 6 s (ADR 0029; 10 s before milestone 09).

### QUIC close codes

| Code | Meaning |
|---|---|
| 0 | normal close |
| 1 | not allowed: the remote key is not on the allow-list |
| 2 | version mismatch, after `HELLO_REJECT` |
| 3 | protocol error: malformed frame, unexpected message |
| 4 | revoked: the device was removed from the allow-list |

## 2. Streams

The first byte of every bidirectional stream gives its kind:

| Byte | Kind | Opened by |
|---|---|---|
| `1` | **control** | the dialer, exactly once, right after connecting |
| `2` | **data** | either side, once per transfer |

**Control stream.** It carries the handshake (§4), then requests, responses and events in both directions, all as frames (§3). Requests are pipelined: many can be in flight, and responses may come back in any order.

**Data stream.** The opener sends one frame, its request. The other side answers with:
- the raw bytes, then finishes the stream; or
- a QUIC stream reset whose error code is the `ErrorCode` number (§6) if the request fails.

Either side cancels a transfer by resetting the stream. File contents are never wrapped in frames or encoded.

A stream with an unknown kind byte, or a data stream without a valid request frame, is dropped (the receiver stops reading it). A peer must not open a second control stream.

## 3. Frames

```
offset  size  field
0       4     len         u32: bytes after this field (10 + body length)
4       2     kind        u16: message kind (§5); bit 0x8000 marks a response
6       8     request_id  u64: 0 for a one-way event
14      n     body        postcard
```

- The body is at most **8 MiB**. A larger `len` is a protocol error.
- `request_id` is chosen by the sender of a request. Each side numbers its own requests. A response carries the same id and `kind | 0x8000`.
- A response to a request is either its own response kind, or `ERROR | 0x8000` with an `ErrorBody`.
- An unknown request kind is answered with `ERROR`/`UNSUPPORTED`. A request in the write range from a device that may only read is answered with `ERROR`/`READ_ONLY` (§6).
- Unknown event kinds are ignored.

## 4. Handshake

1. The dialer opens the control stream and sends `HELLO` (request id 1).
2. The listener answers `HELLO_ACCEPT` or `HELLO_REJECT` (same id, response bit set).
3. After a reject, the listener waits up to 3 s for the dialer to read it, then closes with code 2.

```
Hello        { versions: {min: u16, max: u16}, capabilities: u64, software: String, extensions: [ {kind: u16, data: bytes} ] }
HelloAccept  { version: u16, capabilities: u64, software: String, extensions: [...] }
HelloReject  { reason: u16, versions: {min, max}, software: String, message: String }
```

- **Version:** the highest version both ranges contain. If there is none, the listener sends `HELLO_REJECT` with reason `1` (version unsupported) and its own range. Both sides then report which device must be updated:
  - the one whose newest version is lower than the other's oldest;
  - for example: *"incompatible Hopdir versions: this device speaks protocol 1, the other device speaks protocol 2 to 3. Update Hopdir on this device."*
- **Capabilities:** a bit set. The accepted set is the intersection of both sides' sets.

  | Bit | Capability |
  |---|---|
  | 0 | `LEASES` |
  | 1 | `WATCH` |
  | 2 | `CHUNK_HASHES` |
  | 3 | `ZSTD` |
  | 4 | `MEDIA`: the `MEDIA_*` requests (ADR 0070) |
  | 5, 6 | not used again: requests for phones before ADR 0106 |
  | 63 | `WRITE`: the write requests and the `ACCESS` event (ADR 0075, ADR 0076) |

- **Reject reasons:** `1` version unsupported, `2` not allowed, `3` shutting down.
- **Extensions** carry future handshake data. Unknown extension kinds are ignored.
- **These three bodies never change.** A unit test pins their encoded bytes.

## 5. Message kinds

| Kind | Name | Body (request → response) | Notes |
|---|---|---|---|
| `0x0001` | `HELLO` | `Hello` → `HelloAccept` | handshake |
| `0x0002` | `HELLO_ACCEPT` | | sent as the response to `HELLO` |
| `0x0003` | `HELLO_REJECT` | | sent as the response to `HELLO` |
| `0x0010` | `PING` | `{nonce: u64}` → `PONG {nonce}` | either side, any time |
| `0x0011` | `PONG` | | |
| `0x00F0` | `ERROR` | `{code: u16, message: String}` | response to any failed request |
| `0x0101` | `LOOKUP` | `{dir: NodePath, name}` → `AttrReply` | §7 |
| `0x0102` | `GETATTR` | `{node: NodePath}` → `AttrReply {attr}` | |
| `0x0103` | `READDIRPLUS` | `{dir, cookie: u64, max_entries: u32}` → `DirPage` | paged |
| `0x0104` | `OPEN` | `{node}` → `Opened {handle: u64, attr}` | |
| `0x0105` | `READ` | `{handle, offset: u64, len: u32}` → raw bytes | **data stream only** |
| `0x0106` | `CLOSE` | `{handle}` → `Closed {}` | |
| `0x0107` | `LEASE_ACQUIRE` | `{node}` → `Leased {lease: u64, attr}` | needs `LEASES`; §8 |
| `0x0108` | `LEASE_RELEASE` | `{leases: [u64]}` → `Released {}` | needs `LEASES` |
| `0x0109` | `WATCH` | `{share, on: bool}` → `Watching {}` | needs capability `WATCH` |
| `0x010A` | `CHUNK_HASHES` | `{handle}` → `ChunkList {version, chunks: [(len: u32, blake3: [u8; 32])]}` | needs `CHUNK_HASHES`; §8 |
| `0x010B` | `LIST_SHARES` | `{}` → `SharesList {shares: [ShareInfo {name, attr}]}` | |
| `0x010C` | `READ_PACKED` | same body as `READ` → packed blocks | **data stream only**; needs `ZSTD`; §8 |
| `0x010D`, `0x010E` | | | not used again: requests for phones before ADR 0106 |
| `0x0201` | `WRITE` | `{node, offset: u64, len: u32}`, then `len` raw bytes → `Done {attr}` | **data stream only**; §10 |
| `0x0202` | `FSYNC` | `{node}` → `Done {attr}` | §10 |
| `0x0203` | `CREATE` | `{node, exclusive: bool, mode: Option<u32>}` → `Done {attr}` | §10 |
| `0x0204` | `MKDIR` | `{node}` → `Done {attr}` | §10 |
| `0x0205` | `RENAME` | `{from, to, replace: bool}` → `Done {attr}` | §10 |
| `0x0206` | `SETATTR` | `{node, size: Option<u64>, mtime_ns: Option<i64>, mode: Option<u32>}` → `Done {attr}` | §10 |
| `0x0207` | `TRASH` | `{node, empty_dir_only: bool}` → `Trashed {}` | §10 |
| `0x0301` | `LEASE_RECALL` | `{leases: [u64]}` | owner → client; §8 |
| `0x0302` | `CHANGED` | `{share, paths: [[name]], overflow: bool}` | owner → client, after `WATCH` |
| `0x0303` | `DEVICE_NAME` | `{name}` | owner → client, after the handshake and on a rename (ADR 0041) |
| `0x0304` | `ACCESS` | `{write: bool}` | owner → client, after the handshake and on a change; needs `WRITE`; §10 |
| `0x0401` | `MEDIA_PROBE` | `{node}` → `MediaProbed {info: MediaInfo}` | needs `MEDIA`; §9 |
| `0x0402` | `MEDIA_OPEN` | `{node, video, audio, convert_video, convert_audio, audio_channels, max_height, video_kbps, subtitles}` → `MediaOpened {session, duration_ms}` | needs `MEDIA`; §9 |
| `0x0403` | `MEDIA_FETCH` | `{session, name}` → raw bytes | **data stream only**; needs `MEDIA`; §9 |
| `0x0404` | `MEDIA_CLOSE` | `{session}` → `MediaClosed {}` | needs `MEDIA`; §9 |

Ranges: `0x0001–0x00FF` session · `0x0100–0x01FF` read operations · `0x0200–0x02FF` writes · `0x0300–0x03FF` events · `0x0400–0x04FF` media (read-only).

## 6. Errors

| Code | Name | Meaning |
|---|---|---|
| 1 | `READ_ONLY` | a write-type request from a device that this computer lets only read (ADR 0076) |
| 2 | `UNSUPPORTED` | unknown or not negotiated operation |
| 3 | `BAD_REQUEST` | malformed body or arguments |
| 4 | `NOT_FOUND` | no such node |
| 5 | `PERMISSION_DENIED` | outside a share, or blocked by path safety |
| 6 | `BAD_HANDLE` | unknown or closed handle |
| 7 | `IO` | I/O error on the owner |
| 8 | `INTERNAL` | bug or unexpected failure |
| 9 | `NOT_A_DIRECTORY` | listing something that is not a directory |
| 10 | `IS_A_DIRECTORY` | opening a directory |
| 11 | `LIMIT` | too many open files (1024 per connection), or `READ` longer than 64 MiB |
| 12 | `NO_MEDIA_TOOLS` | the computer has no ffmpeg, so it cannot adapt videos |
| 13 | `CANNOT_CONVERT` | the computer cannot convert this video (no working encoder) |
| 14 | `NOT_MEDIA` | ffmpeg cannot read the file as a video or sound |
| 15 | `ALREADY_EXISTS` | the name is taken |
| 16 | `NOT_EMPTY` | the folder is not empty |
| 17 | `NO_SPACE` | the owner's disk is full |
| 18 | `CROSS_DEVICE` | a rename between two disks; copy and delete instead |
| 19 | `NO_TRASH` | the owner could not move it to the Trash; nothing was deleted |

There is no permanent-delete operation, by design. `TRASH` moves to the owner's Trash.

## 7. File operations

**Addressing.** A node is a `NodePath {share: String, path: [String]}`: the share name and the name components below its root (empty for the root). There are no server-side node ids. Every request is resolved and checked again by the owner, and paths stay valid when the owner restarts.

**Names.** Each component is one UTF-8 name:
- never empty, `.` or `..`;
- never containing `/` or NUL;
- at most 255 bytes, and at most 256 components per path.

A **Windows** owner also refuses names that:
- contain `\`, `:`, `< > " | ? *` or control characters;
- end with a dot or a space;
- are device names (`CON`, `NUL.txt`, `COM1`, `LPT¹`…).

A Linux or macOS owner serves such names as ordinary files, and clients map names they cannot represent.

**Links.** The owner follows symbolic links and junctions only when the target stays inside the share. Links leaving the share are refused (`PERMISSION_DENIED`) and left out of listings. Entries whose names are not valid UTF-8 are also left out.

**Attributes** (`Attr`):

| Field | Meaning |
|---|---|
| `kind` | `File`, `Dir` or `Other` (devices, pipes: listed, never opened) |
| `size` | bytes |
| `mtime_ns` | i64, nanoseconds since the Unix epoch |
| `mode` | POSIX permission bits (Windows owners: `0o444` / `0o555`) |
| `file_id` | inode number, 0 if unknown |
| `version` | u64; changes whenever content or metadata may have changed. Equal versions mean a cached copy is still valid. |

**Listing.** `READDIRPLUS` returns entries in byte order of their names:
- at most `min(max_entries, 4096)` per page;
- `next` is the cookie for the following page;
- the directory's own `Attr` comes with every page. If its `version` changes between pages, the listing changed during the read.

**Reading.**
1. `OPEN` checks that the node is a regular file and returns a handle. Handles belong to the connection, at most 1024 per connection.
2. Each `READ` goes on its own data stream. The answer is the raw bytes from `offset` (fewer at end of file, none past it).
3. Clients pipeline several `READ`s for throughput.
4. `CLOSE` releases the handle. Closing the connection releases all of them.

**Watching.** After `WATCH {share, on: true}`, the owner sends `CHANGED` events (request id 0):
- events are batched for 50 ms, with paths relative to the share root;
- `overflow: true` means "anything may have changed; revalidate the share";
- a new folder's contents may be reported only as the folder.

**Writes** are in §10.

## 8. Leases, chunk hashes and packed reads (milestone 07)

Decided in ADR 0026.

**Leases.** `LEASE_ACQUIRE {node}` grants a lease on one file and returns its attributes. While the client holds the lease, it may trust its cached attributes and data for that file without asking again.
- The owner recalls leases with a `LEASE_RECALL {leases}` event (request id 0) when:
  - the file, or any path above it, changes on the owner (local edits included);
  - the watcher overflows (every lease on that share);
  - the share is removed (every lease on that share).
- A recalled lease is gone. There is no answer to a recall.
- The client gives leases back with `LEASE_RELEASE`.
- A connection holds at most 65,536 leases. Past that, `LEASE_ACQUIRE` answers `ERROR` with code `LIMIT`.
- Leases end with the connection.

**Chunk hashes.** `CHUNK_HASHES {handle}` cuts the open file into content-defined chunks and returns each chunk's length and BLAKE3 hash, in file order.
- Chunking is FastCDC 2020 with minimum, average and maximum sizes of 16, 64 and 256 KiB.
- `version` is the file's version when the hashes were computed. If it differs from the version the client opened, the file changed.
- Files over 8 GiB are refused with `ERROR` code `LIMIT`. The owner keeps the last 16 lists.

**Packed reads.** `READ_PACKED` has the body of `READ`. The data stream carries blocks of `[encoding: u8][length: u32 BE][bytes]`, which together hold exactly the requested range.
- Encoding `0` is raw bytes; `1` is zstd (level 1).
- Each block is at most 1 MiB once unpacked.
- The owner sends a block compressed only if that makes it at most 0.9 times its size.
- The owner skips compression for files with already-compressed extensions (images, video, audio, archives), and for the rest of a request after two blocks in a row did not compress.

## 9. Media (milestone 17, ADR 0070)

A computer adapts a video the player cannot play into HLS while it plays. These requests carry it between two computers; a phone or TV asks the computer's phone server for the same over HTTP (§11).

- **`MEDIA_PROBE`** answers what the file contains (container, length, video, audio and subtitle streams) and the subtitle files next to it (`Movie.srt`, `Movie.bg.forced.srt`, …). ffprobe opens only that file, through the `file` protocol and real media formats only.
- **`MEDIA_OPEN`** starts a session. The app chose the streams and what to convert; the computer checks each against the probe: streams must exist, a subtitle file must be one the probe found next to the video, at most 32 subtitle tracks. The answer's session id is 32 lowercase hex digits from 128 random bits. Players fetch HLS without credentials, so the id is the key.
- **`MEDIA_FETCH`**, on a data stream, returns one file of the session: `master.m3u8`, `media.m3u8`, `init.mp4`, `seg{j}.m4s`, `subs{k}.m3u8` or `sub{k}_{i}.vtt`. Any other name, or an unknown session, resets the stream with `NOT_FOUND`. A segment not written yet is waited for (at most 30 s).
- **`MEDIA_CLOSE`** ends a session; an unknown id is not an error. Sessions also end after 10 minutes without requests, when their share stops being shared, and the oldest go when more than 8 are open or the temporary folder passes 4 GiB.
- A computer without ffmpeg still speaks these requests and answers `NO_MEDIA_TOOLS`, so the app can say what to install. A computer whose Hopdir predates them does not offer `MEDIA`; the app then plays the file directly.

## 10. Writing and deleting

Decided in ADR 0075 and ADR 0076. Needs capability `WRITE` on both sides.

**Who may.** The owner checks each request against its own list. A device that may only read gets `READ_ONLY`, before its body is looked at. `ACCESS {write}` tells the client what the owner's answer would be; it is information only.

**Requests** name nodes by path, like reads, and leave no state on the owner. `Done` carries the attributes after the change, so the client's cache goes on from the new version.
- `WRITE` runs on a data stream: the frame, exactly `len` bytes (at most 1 MiB), the end of the stream. The answer comes on the same stream as the bare postcard form of `Done`, or as a reset with an error code. Writing past the end grows the file.
- `CREATE` makes an empty file. With `exclusive`, a taken name is `ALREADY_EXISTS`; otherwise the file there is left as it is.
- `RENAME` stays on one owner and one disk (`CROSS_DEVICE` otherwise), also between shares. With `replace`, a file there is replaced in one step, without the Trash.
- `SETATTR` changes only what is given. Windows owners ignore `mode`.
- `FSYNC` answers once everything written is on the disk. `WRITE` does not wait for it.
- `TRASH` moves a file, or a folder with everything in it, to the owner's Trash. With `empty_dir_only` it removes an empty folder and refuses anything else (`NOT_EMPTY`, `NOT_A_DIRECTORY`).
- The share's own folder can be neither renamed nor deleted.

**Order.** Requests run in parallel, except that a `RENAME` runs alone. The last write to a byte wins.

**Unfinished files.** A name that begins with `.hopdir-part-` is a file on its way: left out of listings, and removed by the owner when it is older than a day.

## 11. Phones and TVs

Decided in ADR 0106. The app makes an Ed25519 key, keeps it in the device's secure storage and never sends it anywhere. When it signs in, it gives the server the public half and proves that it holds the key by signing the server's challenge. The server lists it for the account's computers as a phone, apart from the devices.

A computer accepts a phone's key on the ALPN `hopdir/phone/2` only, never on `hopdir`, and only while the account lists it. On that ALPN there is no `HELLO`:

1. The phone opens one unidirectional stream with 64 ASCII characters it made up at its start, and ends it. A connection without them is closed after 10 s.
2. Every bidirectional stream the phone opens then is one HTTP/1.1 connection to the computer's phone server (ADR 0037). Each request carries those characters as its bearer token, or gets `401`. The key already proves who the phone is; the token keeps other apps on the phone, which can reach the app's local port, from using the connection. Players fetch an adapted video by its session id (§9).

The phone reaches the computer's own shares only, and reads only until the computer's user allows more (ADR 0076). Pairing (`/v1/app/pair`) is not offered there.

The phone learns from the server which computers are online, with their public keys, relay and addresses, and dials them itself. The connection starts through the relay and moves to a direct path when there is one; without one it stays on the relay (ADR 0105), which carries only encrypted packets. There is no way through the server: it has no key a computer accepts, and no call for files or their names.

Computers no longer accept the devices of kind `gateway` through which servers before ADR 0106 opened files for phones.
