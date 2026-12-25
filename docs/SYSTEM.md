# Message Router - system documentation

This document describes how Message Router works inside: the processes, the trust model, the UDP protocol byte by
byte, the delivery engine, the web admin and the storage. It is meant for developers and for administrators who need
to understand or troubleshoot the system. Installation and day-to-day use are described in the
[README](../README.md); this document links to it instead of repeating every setting.

All constants, limits and timeouts below are taken from the source code (version 1.5.5). Where a value lives is named
as `File.cs: Member` so it can be checked quickly.

Contents

1. [Overview and architecture](#1-overview-and-architecture)
2. [Identities and trust](#2-identities-and-trust)
3. [The UDP protocol](#3-the-udp-protocol)
4. [Message delivery engine](#4-message-delivery-engine)
5. [Groups and send rights](#5-groups-and-send-rights)
6. [DNS discovery of the server](#6-dns-discovery-of-the-server)
7. [Client self update, alarm sound and release signatures](#7-client-self-update-alarm-sound-and-release-signatures)
8. [Web admin](#8-web-admin)
9. [Support mail, daily report and Pushover](#9-support-mail-daily-report-and-pushover)
10. [Storage](#10-storage)
11. [Configuration and logging](#11-configuration-and-logging)
12. [Security considerations and known limits](#12-security-considerations-and-known-limits)

---

## 1. Overview and architecture

Message Router delivers short popup messages to Windows users. A message is addressed to users (UPN) or groups; the
server keeps it, pushes it to **every computer the user is logged on to**, records per computer when it arrived and
when it was closed, and closes it on the user's other computers once the user confirmed it on one of them.

### 1.1 Components

| Component | Project / file | Runs as | Purpose |
|---|---|---|---|
| **Server** | `src/MessageRouter.Server` -> `MessageRouterServer.exe` | Windows service `MessageRouter` (or `run` in a console) | UDP server, delivery engine, SQLite store, HTTPS web admin, daily report, administrative CLI |
| **Client** | `src/MessageRouter.Client` -> `MessageRouter.exe` (WinForms, assembly name `MessageRouter`, so its `OriginalFilename` is `MessageRouter.dll`) | per logged-on user, tray icon, portable (no installer needed) | registers the user, shows popups, reports arrival and confirmation, optional sending, self update |
| **Sender CLI** | `src/MessageRouter.Send` -> `mrsend.exe` | on demand (scripts, monitoring, the MailRouter executor) | registers as a *sender*, sends messages, queries delivery state |
| **Shared library** | `src/MessageRouter.Shared` | linked into all three | packet codec, crypto, protocol messages, `ServerLink`, DNS discovery, update signature, SMTP sender, markup, logging |
| Scripts / tools | `install-server.ps1`, `install-client.ps1`/`.cmd`, `executor/send-popup.ps1`, `build.ps1`, `tools/sign-release.cs`, `tools/sign.ps1`, `tools/new-signing-certificate.ps1` | admin / build machine | installation, client roll-out, mail-to-popup bridge, build, release signing, Authenticode signing with an own certificate |

All three programs are .NET 10 (`net10.0-windows`), published as self-contained single files by `build.ps1`.

```mermaid
flowchart LR
    subgraph Server["MessageRouterServer.exe (service MessageRouter)"]
        RS["RouterServer<br/>UDP 47800"]
        ENG["Delivery engine<br/>(Tick)"]
        DB[("messagerouter.db<br/>SQLite")]
        WEB["WebAdmin<br/>HTTPS 47843"]
        REP["ReportService"]
        FILES["groups.json / client-send.json<br/>access.txt / update / sound"]
        RS --- DB
        ENG --- DB
        WEB --- DB
        REP --- DB
        RS --- FILES
        WEB --- FILES
    end
    C1["MessageRouter.exe<br/>(user A, PC 1)"] <-- "UDP, AES-256-GCM" --> RS
    C2["MessageRouter.exe<br/>(user A, PC 2)"] <-- "UDP, AES-256-GCM" --> RS
    S["mrsend.exe<br/>(scripts)"] -- "UDP, AES-256-GCM" --> RS
    B["Browser<br/>(admin)"] -- "HTTPS + Kerberos/NTLM" --> WEB
    REP -- "SMTP" --> M["Mail server"]
    C1 -- "SMTP (log to support)" --> M
    DNS["DNS: SRV _mrouter._udp / TXT MESSAGEROUTER="] -.-> C1
```

### 1.2 Server process

`Program.cs` (`Cli.Run`) is the entry point. Without arguments and not interactive, or with `service-run`, it runs as
the Windows service (`Service.cs: RouterService`). `ServerHost.RunLoopAsync` is the main loop:

1. `ServerHost.Create`: runs `Admin.Init` if `server.json` is missing, loads `ServerConfig`, opens `FileLog`, loads or
   creates the server key (`server.key`, DPAPI machine scope), opens the database and builds `RouterServer`.
2. `ServerHost.RunAsync`: synchronises the firewall rules (when running with administrator rights and
   `"firewall": true`), starts the web admin if `web.port > 0` (a failure is logged, the UDP server still runs), then
   runs `RouterServer.RunAsync`.
3. A restart request from the web admin (`RequestRestart`, used by "Apply" after saving `server.json` and by
   `POST /api/restart`) cancels a linked token; the loop disposes everything and starts again with the new
   configuration. Service stop cancels the outer token.

`RouterServer.RunAsync` starts three long-running tasks:

| Task | What it does |
|---|---|
| `ReceiveLoop` | `ReceiveFromAsync` into a 64 KiB buffer; every packet is handled by `HandlePacket` **under the server lock** (`_gate`). |
| `EngineLoop` | waits on the `_wake` semaphore for at most 1000 ms, then runs `Tick(now)` under the same lock. |
| `ReportService.RunAsync` | a `PeriodicTimer` of 1 minute that sends the daily report when due. |

Because packet handling and the engine share one lock, server state changes are serialised. The web admin runs on
Kestrel threads; it uses the database directly (`Db` has its own lock) and takes `RouterServer.Gate` for operations
that touch the engine (`SendFromWeb`, deleting inactive clients). The access list (`AccessList`) has its own timer
(every 5 s) to re-read `access.txt` and refresh DNS names.

Service installation (`ServiceControl.Run("install")`): `sc create MessageRouter binPath= "<exe>" service-run --data
"<dir>" start= auto`, description, failure actions `restart/5000/restart/10000/restart/60000` with reset after
86400 s. An optional service account gets full control of the data folder.

### 1.3 Client process

`MessageRouter.exe` (`Program.Main`):

- `--configure`, `--autostart`, `--exit`, `--help` run the command-line setup (`Setup.cs`) and exit (no UI).
- `--reset-server-key` deletes `server.pin` and exits.
- Otherwise it takes a per-session mutex `Local\MessageRouterClient-<first 16 hex digits of SHA-256(lower-case data
  folder)>`, so each user session runs one client per data folder. A client started by a self update (`--wait-pid`)
  waits up to 30 s for the mutex.
- `TrayApp` (UI thread) owns the tray icon, popups, history, send window, alarm player, an hourly history prune timer
  and a 30 s timer that retries a pending update installation.
- `ClientCore` runs the network loop on a background task (`Loop`): connect, register / heartbeat, sync sound,
  rights, support mail and update offer. Events are posted to the UI thread through its `SynchronizationContext`.
- `ServerLink` has its own receive task; unsolicited server packets (`deliver`, `dismiss`) are raised as events.
- `Updater` downloads updates on background tasks.
- The named event `Local\MessageRouterClient-Exit` lets `MessageRouter.exe --exit` (installer) end all clients of the
  session cleanly.

### 1.4 Sender process

`mrsend.exe` is a one-shot command: load or create its key, connect (`ServerLink.ConnectAsync`), send `register`
(every time, silently), then `send` / `query`, optionally poll `query` every 1.5 s for `--wait` seconds, exit with a
code (0 ok, 1 usage, 2 error, 3 not approved, 4 not delivered in time).

`mrsend prtg` (`Prtg.cs`, since 1.6.2; guide: [PRTG.md](PRTG.md)) is `send` for the *Execute Program* notification of PRTG.
PRTG inserts sensor values into the command line, and quotes in them would break the normal argument splitting. The
command therefore parses the raw command line (`GetCommandLineW`): a value reaches up to the next known option, `--message`
takes the whole rest, an unknown option before it is an error. `Prtg.Compose` builds title, escaped markup text, severity
and display time from the status (English and German names); "Down ended (now: ...)" is shown as the end of the problem. Unresolved placeholders (`%device`, the test button of
PRTG) give a fixed test text. The protocol is unchanged.

### 1.5 Data folders (summary)

| Program | Folder | Details |
|---|---|---|
| Server | `%ProgramData%\MessageRouter`, or `--data`, or environment variable `MR_DATA` | [10.1](#101-server-data-folder) |
| Client | `%LOCALAPPDATA%\MessageRouter` (or `--data`), plus `MessageRouter.json` next to the EXE | [10.3](#103-client-data-folder) |
| mrsend | `%LOCALAPPDATA%\MessageRouter\sender` (or `dataDir` in `mrsend.json` / `--data`), plus `mrsend.json` next to the EXE | [10.4](#104-mrsend-files) |

---

## 2. Identities and trust

### 2.1 Key pairs

Every party owns one long-term **ECDH P-256** key pair (`Crypto.cs: KeyPair`). There are no certificates and no
session keys; the packet key of a client/server pair is derived from the two long-term keys (see
[3.3](#33-cryptography)).

| Party | File | Protection |
|---|---|---|
| Server | `<server data>\server.key` | DPAPI, `LocalMachine` scope; the data folder is restricted to Administrators and SYSTEM (`Admin.SecureDataDir`) |
| Client | `%LOCALAPPDATA%\MessageRouter\client.key` | DPAPI, `CurrentUser` scope |
| Sender | `<sender data>\sender.key` | DPAPI, `CurrentUser` scope (of the account that runs mrsend) |

The file content is `ProtectedData.Protect(PKCS#8 private key, entropy "MessageRouter key v1", scope)`, written via a
`.tmp` file and an atomic move. The key is created on first use (`KeyPair.LoadOrCreate`). Because the client key
lives in the user profile, **one client key = one user on one computer**; a user with three computers has three keys
(three registrations).

### 2.2 Key ids and fingerprints (`Crypto.cs: Fingerprint`)

| Name | Definition | Where it is used |
|---|---|---|
| Public key | SubjectPublicKeyInfo (DER), 91 bytes for P-256 | `HelloReply`, `SealedWithKey`, `registrations.public_key` |
| **Key id** | first 16 bytes of SHA-256(SPKI) | in every `Sealed` packet; as 32 upper-case hex digits it is the primary key `registrations.key_id` |
| **Short id** | first 8 bytes of the key id, 16 upper-case hex digits | shown in lists, `MessageRouterServer approve <ID>` (prefix match on `key_id`) |
| **Fingerprint** | full SHA-256(SPKI), 64 hex digits grouped by 4 (`AB12 CD34 ...`) | `MessageRouterServer fingerprint`, `server.pin`, `serverFingerprint` settings; comparisons ignore separators and case (`Fingerprint.Normalize`) |

### 2.3 Server pin (trust on first use)

The client and mrsend check the server key in `ServerLink.ConnectAsync`:

1. If `serverFingerprint` is configured (client: `MessageRouter.json` / `client.json`; mrsend: `mrsend.json` or
   `--fingerprint`), the server key must match it.
2. Otherwise, if the pin file exists (`server.pin` in the data folder), the key must match the fingerprint stored
   there.
3. Otherwise the key is accepted and its fingerprint is written to the pin file (trust on first use).

A mismatch throws `ServerKeyMismatchException`. The client shows a security warning balloon, logs the error and
retries only every 300 s; mrsend exits with code 2. The pin is removed by `MessageRouter.exe --reset-server-key`, by
`--configure --scope user` when the server endpoint really changes, and by `mrsend configure --server`.
`--configure --scope machine` cannot reach the data folders of the other users: when it changes server or port it
writes a new random `serverKeyReset` value into `MessageRouter.json`; each client that sees a value it has not seen
before (remembered in `server.pin.reset`) deletes its `server.pin` once at start. DNS discovery
never changes the pin (see [6](#6-dns-discovery-of-the-server)).

### 2.4 Registration and approval

A key becomes known to the server through a `register` message, which is the only message sent in a
`SealedWithKey` packet (it carries the public key). The server stores a row in `registrations` with `kind`
(`client` or `sender`), `identity`, `machine`, `os_user` and `status`:

| Status | Meaning |
|---|---|
| `pending` | new key, waits for an administrator (`MessageRouterServer approve <ID>`, web admin *Registrations*) |
| `approved` | may use the functions of its kind |
| `rejected` | refused; the key keeps getting `status: rejected` |

- **Identity**: clients report the UPN of the logged-on user (`Identity.CurrentUpn`: `GetUserNameExW(NameUserPrincipal)`,
  fallbacks `USERNAME@USERDNSDOMAIN`, then `USERNAME@COMPUTERNAME`, all lower case). Senders report the configured
  sender name (`--name`, `name` in `mrsend.json`, default `username@computername`). The server strips control
  characters and cuts identity, machine and Windows account to 200 characters; client identities are lower-cased.
- **Auto approval**: a new **client** whose UPN matches one of the `autoApprove` wildcard patterns in `server.json`
  is approved at once. Senders are never auto-approved.
- **Flood limit**: when 5000 or more registrations are pending, new keys are dropped without an answer.
- **Identity change**: if a known key registers with a different identity or kind, its status goes back to
  `pending` (a `rejected` key stays `rejected`) and the warning `Key <ID> now registers as ...` is logged. A change of
  only machine name or Windows account is stored without a new approval.
- **Deletion**: `MessageRouterServer delete <ID>`, the web admin, or automatic deletion of clients without contact for
  `inactiveClientDays` (default 90). A deleted key that talks again gets `UnknownKey` and registers anew as
  `pending` (unless auto-approved).

The UPN is **claimed by the client** and confirmed only by the administrator's approval; it is not verified with
Kerberos. The approval decision is what binds a key to a user.

---

## 3. The UDP protocol

### 3.1 Transport

| Item | Value | Source |
|---|---|---|
| Server port | UDP 47800 (`port` in `server.json`) | `Protocol.DefaultPort` |
| Server bind address | `listen`, default `::` (dual-stack IPv4 + IPv6); `0.0.0.0` = IPv4 only; or one address | `ServerConfig.Listen` |
| Client / sender port | dynamic (port 0), one socket per `ServerLink`; the client reports it in `register` / `heartbeat` because the server pushes to it | `Net.CreateUdpSocket(0)` |
| Socket | IPv6 dual-mode socket, falls back to IPv4 if IPv6 is not available; `SIO_UDP_CONNRESET` off (ICMP port unreachable must not break the receive loop on Windows); receive buffer at least 1 MiB | `Net.CreateUdpSocket` |
| Max packet size | 60,000 bytes (sender refuses to build larger packets, receiver drops them) | `PacketCodec.MaxPacketSize` |
| Receive buffer per read | 65,536 bytes | `ReceiveLoop` |
| Name resolution | `host`, `host:port`, IPv4, `[IPv6]:port`; A and AAAA, IPv4 addresses tried first | `Net.ResolveAsync`, `Net.SplitHostPort` |
| IPv4-mapped IPv6 | normalised to IPv4 for endpoints and logs | `Net.Normalize` |

Packets larger than the path MTU are fragmented by IP. Chunked transfers (sound, update) use 768-byte chunks so that a
chunk packet stays below a typical 1500-byte MTU (768 bytes become 1024 Base64 characters in JSON). The send rights
(`rightsGet`) come in pages of about 700 bytes of names for the same reason (since 1.5.17; before, a group like
`*` with all users made one large answer that networks dropping fragments never delivered - the client kept its old
rights). The client joins the pages and discards them when the hash changes in between.

Local addresses reported by clients (`Net.LocalAddresses`): unicast addresses of interfaces that are up, not
loopback, no IPv6 link-local or multicast, no IPv4 169.254.x.x. The server keeps at most 32 that parse as IP
addresses.

### 3.2 Packet layout

Every packet starts with the 4-byte magic `MRT1` (ASCII `4D 52 54 31`), a kind byte and a direction byte.
Multi-byte integers are big-endian.

**Kinds** (`Packet.cs: PacketKind`) and **directions** (`Direction`):

| Kind | Value | Encrypted | Sent by |
|---|---|---|---|
| `Hello` | `0x01` | no | client / sender |
| `HelloReply` | `0x02` | no | server |
| `SealedWithKey` | `0x03` | yes (carries the sender's public key in clear) | client / sender (only for `register`) |
| `Sealed` | `0x04` | yes (carries the 16-byte key id) | both |
| `UnknownKey` | `0x05` | no | server |

| Direction | Value |
|---|---|
| `ToServer` | `0x00` |
| `ToClient` | `0x01` |

Any other direction value makes the packet invalid. The server only processes `ToServer` packets, `ServerLink` only
`ToClient` packets, so a packet cannot be reflected back to its sender.

#### Hello (client -> server, 128 bytes)

| Offset | Length | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `MRT1` |
| 4 | 1 | kind | `0x01` |
| 5 | 1 | direction | `0x00` |
| 6 | 122 | padding | zero bytes |

The receiver requires a length of **at least 128 bytes** (`HelloSize`). The padding makes the request larger than the
answer, so the only unauthenticated request cannot be used for UDP amplification.

#### HelloReply (server -> client)

| Offset | Length | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `MRT1` |
| 4 | 1 | kind | `0x02` |
| 5 | 1 | direction | `0x01` |
| 6 | n | server SPKI | DER SubjectPublicKeyInfo (91 bytes for P-256, so the packet is 97 bytes) |

Accepted total length: 30 to 518 bytes (`6 + 512`).

#### SealedWithKey (client/sender -> server: `register`)

| Offset | Length | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `MRT1` |
| 4 | 1 | kind | `0x03` |
| 5 | 1 | direction | `0x00` (the codec allows `0x01`, but only the server accepts this kind) |
| 6 | 2 | SPKI length L | 26 to 512, big-endian |
| 8 | L | sender SPKI | the sender's public key |
| 8+L | 12 | nonce | random |
| 20+L | c | ciphertext | AES-256-GCM of the JSON message |
| 20+L+c | 16 | tag | GCM tag |

Associated data (AAD) = bytes 0 to 19+L (everything up to and including the nonce). The receiver computes the key id
from the SPKI in the packet. Minimum length = header + 16 (tag).

#### Sealed (both directions: every other message)

| Offset | Length | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `MRT1` |
| 4 | 1 | kind | `0x04` |
| 5 | 1 | direction | `0x00` to the server, `0x01` to the client |
| 6 | 16 | key id | key id of the **client / sender** key, in both directions |
| 22 | 12 | nonce | random |
| 34 | c | ciphertext | AES-256-GCM of the JSON message |
| 34+c | 16 | tag | GCM tag |

AAD = bytes 0 to 33 (34-byte header). Minimum length 50 bytes.

#### UnknownKey (server -> client)

| Offset | Length | Field | Value |
|---|---|---|---|
| 0 | 4 | magic | `MRT1` |
| 4 | 1 | kind | `0x05` |
| 5 | 1 | direction | `0x01` |
| 6 | 16 | key id | the key id the server does not know |

Exactly 22 bytes. Sent in answer to a `Sealed` packet whose key id is not in `registrations`. The client ignores it
unless the key id is its own; then it registers again (`ServerLink.UnknownKey` event -> `ClientCore._needRegister`).
mrsend always registers before each command, so it does not need the event.

### 3.3 Cryptography

**Packet key** (`Crypto.cs: PacketKeys.Derive`), the same on both sides:

```
shared  = ECDH-P256(own private key, peer public key)            raw secret agreement (32 bytes)
salt    = SHA-256(clientSpki || serverSpki)                       client key first, always
info    = "MessageRouter packet key v1"                           ASCII
key     = HKDF-SHA256(IKM = shared, salt, info, length = 32)      AES-256 key
```

- The server derives it from the SPKI in a `SealedWithKey` packet, or from `registrations.public_key` for `Sealed`
  packets, and caches it per key id (`RouterServer._packetKeys`).
- The client / sender derives it right after `HelloReply` (`ServerLink.ConnectAsync`).
- The peer key must be a 256-bit key; anything else throws.
- One key is used for **both directions** for the whole lifetime of the two long-term keys. There is no rekeying and
  no forward secrecy.

**Encryption** (`PacketCodec.Seal` / `SealWithKey` / `Open`):

- AES-256-GCM, 12-byte nonce from `RandomNumberGenerator` per packet, 16-byte tag.
- AAD = the clear header including the nonce, so kind, direction, key id or SPKI cannot be changed without the tag
  failing. The direction byte in the AAD keeps a client's packet from being accepted as a server packet and vice
  versa, although both use the same key.
- A packet whose tag does not verify is dropped silently (server logs `packet cannot be decrypted` at DEBUG).

### 3.4 Message envelope

The plaintext of every sealed packet is **one JSON object** in UTF-8 (`Protocol.cs: ProtoMsg`), serialised with
System.Text.Json source generation (`ProtoJson`):

- property names in camelCase; `null` values are omitted;
- enums as strings with their C# names (`"severity": "Critical"`);
- `byte[]` as Base64;
- the default encoder: all non-ASCII characters and HTML-sensitive characters (`<`, `>`, `&`, `'`, `+`) are written
  as `\uXXXX` escapes (6 bytes per character);
- a polymorphic **type discriminator `"t"`** written first.

Common fields of every message:

| Field | Type | Meaning |
|---|---|---|
| `t` | string | message type (discriminator, see [3.7](#37-message-types)) |
| `id` | string | random id, 12 random bytes as 24 lower-case hex digits (`Protocol.NewId`); unique per message, used for replay protection and to match answers |
| `re` | string, optional | in an answer: the `id` of the request |
| `ts` | integer | sender's clock, Unix time in milliseconds |

Example (a `deliver` message):

```json
{"t":"deliver","msgId":"0123456789abcdef","from":"monitoring","title":"Disk full","text":"Gr\u00FC\u00DFe",
 "format":"markup","severity":"Critical","timeoutSeconds":0,"sentAt":1765790000000,"recipient":"max@example.com",
 "id":"922da7043158b557d6ca2a5e","ts":1765790000123}
```

An object that does not parse, or has an unknown `t`, is dropped (`ProtoMsg.FromBytes` returns null).

### 3.5 Replay protection and clock skew

`ReplayGuard` runs on the server (one guard for all keys, keyed by `<key id hex>/<id>`) and in every `ServerLink`
(key `srv/<id>`):

- `|now - ts|` must be at most **600 s** (`Protocol.MaxClockSkewSeconds`); otherwise the packet is dropped
  (`ReplayResult.ClockSkew`; the server logs `clock differs by more than 600 s - packet dropped` as a warning).
- `id` must be 1 to 64 characters, and each (key, id) pair is accepted **once**. Seen entries are kept for
  `2 x 600 s` after arrival; the table is pruned every 30 s, and every second while it holds more than 500,000
  entries (never a full scan per packet).
- The check runs **after** successful decryption, so only authentic packets reach it.
- **Exception: chunk requests** (`updateGet`, `soundGet`) are not entered in the replay table. They are read-only and
  idempotent, and one client update download alone sends about 65,000 of them. The server checks only the clock
  window and that the packet comes from the **IP address this key used last** (its last heartbeat or request), so a
  recorded chunk request cannot be replayed with a forged source address to flood someone else.

`StatusMsg.serverTime` carries the server clock, but the client does not use it; clocks must be synchronised (domain
time sync is enough).

### 3.6 Request / response, retries and duplicates

**Connect** (`ServerLink.ConnectAsync`): resolve the server name, send `Hello` to **all** resolved addresses at once,
wait 700 ms; repeat up to 4 times with waits of 700, 1400, 2100 and 2800 ms (about 7 s in total). The first
`HelloReply` wins; its source endpoint becomes the server endpoint for the rest of the link. Then the pin check and
the key derivation.

**Requests** (`ServerLink.RequestAsync<T>`): the request packet is built **once** and sent again unchanged on each
retry (same `id`, same nonce). Defaults: 4 attempts, first timeout 800 ms, doubling, at most 5000 ms per wait:

| Attempts | Waits (ms) | Total |
|---|---|---|
| 4 (default) | 800, 1600, 3200, 5000 | 10.6 s |
| 3 (`received` ack) | 800, 1600, 3200 | 5.6 s |
| 6 (sound and update chunks) | 800, 1600, 3200, 5000, 5000, 5000 | 20.6 s |
| 2, first 400 ms (`bye` at exit) | 400, 800 | 1.2 s (the caller waits at most 1.5 s) |

An answer is matched by `re`. If it has the expected type it is returned; an `ack` with `ok: false` becomes a
`ServerErrorException` (unless the caller asked for `AckMsg`, then the negative ack is returned); any other type is an
`IOException`. No answer after the last attempt: `TimeoutException`. `Post` sends without waiting (not used by the
current programs).

**Duplicates on the server**: every answer the server sends (`RouterServer.Answer`) is cached as the finished packet
under `<key id>/<request id>` for `2 x 600 s`. When a request arrives again (a retry because the answer was lost),
`ReplayGuard` reports a replay and the server **re-sends the cached answer** without executing the request again. So
`send` never creates a message twice and `closed` never counts twice. Expired entries are swept once a minute.
Chunk answers (`updateChunk`, `soundChunk`) are **not** cached: a repeated chunk request is simply answered again
(see [3.5](#35-replay-protection-and-clock-skew)), which keeps memory small while many clients download an update.

**Unsolicited packets** from the server (`deliver`, `dismiss`) have no `re`; `ServerLink` raises them as
`Unsolicited`. A sealed packet with a `re` that matches no pending request is dropped.

### 3.7 Message types

Direction: C = client (`MessageRouter.exe`), S = sender (`mrsend.exe`), Srv = server. "Approved" means the key's
registration has status `approved`. If the server refuses a request, the answer is `ack` with `ok: false` and an
error text such as `not yet approved - on the server: MessageRouterServer approve <ID>`, `rejected by the
administrator` or `a Client is not allowed to <what>`.

| `t` | Direction | When | Fields (besides `t`, `id`, `re`, `ts`) | Answer |
|---|---|---|---|---|
| `register` | C, S -> Srv, **only in `SealedWithKey`** | client: after every (re)connect and after `UnknownKey`; mrsend: before every command | `kind` (`client`/`sender`), `identity` (UPN or sender name), `machine` (FQDN), `osUser` (`DOMAIN\user`), `instanceId` (24 hex, random per client start; mrsend: new per run), `port` (client's UDP port; mrsend 0), `addresses` (client's local IPs), `version` (program version), `silencedUntil` (ms, end of *Silence for …*, 0 = none; since 1.5.14) | `status`; `ack ok:false "identity missing"` if the identity is empty; no answer if 5000 registrations are pending. A `register` in a `Sealed` packet is ignored, any other message in a `SealedWithKey` packet too. |
| `heartbeat` | C -> Srv | every `heartbeatSeconds` (default 25), and at once when the user starts or ends a silence | `instanceId`, `port`, `addresses`, `silencedUntil` (as in `register`) | `status` (for every status) |
| `status` | Srv -> C, S | answer to `register` / `heartbeat` | `status` (`pending`/`approved`/`rejected`), `text` (shown to the user for pending/rejected), `heartbeatSeconds`, `soundHash` (SHA-256 hex of the alarm sound), `soundSize` (bytes), `soundExt` (`wav`/`mp3`), `serverTime` (ms), and for approved clients only: `sendRights` (hash of the user's send rights, absent = may not send), `updateVersion`, `updateHash` (SHA-256 hex), `updateSize` (bytes), `updateSignature` (Base64 release signature), `supportMail` (hash of the support mail settings, absent = none), `pushover` (stamp of the user's Pushover settings, absent = not offered), `updateSpreadSeconds` (`clientUpdateSpreadMinutes x 60`, 0 if no update), `endSilence` (true: an administrator ended this client's silence - repeated until the client reports `silencedUntil` 0; also sent unsolicited, the only unsolicited use of `status`) | - |
| `bye` | C -> Srv | client exits while online | `instanceId` | `ack` (always ok; the session is set offline only if it belongs to the sending key) |
| `deliver` | Srv -> C (unsolicited) | delivery engine, repeated until `received` | `msgId` (16 hex), `from` (sender label, or sender name / UPN / `web:<account>`), `title` (optional), `text`, `format` (`markup`/`plain`), `severity` (`Low`/`Medium`/`High`/`Critical`), `timeoutSeconds` (display time, 0 = until confirmed), `sentAt` (ms, creation time on the server), `recipient` (UPN the message was resolved to) | client answers with a separate `received` request |
| `received` | C -> Srv | on every `deliver` (also duplicates) | `msgId`, `instanceId` | `ack` (approved clients; ignored unless the session belongs to the key) |
| `closed` | C -> Srv | popup closed; kept in `outbox.json` and repeated until acknowledged, also across restarts | `msgId`, `instanceId`, `reason` (`confirmed`, `timeout`, `dismissed`, `silenced`), `at` (ms, local close time) | `ack` |
| `dismiss` | Srv -> C (unsolicited) | the user confirmed the message on another computer | `msgId`, `reason` (`confirmed on <machine>`) | none |
| `ack` | Srv -> C, S | generic answer | `ok` (bool, default true), `error` (text) | - |
| `soundGet` | C -> Srv | `soundHash` differs from the local file | `offset` (bytes), `count` (unused by the server) | `soundChunk`, or `ack ok:false "no alarm sound stored"` |
| `soundChunk` | Srv -> C | answer | `hash`, `offset`, `total` (file size), `data` (Base64, at most 768 bytes) | - |
| `updateGet` | C -> Srv (approved clients) | client update download | `hash` (the announced SHA-256), `offset` | `updateChunk`, or `ack ok:false "this update is no longer offered"` |
| `updateChunk` | Srv -> C | answer | `hash`, `offset`, `total`, `data` (Base64, at most 768 bytes) | - |
| `send` | S, C -> Srv | mrsend `send`, client "Send message" | `to` (list of UPNs / `@group`, entries may contain several targets separated by `,`, `;`, blanks), `title`, `text`, `format`, `severity`, `timeoutSeconds` (0 to 604800), `fromLabel` (display name for the sender; ignored for clients) | `sendResult` |
| `sendResult` | Srv -> S, C | answer | `ok`, `error`, `msgId`, `recipients` (resolved UPNs), `unknownUsers` (recipients without an approved client), `onlineClients` (online sessions of the recipients) | - |
| `query` | S -> Srv (approved senders) | `mrsend status`, `--wait` | `msgId` | `queryResult` (only for messages sent with the same key, else `ok:false "Message not found"`) |
| `queryResult` | Srv -> S | answer | `ok`, `error`, `msgId`, `recipients`: list of `{upn, state, receivedAt, confirmedAt, clients: [{machine, instanceId, sentAt, receivedAt, closedAt, closeReason}]}` | - |
| `rightsGet` | C -> Srv (approved clients) | `status.sendRights` differs from the cached hash | `offset` (since 1.5.17: first entry of the page; absent = everything in one answer) | `rights` |
| `rights` | Srv -> C | answer | `canSend`, `hash`, `groups`: list of `{name, members: [UPN]}`; paged: only the entries of the page (about 700 bytes of names, a group may continue on the next page) and `next` (offset of the next page, 0 = last) | - |
| `supportMailGet` | C -> Srv (approved clients) | `status.supportMail` differs from the stored hash | none | `supportMail` |
| `supportMail` | Srv -> C | answer | `settings` (`{host, port, security, user, password, from, to}`, absent = none set), `hash` | - |
| `pushoverGet` | C -> Srv (approved clients, since 1.6.0) | `status.pushover` differs from the known stamp | none | `pushover` |
| `pushoverSet` | C -> Srv (approved clients, since 1.6.0) | the user changes the Pushover settings | `key` (new key, `""` = delete, absent = keep), `forward` (absent = keep), `minSeverity` (since 1.6.1, absent = keep), `test` (send a test message) | `pushover`, after up to 15 s (the server asks pushover.net first) |
| `pushover` | Srv -> C | answer | `ok`, `error`, `keyHint` (last 4 characters, absent = no key), `forward`, `minSeverity` (since 1.6.1), `keyProblem`, `hash` | - |

Any other message type sent to the server (for example a `deliver` from a client) is answered with
`ack ok:false`.

### 3.8 Sequence diagrams

#### First contact, registration and approval

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    participant A as Administrator
    C->>S: Hello (128 bytes, clear)
    S-->>C: HelloReply (server SPKI)
    Note over C: check serverFingerprint or server.pin, else write server.pin (TOFU)<br/>derive packet key (ECDH + HKDF)
    C->>S: SealedWithKey register(kind=client, identity=UPN, instanceId, port, addresses, version)
    Note over S: new key: insert registration (pending, or approved by autoApprove)<br/>log "New client waiting for approval ... ID <short id>"
    S-->>C: Sealed status(pending, text "Waiting for approval ... (ID ...)")
    loop every min(heartbeatSeconds, 15) s while pending
        C->>S: heartbeat(instanceId, port, addresses)
        S-->>C: status(pending)
    end
    A->>S: MessageRouterServer approve <ID> (or web admin)
    C->>S: heartbeat
    Note over S: approved client: upsert session (online)
    S-->>C: status(approved, sound/update/rights/supportMail hashes)
    Note over C: state Online, balloon "approved"
```

#### Logon, heartbeat and going offline

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: Hello / HelloReply (every new ServerLink)
    C->>S: register(instanceId = new random id per start)
    Note over S: UpsertSession(replaceOthers): delete sessions of this key with another instanceId<br/>log "Client online: ..."
    S-->>C: status(approved, heartbeatSeconds=25, ...)
    Note over C: flush outbox (closed), sync sound, rights, support mail, update offer
    loop every heartbeatSeconds
        C->>S: heartbeat(instanceId, port, addresses)
        Note over S: session last_seen = now, addresses and observed endpoint updated
        S-->>C: status(...)
    end
    Note over S: no contact for offlineAfterSeconds (default 3 x 25 + 15 = 90 s): session offline
    C->>S: bye(instanceId) on exit
    S-->>C: ack
    Note over S: session offline, "Client signed off"
```

If a heartbeat fails, the client retries after `min(5 x failures, 60)` s; from the second failure in a row (or if
there is no link) it drops the link, shows *server unreachable* and connects anew (with `Hello` and `register`). A
network address change triggers an immediate heartbeat (and a new DNS lookup).

#### Sending and delivery to all sessions of a user

```mermaid
sequenceDiagram
    participant M as mrsend / web admin / client
    participant S as Server
    participant P1 as Client PC 1
    participant P2 as Client PC 2
    M->>S: send(to=[@it], text, severity, timeoutSeconds)
    Note over S: check (sender approved / client send rights / web admin)<br/>resolve groups, insert message + recipients (pending)
    S-->>M: sendResult(ok, msgId, recipients, unknownUsers, onlineClients)
    Note over S: wake the engine
    S->>P1: deliver(msgId, ...) (to observed IP and every reported address)
    S->>P2: deliver(msgId, ...)
    P1->>S: received(msgId, instanceId)
    S-->>P1: ack
    Note over S: delivery received, recipient pending -> received
    P2--xS: received lost
    S->>P2: deliver again after 2 s (then 4, 8, 15, 30 s ...)
    P2->>S: received
    S-->>P2: ack
    Note over P1: user clicks OK
    P1->>S: closed(msgId, reason=confirmed, at)
    Note over S: recipient -> confirmed
    S-->>P1: ack
    S->>P2: dismiss(msgId, "confirmed on PC1")
    Note over P2: popup closes with reason dismissed
    P2->>S: closed(msgId, reason=dismissed)
    S-->>P2: ack
    opt mrsend --wait
        M->>S: query(msgId) every 1.5 s
        S-->>M: queryResult(recipients with per-client state)
    end
```

The web admin does not use UDP for sending: `POST /api/send` calls `RouterServer.SendFromWeb` in-process (sender
name `web:<Windows account>`). A client sends with its own key (`SendForm` -> `ClientCore.SendAsync`, format always
`plain`); the server checks `client-send.json` and ignores any `fromLabel`, so recipients see the user's UPN.

#### Offline queue and expiry

```mermaid
sequenceDiagram
    participant M as Sender
    participant S as Server
    participant C as Client of user X
    M->>S: send(to=x@example.com)
    Note over S: expires_at = now + offlineQueueHours (default 24 h, 0 = 120 s)<br/>recipient x: pending, no session online
    S-->>M: sendResult(ok, onlineClients=0)
    Note over S: Tick every <= 1 s: no online session of x, nothing sent
    C->>S: register (user logs on, within 24 h)
    Note over S: session online, engine woken
    S->>C: deliver
    C->>S: received
    Note over S: recipient -> received
    Note over S: alternative: user not online before expires_at<br/>housekeeping (every 5 s): pending -> expired, received -> timeout
```

#### Chunked client update download

```mermaid
sequenceDiagram
    participant C as Client (older version)
    participant S as Server
    C->>S: heartbeat
    S-->>C: status(updateVersion, updateHash, updateSize, updateSignature, updateSpreadSeconds)
    Note over C: newer version? signature valid for updateHash with a built-in release key?<br/>own EXE replaceable? then wait random 0..updateSpreadSeconds
    par 24 parallel workers
        C->>S: updateGet(hash, offset = i x 768)
        S-->>C: updateChunk(hash, offset, total, data <= 768 bytes)
    end
    Note over C: SHA-256(data) == updateHash, write MessageRouter.exe.new,<br/>check OriginalFilename and version
    Note over C: when no popup and no send window is open:<br/>rename EXE to .old, .new to EXE, start new EXE --wait-pid --updated-from, exit
```

A failed download is retried after 1, 2, 4, 8, 15, 30, then every 60 minutes (each plus up to 25 % random).

#### Support mail settings sync

```mermaid
sequenceDiagram
    participant A as Admin (web admin)
    participant S as Server
    participant C as Client
    A->>S: PUT /api/settings/supportmail
    Note over S: support-mail.dat (DPAPI machine), hash = SHA-256(JSON)[0..32 hex]
    C->>S: heartbeat
    S-->>C: status(supportMail = hash)
    Note over C: hash differs from the stored one
    C->>S: supportMailGet
    S-->>C: supportMail(settings incl. password, hash)
    Note over C: client.json "supportMail" = Base64(DPAPI user(hash + LF + JSON))
    A->>S: DELETE /api/settings/supportmail
    C->>S: heartbeat
    S-->>C: status(no supportMail field)
    Note over C: remove "supportMail" from client.json (no request needed)
```

---

## 4. Message delivery engine

### 4.1 Data model

A message (`messages`) has one row per resolved user in `recipients` (state per user) and one row per client start
it was sent to in `deliveries` (state per session = `instance_id`). See [10.2](#102-sqlite-schema).

Submission (`RouterServer.Submit`, used by senders, clients and the web admin) checks:

| Check | Error |
|---|---|
| text empty after trimming | `The text is empty.` |
| text longer than `maxTextLength` (default 8000, allowed 100 to 30000) | `The text is longer than ... characters.` |
| the popup message would not fit into one packet (60,000 bytes; characters outside plain ASCII take 6 bytes) | `The message is too large for one packet - please shorten the text ...` |
| `timeoutSeconds` < 0 or > 604800 (7 days) | `Display time must be between 0 and 604800 seconds.` |
| no target | `No recipient given.` |
| an `@group` that does not exist | `Unknown group(s): ...` |
| a target without `@` that is no group | `Invalid recipients (UPN or @group expected): ...` |
| no user after resolution | `The recipients do not resolve to any user.` |

CR LF in the text becomes LF; the title is cut to 200 characters (`Protocol.MaxTitleLength`), the sender label to 100
and each target to 300; a format other than `plain` is `markup`. The message id is the first 16 hex digits of a new
random id. Users that are not UPNs of approved clients are still accepted (the message waits for them) and are
reported as `unknownUsers`.

### 4.2 Recipient states

| State | Meaning |
|---|---|
| `pending` | not yet arrived on any client of the user |
| `received` | arrived (`received` ack) on at least one client |
| `confirmed` | the user confirmed it on one client (final) |
| `timeout` | shown but not confirmed in time (final, but a later confirmation still changes it to `confirmed`) |
| `expired` | the user was not online before the message expired (final) |

```mermaid
stateDiagram-v2
    [*] --> pending: message stored
    pending --> received: received ack from a session
    pending --> confirmed: closed(confirmed)
    received --> confirmed: closed(confirmed) on any session
    received --> timeout: closed(timeout) and no other open delivery on an online session
    received --> timeout: timeoutSeconds > 0 and no close report for timeoutSeconds + 120 s
    received --> timeout: timeoutSeconds = 0 and not confirmed for confirmTimeoutHours (default 8)
    received --> timeout: message expired (offlineQueueHours)
    pending --> expired: message expired (offlineQueueHours)
    timeout --> confirmed: late closed(confirmed)
    expired --> confirmed: late closed(confirmed)
    confirmed --> [*]
```

Per delivery (session) the server records `sent_at` (first attempt), `attempts`, `last_attempt`, `received_at`,
`closed_at` and `close_reason` (`confirmed`, `timeout`, `dismissed`, `silenced`).

What a `closed` report does (`RouterServer.OnClosed`, only if the session `instanceId` belongs to the sending key and
a delivery row exists):

- The delivery gets `closed_at` = the reported `at` (if within 7 days of the server clock, else now) and the reason;
  `received_at` is filled if missing.
- `confirmed`: recipient -> `confirmed` (if not already), then a `dismiss` is sent **once** to every other online
  session of the same user whose delivery is not closed.
- `timeout`: recipient -> `timeout` only if it is not final and no other delivery of the user is still open on an
  online session.
- `silenced` (since 1.5.14; the client was in *Silence for …* and did not show the message): like `timeout`.
  Older servers do not know it and count it as `confirmed`.
- `dismissed`: only the delivery is updated.

### 4.3 The Tick

`RouterServer.Tick(now)` runs at least once a second, and at once after a submission, a client registration or a
client coming back online (`_wake`).

1. **Housekeeping, every 5 s**: sessions with `last_seen` older than `offlineAfterSeconds` are set offline;
   `ExpireRecipients` changes `pending` to `expired` and `received` to `timeout` for all messages with
   `expires_at <= now`.
2. **Cleanup, every hour** (and on the first tick after start): messages older than `historyDays` (default 365) are
   deleted (recipients and deliveries by cascade); offline sessions with `last_seen` older than 30 days are deleted;
   inactive client registrations are deleted ([2.4](#24-registration-and-approval)).
3. **Delivery**: for every recipient in state `pending` or `received` whose message has not expired:
   - `received`, `timeoutSeconds > 0` and `now > received_at + (timeoutSeconds + 120) s` -> `timeout` (the client
     crashed or was switched off and never reported the end of the display time);
   - `received`, `timeoutSeconds = 0`, `confirmTimeoutHours > 0` and `now > received_at + confirmTimeoutHours` ->
     `timeout` (the popup stays open, a later confirmation still counts);
   - otherwise, for every **online session** of the user (session online and registration approved): skip if this
     delivery already has `received_at` or `closed_at`; skip if the back-off since `last_attempt` has not passed;
     skip after 40 attempts; else record the attempt and send `deliver`.

Back-off after the n-th attempt (`RouterServer.Backoff`):

| Attempts so far | Wait before the next attempt |
|---|---|
| 1 | 2 s |
| 2 | 4 s |
| 3 | 8 s |
| 4 | 15 s |
| 5 or more | 30 s |

40 attempts cover about 18 minutes per client start. A new client start (new `instanceId`) gets a new delivery row
and starts again.

**Push targets** (`RouterServer.SendToSession`): the packet goes to the IP address the client's last packet came from
(`observed`) **with the port the client reported**, and to every reported local address with that port (each IP
once). IPv6 targets are skipped if the server socket is IPv4-only. Unreachable addresses are ignored. Heartbeats
keep stateful firewalls open for these pushes.

### 4.4 Client side

- On `deliver` the client always answers `received` (3 attempts) and stores the message in `history.json`. A message
  it has already closed is not shown again; its `closed` report is queued again instead.
- A popup closes with `confirmed` (OK button or the window's X), `timeout` (countdown of `timeoutSeconds` reached) or
  `dismissed` (`dismiss` from the server). During *Silence for …* (`Silence.cs`, end time and count in `silence.txt`)
  a new message that is not CRITICAL is not shown at all and closed at once with `silenced`. The close is written to `outbox.json` and sent as `closed`; the outbox is
  flushed on every successful status with `approved` and after every close; an entry is removed when the server
  acknowledges it (or refuses it).
- Popups that were open when the client ended are shown again at the next start.
- CRITICAL messages play the alarm sound in a loop until all CRITICAL popups are closed or muted; with
  `centerCritical` they appear in the middle of the screen.
- History: at most `historyKeep` (default 500) entries; entries older than `historyDays` (default 90, by arrival)
  are pruned at start and every hour, open ones are kept.

---

## 5. Groups and send rights

### 5.1 Groups (`groups.json`, `Groups.cs`)

`groups.json` maps group names to member lists: `"name": ["member", ...]`, or with a description (since 1.5.16)
`"name": { "description": "text", "members": [...] }`. The description is cleaned to one line of at most 200
characters (`Groups.CleanDescription`); the web admin writes the object form only for groups that have one
(`Groups.Format`), so files without descriptions keep the old form. Servers before 1.5.16 read the object form as a
single invalid member. It is re-read when its modification time changes (checked on every
use, no restart). If the file is invalid, the last good groups stay in use and the error is reported
(`LoadError`, web admin, daily report).

Resolution of targets (`Groups.Resolve`), used for sending, for `client-send.json` and for display:

| Target | Resolves to |
|---|---|
| `user@domain` | that user (lower case), whether known or not |
| `@name` | the members of group `name` (case-insensitive; a leading `@` in the file is ignored); unknown group = error |
| pattern with `*` or `?` | all **known UPNs** that match (known = identities of approved client registrations) |
| anything else without `@` | invalid |

Groups may contain groups; nesting deeper than 16 levels and cycles are cut off silently. Targets may be separated
by `,`, `;`, blanks, tabs or line breaks.

### 5.2 Send rights from the client (`client-send.json`, `SendRights.cs`)

```json
{ "rules": [ { "who": ["@it", "max@example.com", "*@example.com"], "groups": ["oncall", "all"] } ] }
```

- `who`: UPNs, wildcard patterns or `@groups` - the users this rule applies to (resolved like targets, against the
  known UPNs plus the user asking).
- `groups`: groups of `groups.json` these users may send to.
- A user's rights (`SendRights.For`) are the union of the groups of all rules that include them, with their resolved
  members; the allowed single users are all those members.
- The **hash** (first 16 hex digits of SHA-256 over `group:member,member;...`) goes to the client in
  `status.sendRights`; the client fetches the details with `rightsGet` only when the hash changes. No right = no
  `sendRights` field = the "Send message" menu item is hidden.
- On `send` from a client the server checks again (`SendRights.Check`): each target must be an allowed `@group` or a
  single allowed user; wildcard targets are always refused. A refusal is logged as
  `Client send refused: <upn> on <machine> to <targets> - <reason>`.

The file is reloaded on change like `groups.json`; the web admin validates rules before saving
(`SendRights.Validate`). Known UPNs are cached for 10 s on the server.

---

## 6. DNS discovery of the server

Used by the client (`ServerLocator`, `DnsDiscovery`) when `serverFromDns` is true (default) and `--server` was not
given. mrsend and the server do not use it; `install-client.ps1` has its own lookup.

**Search domains** (`DnsDiscovery.SearchDomains`): the computer's DNS domain, `USERDNSDOMAIN`, and the DNS suffix of
every network interface that is up, each followed by its parent domains, nearest first, without the top-level domain
alone (`pc.sub.example.com` -> `sub.example.com`, `example.com`).

**Per domain**, in this order (`DnsDiscovery.Find`, queries via `DnsQuery_W`, answer section only):

1. **SRV** `_mrouter._udp.<domain>`: unusable records (target `.`, empty target, port 0 or > 65535) are reported as
   problems; of the usable ones the lowest priority, then the highest weight, then the target name wins. Result:
   target host and port.
2. **TXT** on `<domain>`: a string `MESSAGEROUTER=<server>` or `MESSAGEROUTER=<server>:<port>` (key
   case-insensitive; the strings of one record are concatenated). Invalid values are reported as problems.

The first domain with a usable record wins. DNS errors other than "name does not exist" / "no records" are reported
too. Problems are logged as warnings, but only when the result or the problems change.

**When** (`ClientCore.Loop`): before connecting (at most once a minute while the server is unreachable), every hour
while connected, and after a network change (`Locator.Invalidate`). If the server found differs from the current
one, the link is dropped and a new one is built.

**Persistence**: a server found in DNS that differs from the configured fallback is written into the user's
`client.json` (`server`, `port`) and becomes the new fallback, so the client still finds it if the record disappears.

**Trust**: DNS only says where the server is. The pin / fingerprint check ([2.3](#23-server-pin-trust-on-first-use))
still applies, so a forged record leads to *Server key mismatch*, not to a foreign server.

---

## 7. Client self update, alarm sound and release signatures

### 7.1 Release signature (`UpdateSignature.cs`, `tools/sign-release.cs`)

- Algorithm: ECDSA P-256 with SHA-256, signature in IEEE P1363 format (r || s, 64 bytes), stored Base64 in
  `MessageRouter.exe.sig`.
- Signed payload: the ASCII string `"MessageRouter client update v1\n" + <SHA-256 of the EXE as 64 lower-case hex>`.
  Because only the hash is signed, the client can check the signature **before** downloading.
- Trusted public keys are compiled into the client (`UpdateSignature.TrustedKeys`, Base64 SPKI); currently one key
  with id `bdbf112822d43fc4` (key id = first 16 hex digits of SHA-256(SPKI)). Several keys allow a key change.
- The private key stays with the publisher (`%USERPROFILE%\.message-router\release-signing-key.pem` or
  `MR_SIGNING_KEY`); `build.ps1` signs `dist\MessageRouter.exe` if the key is present. The server never has it, so
  neither a file dropped into the update folder nor a compromised server can push a program to clients.
- Authenticode (`tools/sign.ps1`, optional) changes the EXE and therefore its SHA-256. The script signs a copy, renews
  the `.sig` with the release key (only if the old `.sig` was valid, so no foreign file gets a release signature) and
  then replaces both files. Without the release key it leaves the client alone; `-IncludeClient` signs it and removes
  the `.sig`.

### 7.2 Offering an update (`UpdateStore.cs`)

The server offers `<update folder>\MessageRouter.exe` (default `<data>\update`, or `clientUpdateFolder`) when:

- the file is 1 byte to 256 MiB (`Protocol.MaxUpdateSize`);
- neither the EXE nor the `.sig` file changed in the last 10 s (not while being copied);
- the EXE's `OriginalFilename` is `MessageRouter.dll` and it has a parseable product version;
- `MessageRouter.exe.sig` verifies against a trusted key.

The folder is looked at no more than every 2 s. The whole file is held in memory. `client-update set <exe>` (and
`install-server.ps1`) copies EXE and signature in one step with a back-dated timestamp. Only approved clients get the
`update*` fields in `status`. A problem (unsigned, not a client, unreadable) is logged once and shown in the web
admin and the daily report.

### 7.3 Download and installation (`Updater.cs`)

1. `Updater.Offer` on every `approved` status: ignore unless `autoUpdate` is on, `updateHash` has 64 characters,
   `updateSize` is 1..256 MiB and `updateVersion` is newer than the running version. Skip hashes already
   downloading, ready, refused, or waiting after a failure.
2. Signature check (`UpdateSignature.KeyFor`); an unsigned or wrongly signed offer is refused for that hash.
3. `WhyNot`: the running EXE must be the client (`OriginalFilename`), not on a UNC path or network drive, and its
   folder must be writable (probe file `.mr-write-test-<pid>`).
4. First attempt: wait a random time of 0 to `updateSpreadSeconds` (spreads the load); a retry starts at once.
5. 24 parallel workers request the 768-byte chunks (`updateGet`, 6 attempts each); each chunk must have the expected
   hash, offset, total and length.
6. SHA-256 of the whole file must equal the announced hash; the file is written as `MessageRouter.exe.new`; its
   `OriginalFilename` must be `MessageRouter.dll` and its version must equal the announced one.
7. `Ready` event -> `TrayApp.TryUpdate`: only when no popup and no send window is open (else retried every 30 s).
8. `Updater.Apply`: delete an old `.old`, rename the running EXE to `MessageRouter.exe.old`, move `.new` to
   `MessageRouter.exe` (rolled back on failure), start it with the original arguments plus `--wait-pid <pid>
   --updated-from <old version>`, then exit. The new process waits up to 60 s for the old one, takes the mutex (30 s),
   logs `Updated from version ...` and deletes `.old` / `.new`.

Failures are retried after 1, 2, 4, 8, 15, 30, then 60 minutes, each up to 25 % longer at random
(`Updater.RetryDelay`).

### 7.4 Alarm sound (`SoundStore.cs`, `ClientCore.SyncSound`)

`<data>\sound\alarm.wav` or `alarm.mp3` (1 byte to 5 MiB, `Protocol.MaxSoundSize`). `status` carries its SHA-256,
size and extension; a client whose local `alarm.wav|mp3` differs downloads it with `soundGet` in 768-byte chunks, 16
requests in parallel, checks the SHA-256 and stores it in its data folder. Without a server sound the client deletes
its copy and uses a built-in two-tone WAV (880/660 Hz, 2 s). Unlike the update, the sound is served to any approved
key (also senders) and is not signed; it is played, never executed.

---

## 8. Web admin

### 8.1 Hosting

ASP.NET Core Kestrel inside the server process (`WebAdmin.cs`), started by `ServerHost` when `web.port > 0`
(default **TCP 47843**, `web.listen` default `::`). HTTP/1.1 only (Windows authentication needs connection-bound
authentication), HTTPS only, no server header, maximum request body 5 MiB + 64 KiB (alarm sound upload). The UI
(`Web/index.html`, `app.js`, `app.css`, `favicon.svg`) is embedded in the EXE. `app.js` contains a JavaScript port of the markup
parser (`Markup.Parse` / `ParseInline` in `MessageRouter.Shared/Markup.cs`): the preview on *Send message* and the
message dialog show a text the way the client's pop-up does. A change of the markup language must be made in both.

**Certificate**: `web.certificate` = thumbprint of a certificate with private key in `LocalMachine\My` (then
`CurrentUser\My`). Without it a self-signed RSA 2048 / SHA-256 certificate (`CN=Message Router <machine>`, 5 years,
SAN: computer name, `localhost`, `messagerouter`, the host's DNS names, `web.names`, 127.0.0.1, ::1, EKU server
authentication) is created and stored in `web-cert.bin` (PFX protected with DPAPI machine scope, entropy
`MessageRouter web certificate v1`). It is renewed when it expires within 30 days or a configured name is missing.
The SHA-256 thumbprint is logged at start and shown in the UI.

### 8.2 Authentication layers (in this order for every request)

1. **Access list** (`Gate`, `AccessList.cs`): the client IP must match `access.txt` (IP addresses, CIDR networks, DNS
   names). DNS names are resolved every 60 s and once more (at most every 15 s) when an unknown address arrives;
   addresses of a name that stops resolving stay valid for 1 h. `enabled: no` or an empty list = no restriction. The
   file is re-read within about 2 to 5 s of a change. Refused: HTTP 403, logged at most every 10 min per address.
   New installations allow only `127.0.0.1` and `::1`.
2. **Security headers** on every response: `Content-Security-Policy: default-src 'self'; img-src 'self' data:;
   media-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`, `X-Content-Type-Options: nosniff`,
   `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
   `Strict-Transport-Security: max-age=31536000`.
3. **CSRF check** for every method other than GET / HEAD: header `X-MessageRouter: 1` required, and
   `Sec-Fetch-Site` (if present) must be `same-origin` or `none`. A custom header cannot be sent cross-site without
   CORS, which the server does not allow.
4. **Windows authentication**: Negotiate (Kerberos / NTLM); unauthenticated requests get the challenge.
5. **Authorisation** (`Login`, `IsAdmin`): the Windows identity must be one of the `web.admins` entries or a member of
   one (default `BUILTIN\Administrators`). Entries are account or group names or SIDs; localised names of the
   built-in Administrators group map to `S-1-5-32-544`. Resolved SIDs are cached; an entry that cannot be resolved
   (e.g. domain controller unreachable) is tried again after 5 minutes. Refused: HTTP 403 with an explanation.

**Exception – monitoring** (`Monitoring.cs`): `GET /monitoring/prtg` and `GET /monitoring/health` skip 4 and 5 (a
monitor such as PRTG has no Windows account). Instead they need the monitoring token as query parameter `token` or
header `X-MessageRouter-Token`, compared in constant time. The access list (1) applies as for every request. No token
set = monitoring off: both answer 403. Refusals are logged at most every 10 min per address, without the token.

### 8.3 API

All endpoints are under `/api`, JSON with camelCase names; errors are `{"error": "..."}` with status 400 (or 404,
409, 502).

| Method and path | Purpose |
|---|---|
| `GET /me` | caller, address, server machine, version, UDP / web port, key fingerprint, certificate thumbprint, data folder |
| `GET /overview` | counts: pending, approved clients and senders, sessions and users online, messages in 24 h, groups (+ error), access list active, sound set |
| `GET /dashboard?days=` | statistics of the last 7 to 90 days (default 14) for the Overview: messages per calendar day (server time) by severity, recipients by state, median time to confirm, top 5 senders, top 5 users with timeout / not delivered, online clients by version (`older` = below the offered update, or below the server version without one) |
| `GET /registrations?status=` | registrations with fingerprint and online flag |
| `POST /registrations/{keyId}/approve` and `/reject` | set status (audited) |
| `DELETE /registrations/{keyId}` | delete registration and its sessions (audited) |
| `POST /registrations/bulk` | `{ action: approve\|reject\|delete, keyIds: [...] }` for several registrations; unknown keys are skipped, every one is audited; returns `done` |
| `GET /sessions?all=` | online (or all) sessions, with `silencedUntil` / `silenceEnding` |
| `POST /sessions/{instanceId}/end-silence` | end a client's *Silence for …* |
| `GET /messages?limit=&user=` | history (1 to 2000, default 200) with per-state counts and a 160-character preview |
| `GET /messages/search?q=&severity=&sender=&user=&state=&offset=&limit=` | one page (10 to 200, default 50) of the history with `total` and the senders for the filter; `q` searches title, text, recipients, sender, label and id (`%` and `_` literal); `state` = `open` (a recipient not final), `confirmed` (all confirmed), `timeout`, `expired` (at least one recipient) |
| `GET /messages/{id}` | message with recipients and per-client delivery state |
| `POST /send` | send (`to`, `title`, `text`, `severity`, `timeout`, `format`, `from`) as `web:<account>` (audited) |
| `GET /groups`, `PUT /groups` | groups with description and resolved members / save `groups.json` (names `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, members checked; `.bak` kept; audited) |
| `GET /sendrights`, `GET /sendrights/check?upn=`, `PUT /sendrights` | client send rules / rights of one UPN / save `client-send.json` (validated, `.bak`, audited) |
| `GET /settings/inactive?days=`, `PUT /settings/inactive` | candidates for deletion / set `inactiveClientDays` in `server.json` and delete at once (audited) |
| `GET`, `PUT`, `DELETE /settings/supportmail` | support mail account (the password is never returned, only `hasPassword`; an empty password keeps the saved one) |
| `POST /settings/supportmail/test` | sends a test mail with a zipped test log from the server (form values, not saved; 40 s timeout) |
| `GET`, `PUT /settings/pushover` | Pushover: enabled, `includeText`, proxy, problem, quota, users with a key (token and keys are never returned; an empty token keeps the saved one) |
| `POST /settings/pushover/test` | checks connection and token with the form values; with `userKey` also sends a test message |
| `DELETE /settings/pushover/users?upn=` | removes a user's key (audited) |
| `GET`, `PUT /settings/report` | daily report: enabled, time `HH:mm`, recipients, last sent / attempt / error |
| `GET /report/preview?hours=`, `POST /report/send` | build (1 to 168 h, default 24) / send a report now |
| `GET /config`, `PUT /config` | read / save `server.json` text (validated with `ServerConfig.Load` in a temp folder; refused if `web.port` would be 0 or `web.admins` would lock out the caller; `.bak`; `apply: true` restarts the server after 1 s) |
| `POST /restart` | restart the server (configuration reloaded) |
| `GET /admins`, `GET /admins/check?name=`, `GET /admins/search?q=`, `PUT /admins` | `web.admins` entries with resolved SIDs / check one name / search AD users and groups (25 results, 8 s) / save (must still include the caller, else 409) |
| `GET /update` | update folder, offered version, size, hash, signing key id, problem, online clients by version (`selfUpdate` = version >= 1.3.0) |
| `GET /sound`, `GET /sound/file`, `PUT /sound`, `DELETE /sound` | alarm sound info / file / upload (header `X-File-Name`, `.wav` or `.mp3`) / remove |
| `GET /access`, `PUT /access` | access list with resolved addresses / save (refused with 409 if it would lock out the caller's address) |
| `GET /log?lines=` | last 10 to 5000 (default 300) lines of `server.log` |
| `GET /stats/recipients` | messages per user and per group in 1 hour, 8 hours, 1 day, 7, 30, 365 days: `{periods: [{key, label}], historyDays, users: [{name, counts}], groups: [{name, description, exists, counts}]}` (`RecipientStats.Collect`; every approved client user and configured group, also with 0, plus names that only appear in the history) |
| `GET /monitoring` | monitoring token (`""` = off), access list active, and the figures collected now with every PRTG channel (`warn` / `error` = beyond its limit) |
| `POST /monitoring/token`, `DELETE /monitoring/token` | create a new token (the old one stops working) / switch monitoring off (audited, token not logged) |

Outside `/api`, without Windows logon (see 8.2): `GET /monitoring/prtg?token=…[&format=xml]` – PRTG *HTTP Data
Advanced* format `{"prtg":{"result":[{channel, value, unit, …limits}],"text":"0|1|2"}}` (the message is only the status since 1.5.17) or its XML form, error
`{"prtg":{"error":1,"text":"…"}}` with 403; `GET /monitoring/health?token=…` – `{status: ok|warning|error, problems,
warnings, text, …figures}`, 503 on error. Figures (`Monitoring.Collect`) come from the database (sessions online,
silenced via `RouterServer.SilenceOf`, outdated against the offered update, registrations, messages and recipient
states of the last 24 h, offline queue), from `server.log` of the last 24 h (`LogStats`: errors, warnings, refused
sends) and from the load errors of `groups.json`, `client-send.json` and the client update; cached 25 s. Health:
error = collecting failed; warning = errors logged, registrations waiting or configuration problems.

`/monitoring/prtg` with `&user=<upn>` or `&group=<name>` (since 1.5.19, `RecipientStats.cs`) answers instead six
channels `Messages 1 hour` … `Messages 365 days` for that user or group, the sensor message is the name; an unknown
name gives the PRTG error with 404. Users are counted from `recipients` joined with `messages.created_at`
(`Db.RecipientCountsSince`, one SUM per period, UPN without case), groups from the `@name` entries of
`messages.targets` (`Db.TargetsSince`, a group named twice in one message counts once; nested groups are not
expanded). Not cached.

### 8.4 Audit log

Every change is logged to `server.log` at INFO as `Web admin <DOMAIN\user> (<ip>): <what>`, for example
`approve client 1A2B3C4D5E6F7A8B max@example.com (pc1.example.com)`, `sent message <id> to @it`,
`saved groups.json (5 groups)`, `set the support mail: ...` (without password). Refused logins and addresses are
logged as warnings. The daily report lists these lines in the section *Web admin changes*. CLI commands
(`approve`, `delete`, ...) work directly on the database and are **not** written to `server.log`.

---

## 9. Support mail, daily report and Pushover

### 9.1 Support mail ("Send logfile to support")

- **Settings** (`SupportMailSettings`): `host`, `port` (default 587), `security` (`none`, `starttls`, `ssl`),
  optional `user` + `password` (both or none), `from`, `to` (one or more addresses, `,` or `;`).
- **Server storage**: `support-mail.dat` = DPAPI machine scope, entropy `MessageRouter support mail v1`, content the
  settings JSON. Never in `server.json`.
- **Hash**: first 32 hex digits of SHA-256 of the settings JSON (includes the password, so a new password is
  distributed too).
- **Distribution**: only to approved clients, inside the encrypted channel ([3.8](#support-mail-settings-sync)).
- **Client storage**: `client.json` key `supportMail` = Base64 of DPAPI (current user, entropy
  `MessageRouter client support mail v1`) of `<hash>\n<settings JSON>`. Unreadable (other user / computer) = fetched
  again.
- **Sending** (About window): zips `client.log.1` and `client.log` into
  `messagerouter-log-<machine>-<yyyyMMdd-HHmmss>.zip` and sends it with subject `Message Router log: <upn> on
  <machine>`, 60 s timeout.
- **SMTP client** (`SmtpSender`): own implementation (System.Net.Mail cannot do implicit TLS on 465): `ssl` = TLS from
  the start, `starttls` = EHLO, STARTTLS (required if configured), EHLO again; AUTH PLAIN, else AUTH LOGIN; the server
  certificate is validated normally (Windows trust store, host name). MIME multipart with Base64 parts, optional HTML
  alternative, RFC 2047 encoded subject.

### 9.2 Daily report (`Report.cs`, `ReportService.cs`)

- **Settings** in `report.json` (data folder, applies without restart): `enabled`, `time` (`HH:mm`, local, default
  `07:00`), `to` (empty = the support mail recipients), plus state `lastSent` (end of the last reported period),
  `lastAttempt`, `lastError`.
- **Schedule**: checked once a minute. Due when enabled, the time of day has passed and no report for today has gone
  out yet; after a failure it waits 30 minutes. The period runs from `lastSent` (if within 7 days) to now, else the
  last 24 hours.
- **Sending**: through the support mail account (required), text and HTML alternative, 60 s timeout, one send at a
  time.
- **Content** from the database (messages by severity and sender, recipient states, delivery rate, time to confirm
  (median, slowest), users who missed messages, sessions active / online, versions online, pending registrations) and
  from parsing `server.log` and its rotated copies (server starts / stops, logons, reconnects, sign-offs, lost
  contact, new / auto-approved registrations, identity changes, deleted inactive clients, update downloads, refused
  client sends, web admin changes, warnings and errors grouped by a normalised text). Configuration problems
  (`groups.json`, `client-send.json`, client update) are listed under *Needs a look*.
- Because it parses log lines, the report depends on the exact log texts and on log level INFO or lower.

---

### 9.3 Pushover (`Pushover.cs`)

- `RouterServer.Submit` calls `PushoverService.Enqueue`: one `pushes` row per recipient who forwards messages of this
  severity (`PushoverUser.MinSeverity`, default all) and has an approved client. `RunAsync` sends them in order, one request at a time (15 s timeout), independent of the popups.
- **Whole queue pauses** (nothing is lost): not reachable or HTTP 5xx 10 s up to 5 min, HTTP 429 (quota) or token
  refused 15 min; saving the settings ends the pause. **Only the push fails**: other HTTP 4xx. `user` invalid also marks
  the user's key (`Error`), so it is not used again: many bad requests get the server's address blocked by Pushover.
- **Given up** when the message has expired (at least 1 h after sending); **skipped** when forwarding was switched off
  meanwhile or, after more than a minute, the message is already confirmed.
- A timeout after Pushover has accepted the message leads to a second push (no idempotency key in their API).
- `pushoverSet` runs outside the packet loop; repeated packets are dropped by the replay guard until the answer is
  sent. Key checks and tests are limited to 10 per user in 10 minutes.
- Redirects are not followed, so token and keys go to `api.pushover.net` only.

## 10. Storage

### 10.1 Server data folder

Default `%ProgramData%\MessageRouter` (or `MR_DATA`, or `--data`). `init` / `service install` restrict it to
Administrators and SYSTEM (inheritance removed) when run as administrator.

| File | Written by | Content |
|---|---|---|
| `server.json` (`.bak`, `.tmp`) | `init`, `set-port`, web admin | configuration (JSON with comments); see [11.1](#111-server) |
| `groups.json` (`.bak`) | `init`, web admin, editor | groups |
| `client-send.json` (`.bak`) | `init`, web admin, editor | send rules for clients |
| `access.txt` | `init`, web admin, editor | web admin access list |
| `server.key` | first start / `init` | server private key, DPAPI machine |
| `messagerouter.db` (+ `-wal`, `-shm`) | server | SQLite database, WAL mode |
| `server.log`, `server.log.1` ... `.N` | server | log, rotated at `logging.maxSizeMb` (default 5 MB), `logging.keep` (default 5) old files |
| `sound\alarm.wav` or `alarm.mp3` | `sound set`, web admin | alarm sound for CRITICAL |
| `update\MessageRouter.exe` + `.sig` | `client-update set`, `install-server.ps1`, admin | client update (folder configurable: `clientUpdateFolder`) |
| `web-cert.bin` | web admin | self-signed certificate (PFX, DPAPI machine) |
| `support-mail.dat` | web admin | support mail account, DPAPI machine |
| `pushover.dat` | web admin, clients | Pushover settings and user keys, DPAPI machine (entropy `MessageRouter pushover v1`); an unreadable file is kept as `pushover.dat.bad` |
| `monitoring.dat` | web admin | monitoring token, DPAPI machine (entropy `MessageRouter monitoring token v1`) |
| `report.json` | web admin, report service | daily report settings and state |
| `firewall.txt` | firewall sync | names of the firewall rules created (`Message Router (UDP <port>)`, `Message Router web admin (TCP <port>)`) |

### 10.2 SQLite schema

Opened with `journal_mode=WAL`, `busy_timeout=5000`, `foreign_keys=ON`. Times are Unix milliseconds (UTC).

**`registrations`** - one row per key

| Column | Type | Meaning |
|---|---|---|
| `key_id` | TEXT PK | key id, 32 upper-case hex digits |
| `short_id` | TEXT | short id (16 hex) |
| `public_key` | BLOB | SPKI |
| `kind` | TEXT | `client` or `sender` |
| `identity` | TEXT | UPN (clients, lower case) or sender name |
| `machine` | TEXT | computer name (FQDN) |
| `os_user` | TEXT | Windows account `DOMAIN\user` |
| `status` | TEXT | `pending`, `approved`, `rejected` |
| `created_at` | INTEGER | first registration |
| `decided_at` | INTEGER | last approve / reject (null while never decided) |
| `last_seen` | INTEGER | last packet (written at most every 10 s per key, or when the address changes) |
| `last_address` | TEXT | last source endpoint `ip:port` |

Note: an auto-approved registration has `decided_at` = creation time.

**`sessions`** - one row per client start (`instance_id`); a new start of the same key replaces older rows

| Column | Type | Meaning |
|---|---|---|
| `instance_id` | TEXT PK | random id of the client start |
| `key_id` | TEXT | registration key id |
| `upn` | TEXT | user (lower case) |
| `machine` | TEXT | computer |
| `port` | INTEGER | client UDP port |
| `addresses` | TEXT | JSON array of reported IP addresses |
| `observed` | TEXT | source endpoint of the last packet (`ip:port`, `[ipv6]:port`) |
| `version` | TEXT | client version (from `register`) |
| `started_at` | INTEGER | session start (reset when an offline session comes back) |
| `last_seen` | INTEGER | last register / heartbeat |
| `online` | INTEGER | 1 online, 0 offline |

Index `ix_sessions_upn (upn, online)`. Offline sessions older than 30 days are deleted.

**`messages`**

| Column | Type | Meaning |
|---|---|---|
| `id` | TEXT PK | 16 hex digits |
| `created_at` | INTEGER | submission time |
| `sender_key` | TEXT | key id of the sender / client, or `web` |
| `sender` | TEXT | sender name, client UPN, or `web:<account>` |
| `from_label` | TEXT | display name given by the sender (`--from`) |
| `targets` | TEXT | targets as given, comma separated |
| `title` | TEXT | title (max 200) |
| `text` | TEXT | text |
| `format` | TEXT | `markup` or `plain` |
| `severity` | TEXT | `Low`, `Medium`, `High`, `Critical` |
| `timeout_sec` | INTEGER | display time, 0 = until confirmed |
| `expires_at` | INTEGER | end of the offline queue (`created_at + offlineQueueHours`, or + 120 s) |

Index `ix_messages_created (created_at)`.

**`recipients`** - one row per resolved user

| Column | Type | Meaning |
|---|---|---|
| `message_id` | TEXT FK -> messages ON DELETE CASCADE | |
| `upn` | TEXT | user (lower case) |
| `state` | TEXT | `pending`, `received`, `confirmed`, `timeout`, `expired` |
| `received_at` | INTEGER | first arrival |
| `confirmed_at` | INTEGER | confirmation (client's close time) |

Primary key `(message_id, upn)`, index `ix_recipients_state (state)`.

**`deliveries`** - one row per message and client start

| Column | Type | Meaning |
|---|---|---|
| `message_id` | TEXT FK -> messages ON DELETE CASCADE | |
| `upn` | TEXT | user |
| `instance_id` | TEXT | session |
| `machine` | TEXT | computer |
| `sent_at` | INTEGER | first send attempt |
| `attempts` | INTEGER | number of `deliver` packets sent |
| `last_attempt` | INTEGER | last send attempt |
| `received_at` | INTEGER | `received` ack |
| `closed_at` | INTEGER | close time reported by the client |
| `close_reason` | TEXT | `confirmed`, `timeout`, `dismissed`, `silenced` |

Primary key `(message_id, instance_id)`.

**`pushes`** - one row per message and user forwarded to Pushover (since 1.6.0)

| Column | Type | Meaning |
|---|---|---|
| `message_id` | TEXT FK -> messages ON DELETE CASCADE | |
| `upn` | TEXT | user (lower case) |
| `state` | TEXT | `pending`, `sent`, `failed`, `skipped` |
| `attempts` | INTEGER | server errors of Pushover so far (given up after 10) |
| `done_at` | INTEGER | sent or given up |
| `error` | TEXT | reason for `failed` / `skipped` |

Primary key `(message_id, upn)`, index `ix_pushes_state (state)`.

### 10.3 Client data folder

`%LOCALAPPDATA%\MessageRouter` (or `--data`):

| File | Content |
|---|---|
| `client.key` | client private key, DPAPI user |
| `server.pin` | fingerprint of the trusted server key |
| `server.pin.reset` | the last `serverKeyReset` value applied (see [2.3](#23-server-pin-trust-on-first-use)) |
| `silence.txt` | while *Silence for …* runs: its end (Unix ms) and the number of messages not shown |
| `client.json` | per-user settings; also written by `--configure --scope user`, by DNS discovery (`server`, `port`) and by the support mail sync (`supportMail`) |
| `history.json` | received messages (`msgId`, `receivedAt`, `sentAt`, `from`, `title`, `text`, `format`, `severity`, `timeoutSeconds`, `state` = `open`/`confirmed`/`timeout`/`dismissed`/`silenced`, `closedAt`) |
| `outbox.json` | close reports not yet acknowledged (`msgId`, `reason`, `at`) |
| `client.log`, `client.log.1` | log (one old file kept) |
| `alarm.wav` / `alarm.mp3` | alarm sound from the server |

Next to the EXE: `MessageRouter.json` (machine-wide settings, also written by `--configure --scope machine`), during
an update `MessageRouter.exe.new` / `.old`. Registry: `HKCU` or `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`,
value `MessageRouter` (autostart).

### 10.4 mrsend files

`mrsend.json` next to the EXE (`server`, `port`, `serverFingerprint`, `name`, `dataDir`); data folder
`%LOCALAPPDATA%\MessageRouter\sender` of the running account (or `dataDir`, environment variables expanded) with
`sender.key` (DPAPI user) and `server.pin`. A service account or scheduled task therefore has its own key and needs
its own approval. `mrsend prtg` also writes `mrsend.log` there (or `--log FILE`, for every command): 1 MB, two old files.

---

## 11. Configuration and logging

The settings themselves are documented in the README: [Server installation](../README.md#server-installation),
[Web admin](../README.md#web-admin), [DNS](../README.md#dns), [Clients](../README.md#clients),
[Approving clients and senders](../README.md#approving-clients-and-senders), [Groups](../README.md#groups),
[Sending from the client](../README.md#sending-from-the-client), [Sending messages](../README.md#sending-messages),
[Alarm sound](../README.md#alarm-sound), [Send logfile to support](../README.md#send-logfile-to-support),
[Daily report](../README.md#daily-report), [Client update](../README.md#client-update),
[Server commands](../README.md#server-commands), [Troubleshooting](../README.md#troubleshooting).
This section only adds what the code enforces.

### 11.1 Server

`server.json` is read at start (`ServerConfig.Load`); most changes need a restart (web admin *Apply* or
`service restart`). Exceptions that apply at once: `groups.json`, `client-send.json`, `access.txt`, `report.json`,
`web.admins` and `inactiveClientDays` when changed through the web admin.

The web admin (Settings → server.json) explains every key beside the editor (`SERVER_JSON_HELP` in `Web/app.js`);
`ServerConfigHelpTests` fails when a key read by `ServerConfig.Load` is missing there - add new keys to both.

| Key | Default | Enforced range / rule |
|---|---|---|
| `listen` | `::` | must be an IP address |
| `port` | 47800 | 1 to 65535 |
| `heartbeatSeconds` | 25 | clamped to 5 to 300 |
| `offlineAfterSeconds` | 0 = `3 x heartbeat + 15` | |
| `offlineQueueHours` | 24 | >= 0; 0 = messages expire after 120 s |
| `confirmTimeoutHours` | 8 | 0 to 720; 0 = only expiry |
| `inactiveClientDays` | 90 | 0 to 3650; 0 = never |
| `clientUpdateFolder` | `""` = `<data>\update` | environment variables expanded, relative to the data folder |
| `clientUpdateSpreadMinutes` | 1 | 0 to 1440 |
| `historyDays` | 365 | >= 1 |
| `maxTextLength` | 8000 | 100 to 30000 |
| `autoApprove` | `[]` | UPN wildcard patterns for clients |
| `logging.level` | `INFO` | `DEBUG`, `INFO`, `WARNING`/`WARN`, `ERROR`/`CRITICAL` |
| `logging.maxSizeMb`, `logging.keep` | 5, 5 | >= 0 |
| `firewall` | true | manage Windows firewall rules |
| `web.port` | 47843 | 0 (off) to 65535 |
| `web.listen` | `::` | IP address |
| `web.certificate` | empty = self-signed | thumbprint, blanks removed |
| `web.names` | `[]` | extra SAN names |
| `web.admins` | `["BUILTIN\\Administrators"]` | accounts, groups or SIDs |

### 11.2 Client and mrsend

Client settings are merged in layers, later wins per key (`ClientConfig.Load`): built-in defaults <-
`MessageRouter.json` next to the EXE <- `<data>\client.json` <- `--config <file>` <- `--server` / `--port`. Keys:
`server`, `port`, `serverFingerprint`, `serverFromDns`, `fontSize` (7 to 24), `centerCritical`, `pinTrayIcon`,
`historyKeep` (10 to 10000), `historyDays` (0 to 3650), `logLevel` (`DEBUG` or INFO), `logMaxSizeMb` (1 to 1024),
`autoUpdate`, `allowExit`. mrsend: command line <- `mrsend.json`.

### 11.3 Logging

`FileLog` (`Log.cs`) writes `yyyy-MM-dd HH:mm:ss LEVEL text` lines; levels `DEBUG`, `INFO `, `WARN `, `ERROR`. Every
line is converted to plain 7-bit ASCII (`Ascii.Clean`: umlauts spelled out, typographic characters replaced, others
`?`). Rotation by size: `file.log` -> `file.log.1` -> ... up to `keep` files. Server: `server.log`, level and size
from `logging`; also mirrored to the console with `run`. Client: `client.log`, `logMaxSizeMb`, one old file. If the
service dies on an unhandled error, it appends an ERROR line to `server.log` and writes to the Windows event log
(source `MessageRouter`).

Useful log lines for troubleshooting: `listening on UDP ... - key <fingerprint>`, `New client waiting for
approval`, `Client online:`, `Client back online:`, `client(s) without contact for N s -> offline`, `Message <id>
from ... -> N user(s), M Client(s) online`, `clock differs by more than 600 s`, `Client update offered`,
`Web admin <user> (<ip>): ...`. Per-packet details (decryption failures, deliveries) are DEBUG.

---

## 12. Security considerations and known limits

### 12.1 What protects what

- **Confidentiality and integrity** of all protocol traffic after `Hello`: AES-256-GCM with a per-pair key from
  ECDH P-256 + HKDF-SHA256, header authenticated, direction bound (no reflection).
- **Server authentication**: pinned server key (TOFU or `serverFingerprint`). DNS discovery cannot redirect clients.
- **Client / sender authentication**: possession of an approved key. The UPN is a claim that the administrator
  approves; it is not checked against Kerberos.
- **Authorisation**: senders may send to anybody; clients only per `client-send.json`; query only own messages;
  updates, rights and support mail only for approved clients.
- **Replay**: id + timestamp (+-600 s), cached answers for repeated requests.
- **Amplification**: `Hello` is padded to 128 bytes, the reply is 97 bytes; `UnknownKey` (22 bytes) only answers a
  `Sealed` packet of at least 50 bytes.
- **Update integrity**: offline release key, signature checked before download, hash, program name and version
  checked after.
- **Web admin**: access list before anything else, Windows authentication, `web.admins`, CSRF header, strict CSP,
  audit log, lock-out guards.
- **Secrets at rest**: DPAPI everywhere (server: machine scope in an admin-only folder; client / sender: user
  scope).

### 12.2 Known limits

- **No forward secrecy**: the long-term keys protect all past and future traffic of a pair. A stolen `server.key`
  (admin rights on the server) allows decrypting recorded traffic of all clients and impersonating the server.
- **Trust on first use**: the first contact decides which server key is pinned; the `Hello` race is won by the first
  answer from any address. Do the first contact in a trusted network or set `serverFingerprint`.
- **Nonce use**: random 96-bit nonces with a key that never changes. NIST recommends at most 2^32 random-nonce
  encryptions per key; a client pair stays far below that in practice (a 256 MiB update is about 350,000 chunks).
- **Clock dependency**: more than 10 minutes difference between client and server clock stops all communication.
- **Push through NAT**: `deliver` and `dismiss` are sent to the observed IP address but to the **port the client
  reported**, plus the reported local addresses. This works in routed LANs and VPNs without port translation; behind
  NAT with port translation the pushes do not arrive (answers to requests do, as they go to the observed endpoint).
- **One-shot dismiss**: `dismiss` is sent once without retry, and only to sessions that are online at that moment.
  A lost packet, or a computer that was offline, keeps the popup open until the user closes it there (and the
  client shows open popups again after a restart).
- **Delivery gives up per client start** after 40 attempts (about 18 minutes); a restart of the client starts over.
- **Fragmentation**: large messages are fragmented by IP; networks that drop fragments lose them. Non-ASCII text is
  escaped to 6 bytes per character in JSON, so the server refuses a message whose popup packet would exceed
  60,000 bytes (about 9,900 umlauts), whatever `maxTextLength` allows.
- **Senders are powerful**: an approved sender may send to any user or group, including `@all` patterns; keep the
  sender keys (DPAPI of the running account) and their approval under control.
- **Support mail password** reaches every approved client and can be read by the user from their own process
  memory; use a send-only mailbox.
- **CLI changes are not audited** in `server.log` (only web admin changes are).

### 12.3 Observations in the current code (not fixed)

These points were noticed while writing this document; they are listed for the developers, not as user guidance.

1. **Cached answers can be replayed to a spoofed address**: a captured request re-sent within 20 minutes makes the
   server send the cached answer to the packet's source address. These answers are small (status, ack, send result),
   so the reflection gain is low; chunk answers are no longer cached (see 3.5).
2. **Unused protocol fields**: `StatusMsg.serverTime` is sent but never read; `SoundGetMsg.count` is ignored by the
   server; `Protocol.Version` (`"1.0"`) is only the default of `RegisterMsg.version`, which all programs overwrite
   with the program version; `StatusMsg.heartbeatSeconds` defaults to 30 in the class while the server default is 25
   (the server always sets it).
3. **Alarm sound for senders**: `soundGet` is served to every approved key, not only to clients (harmless, but
   unlike `updateGet` / `rightsGet` / `supportMailGet`).
4. **`decided_at` semantics**: `UpdateRegistrationInfo` (identity change back to `pending`) does not reset
   `decided_at`, so the web admin can show a decision time for a registration that is pending again.
