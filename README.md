# Message Router

A small **internal pop-up messaging system** for Windows networks: a central server (Windows service) delivers short
messages to logged-on users – addressed by their **UPN** or as a **@group** – and shows them as a pop-up window,
like a small mail: subject in the title bar, sender, time, severity icon and formatted multi-line text. Arrival and
confirmation are recorded per client. Messages are sent with a separate command line tool, for example from
[MailRouter Executor](https://github.com/joerg-hermanns/mailrouter-executor).

```
 mrsend.exe / send-popup.ps1                Server (Windows service)                     Clients (portable EXE)
 (e.g. under MailRouter Executor)           MessageRouterServer.exe                      MessageRouter.exe (tray)
   send --to @it --title … ──UDP 47800──►   ├─ registrations (approve / reject)  ──UDP──►  pop-up  ─► "Confirm"   
                                            ├─ groups.json (@it → UPNs)           ◄─UDP──  received / confirmed
                                            ├─ history + state per client (SQLite)
                                            └─ alarm sound for CRITICAL           ──UDP──►  downloaded if changed
```

> This is a private hobby project – use at your own risk, **no support and no warranty** of any kind. Security
> vulnerabilities please report privately (see [SECURITY.md](SECURITY.md)). Messages can reach every user of your
> network: approve only clients and senders you know, and keep the server's data folder private.

**Contents:** [Components](#components) · [Requirements](#requirements) · [Server](#server-installation) ·
[Web admin](#web-admin) · [DNS](#dns) · [Clients](#clients) ·
[Approving](#approving-clients-and-senders) · [Groups](#groups) · [Sending](#sending-messages) ·
[MailRouter Executor](#mailrouter-executor) · [Alarms from PRTG](docs/PRTG.md) · [Alarm sound](#alarm-sound) · [Support mail](#send-logfile-to-support) · [Pushover](#forwarding-to-pushover) · [Daily report](#daily-report) · [Monitoring](#monitoring-with-prtg) · [Signing](#signing-the-programs-with-your-own-certificate) · [Server commands](#server-commands) ·
[Security](#security) · [Protocol](#protocol) · [Building](#building-and-tests) · [Troubleshooting](#troubleshooting)

How it works inside – architecture, trust model, the UDP protocol byte by byte, delivery engine, storage and
known limits – is described in the **[system documentation](docs/SYSTEM.md)**. How PRTG Network Monitor sends its alarms
as pop-up and push message is described step by step in **[Alarms from PRTG](docs/PRTG.md)**.

## Components

| File | Purpose |
|---|---|
| `MessageRouterServer.exe` | the server – Windows service with a web admin (HTTPS) and a command line |
| `MessageRouter.exe` | the client – one portable EXE, no installation, no administrator rights, runs in the tray |
| `MessageRouter.exe.sig` | release signature of the client – clients only install a signed update ([Client update](#client-update)) |
| `install-server.ps1` | installs / updates / removes the server as Windows service |
| `install-client.cmd` / `.ps1` / `.json` | installs / updates the client for the logged-on user (no administrator rights) |
| `mrsend.exe` | sends messages (command line, for scripts, MailRouter Executor and [PRTG](docs/PRTG.md)) |
| `send-popup.ps1` | script for MailRouter Executor: turns a mail into a pop-up message |
| `sign.ps1`, `new-signing-certificate.ps1` | signs the EXE files with your own certificate, e.g. for the virus scanner ([Signing](#signing-the-programs-with-your-own-certificate)) |
| `MessageRouter.json`, `mrsend.json` | example settings for the client and the send tool |

All three EXE files are self-contained (.NET 10 included) – nothing has to be installed on servers or clients.
The user interface is in English.

## Requirements

**Server**

- Windows Server 2016 or newer, 64 bit (Windows 10/11 for tests). Nothing else to install – no .NET, no IIS, no SQL
  server.
- Administrator rights for the installation (service, firewall rules, `C:\Program Files`).
- A fixed IP address and a **DNS record** the clients can resolve: A record or CNAME `messagerouter` in the clients'
  DNS suffix (or the name configured on the clients), see [DNS](#dns).
- **Network:** clients and senders must reach the server on **UDP 47800**; the server answers over the same UDP flow
  (stateful firewalls pass it). Admin PCs must reach **TCP 47843** (web admin). The server opens both
  ports in its Windows firewall itself (at `init`, `service install` and every start – also after a port change in the
  web admin; `"firewall": false` in `server.json` turns that off, e.g. when GPOs manage the rules); firewalls between networks have to allow them, too. Their UDP
  session timeout must be longer than the client heartbeat (25 s; lower `heartbeatSeconds` if needed).
- **Clocks** of server, clients and senders within 10 minutes of each other (normal with domain time sync).
- **Web admin:** a current browser (Edge, Chrome, Firefox). Logon is Windows authentication (Kerberos / NTLM), so
  the server and the admins should be in the domain; admin accounts must be members of the local *Administrators*
  group of the server (domain accounts – local accounts other than the built-in Administrator are filtered over the
  network) or of a group configured in `web.admins`. For logon without a prompt, the server's name must be in the
  browser's *Local intranet* zone (or allowed by policy). The certificate is self-signed unless you configure one
  from your PKI – see [Web admin](#web-admin).

**Clients** (`MessageRouter.exe`)

- Windows 10 or 11, 64 bit – also Windows Server with Remote Desktop / terminal services (each session runs its own
  client). No installation, no administrator rights, no .NET installation.
- The user needs write access to `%LOCALAPPDATA%` (keys, history, log). The EXE may be started from a share or a
  read-only folder; if Windows blocks it after a download, use *Properties → Unblock* or `Unblock-File`; with
  AppLocker / WDAC an allow rule for the EXE.
- The server name resolves via DNS and **UDP 47800 outbound** to the server is allowed. No inbound firewall rule is
  needed – the server's messages come back over the client's own UDP flow.
- A user account with a **UPN** (domain accounts have one, e.g. `max@hego.de`); accounts without one are identified
  as `user@DNSDOMAIN` or `user@COMPUTER` – use those names in groups.
- Clock within 10 minutes of the server. Sound output for the alarm sound of CRITICAL messages.
- "Always visible in the task bar" works on Windows 11 (Windows 10 has no such setting).

**Senders** (`mrsend.exe`)

- Windows 10/11 or Windows Server 2016+, 64 bit; UDP 47800 to the server, clock within 10 minutes.
- The account that runs `mrsend` needs its own `%LOCALAPPDATA%` (also LocalSystem, e.g. under MailRouter Executor:
  `C:\Windows\System32\config\systemprofile\AppData\Local`). Each account on each computer is a sender of its own
  and is approved once.

## Server installation

Requirements: Windows Server 2016 or newer (or Windows 10/11), 64 bit, an administrator account; UDP port **47800**
(configurable) reachable from the clients.

1. Copy the contents of `dist` (at least `MessageRouterServer.exe` and `install-server.ps1`) to any folder on the
   server, e.g. `C:\Temp\MessageRouter`. If it came as a download / ZIP: `Get-ChildItem C:\Temp\MessageRouter | Unblock-File`.
2. In a PowerShell **as administrator** (without, the script asks for elevation via UAC):

   ```powershell
   cd C:\Temp\MessageRouter
   powershell -ExecutionPolicy Bypass -File .\install-server.ps1
   ```

   The script copies the program to `C:\Program Files\MessageRouter` (only administrators can change it – the
   service runs this file), creates the data folder `C:\ProgramData\MessageRouter` (access for Administrators and
   SYSTEM only) with `server.json`, `groups.json`, the server key (`server.key`, DPAPI for this machine) and the
   database, installs the service **MessageRouter** (automatic start, restart after a crash), opens UDP 47800
   (clients) and TCP 47843 (web admin) in the Windows firewall for this program, starts the service and prints port,
   fingerprint, the web admin address and the next steps.
3. Note the fingerprint – clients can pin it (see below). Later: `MessageRouterServer fingerprint`.

| Option of `install-server.ps1` | Meaning |
|---|---|
| `-Port 5000` | other UDP port (default 47800; kept on updates if not given) |
| `-VirtualAccount` | run as the virtual account `NT SERVICE\MessageRouter` instead of LocalSystem (gets full access to the data folder) |
| `-User DOMAIN\account -Credential (Get-Credential)` | run under your own service account |
| `-SoundFile D:\alarm.wav` | set the alarm sound for CRITICAL messages right away |
| `-InstallDir`, `-DataDir` | other program / data folder |
| `-NoFirewall` / `-NoStart` | no firewall rule / do not start the service yet |
| `-Uninstall` [`-RemoveData`] | remove service, firewall rule and program folder (and the data: key, approvals, history) |

**Update:** run `install-server.ps1` from the folder with the new `MessageRouterServer.exe` again – it stops the
service, replaces the program and starts it again; configuration, key, approvals and history are kept.

Without the script: copy the EXE to `C:\Program Files\MessageRouter` and run
`.\MessageRouterServer.exe service install [--user KONTO [--password PW]] [--no-firewall] [--no-start] [--data DIR]`
there as administrator.

| Path | Content |
|---|---|
| `C:\ProgramData\MessageRouter\server.json` | port, heartbeat, offline queue, history, auto approval, logging |
| `C:\ProgramData\MessageRouter\groups.json` | groups (applies immediately, no restart) |
| `C:\ProgramData\MessageRouter\client-send.json` | who may send from the client, to which groups (applies immediately) |
| `C:\ProgramData\MessageRouter\messagerouter.db` | registrations, sessions, history, delivery state (SQLite) |
| `C:\ProgramData\MessageRouter\server.key` | private key of the server (DPAPI, machine) |
| `C:\ProgramData\MessageRouter\sound\alarm.wav` / `.mp3` | alarm sound for CRITICAL messages |
| `C:\ProgramData\MessageRouter\access.txt` | computers allowed to use the web admin (applies immediately) |
| `C:\ProgramData\MessageRouter\report.json` | daily report: on/off, time, recipients, when the last one was sent |
| `C:\ProgramData\MessageRouter\support-mail.dat` | mail account for *Send logfile to support* (DPAPI, machine) |
| `C:\ProgramData\MessageRouter\pushover.dat` | [Pushover](#forwarding-to-pushover): API token and the keys of the users (DPAPI, machine) |
| `C:\ProgramData\MessageRouter\monitoring.dat` | token for [monitoring with PRTG](#monitoring-with-prtg) (DPAPI, machine) |
| `C:\ProgramData\MessageRouter\web-cert.bin` | self-signed certificate of the web admin (DPAPI, machine) |
| `C:\ProgramData\MessageRouter\firewall.txt` | names of the firewall rules the server created (to remove them after a port change) |
| `C:\ProgramData\MessageRouter\server.log` | log (rotating) |

`server.json` (changes need a restart: web admin *Settings → Save and restart*, or `service restart`):

```jsonc
{
  "listen": "::",              // all addresses IPv4 + IPv6; "0.0.0.0" = IPv4 only; or one address of this server
  "port": 47800,
  "heartbeatSeconds": 25,      // clients report every N seconds
  "offlineAfterSeconds": 0,    // 0 = 3 × heartbeat + 15 s without report → offline
  "offlineQueueHours": 24,     // messages for users who are offline are delivered when they log on within this time
  "confirmTimeoutHours": 8,    // display time 0: not confirmed within this time = "timeout" in the delivery state (0 = never)
  "inactiveClientDays": 90,    // clients without contact for this many days are deleted (0 = never; also on the web admin page Settings)
  "clientUpdateFolder": "",    // client update: MessageRouter.exe + .sig in this folder ("" = data folder\update)
  "clientUpdateSpreadMinutes": 1, // clients download a new version at a random time within these minutes (a failed download is retried later and later)
  "historyDays": 365,
  "maxTextLength": 8000,
  "autoApprove": [],           // e.g. ["*@hego.de"]: clients with these UPNs need no approval (senders always do)
  "logging": { "level": "INFO", "maxSizeMb": 5, "keep": 5 },
  "firewall": true,               // keep the Windows firewall rules for the ports in sync (needs admin rights; false = GPO etc.)
  "web": {
    "port": 47843,             // web admin (HTTPS), 0 = off
    "listen": "::",
    "certificate": "",         // thumbprint of a certificate in LocalMachine\My – empty: self-signed
    "names": [],               // extra DNS names for the self-signed certificate, e.g. ["messagerouter.example.domain"]
    "admins": ["BUILTIN\\Administrators"]   // Windows accounts / groups that may use the web admin
  }
}
```

**Multi-homed server:** the server answers from the address Windows chooses for the route back. If the server has
several addresses in the clients' networks, set `listen` to the address the DNS name points to.

Uninstall: `install-server.ps1 -Uninstall` (keeps the data folder) or `-Uninstall -RemoveData`.

## Web admin

The server has a web interface for everyday administration: **https://SERVER:47843/** (the address is shown at the
end of `install-server.ps1` and in `server.log`). The pages are grouped in a side menu (Messages, Clients,
Administration); the top bar shows how many registrations wait for approval and switches the appearance between
automatic (as Windows), light and dark. In narrow windows the menu opens with the ☰ button.
Pages with changes that are saved together (groups, client sending, access list, admins) show a bar at the bottom
with *Discard* and *Save changes* as soon as something changed.

| Page | What you can do |
|---|---|
| Overview | a status band with what needs attention (approvals, old client versions, access list, messages not confirmed or not delivered); counters; messages per day by severity (7 to 90 days); delivery (share confirmed, median time to confirm); top senders, users who missed messages, client versions online; server key fingerprint, certificate |
| Approvals | approve / reject / delete clients and senders (with key fingerprint, computer, Windows user, last address) – one by one or several ticked at once; *⋯ → Compare fingerprint* shows the key fingerprint large, to compare it with the client's About window |
| Clients online | who is online on which computer since when, the address and port the client talks from (all addresses of the computer: hover over or click the (i)), version (older versions marked yellow), last report; filter, show offline clients too, optionally refreshing every 5 s |
| Messages | history in pages of 50 with search (title, text, recipients, sender) and filters for severity, state, sender and recipient; a click opens the text and the state of every recipient and client (received, confirmed, timeout) |
| Statistics | how many messages each user and each group got in the last hour, 8 hours, day, 7, 30 and 365 days – sortable, searchable; the ⋯ menu of a row copies its PRTG URL ([details](#messages-per-user-and-group)) |
| Send message | to UPNs and @groups, title, multi-line text, severity, display time – with a preview of the pop-up; the sender appears as `web:DOMAIN\user` |
| Groups | create, duplicate, rename, describe and delete groups, add and remove members (UPNs, patterns, @groups), see the resolved users |
| Client sending | which logged-on users may send from the client, and to which groups ([details](#sending-from-the-client)) |
| Access list | the computers that may use the web admin (see below) |
| Admins | the Windows accounts and groups that may use the web admin: AD search, shows what each entry resolves to and whether it includes you, adds your own groups with one click; applies without a restart |
| Settings | days after which inactive clients are deleted; edit `server.json` (*Save and restart* restarts the server inside the service in a few seconds); alarm sound; mail account for [Send logfile to support](#send-logfile-to-support); [daily report](#daily-report); [monitoring with PRTG](#monitoring-with-prtg) |
| Log | the end of `server.log`, filtered by level (all, warnings and errors, errors) and search text, optionally refreshing |

**Who may use it – three checks:**

1. **Access list** `C:\ProgramData\MessageRouter\access.txt`: only these computers get an answer at all – every
   other address gets *access denied* before any logon. Entries are IP addresses, networks or DNS names (DNS names
   are resolved every minute, so dynamic addresses work):

   ```
   enabled: yes
   127.0.0.1                 # this server
   ::1
   192.168.10.0/24           # admin network
   admin-pc.hego.intra       # admin PC (DNS name)
   ```

   **As delivered only the server itself** (`127.0.0.1`, `::1`) is allowed: add your admin PCs – in the file (applies
   within seconds, no restart) or on the server's own browser under *Access list*. Saving in the web admin refuses a
   list that would lock out your own address (*+ My address* adds it). `enabled: no` or an empty list = no
   restriction. **Locked out?** Edit `access.txt` on the server.
2. **Windows logon** (Kerberos / NTLM – no separate passwords). Browsers log on automatically when the server is in
   the *Local intranet* zone, otherwise they ask for the Windows account.
3. **Membership** in an account or group of `web.admins` in `server.json` (default: the local *Administrators* group
   of the server – `BUILTIN\Administrators` works on every Windows language, also where the group is called
   *VORDEFINIERT\Administratoren*). Maintain the list on the page **Admins** (changes apply at once) or in
   `server.json` (then restart the service). Entries are accounts, groups (`DOMAIN\name`, also nested) or SIDs, for
   example `"admins": ["BUILTIN\\Administrators", "HEGO\\MessageRouter-Admins"]`. Recommended: one AD group here,
   members managed in Active Directory. Group memberships count from the next Windows logon of the admin (Windows puts
   them into the logon ticket). A list that would lock out the admin saving it is refused. `server.log` shows at start
   which account / group each entry stands for.

Every change made in the web admin is written to `server.log` with the Windows account and the address.

**Certificate:** without configuration the server creates a self-signed certificate (5 years, for the computer
name, its FQDN, `messagerouter`, `localhost` and the names in `web.names`) – browsers warn once; compare the
SHA-256 thumbprint shown on the overview page / in `server.log`. Better: a certificate from your PKI in
`LocalMachine\My` (with private key, readable for the service account) and its thumbprint in `web.certificate`.

**Kerberos with an alias name:** if admins open the web admin through a CNAME (e.g. `messagerouter.example.domain`),
Kerberos needs an SPN for it, otherwise the browser falls back to NTLM:
`setspn -S HTTP/messagerouter.example.domain SERVERNAME` (as domain admin).

Protection against other websites: changes need a request header that other sites cannot send (no CORS), plus a
strict Content-Security-Policy; the pages load nothing from the internet.

## DNS

Clients and senders find the server by a DNS name – by default **`messagerouter`**, which Windows completes with the
DNS suffix of the computer (e.g. `messagerouter.example.domain`). Create an **A record** or a **CNAME** with that name
pointing to the server, or configure another name (`"server": "…"` in the client settings). An IP address
(`"server": "10.0.0.5"`) and another port (`"server": "messagerouter.example.domain:5000"`) work as well.

### Finding the server via DNS (moving the server)

Clients from 1.4.0 on also **look the server up in DNS** themselves – at every start, when the server is
unreachable (at most once a minute), after a network change and every hour while connected. They search the DNS
domain of the computer, of the user and of the network connections, each with its parent domains (nearest first),
and per domain:

1. an **SRV record** `_mrouter._udp.<domain>` – target and port (lowest priority, then highest weight);
2. a **TXT record** on the domain itself: `MESSAGEROUTER=<server>` or `MESSAGEROUTER=<server>:<port>`.

```powershell
# on a DNS server (as DNS admin) – either one is enough
Add-DnsServerResourceRecord -ZoneName example.domain -Srv -Name "_mrouter._udp" -DomainName "messagerouter.example.domain" -Port 47800 -Priority 0 -Weight 0
Add-DnsServerResourceRecord -ZoneName example.domain -Name "@" -Txt -DescriptiveText "MESSAGEROUTER=messagerouter.example.domain"
Resolve-DnsName _mrouter._udp.example.domain -Type SRV                 # check from a client
```

A server found there is used and **written into the user's `client.json`** (`server`, `port`), connected clients
switch to it within the hour (or when the old one goes down). Without such a record the client uses the server from
its configuration – after an earlier find the server found then. `client.log` and *About* show where the server
came from. Off with `"serverFromDns": false`, or with `--server` on the command line.
A record that names the server but cannot be used – e.g. an SRV record with port 0 (port typed into the weight
field), target `.` or a TXT value without a server – is reported in `client.log` with the reason (`WARN DNS lookup
of the server: …`), as is a DNS query that fails. Check a record with `Resolve-DnsName _mrouter._udp.<domain> -Type SRV`:
`Port` must be the UDP port of the server (47800).

**Moving the server:** install the new server with the **data folder of the old one** (`C:\ProgramData\MessageRouter`:
database, server key, settings), then change the DNS record. The clients keep checking the server key they
remember – DNS only says *where* the server is, so a wrong record cannot redirect them to another server. A new
server with a new key is refused (*Server key mismatch*) until the clients forget the old key
(`MessageRouter.exe --reset-server-key`, or `serverFingerprint` with the new one).

## Clients

`MessageRouter.exe` is started from any folder – a share, `C:\Tools`, the user's desktop. It needs no installation
(but there is an [installer per user](#client-installer-per-user)) and no administrator rights, appears in the notification area (tray) and registers with the server as the logged-on
user (**UPN**, e.g. `max.mustermann@hego.de`; accounts without UPN: `user@DNSDOMAIN` or `user@COMPUTER`).

- **Settings**: `MessageRouter.json` next to the EXE (company default), overridden per user by
  `%LOCALAPPDATA%\MessageRouter\client.json`:

  ```jsonc
  {
    "server": "messagerouter.example.domain",
    "port": 47800,
    "serverFromDns": true,       // look the server up in DNS first (SRV _mrouter._udp / TXT MESSAGEROUTER=), see DNS
    "serverFingerprint": "",     // optional: pin the server key (MessageRouterServer fingerprint)
    "fontSize": 10,
    "centerCritical": true,      // CRITICAL in the middle of the screen
    "pinTrayIcon": true,         // keep the tray icon visible in the task bar (Windows 11)
    "historyDays": 90,           // delete received messages older than this (0 = keep)
    "historyKeep": 500,          // and keep at most this many
    "allowExit": true,           // false: the user cannot end the client
    "autoUpdate": true,          // false: do not install newer versions from the server
    "logMaxSizeMb": 16           // client.log at most 16 MB, then renamed to client.log.1 (one older file kept)
  }
  ```
- **Message history**: the tray menu *Message history* lists the received messages of the user. Messages older than
  `historyDays` (default 90) are deleted automatically – at start and every hour; messages still open on the screen
  are kept. `historyKeep` limits the number in addition.
- **Data per user** in `%LOCALAPPDATA%\MessageRouter`: the client key (`client.key`, DPAPI for the user), the
  remembered server key, received messages (`history.json`), the alarm sound and `client.log`.
- **Several clients on one computer** (several users, Remote Desktop / terminal servers): each one uses its own
  dynamic UDP port and tells the server about it together with all its IP addresses. The server sends to every
  address and ignores errors; duplicates are discarded by the client.
- **Autostart**: tray menu → *Start with Windows* (an entry in the user's `Run` key), the command line (below) – or a
  logon script / GPO.
- **Always visible**: on Windows 11 the client switches its tray icon to "always show in the task bar" at every start
  (`IsPromoted` in `HKCU\Control Panel\NotifyIconSettings`), so it does not disappear in the `^` overflow.
  Turn off with `"pinTrayIcon": false`. Windows 10 has no such setting.
- **Tray menu**: status, *Send message …* (only for users allowed to, see [Sending from the client](#sending-from-the-client)), *Message history* (all received messages), *About* (UPN, port, addresses, key
  fingerprints; *Show logs* opens `client.log` live – new lines appear within a second, *Follow* keeps the view at the
  end, *Open folder* shows the file in Explorer; *Send logfile to support* mails it zipped, see
  [Send logfile to support](#send-logfile-to-support)), *Silence for …*, *Pushover …* (see [Forwarding to Pushover](#forwarding-to-pushover)), *Reconnect*, *Start with Windows*, *Exit*.
  The menu opens with a left click too; a double click opens the message history.
- **Silence for …** (30 minutes, 1, 2, 4 or 8 hours): no pop-ups for that time. Messages that arrive meanwhile are
  kept in the message history ("not shown (silenced)") and count as not confirmed on the server (state *timeout*,
  reason *silenced*). CRITICAL messages are still shown with their alarm. The tooltip shows the end; *End silence*
  stops it early; afterwards a balloon tells how many messages came in. The silence survives a restart of the client.
  While it runs the tray icon is violet with a slash through it. The client reports the silence to the server: the web
  admin marks the client in *Clients online* (🔕 *silenced until …*), and the administrator can end it there with
  *End silence* – the client gets that at once and tells the user. Start, change and end are written to `server.log`.
- **Cannot be ended**: with `"allowExit": false` the tray menu has no *Exit*, and *Start with Windows* is locked (the
  autostart is set by the installer or `--autostart on`). `MessageRouter.exe --exit` (installer, update) still ends it.
  This is a lock for the menu, not a security boundary: the user owns the process and can still end it in Task
  Manager, and can edit `client.json` – for a hard lock put `MessageRouter.json` and the EXE into a folder users cannot
  change (e.g. `C:\Program Files`, set up as administrator) and leave `allowExit` out of `client.json`.
- **Pop-up**: subject in the title bar; sender, time, severity icon (LOW blue *i*, MEDIUM yellow *!*, HIGH orange
  triangle, CRITICAL red octagon); text; countdown (stops while the mouse is over the window) and **Confirm**.
  Display time 0 = stays until the user confirms; for the delivery state (sender, web admin, `mrsend status`) the
  server counts it as *timeout* when it is not confirmed within `confirmTimeoutHours` (server.json, default 8 hours,
  0 = never) – a later confirmation still changes it to *confirmed*. Closing with × counts as confirming. Confirming on one computer
  closes the same message on the user's other computers. HIGH and CRITICAL take the focus and flash in the task bar;
  CRITICAL plays the alarm sound in a loop (*Mute alarm* stops it).
- Command line: `--server NAME[:PORT]`, `--port N`, `--config FILE`, `--data FOLDER`, `--reset-server-key` (forget the
  remembered server key after the server was set up anew).

### Setup from the command line (software distribution)

These calls show no window, write their result to the console and end with exit code 0 (ok), 1 (wrong call) or
2 (error, e.g. no write access). `MessageRouter.exe` is a Windows program: cmd and PowerShell do not wait for it –
use `start /wait` (cmd) or `Start-Process -Wait` (PowerShell); deployment tools wait anyway.

```powershell
# server for all users of the computer: writes MessageRouter.json next to the EXE (needs write access there)
MessageRouter.exe --configure --server messagerouter.example.domain --port 47800 --fingerprint "AB12 CD34 …"
# only for the logged-on user: %LOCALAPPDATA%\MessageRouter\client.json
MessageRouter.exe --configure --scope user --server messagerouter.example.domain --port 47800
# keep the message history for 30 days (0 = keep)
MessageRouter.exe --configure --history-days 30
# the user cannot end the client (no "Exit" in the tray menu)
MessageRouter.exe --configure --allow-exit no
# end the running client of the logged-on user (before an update) – also when allowExit is false
MessageRouter.exe --exit

# start automatically at logon – for the logged-on user (HKCU) / for all users (HKLM, as administrator)
MessageRouter.exe --autostart on
MessageRouter.exe --autostart on --all-users
MessageRouter.exe --autostart off  [--all-users]

# both in one call, waiting for the result
Start-Process "C:\Program Files\MessageRouter\MessageRouter.exe" -Wait -ArgumentList '--configure --server messagerouter.example.domain --port 47800 --autostart on --all-users'
```

`--fingerprint` is optional (without it the client trusts the server key on first contact and remembers it);
`--fingerprint none` removes it. The remembered server key is forgotten only when server or port really change –
with `--scope user` at once, with `--scope machine` by every user's client on its next start. Values not given are kept. `--autostart` registers the path of the EXE that is called
– call it from where the client stays. A running client uses new settings after its next start. Software
distribution usually runs as SYSTEM: use `--scope machine` (default) and `--all-users` there – `--scope user` and
`--autostart on` without `--all-users` act on the account that runs the call.

### Client installer per user

`dist` contains an installer that needs **no administrator rights** and can be run again at any time – it installs
the version lying next to it and starts it:

| File | |
|---|---|
| `install-client.cmd` | double-click, or call it from the software deployment / logon script **in the user's context** |
| `install-client.ps1` | the installer (called by the `.cmd`) |
| `install-client.json` | server, port and options – edit before distributing |
| `MessageRouter.exe` | the client that gets installed |

```json
{
  "server": "",
  "port": 47800,
  "fingerprint": "",
  "historyDays": 90,
  "allowExit": false,
  "installDir": "%LOCALAPPDATA%\\Programs\\MessageRouter",
  "autostart": true,
  "start": true
}
```

`server` empty (or missing) = look it up in DNS: an **SRV record** `_mrouter._udp.<domain>` or a **TXT record**
`MESSAGEROUTER=messagerouter.example.domain` (optionally `MESSAGEROUTER=name:port`) on the DNS domain of the
computer (or of the user; parent domains are asked, too) – see [Finding the server via DNS](#finding-the-server-via-dns-moving-the-server).
So one JSON fits every location. The value found is written into the user's configuration like a server from the
JSON; the client itself keeps checking DNS afterwards.
`fingerprint` empty = remember the server key on first contact; `historyDays` null = keep the current setting;
`allowExit` false (the default here) = the user cannot end the client (autostart is then always on); `installDir` must be writable by the user.

What it does, every time:
1. ends the running client of the user (`MessageRouter.exe --exit`, clean – the tray icon disappears; after 15 seconds
   or for older versions: forced),
2. copies `MessageRouter.exe` to `installDir` (default `%LOCALAPPDATA%\Programs\MessageRouter`),
3. takes the server from the JSON or the DNS TXT record and writes server, port, fingerprint, `historyDays` and `allowExit` into `%LOCALAPPDATA%\MessageRouter\client.json` –
   the remembered server key stays unless the server changes,
4. switches the autostart at logon on or off (`HKCU\…\Run`, pointing to the installed EXE),
5. starts the client.

Exit code 0 = ok, 1 = error (message in the console). It never waits for input – it runs unattended.
Remove: `install-client.cmd -Uninstall` (ends the client, removes autostart and program folder; the user data in
`%LOCALAPPDATA%\MessageRouter` stays). AppLocker / Software Restriction Policies must allow programs from
`installDir` – otherwise install as administrator to `C:\Program Files` (see above).

**Firewall on the clients:** the client sends a heartbeat to the server every 25 seconds. Windows' firewall keeps the
answer path for this UDP flow open, so messages from the server get through **without an inbound rule** and without
administrator rights. If Windows asks whether to allow MessageRouter.exe in the firewall, *Cancel* is fine. Strictly
filtered networks can add an inbound rule for the program per GPO.

## Approving clients and senders

Every new client key and every new sender is **pending** until an administrator approves it – in the
[web admin](#web-admin) under *Approvals*, or on the server's command line:

```powershell
.\MessageRouterServer.exe clients pending
.\MessageRouterServer.exe approve DFBEE47CF465E9D4     # the ID from the list, or the UPN if unambiguous
.\MessageRouterServer.exe reject  DFBEE47CF465E9D4
.\MessageRouterServer.exe approve --all-pending
.\MessageRouterServer.exe delete  DFBEE47CF465E9D4     # forget it – it has to be approved again
```

The client shows its ID and key fingerprint under *About*, the send tool prints them – compare them if in doubt.
A key that later claims another UPN needs a new approval. `autoApprove` in `server.json` approves clients by UPN
pattern automatically (senders always need an administrator).

**Inactive clients are deleted:** a client (any status) that has not contacted the server for `inactiveClientDays`
(default **90**, 0 = never) is deleted – checked every hour, each deletion is written to `server.log`. If it comes back
it registers again as a new client and needs a new approval (or `autoApprove`). Senders are never deleted automatically.
Set the days in the web admin under *Settings → Inactive clients* (shows which clients would be deleted, applies
without a restart) or in `server.json`.

```powershell
.\MessageRouterServer.exe online           # online clients: UPN, computer, online since, last report, port, addresses
.\MessageRouterServer.exe online --all     # including offline sessions
```

## Groups

Groups are edited in the [web admin](#web-admin) under *Groups*, or directly in
`C:\ProgramData\MessageRouter\groups.json` – changes apply immediately either way. To start a new group from an
existing one, use *Duplicate group* in the group's ⋯ menu: the copy gets all members and the name `<name>-copy`;
rename it and save. Each group can have a short **description** (one line, up to 200 characters), shown under its
name and as a hint in the address suggestions of *Send message*.

Example `groups.json`:

```jsonc
{
  "it": ["admin1@hego.de", "admin2@hego.de"],
  "helpdesk": { "description": "First-level support, on call 7-18", "members": ["*@helpdesk.hego.de"] },
  "all": ["*"],                           // patterns match the UPNs of approved clients
  "sales": ["*@sales.hego.de"],
  "oncall": ["@it", "head-of-it@hego.de"] // groups may contain groups
}
```

Senders address a group as `@it`, a user by UPN, several targets separated by `,` or `;`.
`.\MessageRouterServer.exe groups` shows every group with its resolved members.

## Sending from the client

Users can send messages themselves from the tray menu (*Send message …*) – only if the administrator allows it, on the
web admin page **Client sending** (stored in `C:\ProgramData\MessageRouter\client-send.json`):

```jsonc
{
  "rules": [
    { "who": ["@it", "max@hego.de"], "groups": ["oncall", "all"] },
    { "who": ["*@sales.hego.de"],    "groups": ["sales"] }
  ]
}
```

- **who**: logged-on users – UPNs, patterns (`*@domain`) or `@groups` of `groups.json`.
- **groups**: the groups these users may send to. They may send to these groups, or to **single users who are members
  of one of them** – never to anybody else (no other users, no patterns). Several matching rules add up.
- The server checks every message again; a refused attempt is logged. Recipients see the UPN of the user as sender.
- Changes apply immediately. The clients get the new rights with their next heartbeat (≤ 25 s): the menu item
  appears or disappears without a restart.
- The page *Client sending* shows to whom each rule applies, and *Check a user* lists what one user may do.

The window lets the user pick groups and/or single members, enter subject and text (plain text), severity and
display time (0 = until confirmed).

## Sending messages

```powershell
mrsend send --to @it --title "Wartung heute 18:00" --severity MEDIUM --timeout 120 --text "Zeile 1\nZeile 2"
mrsend send --to max@hego.de,@oncall --title "Server down" --severity CRITICAL --timeout 0 --text-file alert.txt
Get-Content meldung.txt | mrsend send --to @it --title "Info" --text-file -
mrsend send --message-file nachricht.json          # all fields in one UTF-8 JSON file (best for scripts)
mrsend status 8d3c32d3cfa13f1f                     # state per recipient and client
```

| Option | Meaning |
|---|---|
| `--to` | UPN and/or `@group`, repeatable or separated by `,` / `;` |
| `--title` | subject – shown in the title bar of the pop-up |
| `--text`, `--text-file FILE`, `--text-file -` | the text (UTF-8); `\n` in `--text` is a line break |
| `--severity` | `LOW` (default), `MEDIUM`, `HIGH`, `CRITICAL` |
| `--timeout N` | display time in seconds, `0` (default) = until the user confirms |
| `--from NAME` | sender name shown in the pop-up (default: the sender's registered name) |
| `--plain` | text without formatting |
| `--wait N` / `--wait-confirm` | wait up to N seconds until all recipients received (or confirmed) it – exit code 4 if not |
| `--server`, `--port`, `--fingerprint`, `--name`, `--data`, `--quiet` | connection, sender name, key folder; `--quiet` prints only the message id |
| `--log FILE` | also write results and errors to this file (plain ASCII, at most 1 MB plus two old files) |

`--message-file` takes `{"to": ["@it"], "title": "…", "text": "Zeile 1\nZeile 2", "severity": "HIGH", "timeout": 0,
"from": "…", "format": "plain|markup", "wait": 30, "waitConfirm": false}`.

Settings can be put into `mrsend.json` next to `mrsend.exe` (`server`, `port`, `serverFingerprint`, `name`, `dataDir`),
also from the command line (for software distribution; values not given are kept, `--fingerprint none` removes it):

```powershell
mrsend configure --server messagerouter.example.domain --port 47800 [--fingerprint "AB12 CD34 …"] [--name mailrouter-executor]
```
The sender key lives in `%LOCALAPPDATA%\MessageRouter\sender` of the account that runs it (DPAPI for that account).

**First run:** `mrsend` creates its key, registers and exits with code **3** ("is waiting for approval … approve
&lt;ID&gt;"). Approve it on the server once; from then on it sends. Exit codes: 0 ok · 1 wrong call · 2 error / server
not reachable · 3 sender not approved · 4 not delivered in time (`--wait`).

**Formatting** (format `markup`, the default):

```
# Heading                 ## smaller heading          ---  (line)
- bullet  (or * )         **bold**  *italic*  __underlined__  ~~struck~~  `code`
[red]red[/red]   colours: red, green, blue, orange, gray, purple        \*  = a literal *
```

In the web admin (*Send message*) a bar above the text field puts these in for you – select text and click a
button, or Ctrl+B / I / U; the preview shows the message as the client does.

The pop-up grows with its text – wider for long lines (up to 45 % of the screen, at most 760 px), higher for more
lines (up to 60 % of the screen, at most 640 px of text), then the text scrolls. The user can resize and move it;
a pop-up moved or resized by hand stays where it is when others close.

Links (`https://…`) can be clicked. Text is limited to 8000 characters (`maxTextLength`); a message must also fit
into one UDP packet, which a text of more than about 9,900 umlauts or other non-ASCII characters does not.

## MailRouter Executor

[`executor/send-popup.ps1`](executor/send-popup.ps1) turns a mail that MailRouter hands to
[MailRouter Executor](https://github.com/joerg-hermanns/mailrouter-executor) into a pop-up – subject → title bar,
mail text → message (multi-line, unchanged), or a text of your own from the rule – most simply the **Message**
field of the rule's executor action.

1. Copy `mrsend.exe` to `C:\Program Files\MessageRouter` on the executor machine and set the server (as administrator):
   `mrsend configure --server messagerouter.example.domain --port 47800 --name mailrouter-executor`.
2. Copy `send-popup.ps1` to the executor's `scripts` folder (`C:\ProgramData\MailRouterExecutor\scripts`).
3. In the executor's `config.yaml`:

   ```yaml
   commands:
     popup:
       powershell: scripts/send-popup.ps1
       args: ["-Json", "{json}"]
       timeout: 60
   ```

   and `python -m executor service restart`.
4. In MailRouter: a rule with the action **executor**, command `popup`, and the rule's Extra JSON, e.g.

   ```json
   {"params": {"to": "@it", "severity": "HIGH", "timeout": "0"}}
   ```

   ```json
   {"params": {"to": "max@hego.de", "title": "Bestellung {searchregex1}",
               "text": "**Neue Bestellung**\nKunde: {sender}\nBetreff: {subject}", "severity": "MEDIUM", "timeout": "300"}}
   ```

   Or put the pop-up text into the **Message** field of the executor action (multi-line, MailRouter placeholders
   work) – then `{"params": {"to": "@it"}}` is enough; the title is the mail's subject unless `title` is set.

5. The first mail registers the sender (the account of the executor service, usually LocalSystem): the job fails with
   exit code 3 and the ID is in its output / MailRouter's log. Run `MessageRouterServer approve <ID>` on the server –
   all further mails are sent.

| Rule parameter | Default | Meaning |
|---|---|---|
| `to` | – (required) | UPN(s) and/or `@group` |
| `title` | subject of the mail | title bar of the pop-up |
| `text` | the rule's **Message**, else the text of the mail | own text instead (MailRouter placeholders work; formatting `markup`) |
| `severity` | `LOW` | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `timeout` | `0` | display seconds, 0 = until confirmed (delivery state *timeout* after `confirmTimeoutHours`, default 8 h) |
| `from` | sender of the mail | name in the pop-up |
| `format` | `plain` for the mail text, `markup` for `text` / Message | |
| `mail_header` | `false` | `true`: "Von / Empfangen / Betreff" above the mail text |
| `wait` | `0` | seconds to wait for delivery – the rule fails (exit 4) if nobody received it |

The script hands title and text to `mrsend` in a UTF-8 JSON file (`--message-file`), so line breaks, quotes,
umlauts and characters like `{}` `\` `$` arrive unchanged – Windows PowerShell 5.1 would mangle them as command
line arguments. It looks for `mrsend.exe` via `-MrSend`, `%MR_SEND%`, next to the script,
`%ProgramFiles%\MessageRouter` and the `PATH`. Test it by hand:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\send-popup.ps1 -To max@hego.de -Title "Test" -Text "Zeile 1`nZeile 2"
```

## Alarms from PRTG

`mrsend prtg` is made for the notification *Execute Program* of PRTG Network Monitor: a sensor that goes down becomes a
pop-up and, with [Pushover](#forwarding-to-pushover), a push message on the phone. Title, text and severity come from the
status of the sensor, and any characters in the sensor message are safe.

```
prtg --to "@it" --status "%status" --device "%device" --sensor "%shortname" --link "%linksensor" --message "%message"
```

**[Step-by-step guide: alarms from PRTG](docs/PRTG.md)** – installation on the PRTG server, notification template, approval,
triggers, phone, all options and troubleshooting.

## Alarm sound

CRITICAL messages play an alarm sound in a loop while the pop-up is open. The sound is kept on the server:

```powershell
.\MessageRouterServer.exe sound set C:\Sounds\alarm.wav      # .wav or .mp3, up to 5 MB
.\MessageRouterServer.exe sound show
.\MessageRouterServer.exe sound clear                        # clients use their built-in two-tone alarm
```

Clients compare the SHA-256 of their copy with the server's at every logon and download it only if it changed.

## Send logfile to support

With a mail account set in the web admin (*Settings → Send logfile to support*), the client's About window shows
*Send logfile to support*: it zips `client.log` (and `client.log.1`) and mails it to the support address, with the
About information (version, user, computer, server, connection) in the mail text.

| Setting | |
|---|---|
| SMTP server, port | e.g. `smtp.example.com`, 587 |
| Security | *STARTTLS* (usually port 587), *SSL/TLS* from the start (usually 465) or *none* (port 25, internal relays only). The server certificate must be valid. |
| User name, password | empty user = no login (relay); the password is never shown again – leave it empty to keep it |
| Sender (From) | the sender address of the mails |
| Recipient(s) | one or more addresses, separated by commas |

*Send test mail* sends from the server with the values of the form (also before saving) and shows the mail server's
answer when it fails. *Remove* takes the account away; the clients then hide the button.

The server keeps the settings encrypted in `support-mail.dat` (DPAPI, machine). Approved clients get them through the
encrypted channel when they change and keep a copy in `client.json` (`"supportMail"`, encrypted with DPAPI for the
user – no other user or computer can read it), so sending also works while the server is unreachable. If sending
fails, the user only sees *Unable to send now, please try again later*; the reason is in `client.log`.

**Every approved client receives the password.** Use a mailbox that may only send (no mailbox access, ideally only to
the support address), not a personal account.

## Forwarding to Pushover

Users can get their messages on their phone too, through the external service [Pushover](https://pushover.net). The
**server** forwards, so this also works while the user's computer is off. Popups do not depend on it.

**Administrator** (web admin *Settings → Pushover*): create one application on pushover.net, enter its API token,
switch *Pushover* on. The server needs HTTPS access to `api.pushover.net` (directly or through the proxy given there;
empty = proxy settings of the computer). *Test* checks connection and token and optionally sends a test message to a
user key. The page also shows the monthly quota and the users with a key; *Remove key* deletes one.

**User** (tray menu *Add Pushover key …*, later *Pushover …*): enter the user key from the Pushover app, tick *Forward
to Pushover*, choose from which severity (*LOW – all messages* to *CRITICAL only*), *Send test*. The server checks a new key with Pushover before it stores it. Key, tick and severity belong
to the user, not to the computer: they apply on every computer the user logs on to and can be changed or deleted there. The
menu item is only shown while Pushover is switched on.

- **What is sent**: title, text (with its formatting, as far as Pushover knows it), sender and severity – or with *Title
  only* everything but the text. **These messages leave your network**; choose *Title only* if they must not.
- **Length**: Pushover takes 1024 characters, longer texts are shortened and lose their formatting.
- **Priority**: LOW = silent, MEDIUM and HIGH = normal, CRITICAL = high (also during the quiet hours of the phone).
- **One push per message and user**, however many computers the user has. *Silence for …* concerns only the computer.
  Confirming is only possible at the computer; opening the message on the phone does not close the popup.
- **Pushover not reachable, quota used up or token refused**: the messages wait and are sent later, until they expire
  (`offlineQueueHours`, at least one hour) or are confirmed at the computer. The reason is shown on the settings
  page and as configuration problem in the monitoring and the daily report. A key that Pushover refuses is no longer
  used; the user sees that in the client.
- **State**: the details of a message (page *Messages*) show per user whether it was sent to Pushover.
- **Quota**: 10,000 messages per month for a Pushover account, 25,000 for a team; every recipient counts.
- Nothing is forwarded to users without an approved client, e.g. after their registrations were deleted.

Token and keys are stored encrypted in `pushover.dat` (DPAPI, machine). Clients and web admin never get them back,
only the last four characters of the own key.

## Daily report

Once a day the server mails a summary (*Settings → Daily report*: on/off, time of day, recipients – empty means the
recipients of the support mail). It uses the mail account of [Send logfile to support](#send-logfile-to-support) and
covers the time since the last report (the first one, and one after a long pause: the last 24 hours, at most 7 days).
The mail has an HTML and a plain-text version; the subject says at once whether something needs a look.

| Section | Content |
|---|---|
| Summary | server, period, and what needs a look: errors in `server.log`, registrations waiting, recipients who did not get or confirm a message, problems in `groups.json` / `client-send.json` / the client update, server restarts (and whether they stopped cleanly), refused client sends, online clients older than the offered update |
| Messages | count by severity and sender, recipients by state (confirmed, shown, waiting, timeout, not delivered), share shown on a screen, median and slowest time to confirm; users who missed messages |
| Clients | online now, users and computers active in the period, logons / reconnects / lost contact, versions online, update downloads, registrations (new, automatic, changed identity, deleted as inactive), the ones waiting for approval |
| Warnings and errors | the WARN and ERROR lines of `server.log` grouped by kind (names, addresses and numbers ignored), with count, last time and the last message |
| Web admin changes | who changed what (the audit lines of `server.log`) |

*Preview* shows the report of the last 24 hours / 3 days / 7 days in the web admin; *Send report now* mails it at
once (to the recipients in the form, else the configured ones). A failed scheduled report is tried again every
30 minutes and shown in the web admin. Logons, updates and web admin changes come from `server.log` – with
the log level (`logging.level`) above `INFO` they are missing (the report says so), and only as far back as the kept log files reach.

## Monitoring with PRTG

This is about PRTG watching the Message Router server. For alarms *from* PRTG as messages see [Alarms from PRTG](docs/PRTG.md).

Under *Settings → Monitoring (PRTG)*. The server delivers its state and figures in the PRTG format, fetched over
the web admin port by the PRTG sensor **HTTP Data Advanced**:

1. *Create token*, then copy the URL shown – `https://<server>:47843/monitoring/prtg?token=…` – into the sensor
   (`&format=xml` for XML; the token can also be sent as header `X-MessageRouter-Token`). A poll interval of 60 s
   or more is enough; the figures are collected at most every 25 s.
2. **Access list:** these URLs need no Windows logon (PRTG has none), but the access list still applies – add the
   address of the PRTG probe under *Access list*.
3. *New token* makes the old URL stop working; *Switch off* removes the token, the URLs then answer 403. Requests
   with a missing or wrong token are logged as a warning (at most every 10 minutes per address; the token itself is
   never logged). The token is kept encrypted in `monitoring.dat` (DPAPI, machine).

The page also shows the current value of every channel. Channels:

| Channel | Meaning |
|---|---|
| **Health** | 0 = OK, 1 = warning, 2 = error – with limits, so the sensor turns yellow / red by itself |
| Uptime | time since the server (re)started |
| Clients online, Users online | client instances online now, distinct users |
| Clients silenced | online clients in *Silence for …* (only CRITICAL messages are shown there) |
| Clients outdated | online clients older than the offered update (they update themselves) |
| Registrations waiting | waiting for approval (limit: warning above 0) |
| Approved clients, Approved senders | registrations approved |
| Messages 24h, Critical / High messages 24h | messages sent in the last 24 hours |
| Recipients, Confirmed, Not delivered, Not confirmed 24h | recipients of these messages by state (not delivered = never reached a screen, not confirmed = timeout) |
| Delivery rate 24h | share of the recipients whose message reached a screen (100 % without messages) |
| Median time to confirm 24h | from sending to *OK* |
| Waiting for delivery | recipients in the offline queue now (their client is not online) |
| Errors logged 24h, Warnings logged 24h | ERROR / WARN lines in `server.log` (limit: warning above 0 errors) |
| Client sends refused 24h | sends from tray clients without the right |
| Configuration problems | `groups.json`, `client-send.json` or the client update cannot be loaded (limit: warning above 0) |
| Groups, Database size | number of groups, size of the database in MB |

- **Error:** the figures cannot be collected (database not readable …).
- **Warning:** errors in `server.log` in the last 24 hours, registrations waiting for approval, configuration problems.

The sensor message is only the status, `0`, `1` or `2`. What is wrong is shown on the settings page (*Current values*) and in
`/monitoring/health`, e.g. `Warning: 2 registration(s) waiting for approval - Message Router 1.5.17 (SRV01)`.
PRTG takes the channel limits over when it creates a channel; change them in PRTG afterwards if needed.
For other tools there is `/monitoring/health?token=…` – plain JSON with `status` ok / warning / error, the reasons
and all figures, HTTP 503 on error (e.g. Uptime Kuma).

### Messages per user and group

The page *Statistics* shows for every user and every group how many messages they got in the last **1 hour,
8 hours, 1 day, 7 days, 30 days and 365 days**. A user counts every message addressed to them – delivered or not.
A group counts the messages a sender sent to `@group`; a group inside a group is counted for the outer group only.
The counts only reach as far back as the history is kept (`historyDays`, default 365).

The same figures go to PRTG as one sensor *HTTP Data Advanced* per user or group, with the channels
*Messages 1 hour* … *Messages 365 days* (the URL is in the ⋯ menu of each row):

```
https://<server>:47843/monitoring/prtg?token=…&user=anna@hego.intra
https://<server>:47843/monitoring/prtg?token=…&group=it
```

The sensor message is the user or group. An unknown user or group (typo in the URL) turns the sensor red with
*unknown user …* / *unknown group …*; `&format=xml` works here too.

## Client update

The server keeps the newest client in its **update folder** (`C:\ProgramData\MessageRouter\update\MessageRouter.exe`).
Clients with an older version fetch it from the server and update themselves – no software distribution needed
once a client runs version 1.3 or newer.

```powershell
.\MessageRouterServer.exe client-update set .\MessageRouter.exe   # checks file + signature, puts both into the update folder
.\MessageRouterServer.exe client-update show
.\MessageRouterServer.exe client-update clear                      # no update offered
```

`install-server.ps1` does `client-update set` with the `MessageRouter.exe` of its package (skip with `-NoClientUpdate`),
so updating the server also updates the clients. Copying `MessageRouter.exe` and `MessageRouter.exe.sig` into the
folder works as well.

How it works:

1. With every answer to a client the server announces version, SHA-256, size and **release signature** of the file –
   inside the encrypted channel, authenticated with the server key the client trusts. Only a file that is a Message
   Router client with a version (`OriginalFilename` `MessageRouter.dll`) and a valid signature is offered; anything
   else is reported in `server.log` and on the web admin page.
2. The client checks the signature of the announced SHA-256 against the release key built into it and refuses the
   update (logged in `client.log`) if it does not match – before downloading anything.
3. A client with a **lower** version (never a downgrade) waits a random time within `clientUpdateSpreadMinutes`
   (default 1), then downloads the file in chunks over the normal UDP port (about 5 s for 47 MB in a LAN).
   If the download fails, the client tries again after 1, 2, 4, 8, 15, 30 and then every 60 minutes (each up to
   25 % later at random) until it succeeds; `client.log` names the reason and the next attempt.
4. It checks size, SHA-256, program name and version, puts the file next to its EXE (`MessageRouter.exe.new`),
   and waits until **no message is open** on the screen.
5. It renames itself to `MessageRouter.exe.old`, moves the new file in place, starts it and ends; the new version
   deletes the old file. Each step is written to `client.log`, the download to `server.log`.

Not updated: clients with `"autoUpdate": false`, clients started from a network folder (update the EXE there) and
clients whose program folder is not writable – they log why. The web admin shows the offered version and how many
online clients still run an older one under *Settings → Client update*.

### Release signature

`MessageRouter.exe.sig` is an ECDSA P-256 signature over the SHA-256 of `MessageRouter.exe`, made at build time with
the **release signing key**. The private key stays with whoever builds the releases – it is not in the repository,
not in the package and not on the server. The public key is compiled into every client
(`TrustedKeys` in `src\MessageRouter.Shared\UpdateSignature.cs`). So neither someone who can write to the update
folder nor someone who has taken over the server can install a program on the clients: without the private key
there is no valid signature.

```powershell
dotnet run tools\sign-release.cs -- keygen                          # once: new key, prints the public key for TrustedKeys
dotnet run tools\sign-release.cs -- sign dist\MessageRouter.exe     # build.ps1 does this when it finds the key
dotnet run tools\sign-release.cs -- verify dist\MessageRouter.exe
```

The key file is `%USERPROFILE%\.message-router\release-signing-key.pem` (or `$env:MR_SIGNING_KEY`, or
`build.ps1 -SigningKey <file>`). **Keep a backup in a safe place.** If it is lost, the clients cannot take a signed
update any more and must be updated once by hand with a client that trusts a new key. To change the key, add the
new public key to `TrustedKeys`, release, and sign with the new key from the next release on.

Own builds: the official public key is in the source, so a client you build yourself only accepts releases signed by
the publisher. Create your own key with `keygen` and put its public key into `TrustedKeys` (instead of or next to it).

Clients 1.3.0 do not check the signature yet; from 1.3.1 on it is required.

## Signing the programs with your own certificate

The EXE files are not signed with a Windows code signing certificate (Authenticode). You can sign them with **your own
certificate** and then allow that certificate in your virus scanner, AppLocker or WDAC. This way you only trust your
own CA. (This is independent of the [release signature](#release-signature), which protects the client update.)

1. **Get a certificate** (once):
   - *With a company CA (Active Directory Certificate Services):* request a certificate from the "Code Signing"
     template, e.g. in `certmgr.msc` under *Personal → All Tasks → Request New Certificate*.
   - *Without a CA:* this script creates a small CA and a signing certificate for you, valid for 10 years:

     ```powershell
     powershell -ExecutionPolicy Bypass -File .\new-signing-certificate.ps1 -Name "My Company"
     ```
2. **Sign the programs** – in the folder with the EXE files, or in the source tree as `.\tools\sign.ps1` after
   `build.ps1` (signs the files in `dist`):

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\sign.ps1
   ```
3. **Allow it in the virus scanner:** add the signing certificate or its thumbprint as a trusted publisher.
   `new-signing-certificate.ps1` puts it at `certificates\Signing.cer`.
4. **Make Windows trust the CA:** machines in the domain already trust a company CA. Distribute `certificates\CA.cer`
   by group policy under *Computer Configuration → Policies → Windows Settings → Security Settings → Public Key
   Policies → Trusted Root Certification Authorities*, or on a single machine as administrator:

   ```powershell
   Import-Certificate -FilePath .\certificates\CA.cer -CertStoreLocation Cert:\LocalMachine\Root
   ```
5. Install as usual ([server](#server-installation), [clients](#clients)). **Sign first, then install:** the server
   offers the `MessageRouter.exe` it was given, and a client only updates to a *newer version*. Clients that already run
   this version do not fetch the signed file.

Repeat step 2 for every new version. Anyone who can use the signing key can sign programs that your virus scanner
trusts, so protect the account it is stored under.

| Option of `sign.ps1` | Meaning |
|---|---|
| `-Path <folder or EXE>` | other files than those next to the script / in `dist` |
| `-Thumbprint 1A2B…` | which certificate, if the certificate store holds several |
| `-PfxFile my.pfx` | certificate from a PFX file (asks for the password) |
| `-TimestampServer <URL>` | default `http://timestamp.digicert.com` (only a hash is sent). `none` = no timestamp, e.g. without internet access; the signature then expires together with the certificate |
| `-SigningKey <file>` | release signing key, see below (default as in `build.ps1`) |
| `-IncludeClient` | sign `MessageRouter.exe` although its release signature cannot be renewed |

**The client is special.** Signing changes `MessageRouter.exe`, so `MessageRouter.exe.sig` does not fit any more and the
clients would refuse the file as an update.

- *You build Message Router yourself and have the release signing key:* run `sign.ps1` from the source tree. It checks
  the old `.sig`, signs the EXE and renews the `.sig`. Everything works as before.
- *You use a downloaded release:* `sign.ps1` signs the server and `mrsend.exe` and leaves the client alone, so the
  client update keeps working. With `-IncludeClient` it signs the client too and removes the `.sig`. Distribute that
  file yourself, set `"autoUpdate": false` on those clients (an update from the server would bring the unsigned
  original back) and install the server from a folder with the original files.

**Certificate on a YubiKey or smart card:** `sign.ps1` finds it as soon as Windows lists it in `certmgr.msc` under
*Personal → Certificates*, and Windows asks for the PIN, possibly once per file. A YubiKey needs the
[YubiKey Smart Card Minidriver](https://www.yubico.com/support/download/smart-card-drivers-tools/). Slot 9C (*Digital
Signature*) usually asks for the PIN for every signature; the driver supports such keys from firmware 5.2.7 on, but only
after you switch it on once as administrator:

```powershell
reg add HKLM\SOFTWARE\Yubico\ykmd /v SupportAlwaysPin /t REG_DWORD /d 1 /f
```

Then restart Windows, plug the YubiKey in again and wait a few seconds. Run `sign.ps1` under your own account, not in a
window started as a different user.

## Server commands

```powershell
MessageRouterServer init [--port N]
MessageRouterServer run                                   # in the foreground (tests; stop the service first)
MessageRouterServer service install|remove|start|stop|restart|status
MessageRouterServer fingerprint
MessageRouterServer set-port N                            # then: restart the service (opens the new port) and adjust the clients
MessageRouterServer clients [pending|approved|rejected]
MessageRouterServer approve|reject <ID|UPN|--all-pending>
MessageRouterServer delete <ID>
MessageRouterServer online [--all]
MessageRouterServer groups
MessageRouterServer history [--limit N] [--user UPN]      # messages with confirmed / arrived / open per message
MessageRouterServer show <message id>                     # text, recipients, and per client: sent, arrived, closed (confirmed / timeout)
MessageRouterServer sound set <file> | clear | show
MessageRouterServer client-update set <MessageRouter.exe> | clear | show
```

`--data <folder>` (or `MR_DATA`) selects another data folder. Run the commands as administrator – the data folder is
readable for administrators only. They work directly on the database; the running service sees approvals at once.

## Security

| Layer | What it does |
|---|---|
| **Keys** | Server, every client and every sender own an ECDH P-256 key pair. Private keys are stored with DPAPI (server: machine, client / sender: user account). |
| **Encryption** | Every packet is encrypted and authenticated with AES-256-GCM. The key of a client/server pair is derived with ECDH + HKDF-SHA256; the header (direction, key id, nonce) is authenticated as well, so packets cannot be changed, forged or reflected. |
| **Server identity** | Clients remember the server key's fingerprint on first contact and refuse a different key afterwards (warning in the tray); `serverFingerprint` pins it from the start. |
| **Approval** | New client and sender keys are *pending* until an administrator approves them; a key that claims another identity needs a new approval. Only approved senders may send, only to approved clients' sessions is delivered. |
| **Replay protection** | Each message carries a random id and a timestamp: ±10 minutes and every id only once. Repeated requests get the cached answer, nothing is executed twice. |
| **No amplification** | The only unencrypted request (asking for the server key) must be padded to 128 bytes – larger than the answer. |
| **Client side** | Clients only show messages that decrypt with their own server key; links open only for `http(s)`; text is rendered, never executed. |
| **Server from DNS** | DNS (SRV / TXT) only gives the address; the client still checks the server key it remembers (or `serverFingerprint`), so a forged record leads to *Server key mismatch*, not to another server. |
| **Client update** | Only via the encrypted channel of the trusted server, and only with a valid release signature (ECDSA P-256, public key built into the client, private key never on the server). Size, SHA-256, program name and a higher version are checked before the client replaces itself. |
| **Support mail** | The SMTP account reaches only approved clients, through the encrypted channel; stored with DPAPI on server (machine) and client (user). A user can still read it in memory of their own process – use a send-only mailbox. |
| **Pushover** | API token and user keys stay on the server (DPAPI, machine); the token goes only to `api.pushover.net` over HTTPS. Forwarded messages leave the network – off by default, *Title only* leaves out the text. |
| **Protected data** | The server's data folder is restricted to Administrators and SYSTEM; the program belongs in `Program Files`. |
| **Web admin** | HTTPS only; access list (`access.txt`) checked before anything else; Windows logon (Kerberos / NTLM) and membership in `web.admins`; changes need a custom header (no cross-site requests); strict Content-Security-Policy, no external resources; every change logged with account and address; lock-out guards for the access list and `web.admins`. |

Known limits: no forward secrecy (the long-term keys protect all packets – keep `server.key` and the user profiles
safe); the UPN is reported by the client and **confirmed by the administrator's approval**, not by Kerberos; trust
on first use means the very first contact should happen in your own network (or pin `serverFingerprint`). UDP
messages larger than the MTU are fragmented by IP – fine in normal LANs.

## Protocol

A short overview; the full description (byte layout, key derivation, all message types, sequence diagrams) is in
[docs/SYSTEM.md](docs/SYSTEM.md#3-the-udp-protocol).

UDP, default port 47800. Packets start with `MRT1`, a kind and a direction byte:

| Kind | Content |
|---|---|
| `Hello` (1) | client → server, padded to 128 bytes: "what is your key?" |
| `HelloReply` (2) | server key (SubjectPublicKeyInfo) |
| `SealedWithKey` (3) | `len, client key, nonce, AES-GCM(JSON)` – registration of a key |
| `Sealed` (4) | `key id (16), nonce, AES-GCM(JSON)` – everything else |
| `UnknownKey` (5) | server: "unknown key id" – the client registers again |

The JSON messages (`register`, `heartbeat`, `status`, `deliver`, `received`, `closed`, `dismiss`, `send`,
`sendResult`, `query`, `queryResult`, `soundGet`, `soundChunk`, `pushoverGet`, `pushoverSet`, `pushover`, `ack`, `bye`) are defined in
[`src/MessageRouter.Shared/Protocol.cs`](src/MessageRouter.Shared/Protocol.cs). The server repeats a delivery
(2, 4, 8, 15, then every 30 s) until the client acknowledges it with `received`; `closed` reports confirmation or
the end of the display time and is repeated by the client until acknowledged, even across restarts.

## Building and tests

Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```powershell
.\build.ps1            # runs the tests, then publishes the three EXE files and the examples into .\dist
                       # (JSON settings already edited in .\dist are kept)
.\build.ps1 -NoTest
.\tools\sign.ps1       # optional: sign the EXE files in .\dist with your own certificate
dotnet test tests\MessageRouter.Tests
```

The tests cover packet encryption, replay protection, formatting, groups and – over real UDP on the loopback
interface – registration, approval, sending to groups, delivery, retries, acknowledgement and confirmation.

## Troubleshooting

The log files (`server.log` on the server, `client.log` in `%LOCALAPPDATA%\MessageRouter`) are plain 7-bit ASCII,
so they read the same in every editor and tool: umlauts are spelled out (`ä` → `ae`, `ß` → `ss`), dashes and quotes
are written as `-` and `"`, other characters (emoji, other scripts) as `?`.

| Symptom | Cause |
|---|---|
| tray: *server … unreachable* | DNS name (`nslookup messagerouter`), UDP 47800 blocked between client and server, service not running (`service status`, `server.log`) |
| tray: *waiting for approval* | `MessageRouterServer clients pending` → `approve <ID>` |
| tray: *Server key mismatch* | the server was set up anew (new key) – or someone else answers. If expected: client `--reset-server-key` or set `serverFingerprint` |
| alarms from PRTG do not arrive | see the [PRTG guide](docs/PRTG.md#troubleshooting) |
| `mrsend` exit 3 | sender not approved yet (ID in the output) |
| `mrsend` exit 2, *clock differs* in `server.log` | clocks differ by more than 10 minutes |
| message stays *open* (`show`) | the user is not online – it is delivered when they log on (within `offlineQueueHours`) |
| message arrives late | the client was just approved or came online – it reports every 25 s |
| no sound for CRITICAL | sound muted on the PC, or the file cannot be played (`client.log`) |
| web admin: *Access denied: … is not in the access list* | add the address shown in the message to `access.txt` on the server |
| web admin: *… is not allowed to use the web admin* | the account is not in `web.admins` (default: local Administrators of the server) |
| web admin asks for a password | server not in the browser's *Local intranet* zone, or an alias name without SPN (see [Web admin](#web-admin)) |
| web admin: certificate warning | self-signed certificate – compare the thumbprint, or configure a PKI certificate (`web.certificate`) |
| web admin not reachable | TCP 47843 blocked, or the web admin could not start (`server.log`, e.g. port in use) |

Logs: server `C:\ProgramData\MessageRouter\server.log`, client `%LOCALAPPDATA%\MessageRouter\client.log` (at most
`logMaxSizeMb`, default 16 MB, plus the previous file `client.log.1`).
