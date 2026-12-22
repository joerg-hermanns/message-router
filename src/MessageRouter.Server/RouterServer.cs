// RouterServer.cs - the heart of the Message Router server.
//
// One UDP socket serves every client (tray app MessageRouter.exe) and every sender (mrsend.exe). Two background
// loops run on it:
//   * ReceiveLoop: reads packets, decrypts them, checks for replays and dispatches each ProtoMsg
//     (see MessageRouter.Shared/Protocol.cs) to a handler that answers it.
//   * EngineLoop: the delivery engine. It wakes up once per second (or at once when something happened) and
//     calls Tick(), which marks silent clients offline, expires old messages and (re)sends DeliverMsg packets
//     to every online client of every recipient that has not acknowledged them yet.
// A third task runs the daily report mail (ReportService).
//
// All state changes - packet handling, Tick, and changes from the web admin - run under one lock (_gate), so the
// handlers never race each other and the database sees one writer at a time. Persistent state lives in Db
// (SQLite); the only in-memory state is caches (packet keys, cached answers, last-touch times, known UPNs).
//
// Packet types (see MessageRouter.Shared/Packet.cs):
//   Hello          plaintext request for the server's public key; answered with HelloReply.
//   SealedWithKey  encrypted and carries the sender's public key (SPKI); only used for RegisterMsg, because the
//                  server may not know the key yet.
//   Sealed         encrypted and carries only the 16-byte key id; requires a known registration, otherwise the
//                  server answers UnknownKey and the peer registers again.

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// The UDP server: answers HELLO, registers clients and senders, keeps track of online clients, stores and
/// delivers messages (to every address of every online client of a user, with retries until acknowledged)
/// and records arrival and confirmation per client.
/// </summary>
/// <remarks>
/// Lifecycle: created by <c>ServerHost</c> (Program.cs), started with <see cref="RunAsync"/>, stopped by cancelling
/// the token. A configuration change from the web admin restarts the whole host, so a new instance is created
/// with the new <see cref="ServerConfig"/>; only <see cref="InactiveClientDays"/> is changed in place.
/// </remarks>
public sealed class RouterServer : IDisposable
{
    private readonly ServerConfig _cfg;
    /// <summary>Long-term key pair of the server (ECDH); its fingerprint is what clients pin.</summary>
    private readonly KeyPair _key;
    private readonly Db _db;
    private readonly ILog _log;
    /// <summary>
    /// "Silence for ..." per client instance: until when, and whether an administrator asked to end it. Kept in
    /// memory only - the clients report it with every heartbeat, so it is back within one interval after a restart.
    /// </summary>
    private readonly ConcurrentDictionary<string, SilenceState> _silence = new();
    private sealed record SilenceState(long Until, string? EndRequestedBy);
    private readonly Groups _groups;
    private readonly SoundStore _sound;
    private readonly UpdateStore _update;
    /// <summary>Per-key replay protection based on message Id and timestamp (Ts).</summary>
    private readonly ReplayGuard _replay = new();
    /// <summary>
    /// Cache of the symmetric packet key per peer key id (hex). Deriving it needs an ECDH operation, which is too
    /// expensive to repeat for every packet. Concurrent because SendFromWeb/Tick and the receive loop all use it.
    /// Only keys of stored registrations are cached, so its size is bounded by the registrations table; the keys
    /// in unauthenticated register packets are derived each time and never cached.
    /// </summary>
    private readonly ConcurrentDictionary<string, byte[]> _packetKeys = new();
    /// <summary>
    /// Answers already sent, keyed by "keyHex/requestId". When a request is repeated (the answer was lost and the
    /// peer retries with the same Id), the replay guard rejects it and the cached answer is sent again instead of
    /// processing the request twice. Entries live for twice the allowed clock skew, i.e. as long as the replay
    /// guard could recognise the request. Chunk answers (update, sound) are not cached - see
    /// <see cref="IsChunkRequest"/>. Expired entries are swept once a minute.
    /// </summary>
    private readonly Dictionary<string, (byte[] Packet, long Expires)> _answers = new();
    /// <summary>When <see cref="_answers"/> was last swept (Unix ms).</summary>
    private long _answersSwept;
    private readonly object _gate = new();
    /// <summary>Lock of the server state - the web admin takes it for changes that run outside the packet loop.</summary>
    internal object Gate => _gate;
    /// <summary>
    /// Wakes the delivery engine early (new message, client came online) so delivery does not wait for the next
    /// one-second tick. Released possibly many times; each release just causes one extra Tick.
    /// </summary>
    private readonly SemaphoreSlim _wake = new(0);
    private Socket? _socket;
    /// <summary>Unix ms of the last housekeeping run (every 5 s) and the last cleanup run (every hour) in <see cref="Tick"/>.</summary>
    private long _lastHousekeeping, _lastCleanup;

    /// <summary>The UDP port actually bound once running (differs only for port 0, e.g. in tests), else the configured port.</summary>
    public int Port => ((IPEndPoint?)_socket?.LocalEndPoint)?.Port ?? _cfg.Port;
    /// <summary>Groups from groups.json (re-read automatically when the file changes).</summary>
    public Groups Groups => _groups;
    /// <summary>Who may send from the client, from client-send.json (re-read automatically).</summary>
    public SendRights SendRights => _rights;
    private readonly SendRights _rights;
    /// <summary>Cache of <see cref="Db.KnownUpns"/>: (Environment.TickCount64 of the last read, the UPNs).</summary>
    private (long At, List<string> Upns) _known = (0, []);
    /// <summary>inactiveClientDays - changed by the web admin without a restart.</summary>
    public int InactiveClientDays { get; set; }
    /// <summary>The alarm sound for CRITICAL messages that clients download in chunks.</summary>
    public SoundStore Sound => _sound;
    /// <summary>The client update (MessageRouter.exe) offered to clients.</summary>
    public UpdateStore Update => _update;
    /// <summary>Mail account for "Send logfile to support", handed out to approved clients.</summary>
    public SupportMailStore SupportMail { get; }
    /// <summary>Forwarding to the users' phones (pushover.dat).</summary>
    public PushoverService Pushover { get; }
    /// <summary>Daily statistics mail (report.json).</summary>
    public ReportService Report { get; }
    /// <summary>When this server instance was created (UTC) - also after a restart from the web admin; for the uptime in monitoring.</summary>
    public DateTime StartedAt { get; } = DateTime.UtcNow;

    /// <summary>Creates the server and its file-backed stores; nothing is bound or started until <see cref="RunAsync"/>.</summary>
    /// <param name="cfg">Configuration from server.json.</param>
    /// <param name="key">The server key pair (server.key).</param>
    /// <param name="db">The opened SQLite database.</param>
    /// <param name="log">Server log.</param>
    public RouterServer(ServerConfig cfg, KeyPair key, Db db, ILog log)
    {
        _cfg = cfg;
        _key = key;
        _db = db;
        _log = log;
        _groups = new Groups(cfg.GroupsFile);
        _rights = new SendRights(cfg.SendRightsFile, _groups);
        InactiveClientDays = cfg.InactiveClientDays;
        _sound = new SoundStore(cfg.SoundDir);
        _update = new UpdateStore(cfg.UpdateDir, log);
        SupportMail = new SupportMailStore(cfg.DataDir, log);
        Pushover = new PushoverService(cfg.DataDir, db, log);
        Report = new ReportService(cfg, db, this, log);
    }

    /// <summary>
    /// Binds the UDP socket and runs the receive loop, the delivery engine and the daily report until
    /// <paramref name="ct"/> is cancelled.
    /// </summary>
    /// <param name="ct">Stops the server (service stop or restart request from the web admin).</param>
    public async Task RunAsync(CancellationToken ct)
    {
        _socket = Net.CreateUdpSocket(_cfg.Port, _cfg.Listen);
        _log.Info($"Message Router Server {AppInfo.Version} listening on UDP {_socket.LocalEndPoint} - key {_key.Fingerprint}");
        if (_groups.All.Count == 0 && _groups.LoadError != null) _log.Warn(_groups.LoadError);
        var recv = Task.Run(() => ReceiveLoop(ct), ct);
        var engine = Task.Run(() => EngineLoop(ct), ct);
        var report = Task.Run(() => Report.RunAsync(ct), ct);
        var pushover = Task.Run(() => Pushover.RunAsync(ct), ct);
        try { await Task.WhenAll(recv, engine, report, pushover).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        _log.Info("Message Router Server stopped");
    }

    /// <summary>Closes the UDP socket; a pending receive then ends with <see cref="ObjectDisposedException"/>.</summary>
    public void Dispose() => _socket?.Dispose();

    // ===================================================================================== receiving
    /// <summary>
    /// Reads datagrams until cancelled and hands each one to <see cref="HandlePacket"/> under <see cref="_gate"/>.
    /// </summary>
    /// <remarks>
    /// One shared 64 KiB buffer is enough because packets are processed synchronously before the next receive.
    /// Socket errors (e.g. ICMP "port unreachable" reported as ConnectionReset on Windows after a send to an
    /// offline client) must not stop the loop, so they are only logged at debug level. Any exception from a
    /// handler is logged and the loop goes on - one bad packet must never take the server down.
    /// </remarks>
    private async Task ReceiveLoop(CancellationToken ct)
    {
        var buf = new byte[65536];
        // the "any" endpoint must match the socket's address family (dual-stack IPv6 socket or IPv4-only)
        EndPoint any = new IPEndPoint(_socket!.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!ct.IsCancellationRequested)
        {
            SocketReceiveFromResult r;
            try { r = await _socket.ReceiveFromAsync(buf, SocketFlags.None, any, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException ex) { _log.Debug($"receive: {ex.SocketErrorCode}"); continue; }
            // IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are turned into plain IPv4 so addresses compare and log consistently
            var from = Net.Normalize((IPEndPoint)r.RemoteEndPoint);
            try
            {
                lock (_gate) HandlePacket(buf, r.ReceivedBytes, from);
            }
            catch (Exception ex) { _log.Error($"Packet from {from}: {ex}"); }
        }
    }

    /// <summary>
    /// Parses, decrypts and dispatches one datagram. Must be called with <see cref="_gate"/> held
    /// (internal so tests can feed packets directly).
    /// </summary>
    /// <param name="buf">Receive buffer.</param>
    /// <param name="len">Number of valid bytes in <paramref name="buf"/>.</param>
    /// <param name="from">Normalised sender address; answers go back to exactly this endpoint.</param>
    /// <remarks>
    /// Anything that does not parse, is meant for a client (wrong direction), cannot be decrypted or is a replay
    /// is dropped silently: answering garbage would only help an attacker or amplify traffic.
    /// </remarks>
    internal void HandlePacket(byte[] buf, int len, IPEndPoint from)
    {
        if (!PacketCodec.TryParse(buf, len, out var p) || p.Direction != Direction.ToServer) return;
        switch (p.Kind)
        {
            case PacketKind.Hello:
                // plaintext key discovery: the peer compares the returned key with its pinned fingerprint
                SendRaw(PacketCodec.HelloReply(_key.PublicKey), from);
                return;
            case PacketKind.SealedWithKey:
            {
                // The packet carries the peer's public key, so the packet key can be derived even for a key the
                // server has never seen. Only RegisterMsg is accepted this way; everything else needs a registration.
                // Not cached: the packet is not authenticated yet, and caching keys of random packets would let
                // anybody grow the cache. Registering is rare, so one ECDH per register packet is fine.
                var keyHex = Convert.ToHexString(p.KeyId!);
                byte[] pk;
                try { pk = PacketKeys.Derive(_key, p.PublicKey!, p.PublicKey!, _key.PublicKey); }
                catch (CryptographicException) { _log.Debug($"{from}: invalid public key in register packet"); return; }
                var plain = PacketCodec.Open(p, pk);
                if (plain is null) { _log.Debug($"{from}: packet cannot be decrypted"); return; }
                var msg = ProtoMsg.FromBytes(plain);
                if (msg is null || !CheckReplay(keyHex, msg, from)) return;
                if (msg is RegisterMsg reg) OnRegister(reg, p.PublicKey!, keyHex, pk, p.KeyId!, from);
                return;
            }
            case PacketKind.Sealed:
            {
                // Normal traffic: only the key id is sent; the public key comes from the stored registration.
                var keyHex = Convert.ToHexString(p.KeyId!);
                var reg = _db.GetRegistration(keyHex);
                if (reg is null)
                {
                    // deleted (admin, inactive cleanup) or never registered: tell the peer to register again
                    SendRaw(PacketCodec.UnknownKey(p.KeyId!), from);
                    return;
                }
                var pk = _packetKeys.GetOrAdd(keyHex, _ => PacketKeys.Derive(_key, reg.PublicKey, reg.PublicKey, _key.PublicKey));
                var plain = PacketCodec.Open(p, pk);
                if (plain is null) { _log.Debug($"{from}: packet cannot be decrypted"); return; }
                var msg = ProtoMsg.FromBytes(plain);
                if (msg is null) return;
                if (IsChunkRequest(msg) ? !CheckChunkRequest(reg, keyHex, msg, from) : !CheckReplay(keyHex, msg, from)) return;
                var ctx = new Ctx(reg, keyHex, pk, p.KeyId!, from, msg);
                Dispatch(ctx);
                return;
            }
        }
    }

    /// <summary>Everything a request handler needs to know about the request and to answer it.</summary>
    /// <param name="Reg">Registration of the peer (as read when the packet arrived).</param>
    /// <param name="KeyHex">Peer key id as upper-case hex; primary key of the registration.</param>
    /// <param name="PacketKey">Symmetric key for this peer.</param>
    /// <param name="KeyId">Raw 16-byte key id, written into answer packets.</param>
    /// <param name="From">Address the request came from; the answer goes there.</param>
    /// <param name="Msg">The decrypted request.</param>
    private sealed record Ctx(Registration Reg, string KeyHex, byte[] PacketKey, byte[] KeyId, IPEndPoint From, ProtoMsg Msg);

    /// <summary>Drops replays - but answers a repeated request again with the cached answer (lost answer, client retries).</summary>
    /// <returns>True when the message is new and should be processed.</returns>
    /// <remarks>
    /// A message whose timestamp differs from the server clock by more than
    /// <see cref="Protocol.MaxClockSkewSeconds"/> is dropped too (the replay window would not cover it); this is
    /// logged as a warning because it usually means a client PC with a wrong clock.
    /// </remarks>
    private bool CheckReplay(string keyHex, ProtoMsg msg, IPEndPoint from)
    {
        var r = _replay.Check(keyHex, msg);
        if (r == ReplayResult.Ok) return true;
        if (r == ReplayResult.Replay && _answers.TryGetValue(keyHex + "/" + msg.Id, out var cached))
            SendRaw(cached.Packet, from);
        else if (r == ReplayResult.ClockSkew)
            _log.Warn($"{from}: clock differs by more than {Protocol.MaxClockSkewSeconds} s - packet dropped");
        return false;
    }

    /// <summary>
    /// Update and sound chunk requests: read-only and idempotent, and a download sends tens of thousands of them.
    /// Keeping each one in the replay guard and its answer in <see cref="_answers"/> would cost gigabytes while many
    /// clients download an update, so they bypass both and a repeated request is simply answered again.
    /// </summary>
    private static bool IsChunkRequest(ProtoMsg msg) => msg is UpdateGetMsg or SoundGetMsg;

    /// <summary>
    /// Admission check for chunk requests (instead of <see cref="CheckReplay"/>): the timestamp must be within the
    /// clock window, and the packet must come from the IP address this key used last. The address check keeps a
    /// recorded chunk request from being replayed with a forged source address to flood someone else with chunks.
    /// </summary>
    private bool CheckChunkRequest(Registration reg, string keyHex, ProtoMsg msg, IPEndPoint from)
    {
        if (Math.Abs(Protocol.Now - msg.Ts) > Protocol.MaxClockSkewSeconds * 1000L) return false;
        var last = _touched.TryGetValue(keyHex, out var t) ? t.Address : reg.LastAddress;
        return last != null && IPEndPoint.TryParse(last, out var ep) && ep.Address.Equals(from.Address);
    }

    /// <summary>Answers the request in <paramref name="c"/> (to the address it came from).</summary>
    private void Answer(Ctx c, ProtoMsg answer) => Answer(c.KeyHex, c.PacketKey, c.KeyId, c.Msg, c.From, answer);

    /// <summary>
    /// Seals <paramref name="answer"/> for the peer, links it to the request (<c>Re</c> = request Id), remembers the
    /// packet for repeated requests (see <see cref="CheckReplay"/>) and sends it.
    /// </summary>
    /// <param name="keyHex">Peer key id (hex), part of the cache key.</param>
    /// <param name="pk">Packet key of the peer.</param>
    /// <param name="keyId">Raw key id written into the packet header.</param>
    /// <param name="request">The request being answered.</param>
    /// <param name="to">Destination endpoint.</param>
    /// <param name="answer">The answer message.</param>
    private void Answer(string keyHex, byte[] pk, byte[] keyId, ProtoMsg request, IPEndPoint to, ProtoMsg answer)
    {
        answer.Re = request.Id;
        var packet = PacketCodec.Seal(Direction.ToClient, keyId, pk, answer.ToBytes());
        var now = Protocol.Now;
        if (now - _answersSwept > 60_000)
        {
            foreach (var k in _answers.Where(kv => kv.Value.Expires < now).Select(kv => kv.Key).ToList()) _answers.Remove(k);
            _answersSwept = now;
        }
        if (!IsChunkRequest(request)) _answers[keyHex + "/" + request.Id] = (packet, now + 2L * Protocol.MaxClockSkewSeconds * 1000);
        SendRaw(packet, to);
    }

    /// <summary>
    /// Sends one datagram. Errors are ignored on purpose: UDP is best effort, and every message that matters is
    /// retried by the peer (requests) or by <see cref="Tick"/> (deliveries).
    /// </summary>
    private void SendRaw(byte[] packet, IPEndPoint to)
    {
        try { _socket?.SendTo(packet, to); }
        catch (SocketException ex) { _log.Debug($"send to {to}: {ex.SocketErrorCode}"); }
        catch (ObjectDisposedException) { }
    }

    // ===================================================================================== registration
    /// <summary>
    /// Handles a <see cref="RegisterMsg"/> (always sent as SealedWithKey). Creates the registration on first contact,
    /// detects a key that now claims another identity, opens a session for approved clients and answers with
    /// a <see cref="StatusMsg"/>.
    /// </summary>
    /// <param name="m">The register request.</param>
    /// <param name="spki">Public key of the peer (SubjectPublicKeyInfo) from the packet; stored with a new registration.</param>
    /// <param name="keyHex">Key id as hex (registration primary key).</param>
    /// <param name="pk">Packet key for the answer.</param>
    /// <param name="keyId">Raw key id for the answer.</param>
    /// <param name="from">Address of the peer.</param>
    /// <remarks>
    /// Approval flow: a new key starts as <c>pending</c> (or <c>approved</c> when it is a client whose UPN matches
    /// an autoApprove pattern) and is approved/rejected by the admin (CLI "approve"/"reject" or web admin). Until
    /// then every StatusMsg says pending and the peer keeps registering/heartbeating; the moment the admin
    /// approves, the next answer says approved. Senders are never auto-approved.
    /// Clients re-register on every program start (with a new InstanceId), which also replaces the session of the
    /// previous start.
    /// </remarks>
    private void OnRegister(RegisterMsg m, byte[] spki, string keyHex, byte[] pk, byte[] keyId, IPEndPoint from)
    {
        // anything that is not explicitly a sender is treated as a client
        var kind = m.Kind == Kinds.Sender ? Kinds.Sender : Kinds.Client;
        // client identities are UPNs and compared case-insensitively; sender names keep their case for display
        var identity = Clean(m.Identity, 200).ToLowerInvariant();
        if (kind == Kinds.Sender) identity = Clean(m.Identity, 200);
        if (identity.Length == 0) { Answer(keyHex, pk, keyId, m, from, new AckMsg { Ok = false, Error = "identity missing" }); return; }
        var machine = Clean(m.Machine, 200);
        var osUser = Clean(m.OsUser, 200);

        var reg = _db.GetRegistration(keyHex);
        if (reg is null)
        {
            // Registration is possible without authentication, so cap the number of open requests: a flood of
            // fake keys must not fill the database. No answer - the peer simply retries later.
            if (_db.Registrations(RegStatus.Pending).Count >= 5000)
            {
                _log.Warn($"{from}: too many open registrations - {identity} refused");
                return;
            }
            var status = kind == Kinds.Client && _cfg.AutoApprove.Any(pat => Groups.WildcardRegex(pat).IsMatch(identity))
                ? RegStatus.Approved : RegStatus.Pending;
            reg = new Registration(keyHex, Fingerprint.ShortOf(keyId), spki, kind, identity, machine, osUser, status,
                                   Protocol.Now, status == RegStatus.Approved ? Protocol.Now : null, Protocol.Now, from.ToString());
            _db.InsertRegistration(reg);
            if (status == RegStatus.Approved)
                _log.Info($"New {KindName(kind)} {identity} ({machine}) approved automatically (autoApprove) - ID {reg.ShortId}");
            else
                _log.Warn($"New {KindName(kind)} waiting for approval: {identity} ({machine}, {osUser}, {from.Address}) - " +
                          $"ID {reg.ShortId} - approve with: MessageRouterServer approve {reg.ShortId}");
        }
        else if (reg.Identity != identity || reg.Kind != kind || reg.Machine != machine || reg.OsUser != osUser)
        {
            // the same key now claims another identity: needs a new approval
            // (a changed computer name or Windows account alone is only recorded; a rejected key stays rejected,
            // so changing the identity is no way around a rejection)
            var status = reg.Identity != identity || reg.Kind != kind ? (reg.Status == RegStatus.Rejected ? RegStatus.Rejected : RegStatus.Pending) : reg.Status;
            if (status != reg.Status)
                _log.Warn($"Key {reg.ShortId} now registers as {identity} (before: {reg.Identity}) - must be approved again");
            _db.UpdateRegistrationInfo(keyHex, identity, machine, osUser, status);
            reg = _db.GetRegistration(keyHex)!;
        }
        Touch(keyHex, from.ToString(), force: true);

        // Only approved clients get a session (= can receive messages). replaceOthers: a register means a new
        // program start, so sessions of earlier starts of the same key are dropped instead of waiting for them
        // to time out (otherwise messages would be sent to a dead instance id).
        if (reg.Kind == Kinds.Client && reg.Status == RegStatus.Approved)
        {
            bool online = _db.UpsertSession(Clean(m.InstanceId, 64), keyHex, reg.Identity, machine, m.Port,
                                            CleanAddresses(m.Addresses), from.ToString(), Clean(m.Version, 20),
                                            replaceOthers: true, out int replaced);
            NoteSilence(Clean(m.InstanceId, 64), m.SilencedUntil, reg.Identity, machine);
            if (online) _log.Info($"Client online: {reg.Identity} on {machine} (version {Clean(m.Version, 20)}, port {m.Port}, {from.Address})" +
                                  (replaced > 0 ? " - replaces the entry of its previous start" : ""));
            // queued messages for this user can go out right away
            _wake.Release();
        }
        Answer(keyHex, pk, keyId, m, from, StatusFor(reg, Clean(m.InstanceId, 64)));
    }

    /// <summary>Display name of a registration kind for log and error texts.</summary>
    private static string KindName(string kind) => kind == Kinds.Sender ? "Sender" : "Client";

    /// <summary>
    /// Builds the <see cref="StatusMsg"/> that answers every register and heartbeat.
    /// </summary>
    /// <remarks>
    /// Besides the approval status it carries "version stamps" of server-side data so clients notice changes with
    /// their normal heartbeat and fetch the details only when a stamp changes: alarm sound hash, client update
    /// (version/hash/size/signature), support mail hash and send-rights hash. Update, support mail and send rights
    /// are only revealed to approved clients; the sound info goes to everybody (it is not sensitive).
    /// </remarks>
    /// <param name="reg">The peer's registration.</param>
    /// <param name="instanceId">The client instance (for the end-of-silence request), if known.</param>
    private StatusMsg StatusFor(Registration reg, string? instanceId = null)
    {
        var (hash, size, ext) = _sound.Info;
        var upd = reg.Kind == Kinds.Client && reg.Status == RegStatus.Approved ? _update.Current : null;
        return new StatusMsg
        {
            Status = reg.Status,
            Text = reg.Status switch
            {
                RegStatus.Pending => $"Waiting for approval by the administrator (ID {reg.ShortId}).",
                RegStatus.Rejected => "Rejected by the administrator.",
                _ => null,
            },
            HeartbeatSeconds = _cfg.HeartbeatSeconds,
            SoundHash = hash,
            SoundSize = size,
            SoundExt = ext,
            UpdateVersion = upd?.Version,
            UpdateHash = upd?.Hash,
            UpdateSize = upd?.Data.Length ?? 0,
            UpdateSignature = upd?.Signature,
            SupportMail = reg.Kind == Kinds.Client && reg.Status == RegStatus.Approved ? this.SupportMail.Hash : null,
            Pushover = reg.Kind == Kinds.Client && reg.Status == RegStatus.Approved ? this.Pushover.HashFor(reg.Identity) : null,
            UpdateSpreadSeconds = upd is null ? 0 : _cfg.ClientUpdateSpreadMinutes * 60,
            // empty hash = the user may not send; sent as null so the client hides "Send message"
            // the administrator ended this client's silence: repeated until the client reports it ended
            EndSilence = instanceId != null && _silence.TryGetValue(instanceId, out var sil) && sil.EndRequestedBy != null,
            SendRights = reg.Kind == Kinds.Client && reg.Status == RegStatus.Approved
                ? _rights.For(reg.Identity, KnownUpnsCached()).Hash is { Length: > 0 } h ? h : null
                : null,
        };
    }

    /// <summary>Last contact of each key - written to the database at most every 10 seconds per key (or when the address
    /// changes), not with every packet: a client update is tens of thousands of packets.</summary>
    private readonly Dictionary<string, (long At, string Address)> _touched = [];

    /// <summary>Records the last contact (time and address) of a registration, throttled via <see cref="_touched"/>.</summary>
    /// <param name="keyHex">Key id of the peer.</param>
    /// <param name="address">Endpoint the packet came from ("ip:port").</param>
    /// <param name="force">Write even if the last write was recent (used on register).</param>
    private void Touch(string keyHex, string address, bool force = false)
    {
        var now = Environment.TickCount64;
        if (!force && _touched.TryGetValue(keyHex, out var t) && t.Address == address && now - t.At < 10_000) return;
        _touched[keyHex] = (now, address);
        // crude size limit: forgetting the throttle state only costs a few extra database writes
        if (_touched.Count > 50_000) _touched.Clear();
        _db.TouchRegistration(keyHex, address);
    }

    /// <summary>Approved UPNs, re-read at most every 10 seconds (heartbeats of many clients).</summary>
    private List<string> KnownUpnsCached()
    {
        var now = Environment.TickCount64;
        if (now - _known.At > 10_000) _known = (now, _db.KnownUpns());
        return _known.Upns;
    }

    /// <summary>
    /// Sanitises a text field from the network: removes control characters (log injection, broken tables),
    /// trims it and cuts it to <paramref name="max"/> characters. Null becomes "".
    /// </summary>
    private static string Clean(string? s, int max)
    {
        s ??= "";
        s = new string(s.Where(ch => !char.IsControl(ch)).ToArray()).Trim();
        return s.Length > max ? s[..max] : s;
    }

    /// <summary>Keeps only valid, distinct IP addresses reported by a client, at most 32 (limits the fan-out of deliveries).</summary>
    private static List<string> CleanAddresses(List<string>? list) =>
        (list ?? []).Where(a => IPAddress.TryParse(a, out _)).Distinct().Take(32).ToList();

    // ===================================================================================== requests
    /// <summary>
    /// Handles every request that arrives as a Sealed packet (known key) and answers it.
    /// </summary>
    /// <remarks>
    /// Overview of the message types (direction peer -&gt; server) and their answers:
    /// <list type="bullet">
    /// <item><c>heartbeat</c> (client): refreshes the session (port, addresses), answer StatusMsg. Pending or
    /// rejected peers also get a StatusMsg, so they learn when the admin decides.</item>
    /// <item><c>bye</c> (client on exit): marks its session offline at once, answer Ack.</item>
    /// <item><c>received</c> / <c>closed</c> (client): delivery acknowledgements, answer Ack.</item>
    /// <item><c>soundGet</c> / <c>updateGet</c>: one chunk of the alarm sound / client update per request.</item>
    /// <item><c>send</c>: senders send to anybody; clients only within their send rights; answer SendResult.</item>
    /// <item><c>rightsGet</c> / <c>supportMailGet</c> (approved client): details behind the hashes in StatusMsg.</item>
    /// <item><c>pushoverGet</c> / <c>pushoverSet</c> (approved client): the user's Pushover settings, answer Pushover.</item>
    /// <item><c>query</c> (sender): delivery state of a message this sender sent, answer QueryResult.</item>
    /// </list>
    /// Requests that are not allowed for this peer (not approved, wrong kind) fall through to the default branch
    /// and get an Ack with an error text that tells the user what to do.
    /// </remarks>
    private void Dispatch(Ctx c)
    {
        Touch(c.KeyHex, c.From.ToString());
        bool approved = c.Reg.Status == RegStatus.Approved;
        switch (c.Msg)
        {
            case HeartbeatMsg hb:
                // replaceOthers: false - a heartbeat must not remove sessions; it only (re)creates its own.
                // A heartbeat for an unknown instance id (e.g. after the session was deleted) recreates it.
                if (approved && c.Reg.Kind == Kinds.Client)
                {
                    bool online = _db.UpsertSession(Clean(hb.InstanceId, 64), c.KeyHex, c.Reg.Identity, c.Reg.Machine, hb.Port,
                                                    CleanAddresses(hb.Addresses), c.From.ToString(), "", replaceOthers: false, out _);
                    if (online) { _log.Info($"Client back online: {c.Reg.Identity} on {c.Reg.Machine}"); _wake.Release(); }
                    NoteSilence(Clean(hb.InstanceId, 64), hb.SilencedUntil, c.Reg.Identity, c.Reg.Machine);
                }
                Answer(c, StatusFor(c.Reg, Clean(hb.InstanceId, 64)));
                break;

            case ByeMsg bye:
                // only the key that owns the session may sign it off
                var ses = _db.GetSession(bye.InstanceId);
                if (ses != null && ses.KeyId == c.KeyHex)
                {
                    _db.SetSessionOffline(bye.InstanceId);
                    _log.Info($"Client signed off: {ses.Upn} on {ses.Machine}");
                }
                Answer(c, new AckMsg());
                break;

            case ReceivedMsg rec when approved:
                OnReceived(c, rec);
                Answer(c, new AckMsg());
                break;

            case ClosedMsg closed when approved:
                OnClosed(c, closed);
                Answer(c, new AckMsg());
                break;

            case SoundGetMsg sg when approved:
                OnSoundGet(c, sg);
                break;
            case UpdateGetMsg ug when approved && c.Reg.Kind == Kinds.Client:
                OnUpdateGet(c, ug);
                break;

            case SendMsg send:
                // always answered with a SendResultMsg (also when refused) - mrsend waits for exactly that type
                Answer(c, !approved ? new SendResultMsg { Ok = false, Error = NotAllowed(c.Reg, "send messages") }
                    : c.Reg.Kind == Kinds.Sender ? OnSend(c, send)
                    : OnClientSend(c, send));
                break;

            case RightsGetMsg when approved && c.Reg.Kind == Kinds.Client:
                Answer(c, OnRightsGet(c));
                break;

            case SupportMailGetMsg when approved && c.Reg.Kind == Kinds.Client:
                Answer(c, new SupportMailMsg { Settings = SupportMail.Current, Hash = SupportMail.Hash });
                break;

            case PushoverGetMsg when approved && c.Reg.Kind == Kinds.Client:
                Answer(c, Pushover.StateOf(c.Reg.Identity));
                break;

            case PushoverSetMsg ps when approved && c.Reg.Kind == Kinds.Client:
                _ = OnPushoverSet(c, ps);
                break;

            case QueryMsg q:
                Answer(c, approved && c.Reg.Kind == Kinds.Sender
                    ? OnQuery(c, q)
                    : new QueryResultMsg { Ok = false, MsgId = q.MsgId, Error = NotAllowed(c.Reg, "query") });
                break;

            case RegisterMsg:
                break;   // only valid as SealedWithKey

            default:
                Answer(c, new AckMsg { Ok = false, Error = NotAllowed(c.Reg, "do this") });
                break;
        }
    }

    /// <summary>Error text for a request this peer may not make: tells a pending peer how to get approved.</summary>
    /// <param name="reg">Registration of the peer.</param>
    /// <param name="what">The refused action, e.g. "send messages".</param>
    private static string NotAllowed(Registration reg, string what) => reg.Status switch
    {
        RegStatus.Pending => $"not yet approved – on the server: MessageRouterServer approve {reg.ShortId}",
        RegStatus.Rejected => "rejected by the administrator",
        _ => $"a {KindName(reg.Kind)} is not allowed to {what}",
    };

    /// <summary>
    /// True when the session <paramref name="instanceId"/> belongs to the key that sent the request - a client may
    /// only acknowledge deliveries of its own instance, never those of another user's client.
    /// </summary>
    private bool OwnsInstance(Ctx c, string instanceId) => _db.GetSession(instanceId)?.KeyId == c.KeyHex;

    /// <summary>
    /// A client reports that a <see cref="DeliverMsg"/> arrived (popup shown). Stops the retries for this client
    /// (deliveries.received_at) and moves the recipient from pending to received.
    /// </summary>
    /// <remarks>Unknown message/instance combinations are ignored; the client still gets an Ack so it stops repeating.</remarks>
    private void OnReceived(Ctx c, ReceivedMsg m)
    {
        if (!OwnsInstance(c, m.InstanceId)) return;
        var now = Protocol.Now;
        var upn = _db.MarkReceived(m.MsgId, m.InstanceId, now);
        if (upn is null) return;
        var rec = _db.Recipients(m.MsgId).FirstOrDefault(r => r.Upn == upn);
        // only pending -> received; a later state (confirmed, timeout, expired) must not be set back
        if (rec is { State: RecipientStates.Pending })
            _db.SetRecipientState(m.MsgId, upn, RecipientStates.Received, receivedAt: now);
        _log.Debug($"Message {m.MsgId} received by {upn} ({c.Reg.Machine})");
    }

    /// <summary>
    /// A client reports that a popup was closed: confirmed by the user, display time over, or dismissed by the
    /// server. Updates the delivery and the recipient state.
    /// </summary>
    /// <remarks>
    /// Confirmed: the recipient becomes confirmed (even from timeout - a late confirmation still counts) and the
    /// popup is dismissed on the user's other online computers.
    /// Timeout: the recipient becomes timeout only if no other online client of the user still shows the
    /// popup - the user may still confirm it there.
    /// Dismissed: only recorded on the delivery (it follows a confirmation elsewhere, which already set the state).
    /// </remarks>
    private void OnClosed(Ctx c, ClosedMsg m)
    {
        if (!OwnsInstance(c, m.InstanceId)) return;
        // Use the client's time of closing (the report may arrive late, e.g. after a network outage), but only if
        // it is plausible - within a week of the server clock; otherwise use the server time.
        var at = m.At > 0 && Math.Abs(m.At - Protocol.Now) < 7L * 24 * 3600 * 1000 ? m.At : Protocol.Now;
        // unknown reasons from a newer/odd client are treated as a confirmation
        var reason = m.Reason is CloseReason.Confirmed or CloseReason.Timeout or CloseReason.Dismissed or CloseReason.Silenced ? m.Reason : CloseReason.Confirmed;
        var upn = _db.MarkClosed(m.MsgId, m.InstanceId, reason, at);
        if (upn is null) return;
        var rec = _db.Recipients(m.MsgId).FirstOrDefault(r => r.Upn == upn);
        if (rec is null) return;

        if (reason == CloseReason.Confirmed)
        {
            // receivedAt: at - fills received_at only if it is still empty (COALESCE in SetRecipientState)
            if (rec.State != RecipientStates.Confirmed)
            {
                _db.SetRecipientState(m.MsgId, upn, RecipientStates.Confirmed, receivedAt: at, confirmedAt: at);
                _log.Info($"Message {m.MsgId} confirmed by {upn} on {c.Reg.Machine}");
            }
            // close the popup on the user's other computers
            foreach (var d in _db.Deliveries(m.MsgId).Where(d => d.Upn == upn && d.InstanceId != m.InstanceId && d.ClosedAt is null))
            {
                var s = _db.GetSession(d.InstanceId);
                if (s is { Online: true }) SendToSession(s, new DismissMsg { MsgId = m.MsgId, Reason = $"confirmed on {c.Reg.Machine}" });
            }
        }
        // silenced (the user had muted the client): not seen, so like a timeout - unless another client still shows it
        else if (reason is CloseReason.Timeout or CloseReason.Silenced && !RecipientStates.IsFinal(rec.State))
        {
            bool othersOpen = _db.Deliveries(m.MsgId).Any(d => d.Upn == upn && d.InstanceId != m.InstanceId && d.ClosedAt is null
                                                               && _db.GetSession(d.InstanceId) is { Online: true });
            if (!othersOpen) _db.SetRecipientState(m.MsgId, upn, RecipientStates.Timeout, receivedAt: at);
        }
    }

    /// <summary>
    /// Answers one chunk (<see cref="Protocol.UpdateChunkSize"/> bytes at the requested offset) of the client update.
    /// </summary>
    /// <remarks>
    /// The client asks chunk by chunk (stop-and-wait over UDP, its own retries); the hash in the request makes sure
    /// all chunks come from the same file - if the admin replaced the update meanwhile, the client gets an error and
    /// starts over with the new hash from the next StatusMsg. The offset is clamped so a bad request cannot read
    /// outside the array.
    /// </remarks>
    private void OnUpdateGet(Ctx c, UpdateGetMsg m)
    {
        var upd = _update.Current;
        if (upd is null || upd.Hash != m.Hash) { Answer(c, new AckMsg { Ok = false, Error = "this update is no longer offered" }); return; }
        int offset = Math.Clamp(m.Offset, 0, upd.Data.Length);
        if (offset == 0) _log.Info($"Client update {upd.Version}: download by {c.Reg.Identity} on {c.Reg.Machine}");
        int len = Math.Min(Protocol.UpdateChunkSize, upd.Data.Length - offset);
        Answer(c, new UpdateChunkMsg { Hash = upd.Hash, Offset = offset, Total = upd.Data.Length, Data = upd.Data.AsSpan(offset, len).ToArray() });
    }

    /// <summary>
    /// Answers one chunk (<see cref="Protocol.SoundChunkSize"/> bytes) of the alarm sound. The answer carries the
    /// hash, so the client can detect that the sound changed in the middle of a download.
    /// </summary>
    /// <remarks><see cref="SoundGetMsg.Count"/> is ignored: exactly one chunk is sent per request.</remarks>
    private void OnSoundGet(Ctx c, SoundGetMsg m)
    {
        var data = _sound.Data;
        var (hash, _, _) = _sound.Info;
        if (data is null || hash is null) { Answer(c, new AckMsg { Ok = false, Error = "no alarm sound stored" }); return; }
        int offset = Math.Clamp(m.Offset, 0, data.Length);
        int len = Math.Min(Protocol.SoundChunkSize, data.Length - offset);
        Answer(c, new SoundChunkMsg { Hash = hash, Offset = offset, Total = data.Length, Data = data.AsSpan(offset, len).ToArray() });
    }

    /// <summary>An approved sender (mrsend) sends: no restriction on the recipients.</summary>
    private SendResultMsg OnSend(Ctx c, SendMsg m) => Submit(c.KeyHex, c.Reg.Identity, m);

    /// <summary>A user sends from the client: only to the groups of client-send.json (or single members of them).</summary>
    private SendResultMsg OnClientSend(Ctx c, SendMsg m)
    {
        if (_rights.LoadError != null) _log.Warn(_rights.LoadError);
        // uncached known UPNs here (unlike heartbeats): sending is rare and must see the latest approvals
        var allowed = _rights.For(c.Reg.Identity, _db.KnownUpns());
        if (SendRights.Check(allowed, m.To) is { } why)
        {
            _log.Warn($"Client send refused: {c.Reg.Identity} on {c.Reg.Machine} to {string.Join(", ", m.To)} - {why}");
            return new SendResultMsg { Ok = false, Error = why };
        }
        m.FromLabel = null;   // the recipients see the UPN of the user
        return Submit(c.KeyHex, c.Reg.Identity, m);
    }

    /// <summary>
    /// The send rights of the client's user: the groups (with resolved members) it may send to. The client
    /// asks only when the SendRights hash in the StatusMsg changed. Clients since 1.5.17 ask page by page
    /// (<see cref="RightsGetMsg.Offset"/>), so no answer is IP-fragmented; older clients get everything at once.
    /// </summary>
    private RightsMsg OnRightsGet(Ctx c)
    {
        var a = _rights.For(c.Reg.Identity, KnownUpnsCached());
        if (((RightsGetMsg)c.Msg).Offset is not { } offset)
            return new RightsMsg
            {
                CanSend = a.CanSend,
                Hash = a.Hash,
                Groups = a.Groups.Select(g => new RightsGroup { Name = g.Key, Members = g.Value }).ToList(),
            };
        var (groups, next) = SendRights.Page(a, offset, Protocol.RightsPageBytes);
        return new RightsMsg
        {
            CanSend = a.CanSend,
            Hash = a.Hash,
            Groups = groups.Select(g => new RightsGroup { Name = g.Group, Members = g.Members }).ToList(),
            Next = next,
        };
    }

    /// <summary>
    /// A user changes the own Pushover settings. Checking a key takes a request to pushover.net, so this runs outside
    /// the packet loop and answers later; repeated packets of the client are dropped by the replay guard meanwhile.
    /// </summary>
    private async Task OnPushoverSet(Ctx c, PushoverSetMsg m)
    {
        PushoverMsg answer;
        try { answer = await Task.Run(() => Pushover.SetAsync(c.Reg.Identity, c.Reg.Machine, m, CancellationToken.None)).ConfigureAwait(false); }
        catch (Exception ex)
        {
            _log.Error($"Pushover settings of {c.Reg.Identity}: {ex.Message}");
            answer = Pushover.StateOf(c.Reg.Identity, "The server could not save the settings.");
        }
        lock (_gate) Answer(c, answer);
    }

    // ------------------------------------------------------------------------------------------ silence
    /// <summary>
    /// Takes the silence a client reported (register / heartbeat) and writes every change to server.log:
    /// started, changed (extended or shortened), ended - with who ended it if it was an administrator.
    /// </summary>
    /// <param name="instanceId">Client instance.</param>
    /// <param name="until">Reported end (Unix ms), 0 = not silenced; values in the past count as 0, more than a day ahead is cut.</param>
    private void NoteSilence(string instanceId, long until, string upn, string machine)
    {
        var now = Protocol.Now;
        if (until <= now) until = 0;
        until = Math.Min(until, now + 24L * 3600 * 1000);
        _silence.TryGetValue(instanceId, out var old);
        if (until == 0)
        {
            if (old is null) return;
            _silence.TryRemove(instanceId, out _);
            _log.Info(old.EndRequestedBy != null
                ? $"Silence ended by web admin {old.EndRequestedBy}: {upn} on {machine}"
                : $"Silence ended: {upn} on {machine}" + (old.Until <= now ? " (time over)" : " (by the user)"));
            return;
        }
        // a pending end request stays until the client reports the end (an old client may never do so)
        if (old is not null && Math.Abs(old.Until - until) < 60_000) return;          // unchanged (clock rounding)
        _silence[instanceId] = new SilenceState(until, old?.EndRequestedBy);
        _log.Info(old is null
            ? $"Client silenced: {upn} on {machine} until {LogTime(until)} - only CRITICAL messages are shown there"
            : $"Silence changed: {upn} on {machine} now until {LogTime(until)}");
    }

    /// <summary>Server-local time for log lines (ASCII only).</summary>
    private static string LogTime(long ms) => Protocol.FromUnixMs(ms).ToLocalTime().ToString("yyyy-MM-dd HH:mm");

    /// <summary>End of the silence of a client instance (Unix ms) and whether an end was requested; null = not silenced.</summary>
    public (long Until, bool EndRequested)? SilenceOf(string instanceId) =>
        _silence.TryGetValue(instanceId, out var s) && s.Until > Protocol.Now ? (s.Until, s.EndRequestedBy != null) : null;

    /// <summary>
    /// Web admin: ends the silence of a client. The request is sent at once (unsolicited StatusMsg) and repeated in
    /// every heartbeat answer until the client reports that the silence is over.
    /// </summary>
    /// <param name="instanceId">Client instance.</param>
    /// <param name="account">Web admin account (for the log).</param>
    /// <returns>False if the client is not silenced (or not online).</returns>
    /// <remarks>Takes <see cref="_gate"/> itself because it is called from a web request thread.</remarks>
    public bool EndSilence(string instanceId, string account)
    {
        lock (_gate)
        {
            if (!_silence.TryGetValue(instanceId, out var s) || s.Until <= Protocol.Now) return false;
            var ses = _db.GetSession(instanceId);
            if (ses is not { Online: true }) return false;
            _silence[instanceId] = s with { EndRequestedBy = account };
            _log.Info($"Web admin {account} ends the silence of {ses.Upn} on {ses.Machine} (was until {LogTime(s.Until)})");
            SendToSession(ses, new StatusMsg { Status = RegStatus.Approved, EndSilence = true });
            return true;
        }
    }

    /// <summary>Send from the web admin (sender = the Windows account logged on to the web admin).</summary>
    /// <param name="account">Windows account of the web admin user; recorded as sender "web:account".</param>
    /// <param name="m">The message; validated like one from a sender.</param>
    /// <remarks>Takes <see cref="_gate"/> itself because it is called from a web request thread.</remarks>
    public SendResultMsg SendFromWeb(string account, SendMsg m)
    {
        lock (_gate) return Submit("web", $"web:{account}", m);
    }

    /// <summary>
    /// Validates a message, resolves its recipients and stores it; the delivery engine sends it out.
    /// Common path for senders, clients and the web admin. Must be called with <see cref="_gate"/> held.
    /// </summary>
    /// <param name="senderKey">Key id of the sender (hex), or "web"; <see cref="OnQuery"/> uses it so a sender
    /// can only query its own messages.</param>
    /// <param name="senderName">Sender shown in history and to the recipients (unless a FromLabel is given).</param>
    /// <param name="m">The request.</param>
    /// <returns>Ok with message id, resolved users, users not (yet) known as clients and the number of online
    /// clients; or Ok = false with an error text.</returns>
    /// <remarks>
    /// The message is accepted even if a recipient is offline or unknown: it waits in the offline queue for
    /// offlineQueueHours (expires_at). With offlineQueueHours = 0 it is only kept 2 minutes - enough for the
    /// retries to clients that are online right now.
    /// </remarks>
    private SendResultMsg Submit(string senderKey, string senderName, SendMsg m)
    {
        // store with \n line ends only, whatever the sender's platform
        var text = (m.Text ?? "").Replace("\r\n", "\n");
        var title = Clean(m.Title, Protocol.MaxTitleLength);
        if (text.Trim().Length == 0) return new SendResultMsg { Ok = false, Error = "The text is empty." };
        if (text.Length > _cfg.MaxTextLength) return new SendResultMsg { Ok = false, Error = $"The text is longer than {_cfg.MaxTextLength} characters." };
        if (!FitsInPacket(senderName, Clean(m.FromLabel, 100), title, text))
            return new SendResultMsg { Ok = false, Error = "The message is too large for one packet - please shorten the text (characters outside plain ASCII count six times)." };
        if (m.TimeoutSeconds is < 0 or > 7 * 86400) return new SendResultMsg { Ok = false, Error = "Display time must be between 0 and 604800 seconds." };
        var format = m.Format == "plain" ? "plain" : "markup";
        if (m.To.Count == 0) return new SendResultMsg { Ok = false, Error = "No recipient given." };

        var known = _db.KnownUpns();
        var res = _groups.Resolve(m.To, known);
        if (_groups.LoadError != null) _log.Warn(_groups.LoadError);
        if (res.UnknownGroups.Count > 0)
            return new SendResultMsg { Ok = false, Error = $"Unknown group(s): {string.Join(", ", res.UnknownGroups)}" };
        if (res.Invalid.Count > 0)
            return new SendResultMsg { Ok = false, Error = $"Invalid recipients (UPN or @group expected): {string.Join(", ", res.Invalid)}" };
        if (res.Users.Count == 0)
            return new SendResultMsg { Ok = false, Error = "The recipients do not resolve to any user." };

        var now = Protocol.Now;
        var expires = now + (_cfg.OfflineQueueHours > 0 ? _cfg.OfflineQueueHours * 3600_000L : 120_000L);
        // message id: the first 16 hex characters (64 random bits) of a new random id
        var row = new MessageRow(Protocol.NewId()[..16], now, senderKey, senderName, Clean(m.FromLabel, 100) is { Length: > 0 } fl ? fl : null,
                                 string.Join(", ", m.To.Select(t => Clean(t, 300))), title.Length > 0 ? title : null, text, format, m.Severity,
                                 m.TimeoutSeconds, expires);
        _db.InsertMessage(row, res.Users);
        int pushes = Pushover.Enqueue(row.Id, row.Severity, res.Users.Where(u => known.Contains(u, StringComparer.OrdinalIgnoreCase)));
        // only for the answer and the log: the actual delivery happens in Tick
        var online = _db.OnlineSessions().Where(s => res.Users.Contains(s.Upn)).ToList();
        var unknown = res.Users.Where(u => !known.Contains(u, StringComparer.OrdinalIgnoreCase)).ToList();
        _log.Info($"Message {row.Id} from {senderName} ({m.Severity.Upper()}) to {row.Targets} -> {res.Users.Count} user(s), " +
                  $"{online.Count} Client(s) online" + (pushes > 0 ? $", {pushes} by Pushover" : "") + (unknown.Count > 0 ? $", unknown: {string.Join(", ", unknown)}" : ""));
        _wake.Release();
        return new SendResultMsg { Ok = true, MsgId = row.Id, Recipients = res.Users.ToList(), UnknownUsers = unknown, OnlineClients = online.Count };
    }

    /// <summary>
    /// True when the DeliverMsg for this message fits into one packet. The JSON envelope writes every non-ASCII
    /// character as a 6-byte escape, so a long text with umlauts can exceed <see cref="PacketCodec.MaxPacketSize"/>
    /// well below maxTextLength. Checked with the longest possible recipient UPN.
    /// </summary>
    private static bool FitsInPacket(string sender, string? fromLabel, string title, string text)
    {
        var probe = new DeliverMsg
        {
            MsgId = new string('0', 16), From = string.IsNullOrEmpty(fromLabel) ? sender : fromLabel, Title = title, Text = text,
            Format = "markup", Severity = Severity.Critical, TimeoutSeconds = 604800, SentAt = Protocol.Now, Recipient = new string('x', 300),
        };
        return probe.ToBytes().Length + PacketCodec.SealedOverhead <= PacketCodec.MaxPacketSize;
    }

    /// <summary>
    /// Delivery state of a message for the sender that sent it. Messages of other senders are reported as
    /// "not found" (not "forbidden"), so a sender cannot even probe for foreign message ids.
    /// </summary>
    private QueryResultMsg OnQuery(Ctx c, QueryMsg q)
    {
        var msg = _db.GetMessage(q.MsgId);
        if (msg is null || msg.SenderKey != c.KeyHex) return new QueryResultMsg { Ok = false, MsgId = q.MsgId, Error = "Message not found" };
        return BuildQueryResult(_db, msg);
    }

    /// <summary>
    /// Builds the delivery report of a message: per recipient its state and times, and per client (computer) of
    /// that recipient when the message was sent, arrived and was closed. Also used by the CLI "show" and the web admin.
    /// </summary>
    internal static QueryResultMsg BuildQueryResult(Db db, MessageRow msg)
    {
        var deliveries = db.Deliveries(msg.Id);
        return new QueryResultMsg
        {
            Ok = true,
            MsgId = msg.Id,
            Recipients = db.Recipients(msg.Id).Select(r => new RecipientState
            {
                Upn = r.Upn,
                State = r.State,
                ReceivedAt = r.ReceivedAt,
                ConfirmedAt = r.ConfirmedAt,
                Clients = deliveries.Where(d => d.Upn == r.Upn).Select(d => new ClientState
                {
                    Machine = d.Machine, InstanceId = d.InstanceId, SentAt = d.SentAt, ReceivedAt = d.ReceivedAt,
                    ClosedAt = d.ClosedAt, CloseReason = d.CloseReason,
                }).ToList(),
            }).ToList(),
        };
    }

    // ===================================================================================== delivery
    /// <summary>
    /// Runs <see cref="Tick"/> once per second, or earlier when <see cref="_wake"/> is released (new message,
    /// client came online). An exception in one tick is logged and the loop continues.
    /// </summary>
    private async Task EngineLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            // the result (woken or timed out) does not matter - either way it is time for a tick
            try { await _wake.WaitAsync(1000, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            try
            {
                lock (_gate) Tick(Protocol.Now);
            }
            catch (Exception ex) { _log.Error($"Delivery: {ex}"); }
        }
    }

    /// <summary>
    /// One step of the delivery engine. Must be called with <see cref="_gate"/> held (internal so tests can drive
    /// it with a fake clock).
    /// </summary>
    /// <param name="now">Current time, Unix ms UTC.</param>
    /// <remarks>
    /// <para>Every 5 s (housekeeping): sessions without a heartbeat for offlineAfterSeconds go offline; recipients
    /// of messages past expires_at become expired (never reached) or timeout (shown but never confirmed).</para>
    /// <para>Every hour (cleanup): history older than historyDays, offline sessions older than 30 days and clients
    /// inactive for inactiveClientDays are deleted.</para>
    /// <para>Every call (delivery): for every open recipient (pending/received, not expired) the confirm/display
    /// timeouts are checked, then a DeliverMsg is sent to each online client of that user that has not
    /// acknowledged it yet - with exponential back-off (<see cref="Backoff"/>) and at most 40 attempts per client
    /// instance. A user who is offline simply has no sessions here; the message stays in the queue until one of
    /// his clients comes online or the message expires (offline queue).</para>
    /// <para>A message is delivered to every online client of the user (several computers): the popup appears
    /// everywhere and the first confirmation dismisses the others (see <see cref="OnClosed"/>).</para>
    /// </remarks>
    internal void Tick(long now)
    {
        if (now - _lastHousekeeping >= 5000)
        {
            _lastHousekeeping = now;
            int off = _db.MarkStaleSessionsOffline(now - _cfg.OfflineAfterSeconds * 1000L);
            if (off > 0) _log.Info($"{off} client(s) without contact for {_cfg.OfflineAfterSeconds} s -> offline");
            int exp = _db.ExpireRecipients(now);
            if (exp > 0) _log.Info($"{exp} delivery(ies) expired (user not online)");
        }
        if (now - _lastCleanup >= 3600_000)
        {
            _lastCleanup = now;
            int del = _db.Cleanup(now - _cfg.HistoryDays * 86400_000L);
            _db.DeleteOldSessions(now - 30L * 86400_000);
            if (del > 0) _log.Info($"{del} old message(s) deleted from the history");
            DeleteInactiveClients(now);
        }

        var open = _db.OpenRecipients(now);
        if (open.Count == 0) return;
        // one query for all online sessions instead of one per recipient
        var sessionsByUpn = _db.OnlineSessions().GroupBy(s => s.Upn).ToDictionary(g => g.Key, g => g.ToList());
        foreach (var (rec, msg) in open)
        {
            // shown somewhere, but the client never reported the end of the display time (crash, switched off)
            // - 2 minutes of grace after the display time for a late "closed" report
            if (rec.State == RecipientStates.Received && msg.TimeoutSec > 0 && rec.ReceivedAt is long ra
                && now > ra + (msg.TimeoutSec + 120) * 1000L)
            {
                _db.SetRecipientState(msg.Id, rec.Upn, RecipientStates.Timeout);
                continue;
            }
            // display time 0 (until confirmed): no answer within confirmTimeoutHours counts as timeout for the delivery
            // state – the pop-up stays open, a later confirmation still changes the state to confirmed
            if (rec.State == RecipientStates.Received && msg.TimeoutSec == 0 && _cfg.ConfirmTimeoutHours > 0
                && rec.ReceivedAt is long ra0 && now > ra0 + _cfg.ConfirmTimeoutHours * 3600_000L)
            {
                _db.SetRecipientState(msg.Id, rec.Upn, RecipientStates.Timeout);
                _log.Info($"Message {msg.Id}: {rec.Upn} has not confirmed within {_cfg.ConfirmTimeoutHours} h -> timeout");
                continue;
            }
            // user not online: nothing to do now, the message waits (offline queue)
            if (!sessionsByUpn.TryGetValue(rec.Upn, out var sessions)) continue;
            foreach (var s in sessions)
            {
                // Delivery state is per client instance (deliveries row keyed by message + instance id), so a
                // client that was restarted (new instance id) gets the message again if it never acknowledged it.
                var d = _db.GetDelivery(msg.Id, s.InstanceId);
                // already acknowledged by this client: done
                if (d != null && (d.ReceivedAt != null || d.ClosedAt != null)) continue;
                // last attempt too recent: wait for the back-off interval
                if (d != null && d.LastAttempt is long la && now - la < Backoff(d.Attempts)) continue;
                if (d != null && d.Attempts >= 40) continue;   // ~20 minutes of retries for this client start
                // record first, then send: the attempt counts even if the datagram is lost
                _db.RecordAttempt(msg.Id, rec.Upn, s.InstanceId, s.Machine, now);
                SendToSession(s, new DeliverMsg
                {
                    MsgId = msg.Id,
                    From = msg.FromLabel ?? msg.Sender,
                    Title = msg.Title,
                    Text = msg.Text,
                    Format = msg.Format,
                    Severity = msg.Severity,
                    TimeoutSeconds = msg.TimeoutSec,
                    SentAt = msg.CreatedAt,
                    Recipient = rec.Upn,
                });
                if (d is null) _log.Debug($"Message {msg.Id} -> {rec.Upn} on {s.Machine}");
            }
        }
    }

    /// <summary>Deletes clients that have not reported for InactiveClientDays (they register again as new clients).</summary>
    /// <param name="now">Current time, Unix ms UTC.</param>
    /// <returns>Number of registrations deleted.</returns>
    /// <remarks>
    /// Any status is deleted, also pending and rejected ones. A deleted client that comes back gets UnknownKey,
    /// registers again and - unless autoApprove matches - must be approved again. Senders are never deleted.
    /// Called hourly from <see cref="Tick"/> and by the web admin.
    /// </remarks>
    internal int DeleteInactiveClients(long now)
    {
        int days = InactiveClientDays;
        if (days <= 0) return 0;
        var old = _db.InactiveClients(now - days * 86400_000L);
        foreach (var r in old)
        {
            _db.DeleteRegistration(r.KeyId);
            var seen = Protocol.FromUnixMs(r.LastSeen ?? r.CreatedAt).ToLocalTime().ToString("yyyy-MM-dd");
            _log.Info($"Client deleted - no contact for more than {days} days (last seen {seen}): {r.Identity} on {r.Machine} ({r.ShortId}, {r.Status})");
        }
        // invalidate the KnownUpns cache: deleted users must not count as known any more
        if (_known.Upns.Count > 0) _known = (0, []);
        return old.Count;
    }

    /// <summary>
    /// Minimum time (ms) between delivery attempts to one client, after <paramref name="attempts"/> attempts:
    /// 2 s, 2 s, 4 s, 8 s, 15 s, then every 30 s. Quick at first (a lost datagram is repeated soon), then slow so an
    /// unreachable client (e.g. firewall blocks the inbound port) does not cause constant traffic.
    /// </summary>
    private static long Backoff(int attempts) => attempts switch
    {
        <= 1 => 2000,
        2 => 4000,
        3 => 8000,
        4 => 15000,
        _ => 30000,
    };

    /// <summary>Sends to every known address of a client - unreachable ones are simply ignored.</summary>
    /// <param name="s">Session of the client (its listening port and addresses).</param>
    /// <param name="msg">Message to push (DeliverMsg or DismissMsg); unsolicited, so it has no <c>Re</c>.</param>
    /// <remarks>
    /// The client listens on its own dynamic UDP port (<see cref="SessionRow.Port"/>). Which of its addresses is
    /// reachable from the server is unknown (several NICs, VPN, IPv4/IPv6), so the same packet goes to all of
    /// them: first the address the heartbeats come from (observed - most likely reachable), then every address the
    /// client reported. The client recognises duplicates by message id (its local message store). IPv6 targets
    /// are skipped when the server socket is IPv4-only.
    /// </remarks>
    private void SendToSession(SessionRow s, ProtoMsg msg)
    {
        var reg = _db.GetRegistration(s.KeyId);
        if (reg is null) return;
        var pk = _packetKeys.GetOrAdd(s.KeyId, _ => PacketKeys.Derive(_key, reg.PublicKey, reg.PublicKey, _key.PublicKey));
        byte[] packet;
        try { packet = PacketCodec.Seal(Direction.ToClient, Convert.FromHexString(s.KeyId), pk, msg.ToBytes()); }
        catch (PacketTooLargeException)
        {
            // only messages stored before Submit checked the size can get here; skip them, deliver the others
            _log.Warn($"{msg.GetType().Name} to {s.Upn} on {s.Machine} is too large for one packet - not sent");
            return;
        }
        var targets = new List<IPEndPoint>();
        // observed = source endpoint of the client's packets; only its address is used - the port is always the
        // listening port the client reported (the source port may have been changed by NAT)
        if (s.Observed != null && IPEndPoint.TryParse(s.Observed, out var obs)) targets.Add(new IPEndPoint(obs.Address, s.Port));
        foreach (var a in s.Addresses)
            if (IPAddress.TryParse(a, out var ip) && !targets.Any(t => t.Address.Equals(ip))) targets.Add(new IPEndPoint(ip, s.Port));
        foreach (var t in targets)
        {
            if (t.AddressFamily == AddressFamily.InterNetworkV6 && _socket?.AddressFamily != AddressFamily.InterNetworkV6) continue;
            SendRaw(packet, t);
        }
    }
}
