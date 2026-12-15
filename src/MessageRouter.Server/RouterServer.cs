using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// The UDP server: answers HELLO, registers clients and senders, keeps track of online clients, stores and
/// delivers messages (to every address of every online client of a user, with retries until acknowledged)
/// and records arrival and confirmation per client.
/// </summary>
public sealed class RouterServer : IDisposable
{
    private readonly ServerConfig _cfg;
    private readonly KeyPair _key;
    private readonly Db _db;
    private readonly ILog _log;
    private readonly Groups _groups;
    private readonly SoundStore _sound;
    private readonly UpdateStore _update;
    private readonly ReplayGuard _replay = new();
    private readonly ConcurrentDictionary<string, byte[]> _packetKeys = new();
    private readonly Dictionary<string, (byte[] Packet, long Expires)> _answers = new();
    private readonly object _gate = new();
    /// <summary>Lock of the server state – the web admin takes it for changes that run outside the packet loop.</summary>
    internal object Gate => _gate;
    private readonly SemaphoreSlim _wake = new(0);
    private Socket? _socket;
    private long _lastHousekeeping, _lastCleanup;

    public int Port => ((IPEndPoint?)_socket?.LocalEndPoint)?.Port ?? _cfg.Port;
    public Groups Groups => _groups;
    public SendRights SendRights => _rights;
    private readonly SendRights _rights;
    private (long At, List<string> Upns) _known = (0, []);
    /// <summary>inactiveClientDays – changed by the web admin without a restart.</summary>
    public int InactiveClientDays { get; set; }
    public SoundStore Sound => _sound;
    public UpdateStore Update => _update;
    public SupportMailStore SupportMail { get; }
    /// <summary>Daily statistics mail (report.json).</summary>
    public ReportService Report { get; }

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
        Report = new ReportService(cfg, db, this, log);
    }

    public async Task RunAsync(CancellationToken ct)
    {
        _socket = Net.CreateUdpSocket(_cfg.Port, _cfg.Listen);
        _log.Info($"Message Router Server {AppInfo.Version} listening on UDP {_socket.LocalEndPoint} - key {_key.Fingerprint}");
        if (_groups.All.Count == 0 && _groups.LoadError != null) _log.Warn(_groups.LoadError);
        var recv = Task.Run(() => ReceiveLoop(ct), ct);
        var engine = Task.Run(() => EngineLoop(ct), ct);
        var report = Task.Run(() => Report.RunAsync(ct), ct);
        try { await Task.WhenAll(recv, engine, report).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        _log.Info("Message Router Server stopped");
    }

    public void Dispose() => _socket?.Dispose();

    // ===================================================================================== receiving
    private async Task ReceiveLoop(CancellationToken ct)
    {
        var buf = new byte[65536];
        EndPoint any = new IPEndPoint(_socket!.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!ct.IsCancellationRequested)
        {
            SocketReceiveFromResult r;
            try { r = await _socket.ReceiveFromAsync(buf, SocketFlags.None, any, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException ex) { _log.Debug($"receive: {ex.SocketErrorCode}"); continue; }
            var from = Net.Normalize((IPEndPoint)r.RemoteEndPoint);
            try
            {
                lock (_gate) HandlePacket(buf, r.ReceivedBytes, from);
            }
            catch (Exception ex) { _log.Error($"Packet from {from}: {ex}"); }
        }
    }

    internal void HandlePacket(byte[] buf, int len, IPEndPoint from)
    {
        if (!PacketCodec.TryParse(buf, len, out var p) || p.Direction != Direction.ToServer) return;
        switch (p.Kind)
        {
            case PacketKind.Hello:
                SendRaw(PacketCodec.HelloReply(_key.PublicKey), from);
                return;
            case PacketKind.SealedWithKey:
            {
                var keyHex = Convert.ToHexString(p.KeyId!);
                var pk = _packetKeys.GetOrAdd(keyHex, _ => PacketKeys.Derive(_key, p.PublicKey!, p.PublicKey!, _key.PublicKey));
                var plain = PacketCodec.Open(p, pk);
                if (plain is null) { _log.Debug($"{from}: packet cannot be decrypted"); return; }
                var msg = ProtoMsg.FromBytes(plain);
                if (msg is null || !CheckReplay(keyHex, msg, from)) return;
                if (msg is RegisterMsg reg) OnRegister(reg, p.PublicKey!, keyHex, pk, p.KeyId!, from);
                return;
            }
            case PacketKind.Sealed:
            {
                var keyHex = Convert.ToHexString(p.KeyId!);
                var reg = _db.GetRegistration(keyHex);
                if (reg is null)
                {
                    SendRaw(PacketCodec.UnknownKey(p.KeyId!), from);
                    return;
                }
                var pk = _packetKeys.GetOrAdd(keyHex, _ => PacketKeys.Derive(_key, reg.PublicKey, reg.PublicKey, _key.PublicKey));
                var plain = PacketCodec.Open(p, pk);
                if (plain is null) { _log.Debug($"{from}: packet cannot be decrypted"); return; }
                var msg = ProtoMsg.FromBytes(plain);
                if (msg is null || !CheckReplay(keyHex, msg, from)) return;
                var ctx = new Ctx(reg, keyHex, pk, p.KeyId!, from, msg);
                Dispatch(ctx);
                return;
            }
        }
    }

    private sealed record Ctx(Registration Reg, string KeyHex, byte[] PacketKey, byte[] KeyId, IPEndPoint From, ProtoMsg Msg);

    /// <summary>Drops replays – but answers a repeated request again with the cached answer (lost answer, client retries).</summary>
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

    private void Answer(Ctx c, ProtoMsg answer) => Answer(c.KeyHex, c.PacketKey, c.KeyId, c.Msg, c.From, answer);

    private void Answer(string keyHex, byte[] pk, byte[] keyId, ProtoMsg request, IPEndPoint to, ProtoMsg answer)
    {
        answer.Re = request.Id;
        var packet = PacketCodec.Seal(Direction.ToClient, keyId, pk, answer.ToBytes());
        var now = Protocol.Now;
        if (_answers.Count > 20000)
            foreach (var k in _answers.Where(kv => kv.Value.Expires < now).Select(kv => kv.Key).ToList()) _answers.Remove(k);
        _answers[keyHex + "/" + request.Id] = (packet, now + 2L * Protocol.MaxClockSkewSeconds * 1000);
        SendRaw(packet, to);
    }

    private void SendRaw(byte[] packet, IPEndPoint to)
    {
        try { _socket?.SendTo(packet, to); }
        catch (SocketException ex) { _log.Debug($"send to {to}: {ex.SocketErrorCode}"); }
        catch (ObjectDisposedException) { }
    }

    // ===================================================================================== registration
    private void OnRegister(RegisterMsg m, byte[] spki, string keyHex, byte[] pk, byte[] keyId, IPEndPoint from)
    {
        var kind = m.Kind == Kinds.Sender ? Kinds.Sender : Kinds.Client;
        var identity = Clean(m.Identity, 200).ToLowerInvariant();
        if (kind == Kinds.Sender) identity = Clean(m.Identity, 200);
        if (identity.Length == 0) { Answer(keyHex, pk, keyId, m, from, new AckMsg { Ok = false, Error = "identity missing" }); return; }
        var machine = Clean(m.Machine, 200);
        var osUser = Clean(m.OsUser, 200);

        var reg = _db.GetRegistration(keyHex);
        if (reg is null)
        {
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
            var status = reg.Identity != identity || reg.Kind != kind ? (reg.Status == RegStatus.Rejected ? RegStatus.Rejected : RegStatus.Pending) : reg.Status;
            if (status != reg.Status)
                _log.Warn($"Key {reg.ShortId} now registers as {identity} (before: {reg.Identity}) - must be approved again");
            _db.UpdateRegistrationInfo(keyHex, identity, machine, osUser, status);
            reg = _db.GetRegistration(keyHex)!;
        }
        Touch(keyHex, from.ToString(), force: true);

        if (reg.Kind == Kinds.Client && reg.Status == RegStatus.Approved)
        {
            bool online = _db.UpsertSession(Clean(m.InstanceId, 64), keyHex, reg.Identity, machine, m.Port,
                                            CleanAddresses(m.Addresses), from.ToString(), Clean(m.Version, 20),
                                            replaceOthers: true, out int replaced);
            if (online) _log.Info($"Client online: {reg.Identity} on {machine} (version {Clean(m.Version, 20)}, port {m.Port}, {from.Address})" +
                                  (replaced > 0 ? " - replaces the entry of its previous start" : ""));
            _wake.Release();
        }
        Answer(keyHex, pk, keyId, m, from, StatusFor(reg));
    }

    private static string KindName(string kind) => kind == Kinds.Sender ? "Sender" : "Client";

    private StatusMsg StatusFor(Registration reg)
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
            UpdateSpreadSeconds = upd is null ? 0 : _cfg.ClientUpdateSpreadMinutes * 60,
            SendRights = reg.Kind == Kinds.Client && reg.Status == RegStatus.Approved
                ? _rights.For(reg.Identity, KnownUpnsCached()).Hash is { Length: > 0 } h ? h : null
                : null,
        };
    }

    /// <summary>Last contact of each key – written to the database at most every 10 seconds per key (or when the address
    /// changes), not with every packet: a client update is tens of thousands of packets.</summary>
    private readonly Dictionary<string, (long At, string Address)> _touched = [];

    private void Touch(string keyHex, string address, bool force = false)
    {
        var now = Environment.TickCount64;
        if (!force && _touched.TryGetValue(keyHex, out var t) && t.Address == address && now - t.At < 10_000) return;
        _touched[keyHex] = (now, address);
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

    private static string Clean(string? s, int max)
    {
        s ??= "";
        s = new string(s.Where(ch => !char.IsControl(ch)).ToArray()).Trim();
        return s.Length > max ? s[..max] : s;
    }

    private static List<string> CleanAddresses(List<string>? list) =>
        (list ?? []).Where(a => IPAddress.TryParse(a, out _)).Distinct().Take(32).ToList();

    // ===================================================================================== requests
    private void Dispatch(Ctx c)
    {
        Touch(c.KeyHex, c.From.ToString());
        bool approved = c.Reg.Status == RegStatus.Approved;
        switch (c.Msg)
        {
            case HeartbeatMsg hb:
                if (approved && c.Reg.Kind == Kinds.Client)
                {
                    bool online = _db.UpsertSession(Clean(hb.InstanceId, 64), c.KeyHex, c.Reg.Identity, c.Reg.Machine, hb.Port,
                                                    CleanAddresses(hb.Addresses), c.From.ToString(), "", replaceOthers: false, out _);
                    if (online) { _log.Info($"Client back online: {c.Reg.Identity} on {c.Reg.Machine}"); _wake.Release(); }
                }
                Answer(c, StatusFor(c.Reg));
                break;

            case ByeMsg bye:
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

    private static string NotAllowed(Registration reg, string what) => reg.Status switch
    {
        RegStatus.Pending => $"not yet approved – on the server: MessageRouterServer approve {reg.ShortId}",
        RegStatus.Rejected => "rejected by the administrator",
        _ => $"a {KindName(reg.Kind)} is not allowed to {what}",
    };

    private bool OwnsInstance(Ctx c, string instanceId) => _db.GetSession(instanceId)?.KeyId == c.KeyHex;

    private void OnReceived(Ctx c, ReceivedMsg m)
    {
        if (!OwnsInstance(c, m.InstanceId)) return;
        var now = Protocol.Now;
        var upn = _db.MarkReceived(m.MsgId, m.InstanceId, now);
        if (upn is null) return;
        var rec = _db.Recipients(m.MsgId).FirstOrDefault(r => r.Upn == upn);
        if (rec is { State: RecipientStates.Pending })
            _db.SetRecipientState(m.MsgId, upn, RecipientStates.Received, receivedAt: now);
        _log.Debug($"Message {m.MsgId} received by {upn} ({c.Reg.Machine})");
    }

    private void OnClosed(Ctx c, ClosedMsg m)
    {
        if (!OwnsInstance(c, m.InstanceId)) return;
        var at = m.At > 0 && Math.Abs(m.At - Protocol.Now) < 7L * 24 * 3600 * 1000 ? m.At : Protocol.Now;
        var reason = m.Reason is CloseReason.Confirmed or CloseReason.Timeout or CloseReason.Dismissed ? m.Reason : CloseReason.Confirmed;
        var upn = _db.MarkClosed(m.MsgId, m.InstanceId, reason, at);
        if (upn is null) return;
        var rec = _db.Recipients(m.MsgId).FirstOrDefault(r => r.Upn == upn);
        if (rec is null) return;

        if (reason == CloseReason.Confirmed)
        {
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
        else if (reason == CloseReason.Timeout && !RecipientStates.IsFinal(rec.State))
        {
            bool othersOpen = _db.Deliveries(m.MsgId).Any(d => d.Upn == upn && d.InstanceId != m.InstanceId && d.ClosedAt is null
                                                               && _db.GetSession(d.InstanceId) is { Online: true });
            if (!othersOpen) _db.SetRecipientState(m.MsgId, upn, RecipientStates.Timeout, receivedAt: at);
        }
    }

    private void OnUpdateGet(Ctx c, UpdateGetMsg m)
    {
        var upd = _update.Current;
        if (upd is null || upd.Hash != m.Hash) { Answer(c, new AckMsg { Ok = false, Error = "this update is no longer offered" }); return; }
        int offset = Math.Clamp(m.Offset, 0, upd.Data.Length);
        if (offset == 0) _log.Info($"Client update {upd.Version}: download by {c.Reg.Identity} on {c.Reg.Machine}");
        int len = Math.Min(Protocol.UpdateChunkSize, upd.Data.Length - offset);
        Answer(c, new UpdateChunkMsg { Hash = upd.Hash, Offset = offset, Total = upd.Data.Length, Data = upd.Data.AsSpan(offset, len).ToArray() });
    }

    private void OnSoundGet(Ctx c, SoundGetMsg m)
    {
        var data = _sound.Data;
        var (hash, _, _) = _sound.Info;
        if (data is null || hash is null) { Answer(c, new AckMsg { Ok = false, Error = "no alarm sound stored" }); return; }
        int offset = Math.Clamp(m.Offset, 0, data.Length);
        int len = Math.Min(Protocol.SoundChunkSize, data.Length - offset);
        Answer(c, new SoundChunkMsg { Hash = hash, Offset = offset, Total = data.Length, Data = data.AsSpan(offset, len).ToArray() });
    }

    private SendResultMsg OnSend(Ctx c, SendMsg m) => Submit(c.KeyHex, c.Reg.Identity, m);

    /// <summary>A user sends from the client: only to the groups of client-send.json (or single members of them).</summary>
    private SendResultMsg OnClientSend(Ctx c, SendMsg m)
    {
        if (_rights.LoadError != null) _log.Warn(_rights.LoadError);
        var allowed = _rights.For(c.Reg.Identity, _db.KnownUpns());
        if (SendRights.Check(allowed, m.To) is { } why)
        {
            _log.Warn($"Client send refused: {c.Reg.Identity} on {c.Reg.Machine} to {string.Join(", ", m.To)} - {why}");
            return new SendResultMsg { Ok = false, Error = why };
        }
        m.FromLabel = null;   // the recipients see the UPN of the user
        return Submit(c.KeyHex, c.Reg.Identity, m);
    }

    private RightsMsg OnRightsGet(Ctx c)
    {
        var a = _rights.For(c.Reg.Identity, KnownUpnsCached());
        return new RightsMsg
        {
            CanSend = a.CanSend,
            Hash = a.Hash,
            Groups = a.Groups.Select(g => new RightsGroup { Name = g.Key, Members = g.Value }).ToList(),
        };
    }

    /// <summary>Send from the web admin (sender = the Windows account logged on to the web admin).</summary>
    public SendResultMsg SendFromWeb(string account, SendMsg m)
    {
        lock (_gate) return Submit("web", $"web:{account}", m);
    }

    private SendResultMsg Submit(string senderKey, string senderName, SendMsg m)
    {
        var text = (m.Text ?? "").Replace("\r\n", "\n");
        var title = Clean(m.Title, Protocol.MaxTitleLength);
        if (text.Trim().Length == 0) return new SendResultMsg { Ok = false, Error = "The text is empty." };
        if (text.Length > _cfg.MaxTextLength) return new SendResultMsg { Ok = false, Error = $"The text is longer than {_cfg.MaxTextLength} characters." };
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
        var row = new MessageRow(Protocol.NewId()[..16], now, senderKey, senderName, Clean(m.FromLabel, 100) is { Length: > 0 } fl ? fl : null,
                                 string.Join(", ", m.To.Select(t => Clean(t, 300))), title.Length > 0 ? title : null, text, format, m.Severity,
                                 m.TimeoutSeconds, expires);
        _db.InsertMessage(row, res.Users);
        var online = _db.OnlineSessions().Where(s => res.Users.Contains(s.Upn)).ToList();
        var unknown = res.Users.Where(u => !known.Contains(u, StringComparer.OrdinalIgnoreCase)).ToList();
        _log.Info($"Message {row.Id} from {senderName} ({m.Severity.Upper()}) to {row.Targets} -> {res.Users.Count} user(s), " +
                  $"{online.Count} Client(s) online" + (unknown.Count > 0 ? $", unknown: {string.Join(", ", unknown)}" : ""));
        _wake.Release();
        return new SendResultMsg { Ok = true, MsgId = row.Id, Recipients = res.Users.ToList(), UnknownUsers = unknown, OnlineClients = online.Count };
    }

    private QueryResultMsg OnQuery(Ctx c, QueryMsg q)
    {
        var msg = _db.GetMessage(q.MsgId);
        if (msg is null || msg.SenderKey != c.KeyHex) return new QueryResultMsg { Ok = false, MsgId = q.MsgId, Error = "Message not found" };
        return BuildQueryResult(_db, msg);
    }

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
    private async Task EngineLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await _wake.WaitAsync(1000, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            try
            {
                lock (_gate) Tick(Protocol.Now);
            }
            catch (Exception ex) { _log.Error($"Delivery: {ex}"); }
        }
    }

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
        var sessionsByUpn = _db.OnlineSessions().GroupBy(s => s.Upn).ToDictionary(g => g.Key, g => g.ToList());
        foreach (var (rec, msg) in open)
        {
            // shown somewhere, but the client never reported the end of the display time (crash, switched off)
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
            if (!sessionsByUpn.TryGetValue(rec.Upn, out var sessions)) continue;
            foreach (var s in sessions)
            {
                var d = _db.GetDelivery(msg.Id, s.InstanceId);
                if (d != null && (d.ReceivedAt != null || d.ClosedAt != null)) continue;
                if (d != null && d.LastAttempt is long la && now - la < Backoff(d.Attempts)) continue;
                if (d != null && d.Attempts >= 40) continue;   // ~20 minutes of retries for this client start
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
        if (_known.Upns.Count > 0) _known = (0, []);
        return old.Count;
    }

    private static long Backoff(int attempts) => attempts switch
    {
        <= 1 => 2000,
        2 => 4000,
        3 => 8000,
        4 => 15000,
        _ => 30000,
    };

    /// <summary>Sends to every known address of a client – unreachable ones are simply ignored.</summary>
    private void SendToSession(SessionRow s, ProtoMsg msg)
    {
        var reg = _db.GetRegistration(s.KeyId);
        if (reg is null) return;
        var pk = _packetKeys.GetOrAdd(s.KeyId, _ => PacketKeys.Derive(_key, reg.PublicKey, reg.PublicKey, _key.PublicKey));
        var packet = PacketCodec.Seal(Direction.ToClient, Convert.FromHexString(s.KeyId), pk, msg.ToBytes());
        var targets = new List<IPEndPoint>();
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
