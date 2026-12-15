using System.Net.NetworkInformation;
using System.Security.Cryptography;
using MessageRouter.Shared;

namespace MessageRouter.Client;

public enum ConnState { Connecting, Offline, Pending, Rejected, Online, KeyMismatch }

/// <summary>
/// Network side of the client: registers with the server (UPN, dynamic port, all local addresses), sends heartbeats,
/// receives messages, acknowledges them and reports confirmations. Raises its events on the UI thread.
/// </summary>
public sealed class ClientCore : IDisposable
{
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly LocalStore _store;
    private readonly SynchronizationContext _ui;
    private readonly KeyPair _key;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _kick = new(0);
    private ServerLink? _link;
    private volatile bool _needRegister = true;

    public string Upn { get; } = Identity.CurrentUpn();
    public string Machine { get; } = Identity.Machine;
    public string InstanceId { get; } = Protocol.NewId();
    public string KeyFingerprint => _key.Fingerprint;
    public string KeyShortId => _key.ShortId;
    public string? ServerFingerprint => _link?.ServerFingerprint;
    public string? ServerEndPoint => _link?.ServerEndPoint?.ToString();
    public int LocalPort => _link?.LocalPort ?? 0;
    public ConnState State { get; private set; } = ConnState.Connecting;
    public string StateText { get; private set; } = "connecting …";
    public string? SoundFile { get; private set; }

    /// <summary>Groups / users the logged-on user may send to (null: no right to send).</summary>
    public RightsMsg? Rights { get; private set; }
    /// <summary>Self update (newer client version from the server).</summary>
    public Updater Updater { get; }
    /// <summary>The server in use (from DNS or the configuration).</summary>
    public ServerLocator Locator { get; }
    /// <summary>"Send logfile to support": mail account from the server, kept encrypted.</summary>
    public SupportMailClient SupportMail { get; }
    /// <summary>Raised on the UI thread when the support mail account arrived or was removed.</summary>
    public event Action? SupportMailChanged;
    public event Action? RightsChanged;
    public event Action? StateChanged;
    public event Action<HistoryEntry>? MessageArrived;
    public event Action<string>? MessageDismissed;

    public ClientCore(ClientConfig cfg, LocalStore store, ILog log, SynchronizationContext ui)
    {
        _cfg = cfg;
        _store = store;
        _log = log;
        _ui = ui;
        _key = KeyPair.LoadOrCreate(cfg.KeyFile, DataProtectionScope.CurrentUser, out bool created);
        if (created) _log.Info($"New client key generated: {_key.Fingerprint}");
        SoundFile = FindLocalSound();
        Updater = new Updater(cfg, log, ui);
        Locator = new ServerLocator(cfg, log);
        SupportMail = new SupportMailClient(cfg, log);
    }

    public void Start()
    {
        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        _ = Task.Run(() => Loop(_cts.Token));
    }

    public void Reconnect() { _link?.Dispose(); _link = null; _kick.Release(); }

    private void OnNetworkChanged(object? s, EventArgs e) { Locator.Invalidate(); _kick.Release(); }

    private void SetState(ConnState st, string text)
    {
        if (State == st && StateText == text) return;
        State = st;
        StateText = text;
        _log.Info($"Status: {text}");
        _ui.Post(_ => StateChanged?.Invoke(), null);
    }

    private async Task Loop(CancellationToken ct)
    {
        int failures = 0;
        while (!ct.IsCancellationRequested)
        {
            int waitSec = 25;
            try
            {
                // where the server is: DNS before connecting (again after a minute while it is unreachable), and
                // every hour while connected – a server that moved is then used without a restart
                if (_link is null) Locator.Refresh(TimeSpan.FromMinutes(1));
                else if (Locator.Refresh(TimeSpan.FromHours(1))) { _link.Dispose(); _link = null; }

                if (_link is null)
                {
                    SetState(ConnState.Connecting, $"connecting to {Locator.Display} ...");
                    var link = new ServerLink(_key, new LinkOptions
                    {
                        Server = Locator.Host, Port = Locator.Port, ServerFingerprint = _cfg.ServerFingerprint, PinFile = _cfg.PinFile,
                    }, _log);
                    link.Unsolicited += OnUnsolicited;
                    link.UnknownKey += () => { _needRegister = true; _kick.Release(); };
                    try { await link.ConnectAsync(ct); }
                    catch { link.Dispose(); throw; }
                    _link = link;
                    _needRegister = true;
                }

                StatusMsg status;
                if (_needRegister)
                {
                    status = await _link.RequestAsync<StatusMsg>(new RegisterMsg
                    {
                        Kind = Kinds.Client, Identity = Upn, Machine = Machine, OsUser = Identity.OsUser, InstanceId = InstanceId,
                        Port = _link.LocalPort, Addresses = Net.LocalAddresses(), Version = AppInfo.Version,
                    }, includeKey: true, ct: ct);
                    _needRegister = false;
                }
                else
                {
                    status = await _link.RequestAsync<StatusMsg>(new HeartbeatMsg
                    {
                        InstanceId = InstanceId, Port = _link.LocalPort, Addresses = Net.LocalAddresses(),
                    }, ct: ct);
                }
                failures = 0;
                waitSec = status.HeartbeatSeconds;
                switch (status.Status)
                {
                    case RegStatus.Approved:
                        SetState(ConnState.Online, $"connected to {Locator.Display}");
                        await FlushOutbox(ct);
                        await SyncSound(status, ct);
                        await SyncRights(status, ct);
                        await SyncSupportMail(status, ct);
                        Updater.Offer(status, () => _link, ct);
                        break;
                    case RegStatus.Pending:
                        SetState(ConnState.Pending, status.Text ?? "waiting for approval");
                        waitSec = Math.Min(waitSec, 15);
                        break;
                    default:
                        SetState(ConnState.Rejected, status.Text ?? "rejected");
                        waitSec = 300;
                        break;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (ServerKeyMismatchException ex)
            {
                SetState(ConnState.KeyMismatch, "Server key mismatch - connection refused");
                _log.Error(ex.Message);
                _link?.Dispose(); _link = null;
                waitSec = 300;
            }
            catch (Exception ex)
            {
                failures++;
                _log.Warn($"Connection: {ex.Message}");
                if (failures >= 2 || _link is null)
                {
                    _link?.Dispose(); _link = null;
                    SetState(ConnState.Offline, $"server {Locator.Display} unreachable");
                }
                waitSec = Math.Min(5 * failures, 60);
            }
            try { await _kick.WaitAsync(TimeSpan.FromSeconds(waitSec), ct); }
            catch (OperationCanceledException) { return; }
            while (_kick.CurrentCount > 0) _kick.Wait(0);
        }
    }

    // ------------------------------------------------------------------------------------------ messages
    private void OnUnsolicited(ProtoMsg msg)
    {
        switch (msg)
        {
            case DeliverMsg d:
                _ = Task.Run(() => Acknowledge(d.MsgId));
                var existing = _store.Get(d.MsgId);
                if (existing is { State: not "open" })
                {
                    // already closed here (the server did not get our report yet) – report again
                    _store.Close(d.MsgId, existing.State, existing.ClosedAt ?? Protocol.Now);
                    _ = Task.Run(() => FlushOutbox(_cts.Token));
                    return;
                }
                var entry = existing ?? new HistoryEntry
                {
                    MsgId = d.MsgId, ReceivedAt = Protocol.Now, SentAt = d.SentAt, From = d.From, Title = d.Title, Text = d.Text,
                    Format = d.Format, Severity = d.Severity, TimeoutSeconds = d.TimeoutSeconds,
                };
                if (existing is null) _store.Add(entry);
                _ui.Post(_ => MessageArrived?.Invoke(entry), null);
                break;
            case DismissMsg dm:
                _ui.Post(_ => MessageDismissed?.Invoke(dm.MsgId), null);
                break;
        }
    }

    private async Task Acknowledge(string msgId)
    {
        try { if (_link != null) await _link.RequestAsync<AckMsg>(new ReceivedMsg { MsgId = msgId, InstanceId = InstanceId }, attempts: 3); }
        catch (Exception ex) { _log.Debug($"Receipt acknowledgement {msgId}: {ex.Message}"); }
    }

    /// <summary>Called by the UI when a popup closes.</summary>
    public void ReportClosed(string msgId, string reason)
    {
        _store.Close(msgId, reason, Protocol.Now);
        _ = Task.Run(() => FlushOutbox(_cts.Token));
    }

    private readonly SemaphoreSlim _flushLock = new(1, 1);

    private async Task FlushOutbox(CancellationToken ct)
    {
        var link = _link;
        if (link is null || State != ConnState.Online) return;
        if (!await _flushLock.WaitAsync(0, ct)) return;
        try
        {
            foreach (var o in _store.Outbox)
            {
                try
                {
                    await link.RequestAsync<AckMsg>(new ClosedMsg { MsgId = o.MsgId, InstanceId = InstanceId, Reason = o.Reason, At = o.At }, ct: ct);
                    _store.OutboxDone(o.MsgId);
                }
                catch (ServerErrorException) { _store.OutboxDone(o.MsgId); }
                catch (TimeoutException) { return; }
            }
        }
        finally { _flushLock.Release(); }
    }

    // ------------------------------------------------------------------------------------------ alarm sound
    private string? FindLocalSound() =>
        new[] { ".wav", ".mp3" }.Select(e => _cfg.SoundBase + e).FirstOrDefault(File.Exists);

    private string? LocalSoundHash()
    {
        var f = FindLocalSound();
        return f is null ? null : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(f))).ToLowerInvariant();
    }

    private async Task SyncSound(StatusMsg st, CancellationToken ct)
    {
        try
        {
            if (st.SoundHash is null)
            {
                foreach (var e in new[] { ".wav", ".mp3" }) if (File.Exists(_cfg.SoundBase + e)) File.Delete(_cfg.SoundBase + e);
                SoundFile = null;
                return;
            }
            if (st.SoundHash == LocalSoundHash()) { SoundFile = FindLocalSound(); return; }
            if (st.SoundSize is <= 0 or > Protocol.MaxSoundSize || st.SoundExt is not ("wav" or "mp3")) return;
            _log.Info($"Downloading alarm sound from server ({st.SoundSize} bytes) ...");
            var data = new byte[st.SoundSize];
            var offsets = Enumerable.Range(0, (st.SoundSize + Protocol.SoundChunkSize - 1) / Protocol.SoundChunkSize)
                                    .Select(i => i * Protocol.SoundChunkSize).ToList();
            using var gate = new SemaphoreSlim(16);
            var tasks = offsets.Select(async off =>
            {
                await gate.WaitAsync(ct);
                try
                {
                    var chunk = await _link!.RequestAsync<SoundChunkMsg>(new SoundGetMsg { Offset = off }, attempts: 6, ct: ct);
                    if (chunk.Hash != st.SoundHash || chunk.Offset != off || off + chunk.Data.Length > data.Length)
                        throw new IOException("Alarm sound changed during download");
                    chunk.Data.CopyTo(data, off);
                }
                finally { gate.Release(); }
            });
            await Task.WhenAll(tasks);
            if (Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant() != st.SoundHash) throw new IOException("Checksum mismatch");
            foreach (var e in new[] { ".wav", ".mp3" }) if (File.Exists(_cfg.SoundBase + e)) File.Delete(_cfg.SoundBase + e);
            var path = _cfg.SoundBase + "." + st.SoundExt;
            await File.WriteAllBytesAsync(path, data, ct);
            SoundFile = path;
            _log.Info("Alarm sound updated");
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { _log.Warn($"Alarm sound not loaded: {ex.Message}"); }
    }

    private async Task SyncRights(StatusMsg st, CancellationToken ct)
    {
        if (st.SendRights is null)
        {
            if (Rights != null) { Rights = null; _log.Info("Sending from the client: not allowed"); _ui.Post(_ => RightsChanged?.Invoke(), null); }
            return;
        }
        if (Rights?.Hash == st.SendRights || _link is null) return;
        try
        {
            var r = await _link.RequestAsync<RightsMsg>(new RightsGetMsg(), ct: ct);
            Rights = r.CanSend ? r : null;
            _log.Info(Rights is null ? "Sending from the client: not allowed"
                                     : $"Sending from the client allowed to {string.Join(", ", r.Groups.Select(g => "@" + g.Name))}");
            _ui.Post(_ => RightsChanged?.Invoke(), null);
        }
        catch (TimeoutException) { }        // next heartbeat
        catch (ServerErrorException) { }    // older server
    }

    private async Task SyncSupportMail(StatusMsg st, CancellationToken ct)
    {
        if (st.SupportMail == SupportMail.Hash) return;
        try
        {
            SupportMailMsg r = st.SupportMail is null || _link is null
                ? new SupportMailMsg()
                : await _link.RequestAsync<SupportMailMsg>(new SupportMailGetMsg(), ct: ct);
            if (SupportMail.Set(r.Settings, r.Hash)) _ui.Post(_ => SupportMailChanged?.Invoke(), null);
        }
        catch (TimeoutException) { }        // next heartbeat
        catch (ServerErrorException) { }    // older server
    }

    /// <summary>Send a message as the logged-on user (the server checks the rights again).</summary>
    public async Task<SendResultMsg> SendAsync(SendMsg m)
    {
        var link = _link;
        if (link is null || State != ConnState.Online) return new SendResultMsg { Ok = false, Error = "not connected to the server" };
        try { return await link.RequestAsync<SendResultMsg>(m, attempts: 4, ct: _cts.Token); }
        catch (TimeoutException) { return new SendResultMsg { Ok = false, Error = "no answer from the server" }; }
        catch (ServerErrorException ex) { return new SendResultMsg { Ok = false, Error = ex.Message }; }
    }

    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        try
        {
            if (_link is { Connected: true } && State == ConnState.Online)
                _link.RequestAsync<AckMsg>(new ByeMsg { InstanceId = InstanceId }, attempts: 2, firstTimeoutMs: 400).Wait(1500);
        }
        catch { }
        _cts.Cancel();
        _link?.Dispose();
        _key.Dispose();
    }
}
