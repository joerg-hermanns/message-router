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
    public string StateText { get; private set; } = "verbinde …";
    public string? SoundFile { get; private set; }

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
        if (created) _log.Info($"Neuer Client-Schlüssel erzeugt: {_key.Fingerprint}");
        SoundFile = FindLocalSound();
    }

    public void Start()
    {
        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        _ = Task.Run(() => Loop(_cts.Token));
    }

    public void Reconnect() { _link?.Dispose(); _link = null; _kick.Release(); }

    private void OnNetworkChanged(object? s, EventArgs e) => _kick.Release();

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
                if (_link is null)
                {
                    SetState(ConnState.Connecting, $"verbinde mit {_cfg.Server} …");
                    var link = new ServerLink(_key, new LinkOptions
                    {
                        Server = _cfg.Server, Port = _cfg.Port, ServerFingerprint = _cfg.ServerFingerprint, PinFile = _cfg.PinFile,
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
                        Port = _link.LocalPort, Addresses = Net.LocalAddresses(),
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
                        SetState(ConnState.Online, $"verbunden mit {_cfg.Server}");
                        await FlushOutbox(ct);
                        await SyncSound(status, ct);
                        break;
                    case RegStatus.Pending:
                        SetState(ConnState.Pending, status.Text ?? "wartet auf Bestätigung");
                        waitSec = Math.Min(waitSec, 15);
                        break;
                    default:
                        SetState(ConnState.Rejected, status.Text ?? "abgelehnt");
                        waitSec = 300;
                        break;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (ServerKeyMismatchException ex)
            {
                SetState(ConnState.KeyMismatch, "Server-Schlüssel stimmt nicht – Verbindung abgelehnt");
                _log.Error(ex.Message);
                _link?.Dispose(); _link = null;
                waitSec = 300;
            }
            catch (Exception ex)
            {
                failures++;
                _log.Warn($"Verbindung: {ex.Message}");
                if (failures >= 2 || _link is null)
                {
                    _link?.Dispose(); _link = null;
                    SetState(ConnState.Offline, $"Server {_cfg.Server} nicht erreichbar");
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
        catch (Exception ex) { _log.Debug($"Empfangsbestätigung {msgId}: {ex.Message}"); }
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
            _log.Info($"Lade Alarmton vom Server ({st.SoundSize} Bytes) …");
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
                        throw new IOException("Alarmton hat sich während des Ladens geändert");
                    chunk.Data.CopyTo(data, off);
                }
                finally { gate.Release(); }
            });
            await Task.WhenAll(tasks);
            if (Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant() != st.SoundHash) throw new IOException("Prüfsumme falsch");
            foreach (var e in new[] { ".wav", ".mp3" }) if (File.Exists(_cfg.SoundBase + e)) File.Delete(_cfg.SoundBase + e);
            var path = _cfg.SoundBase + "." + st.SoundExt;
            await File.WriteAllBytesAsync(path, data, ct);
            SoundFile = path;
            _log.Info("Alarmton aktualisiert");
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { _log.Warn($"Alarmton nicht geladen: {ex.Message}"); }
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
