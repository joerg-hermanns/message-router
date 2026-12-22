// ClientCore.cs - the network engine of the tray client (MessageRouter.exe).
//
// TrayApp creates exactly one ClientCore. It owns the encrypted UDP link to the server (ServerLink from the
// shared library) and runs a single background loop that registers, sends heartbeats and reacts to the
// StatusMsg answers. Everything the server pushes on its own (DeliverMsg, DismissMsg) arrives through
// ServerLink.Unsolicited. The UI never talks to the network directly: it subscribes to the events below
// (always raised on the UI thread via the SynchronizationContext) and calls ReportClosed / SendAsync.

using System.Net.NetworkInformation;
using System.Security.Cryptography;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>Connection state of the client as shown in the tray icon and tooltip.</summary>
public enum ConnState
{
    /// <summary>Looking up / handshaking with the server.</summary>
    Connecting,
    /// <summary>The server did not answer (twice in a row, or no link could be set up).</summary>
    Offline,
    /// <summary>Registered, but an administrator has not approved this client yet.</summary>
    Pending,
    /// <summary>An administrator rejected this client.</summary>
    Rejected,
    /// <summary>Approved and heartbeats are answered: messages can be received and sent.</summary>
    Online,
    /// <summary>The server presented a key that does not match the pinned/configured fingerprint.</summary>
    KeyMismatch,
}

/// <summary>
/// Network side of the client: registers with the server (UPN, dynamic port, all local addresses), sends heartbeats,
/// receives messages, acknowledges them and reports confirmations. Raises its events on the UI thread.
/// </summary>
/// <remarks>
/// Threading: <see cref="Loop"/> runs on a thread-pool thread; unsolicited server messages arrive on the
/// <see cref="ServerLink"/> receive thread. All events are marshalled to the UI thread with
/// <c>_ui.Post</c>, so subscribers may touch WinForms controls directly.
/// </remarks>
public sealed class ClientCore : IDisposable
{
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly LocalStore _store;
    /// <summary>UI thread context; every event is posted through it.</summary>
    private readonly SynchronizationContext _ui;
    /// <summary>This client's long-lived key pair (DPAPI-protected per Windows user); its fingerprint identifies the client on the server.</summary>
    private readonly KeyPair _key;
    private readonly CancellationTokenSource _cts = new();
    /// <summary>
    /// Wakes the connection loop early (network change, unknown-key notice from the server, manual reconnect)
    /// instead of waiting for the next heartbeat interval.
    /// </summary>
    private readonly SemaphoreSlim _kick = new(0);
    /// <summary>Current link to the server; null while not connected. Replaced (not reused) after failures or a server move.</summary>
    private ServerLink? _link;
    /// <summary>
    /// True when the next request must be a full <see cref="RegisterMsg"/> (with our public key) instead of a
    /// <see cref="HeartbeatMsg"/>: after a new link, or when the server says it does not know our key (e.g. after a restart).
    /// </summary>
    private volatile bool _needRegister = true;

    /// <summary>User principal name of the logged-on Windows user; the address messages are routed to.</summary>
    public string Upn { get; } = Identity.CurrentUpn();
    /// <summary>Computer name, reported at registration.</summary>
    public string Machine { get; } = Identity.Machine;
    /// <summary>
    /// Random id of this running process. The same user may be logged on at several machines (or sessions);
    /// the server tracks each instance separately so a confirmation on one can dismiss the popup on the others.
    /// </summary>
    public string InstanceId { get; } = Protocol.NewId();
    /// <summary>Full fingerprint of this client's public key (shown in the About dialog and the web admin).</summary>
    public string KeyFingerprint => _key.Fingerprint;
    /// <summary>Short form of <see cref="KeyFingerprint"/> for display.</summary>
    public string KeyShortId => _key.ShortId;
    /// <summary>Fingerprint of the server key seen on the current link, or null when not connected.</summary>
    public string? ServerFingerprint => _link?.ServerFingerprint;
    /// <summary>Resolved server address:port of the current link, or null when not connected.</summary>
    public string? ServerEndPoint => _link?.ServerEndPoint?.ToString();
    /// <summary>Local UDP port of the current link (dynamic); the server delivers messages to it.</summary>
    public int LocalPort => _link?.LocalPort ?? 0;
    /// <summary>Current connection state; changes raise <see cref="StateChanged"/>.</summary>
    public ConnState State { get; private set; } = ConnState.Connecting;
    /// <summary>Human readable status line for the tray tooltip / About dialog.</summary>
    public string StateText { get; private set; } = "connecting …";
    /// <summary>Path of the local copy of the server's alarm sound (.wav or .mp3), or null when the server has none.</summary>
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
    /// <summary>The user's Pushover settings as stored on the server; null: not offered by the server (or not known yet).</summary>
    public PushoverMsg? Pushover { get; private set; }
    /// <summary>Raised on the UI thread when <see cref="Pushover"/> changed.</summary>
    public event Action? PushoverChanged;
    /// <summary>Raised on the UI thread when <see cref="Rights"/> changed (send menu must be enabled/disabled).</summary>
    public event Action? RightsChanged;
    /// <summary>Raised on the UI thread when <see cref="State"/> or <see cref="StateText"/> changed.</summary>
    public event Action? StateChanged;
    /// <summary>
    /// Raised on the UI thread for every delivered message that is still open locally - including re-deliveries
    /// of a message that is already shown, so the subscriber must de-duplicate by <see cref="HistoryEntry.MsgId"/>.
    /// </summary>
    public event Action<HistoryEntry>? MessageArrived;
    /// <summary>Raised on the UI thread when the administrator ended this client's silence (StatusMsg.EndSilence).</summary>
    public event Action? SilenceEndRequested;
    /// <summary>End of the user's "Silence for ..." (Unix ms, 0 = none); reported to the server with every register and heartbeat.</summary>
    public long SilencedUntil { get; private set; }

    /// <summary>Sets <see cref="SilencedUntil"/> (UI thread) and reports it to the server right away.</summary>
    public void ReportSilence(long until)
    {
        SilencedUntil = until;
        _kick.Release();
    }
    /// <summary>Raised on the UI thread with a message id when the server asks to close that popup (confirmed elsewhere).</summary>
    public event Action<string>? MessageDismissed;

    /// <summary>Loads (or creates on first start) the client key and prepares the helper components; does not touch the network yet.</summary>
    /// <param name="cfg">Effective client configuration.</param>
    /// <param name="store">Local message history and outbox of unreported closes.</param>
    /// <param name="log">Client log.</param>
    /// <param name="ui">Context of the UI thread; all events are posted to it.</param>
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

    /// <summary>Starts the background connection loop and watches for network address changes.</summary>
    public void Start()
    {
        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        _ = Task.Run(() => Loop(_cts.Token));
    }

    /// <summary>Drops the current link and wakes the loop, which then connects and registers from scratch.</summary>
    public void Reconnect() { _link?.Dispose(); _link = null; _kick.Release(); }

    /// <summary>
    /// A changed IP address (VPN up/down, Wi-Fi switch) means the server may be reachable differently and our
    /// address list is stale: forget the cached DNS answer and send the next heartbeat right away, so the server
    /// learns the new addresses before it tries to deliver.
    /// </summary>
    private void OnNetworkChanged(object? s, EventArgs e) { Locator.Invalidate(); _kick.Release(); }

    /// <summary>Updates <see cref="State"/>/<see cref="StateText"/>; logs and raises <see cref="StateChanged"/> only on a real change.</summary>
    private void SetState(ConnState st, string text)
    {
        if (State == st && StateText == text) return;
        State = st;
        StateText = text;
        _log.Info($"Status: {text}");
        _ui.Post(_ => StateChanged?.Invoke(), null);
    }

    /// <summary>
    /// The connection loop - one iteration per heartbeat interval (or earlier when <see cref="_kick"/> is released).
    /// </summary>
    /// <remarks>
    /// Each iteration:
    /// <list type="number">
    /// <item>re-resolves the server location (DNS) if due, and drops the link when the server moved;</item>
    /// <item>creates and handshakes a new <see cref="ServerLink"/> if there is none;</item>
    /// <item>sends <see cref="RegisterMsg"/> (first time / server forgot us) or <see cref="HeartbeatMsg"/>;</item>
    /// <item>acts on the <see cref="StatusMsg"/> answer: when approved it flushes the outbox and syncs whatever
    /// the status hashes say has changed (alarm sound, send rights, support mail, client update);</item>
    /// <item>waits the interval the server asked for (<see cref="StatusMsg.HeartbeatSeconds"/>), shorter while
    /// pending, long (5 min) when rejected or on a key mismatch, with a growing back-off on errors.</item>
    /// </list>
    /// The heartbeat also keeps the NAT/firewall mapping of our dynamic UDP port open and tells the server our
    /// current port and addresses, which is what it uses to deliver messages.
    /// </remarks>
    private async Task Loop(CancellationToken ct)
    {
        // consecutive failed requests; reset by any answer from the server
        int failures = 0;
        while (!ct.IsCancellationRequested)
        {
            // fallback interval if nothing below sets one (normally replaced by the server's HeartbeatSeconds)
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
                    // the server lost our key (restart, cleanup): register again immediately rather than at the next heartbeat
                    link.UnknownKey += () => { _needRegister = true; _kick.Release(); };
                    try { await link.ConnectAsync(ct); }
                    catch { link.Dispose(); throw; }
                    _link = link;
                    // a fresh link has a new local port - the server must learn it via a full registration
                    _needRegister = true;
                }

                StatusMsg status;
                if (_needRegister)
                {
                    // includeKey: the register carries our public key so the server can identify (and later approve) it
                    status = await _link.RequestAsync<StatusMsg>(new RegisterMsg
                    {
                        Kind = Kinds.Client, Identity = Upn, Machine = Machine, OsUser = Identity.OsUser, InstanceId = InstanceId,
                        Port = _link.LocalPort, Addresses = Net.LocalAddresses(), Version = AppInfo.Version, SilencedUntil = SilencedUntil,
                    }, includeKey: true, ct: ct);
                    _needRegister = false;
                }
                else
                {
                    status = await _link.RequestAsync<StatusMsg>(new HeartbeatMsg
                    {
                        InstanceId = InstanceId, Port = _link.LocalPort, Addresses = Net.LocalAddresses(), SilencedUntil = SilencedUntil,
                    }, ct: ct);
                }
                failures = 0;
                waitSec = status.HeartbeatSeconds;
                switch (status.Status)
                {
                    case RegStatus.Approved:
                        SetState(ConnState.Online, $"connected to {Locator.Display}");
                        if (status.EndSilence && SilencedUntil > 0) _ui.Post(_ => SilenceEndRequested?.Invoke(), null);
                        // Order matters: closes that could not be reported while offline go first, then the
                        // hash-driven syncs. Each Sync* compares a hash from the status with the local copy and only
                        // talks to the server when it differs, so a normal heartbeat costs no extra requests.
                        // The update is only offered here; the Updater downloads in the background on its own schedule.
                        await FlushOutbox(ct);
                        await SyncSound(status, ct);
                        await SyncRights(status, ct);
                        await SyncSupportMail(status, ct);
                        await SyncPushover(status, ct);
                        Updater.Offer(status, () => _link, ct);
                        break;
                    case RegStatus.Pending:
                        SetState(ConnState.Pending, status.Text ?? "waiting for approval");
                        // poll faster while pending so the client goes online soon after the admin approves it
                        waitSec = Math.Min(waitSec, 15);
                        break;
                    default:
                        SetState(ConnState.Rejected, status.Text ?? "rejected");
                        // rejected: keep asking, but rarely (an admin may still approve later)
                        waitSec = 300;
                        break;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (ServerKeyMismatchException ex)
            {
                // Possible man-in-the-middle or a reinstalled server: never talk to it, retry only every 5 minutes
                // (the admin has to fix the fingerprint / pin file).
                SetState(ConnState.KeyMismatch, "Server key mismatch - connection refused");
                _log.Error(ex.Message);
                _link?.Dispose(); _link = null;
                waitSec = 300;
            }
            catch (Exception ex)
            {
                failures++;
                _log.Warn($"Connection: {ex.Message}");
                // A single lost UDP answer is tolerated with the existing link; on the second failure in a row
                // (or if no link could be built at all) the link is thrown away and the next round reconnects.
                if (failures >= 2 || _link is null)
                {
                    _link?.Dispose(); _link = null;
                    SetState(ConnState.Offline, $"server {Locator.Display} unreachable");
                }
                // back-off: 5 s, 10 s, 15 s ... capped at one minute
                waitSec = Math.Min(5 * failures, 60);
            }
            try { await _kick.WaitAsync(TimeSpan.FromSeconds(waitSec), ct); }
            catch (OperationCanceledException) { return; }
            // several kicks may have piled up (e.g. a burst of network change events) - one extra round is enough
            while (_kick.CurrentCount > 0) _kick.Wait(0);
        }
    }

    // ------------------------------------------------------------------------------------------ messages
    /// <summary>
    /// Handles messages the server sends on its own initiative (not answers to our requests).
    /// Runs on the link's receive thread.
    /// </summary>
    /// <remarks>
    /// <see cref="DeliverMsg"/>: always acknowledged with a <see cref="ReceivedMsg"/> first (so the server stops
    /// re-sending), then stored in the history and shown. The server re-delivers until it gets the receipt and
    /// until it gets the close report, so duplicates are normal and handled here:
    /// a message already closed locally is not shown again - its close is re-queued in the outbox instead;
    /// a message still open is passed on again (the UI de-duplicates).
    /// <see cref="DismissMsg"/>: the user confirmed the message on another machine; the UI closes the popup.
    /// </remarks>
    private void OnUnsolicited(ProtoMsg msg)
    {
        switch (msg)
        {
            case DeliverMsg d:
                // receipt off the receive thread - RequestAsync waits for the server's AckMsg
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
            // unsolicited status: only used for "the administrator ended your silence" (applies without waiting for the heartbeat)
            case StatusMsg { EndSilence: true }:
                if (SilencedUntil > 0) _ui.Post(_ => SilenceEndRequested?.Invoke(), null);
                break;
        }
    }

    /// <summary>
    /// Sends the receipt (<see cref="ReceivedMsg"/>) for a delivered message. Best effort: if it gets lost the
    /// server simply delivers again and we acknowledge the duplicate.
    /// </summary>
    private async Task Acknowledge(string msgId)
    {
        try { if (_link != null) await _link.RequestAsync<AckMsg>(new ReceivedMsg { MsgId = msgId, InstanceId = InstanceId }, attempts: 3); }
        catch (Exception ex) { _log.Debug($"Receipt acknowledgement {msgId}: {ex.Message}"); }
    }

    /// <summary>Called by the UI when a popup closes.</summary>
    /// <param name="msgId">Id of the message whose popup was closed.</param>
    /// <param name="reason">One of the <see cref="CloseReason"/> values (confirmed, timeout, dismissed).</param>
    /// <remarks>
    /// The close is written to the local outbox first (persisted), then reported in the background. If the
    /// server is not reachable now, the next successful heartbeat flushes the outbox - no close is lost.
    /// </remarks>
    public void ReportClosed(string msgId, string reason)
    {
        _store.Close(msgId, reason, Protocol.Now);
        _ = Task.Run(() => FlushOutbox(_cts.Token));
    }

    /// <summary>Ensures only one flush runs at a time (heartbeat, popup close and re-delivery can all trigger one).</summary>
    private readonly SemaphoreSlim _flushLock = new(1, 1);

    /// <summary>
    /// Reports every pending close from the outbox to the server as <see cref="ClosedMsg"/>.
    /// </summary>
    /// <remarks>
    /// Skipped while not online. If a flush is already running, this call returns at once (WaitAsync(0)) - the
    /// running one or the next heartbeat will pick up new entries. An entry is removed when the server
    /// acknowledged it, or when the server answered with an error (it will never accept it - e.g. the message
    /// is unknown there - so retrying would only loop forever). On a timeout the rest is left for later.
    /// </remarks>
    private async Task FlushOutbox(CancellationToken ct)
    {
        // take a snapshot of the link: _link may be replaced by the loop while we are sending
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
                // server unreachable: stop, keep the remaining entries for the next heartbeat
                catch (TimeoutException) { return; }
            }
        }
        finally { _flushLock.Release(); }
    }

    // ------------------------------------------------------------------------------------------ alarm sound
    /// <summary>Returns the local alarm sound file (<c>SoundBase</c> + .wav or .mp3) if one exists.</summary>
    private string? FindLocalSound() =>
        new[] { ".wav", ".mp3" }.Select(e => _cfg.SoundBase + e).FirstOrDefault(File.Exists);

    /// <summary>SHA-256 (lower-case hex) of the local alarm sound, or null when there is none; compared with <see cref="StatusMsg.SoundHash"/>.</summary>
    private string? LocalSoundHash()
    {
        var f = FindLocalSound();
        return f is null ? null : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(f))).ToLowerInvariant();
    }

    /// <summary>
    /// Keeps the local alarm sound identical to the one configured on the server.
    /// </summary>
    /// <remarks>
    /// No hash in the status: the server has no sound - delete ours. Same hash: nothing to do. Otherwise the file
    /// is fetched in <see cref="Protocol.SoundChunkSize"/> pieces (small enough for one UDP packet), up to 16
    /// requests in parallel, each chunk checked against the expected hash (detects a sound replaced on the server
    /// mid-download) and the whole file verified before it replaces the old one. Failures are only logged; the
    /// next heartbeat tries again.
    /// </remarks>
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
            // sanity checks on server-supplied values before allocating a buffer / building a file name from them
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
            // remove both variants: the new sound may have a different extension than the old one
            foreach (var e in new[] { ".wav", ".mp3" }) if (File.Exists(_cfg.SoundBase + e)) File.Delete(_cfg.SoundBase + e);
            var path = _cfg.SoundBase + "." + st.SoundExt;
            await File.WriteAllBytesAsync(path, data, ct);
            SoundFile = path;
            _log.Info("Alarm sound updated");
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { _log.Warn($"Alarm sound not loaded: {ex.Message}"); }
    }

    /// <summary>
    /// Keeps <see cref="Rights"/> (who this user may send to from the client) in step with the server.
    /// </summary>
    /// <remarks>
    /// <see cref="StatusMsg.SendRights"/> is a hash of the user's rights: null means "may not send", a value
    /// different from the hash of the rights we hold means they changed and are fetched with
    /// <see cref="RightsGetMsg"/>. The rights only drive the UI; the server checks them again on every send.
    /// </remarks>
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
            var r = await FetchRights(_link, ct);
            if (r is null) return;          // changed while fetching: again with the next heartbeat
            if (_rightsFailed) { _rightsFailed = false; _log.Info("Send rights received again"); }
            Rights = r.CanSend ? r : null;
            _log.Info(Rights is null ? "Sending from the client: not allowed"
                                     : $"Sending from the client allowed to {string.Join(", ", r.Groups.Select(g => "@" + g.Name))}");
            _ui.Post(_ => RightsChanged?.Invoke(), null);
        }
        catch (TimeoutException)
        {
            // logged once per failure streak; tried again with every heartbeat
            if (!_rightsFailed) { _rightsFailed = true; _log.Warn("Send rights: no answer from the server - tried again with the next heartbeat"); }
        }
        catch (ServerErrorException) { }    // older server
    }

    /// <summary>True while fetching the send rights fails (so the failure is logged once, not every heartbeat).</summary>
    private bool _rightsFailed;

    /// <summary>
    /// Fetches the send rights page by page (<see cref="RightsGetMsg.Offset"/>, since 1.5.17) and joins the pages.
    /// A server before 1.5.17 ignores the offset and answers everything at once with <see cref="RightsMsg.Next"/> 0.
    /// </summary>
    /// <returns>The complete rights, or null when they changed between two pages (different hash).</returns>
    internal static async Task<RightsMsg?> FetchRights(ServerLink link, CancellationToken ct)
    {
        RightsMsg? all = null;
        int offset = 0;
        // at most 10000 pages (about 7 MB of names) - a guard against a server that never says "last page"
        for (int page = 0; page < 10_000; page++)
        {
            var r = await link.RequestAsync<RightsMsg>(new RightsGetMsg { Offset = offset }, ct: ct);
            if (all is null) all = new RightsMsg { CanSend = r.CanSend, Hash = r.Hash };
            else if (r.Hash != all.Hash) return null;
            foreach (var g in r.Groups)
            {
                // a group may continue from the previous page
                if (all.Groups.Count > 0 && all.Groups[^1].Name.Equals(g.Name, StringComparison.OrdinalIgnoreCase)) all.Groups[^1].Members.AddRange(g.Members);
                else all.Groups.Add(new RightsGroup { Name = g.Name, Members = [.. g.Members] });
            }
            if (r.Next <= offset) break;    // 0 = last page (also: an old server's single answer)
            offset = r.Next;
        }
        return all;
    }

    /// <summary>
    /// Keeps the "Send logfile to support" mail account in step with the server.
    /// </summary>
    /// <remarks>
    /// <see cref="StatusMsg.SupportMail"/> is a hash of the server's settings (null: none configured). When it
    /// differs from the hash we hold, the settings are fetched with <see cref="SupportMailGetMsg"/>; when the
    /// server has none, an empty <see cref="SupportMailMsg"/> is applied locally, which removes our copy.
    /// </remarks>
    private async Task SyncSupportMail(StatusMsg st, CancellationToken ct)
    {
        if (st.SupportMail == SupportMail.Hash) return;
        try
        {
            SupportMailMsg r = st.SupportMail is null || _link is null
                ? new SupportMailMsg()
                : await _link.RequestAsync<SupportMailMsg>(new SupportMailGetMsg(), ct: ct);
            // Set returns true only when something actually changed (avoids needless UI refreshes)
            if (SupportMail.Set(r.Settings, r.Hash)) _ui.Post(_ => SupportMailChanged?.Invoke(), null);
        }
        catch (TimeoutException) { }        // next heartbeat
        catch (ServerErrorException) { }    // older server
    }

    /// <summary>
    /// Keeps <see cref="Pushover"/> in step with the server: a changed stamp in the status means the user changed the
    /// settings on another computer, the administrator removed the key, or Pushover was switched on or off.
    /// </summary>
    private async Task SyncPushover(StatusMsg st, CancellationToken ct)
    {
        if (st.Pushover == Pushover?.Hash) return;
        try { SetPushover(st.Pushover is null || _link is null ? null : await _link.RequestAsync<PushoverMsg>(new PushoverGetMsg(), ct: ct)); }
        catch (TimeoutException) { }        // next heartbeat
        catch (ServerErrorException) { }
    }

    private void SetPushover(PushoverMsg? p) => _ui.Post(_ => { Pushover = p; PushoverChanged?.Invoke(); }, null);

    /// <summary>Changes the user's Pushover settings on the server.</summary>
    /// <returns>Null when done, else the error text. Never throws for network problems.</returns>
    public async Task<string?> SetPushoverAsync(PushoverSetMsg m)
    {
        var link = _link;
        if (link is null || State != ConnState.Online) return "Not connected to the server.";
        try
        {
            // about 20 s: the server asks pushover.net before it answers
            var r = await link.RequestAsync<PushoverMsg>(m, attempts: 6, ct: _cts.Token);
            Pushover = r;
            PushoverChanged?.Invoke();
            return r.Ok ? null : r.Error ?? "error";
        }
        catch (TimeoutException) { return "No answer from the server."; }
        catch (ServerErrorException ex) { return ex.Message; }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or OperationCanceledException) { return "The connection to the server was interrupted."; }
    }

    /// <summary>Send a message as the logged-on user (the server checks the rights again).</summary>
    /// <param name="m">The message to send (recipients, text, severity ...).</param>
    /// <returns>The server's result; never throws for network problems - those come back as <c>Ok = false</c> with an error text.</returns>
    public async Task<SendResultMsg> SendAsync(SendMsg m)
    {
        var link = _link;
        if (link is null || State != ConnState.Online) return new SendResultMsg { Ok = false, Error = "not connected to the server" };
        try { return await link.RequestAsync<SendResultMsg>(m, attempts: 4, ct: _cts.Token); }
        catch (TimeoutException) { return new SendResultMsg { Ok = false, Error = "no answer from the server" }; }
        catch (ServerErrorException ex) { return new SendResultMsg { Ok = false, Error = ex.Message }; }
        catch (PacketTooLargeException ex) { return new SendResultMsg { Ok = false, Error = ex.Message }; }
    }

    /// <summary>
    /// Shuts down: says goodbye to the server (so it marks this instance offline at once instead of waiting
    /// for missing heartbeats), stops the loop and releases the link and the key.
    /// </summary>
    public void Dispose()
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        try
        {
            // short, bounded wait: Windows logoff/shutdown must not be held up by an unreachable server
            if (_link is { Connected: true } && State == ConnState.Online)
                _link.RequestAsync<AckMsg>(new ByeMsg { InstanceId = InstanceId }, attempts: 2, firstTimeoutMs: 400).Wait(1500);
        }
        catch { }
        _cts.Cancel();
        _link?.Dispose();
        _key.Dispose();
    }
}
