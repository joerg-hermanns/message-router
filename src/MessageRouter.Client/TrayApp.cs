using System.Drawing;
using Microsoft.Win32;
using MessageRouter.Shared;
using CloseReason = MessageRouter.Shared.CloseReason;

namespace MessageRouter.Client;

/// <summary>Tray icon with menu, shows popups and keeps them stacked in the lower right corner.</summary>
internal sealed class TrayApp : ApplicationContext
{
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly LocalStore _store;
    private readonly ClientCore _core;
    private readonly NotifyIcon _tray;
    private readonly ToolStripMenuItem _statusItem, _autostartItem;
    private readonly List<PopupForm> _popups = [];
    private readonly AlarmPlayer _alarm;
    private readonly Control _invoker = new();
    private HistoryForm? _history;
    private SendForm? _sendForm;
    private readonly ToolStripMenuItem _sendItem;
    private readonly TrayPromoter? _promoter;
    private readonly System.Windows.Forms.Timer _pruneTimer = new() { Interval = 3_600_000 };   // hourly: delete old messages
    private readonly System.Windows.Forms.Timer _updateTimer = new() { Interval = 30_000 };     // pending update: retry while messages are open
    private ConnState _lastState = ConnState.Connecting;
    private readonly EventWaitHandle _exitEvent = new(false, EventResetMode.ManualReset, Setup.ExitEventName);
    private readonly RegisteredWaitHandle _exitWait;
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunName = "MessageRouter";

    public TrayApp(ClientConfig cfg, ILog log)
    {
        _cfg = cfg;
        _log = log;
        _invoker.CreateControl();
        _store = new LocalStore(cfg);
        _core = new ClientCore(cfg, _store, log, SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext());
        _alarm = new AlarmPlayer(() => _core.SoundFile, cfg.DataDir, log);

        _statusItem = new ToolStripMenuItem("connecting …") { Enabled = false };
        _autostartItem = new ToolStripMenuItem("Start with Windows", null, (_, _) => ToggleAutostart()) { Checked = AutostartEnabled() };
        if (!cfg.AllowExit)
        {
            // set by the administrator (allowExit: false) – the client must keep running and start at logon
            _autostartItem.Enabled = false;
            _autostartItem.ToolTipText = "set by your administrator";
        }
        else if (Setup.MachineAutostart() != null)
        {
            // started for all users by the administrator – not switchable per user
            _autostartItem.Checked = true;
            _autostartItem.Enabled = false;
            _autostartItem.ToolTipText = "set up for all users (MessageRouter.exe --autostart off --all-users)";
        }
        var menu = new ContextMenuStrip();
        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripSeparator());
        _sendItem = new ToolStripMenuItem("Send message …", null, (_, _) => ShowSend()) { Visible = false };
        menu.Items.Add(_sendItem);
        menu.Items.Add("Message history …", null, (_, _) => ShowHistory());
        menu.Items.Add("About …", null, (_, _) => ShowInfo());
        menu.Items.Add("Reconnect", null, (_, _) => _core.Reconnect());
        menu.Items.Add(_autostartItem);
        if (cfg.AllowExit)
        {
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit", null, (_, _) => ExitThread());
        }

        _tray = new NotifyIcon { Icon = Art.TrayIcon(ConnState.Connecting, 0), Text = "Message Router", Visible = true, ContextMenuStrip = menu };
        _tray.DoubleClick += (_, _) => ShowHistory();
        // MessageRouter.exe --exit (installer / update): end cleanly, so no orphaned tray icon stays behind
        _exitWait = ThreadPool.RegisterWaitForSingleObject(_exitEvent, (_, _) =>
        {
            _log.Info("Exit requested (--exit)");
            try { _invoker.BeginInvoke(ExitThread); } catch (InvalidOperationException) { }
        }, null, Timeout.Infinite, true);
        if (cfg.PinTrayIcon) _promoter = new TrayPromoter(log);
        _pruneTimer.Tick += (_, _) =>
        {
            int n = _store.Prune();
            if (n > 0) _log.Info($"History: {n} message(s) older than {cfg.HistoryDays} days deleted");
        };
        _pruneTimer.Start();

        _core.StateChanged += OnStateChanged;
        _core.RightsChanged += OnRightsChanged;
        _core.MessageArrived += ShowPopup;
        _core.Updater.Ready += TryUpdate;
        _updateTimer.Tick += (_, _) => TryUpdate();
        _core.MessageDismissed += id => _popups.FirstOrDefault(p => p.Entry.MsgId == id)?.CloseWith(CloseReason.Dismissed);
        _core.Start();

        // messages that were open when the client was closed are shown again
        foreach (var h in _store.History.Where(h => h.State == "open").Reverse()) ShowPopup(h);
    }

    /// <summary>"Send message …" only for users the administrator allowed to send (web admin: Client sending).</summary>
    private void OnRightsChanged()
    {
        _sendItem.Visible = _core.Rights != null;
        UpdateSendItem();
        if (_core.Rights is null && _sendForm is { IsDisposed: false }) _sendForm.Close();
    }

    private void UpdateSendItem()
    {
        bool online = _core.State == ConnState.Online;
        _sendItem.Enabled = online;
        _sendItem.ToolTipText = online ? null : "not connected to the server";
    }

    private void ShowSend()
    {
        if (_core.Rights is not { } rights) return;
        if (_sendForm is { IsDisposed: false }) { _sendForm.Activate(); return; }
        _sendForm = new SendForm(_core, rights);
        _sendForm.Show();
    }

    private void OnStateChanged()
    {
        UpdateSendItem();
        var st = _core.State;
        _statusItem.Text = _core.StateText;
        var tip = $"Message Router – {_core.StateText}";
        _tray.Text = tip.Length > 63 ? tip[..63] : tip;
        UpdateIcon();
        if (st != _lastState)
        {
            if (st == ConnState.Pending)
                _tray.ShowBalloonTip(8000, "Message Router", $"Registered as {_core.Upn}. This client is waiting for approval by the administrator (ID {_core.KeyShortId}).", ToolTipIcon.Info);
            else if (st == ConnState.Online && _lastState == ConnState.Pending)
                _tray.ShowBalloonTip(5000, "Message Router", "This client has been approved and now receives messages.", ToolTipIcon.Info);
            else if (st == ConnState.Rejected)
                _tray.ShowBalloonTip(8000, "Message Router", "This client has been rejected by the administrator.", ToolTipIcon.Warning);
            else if (st == ConnState.KeyMismatch)
                _tray.ShowBalloonTip(15000, "Message Router – Security warning",
                    "The server presented a different key than before. Please inform the administrator.", ToolTipIcon.Error);
        }
        _lastState = st;
    }

    private void UpdateIcon()
    {
        var old = _tray.Icon;
        _tray.Icon = Art.TrayIcon(_core.State, _popups.Count);
        old?.Dispose();
    }

    // ------------------------------------------------------------------------------------------ popups
    private void ShowPopup(HistoryEntry e)
    {
        var existing = _popups.FirstOrDefault(p => p.Entry.MsgId == e.MsgId);
        if (existing != null) { if (e.Severity >= Severity.High) existing.Activate(); return; }
        var popup = new PopupForm(e, _cfg.FontSize, (p, _) => _alarm.Stop(p.Entry.MsgId));
        popup.ClosedWith += OnPopupClosed;
        _popups.Add(popup);
        Layout(popup);
        popup.Show();
        if (e.Severity == Severity.Critical) _alarm.Start(e.MsgId);
        UpdateIcon();
        _log.Info($"Message {e.MsgId} shown ({e.Severity.Upper()}, from {e.From})");
    }

    /// <summary>Installs a downloaded new version as soon as no message and no send window is open.</summary>
    private void TryUpdate()
    {
        if (_core.Updater.ReadyVersion is null) { _updateTimer.Stop(); return; }
        if (_popups.Count > 0 || _sendForm is { IsDisposed: false })
        {
            _updateTimer.Start();             // look again later
            return;
        }
        _updateTimer.Stop();
        if (_core.Updater.Apply()) ExitThread();
    }

    private void OnPopupClosed(PopupForm p, string reason)
    {
        _popups.Remove(p);
        _alarm.Stop(p.Entry.MsgId);
        _core.ReportClosed(p.Entry.MsgId, reason);
        _log.Info($"Message {p.Entry.MsgId} closed: {reason}");
        Relayout();
        UpdateIcon();
    }

    private void Layout(PopupForm p)
    {
        var area = Screen.PrimaryScreen!.WorkingArea;
        if (p.Entry.Severity == Severity.Critical && _cfg.CenterCritical)
        {
            int n = _popups.Count(x => x != p && x.Entry.Severity == Severity.Critical);
            p.Location = new Point(area.Left + (area.Width - p.Width) / 2 + n * 24, area.Top + (area.Height - p.Height) / 2 + n * 24);
            return;
        }
        // stacked upwards from the lower right corner; if the screen is full, cascade
        int bottom = area.Bottom - 8;
        foreach (var other in _popups.Where(x => x != p && x.Visible && !(x.Entry.Severity == Severity.Critical && _cfg.CenterCritical)))
            bottom = Math.Min(bottom, other.Top - 8);
        int top = bottom - p.Height;
        if (top < area.Top) top = area.Top + 8 + (_popups.Count % 8) * 24;
        p.Location = new Point(area.Right - p.Width - 8, top);
    }

    private void Relayout()
    {
        var area = Screen.PrimaryScreen!.WorkingArea;
        int bottom = area.Bottom - 8;
        foreach (var p in _popups.Where(x => !(x.Entry.Severity == Severity.Critical && _cfg.CenterCritical)))
        {
            int top = bottom - p.Height;
            if (top < area.Top) break;
            p.Location = new Point(area.Right - p.Width - 8, top);
            bottom = top - 8;
        }
    }

    // ------------------------------------------------------------------------------------------ menu
    private void ShowHistory()
    {
        if (_history is { IsDisposed: false }) { _history.Activate(); return; }
        _history = new HistoryForm(_store, _cfg.FontSize);
        _history.Show();
    }

    private AboutForm? _about;

    private void ShowInfo()
    {
        if (_about is { IsDisposed: false }) { _about.Activate(); return; }
        var sections = new List<AboutForm.Section>
        {
            new("Connection",
            [
                new("Status", _core.StateText),
                new("Server", _core.Locator.Display + (_core.ServerEndPoint is { } ep ? $"   ({ep})" : "")),
                new("Server from", _core.Locator.Source is { } src ? $"DNS: {src}"
                                   : _cfg.ServerFromDns ? "configuration (no DNS record found)" : "configuration (DNS lookup off)"),
                new("Local UDP port", _core.LocalPort.ToString(), true),
                new("Addresses", string.Join(", ", Net.LocalAddresses()), true),
            ]),
            new("This client",
            [
                new("User (UPN)", _core.Upn),
                new("Computer", _core.Machine),
                new("Client ID", _core.KeyShortId, true),
                new("Client key", AboutForm.TwoLines(_core.KeyFingerprint), true),
                new("Server key", AboutForm.TwoLines(_core.ServerFingerprint), true),
            ]),
            new("Installation",
            [
                new("Program", Environment.ProcessPath ?? ""),
                new("Data folder", _cfg.DataDir),
            ]),
        };
        _about = new AboutForm(AppInfo.Version, sections, ShowLogs, _core.SupportMail.Available ? () => SendLogs(sections) : null);
        _about.Show();
    }

    /// <summary>About → "Send logfile to support": the About values go into the mail text.</summary>
    private Task<bool> SendLogs(IReadOnlyList<AboutForm.Section> sections)
    {
        var sb = new System.Text.StringBuilder($"Message Router {AppInfo.Version}\n");
        foreach (var s in sections)
        {
            sb.Append('\n').Append(s.Title).Append('\n');
            foreach (var r in s.Rows) sb.Append($"  {r.Label + ":",-18} {r.Value.Replace("\n", "\n" + new string(' ', 21))}\n");
        }
        sb.Append($"\nSent at {DateTime.Now:yyyy-MM-dd HH:mm:ss}\n");
        var (upn, machine, text) = (_core.Upn, _core.Machine, sb.ToString());
        return Task.Run(() => _core.SupportMail.SendAsync(upn, machine, text, CancellationToken.None));   // zipping and SMTP off the UI thread
    }

    private LogViewerForm? _logs;

    /// <summary>About → "Show logs": client.log, live (one window; a second click brings it to the front).</summary>
    private void ShowLogs()
    {
        if (_logs is { IsDisposed: false })
        {
            if (_logs.WindowState == FormWindowState.Minimized) _logs.WindowState = FormWindowState.Normal;
            _logs.Activate();
            return;
        }
        _logs = new LogViewerForm(_cfg.LogFile);
        _logs.Show();
    }

    private static bool AutostartEnabled()
    {
        using var k = Registry.CurrentUser.OpenSubKey(RunKey);
        return k?.GetValue(RunName) is string s && s.Contains(Environment.ProcessPath!, StringComparison.OrdinalIgnoreCase);
    }

    private void ToggleAutostart()
    {
        using var k = Registry.CurrentUser.CreateSubKey(RunKey);
        if (AutostartEnabled()) k.DeleteValue(RunName, false);
        else k.SetValue(RunName, $"\"{Environment.ProcessPath}\"");
        _autostartItem.Checked = AutostartEnabled();
    }

    protected override void ExitThreadCore()
    {
        foreach (var p in _popups.ToList()) { p.ClosedWith -= OnPopupClosed; p.Close(); }
        _exitWait.Unregister(null);
        _exitEvent.Dispose();
        _alarm.Dispose();
        _promoter?.Dispose();
        _pruneTimer.Dispose();
        _tray.Visible = false;
        _tray.Dispose();
        _core.Dispose();
        base.ExitThreadCore();
    }
}
