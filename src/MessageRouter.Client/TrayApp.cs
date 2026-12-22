// TrayApp.cs - the UI side of the client: the WinForms ApplicationContext that Program.cs runs with
// Application.Run. It owns the tray icon and its menu, the popups and all secondary windows, and wires them
// to ClientCore (network) and AlarmPlayer (sound).
//
// Threading: everything in this class runs on the single UI thread. ClientCore posts its events through the
// SynchronizationContext captured in the constructor, so handlers here may touch controls directly. The only
// foreign-thread entry is the "--exit" event wait, which is marshalled with _invoker.BeginInvoke.
//
// Forms lifecycle: History, Send, About and Log viewer are single-instance, non-modal windows - the field keeps
// the last instance, and a second menu click activates it instead of opening another (IsDisposed tells whether
// the user closed it). Popups are tracked in _popups until they report ClosedWith.

using System.Drawing;
using Microsoft.Win32;
using MessageRouter.Shared;
using CloseReason = MessageRouter.Shared.CloseReason;

namespace MessageRouter.Client;

/// <summary>Tray icon with menu, shows popups and keeps them stacked in the lower right corner.</summary>
/// <remarks>
/// There is no main window: the application lives as long as this context, i.e. until <see cref="ApplicationContext.ExitThread"/>
/// is called (menu "Exit", <c>MessageRouter.exe --exit</c>, or after a successful self update).
/// </remarks>
internal sealed class TrayApp : ApplicationContext
{
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly LocalStore _store;
    private readonly ClientCore _core;
    private readonly NotifyIcon _tray;
    /// <summary>Disabled first menu line showing the connection status; the "Start with Windows" toggle.</summary>
    private readonly ToolStripMenuItem _statusItem, _autostartItem;
    /// <summary>Open popups in the order they were shown (used for stacking and for the count in the tray icon).</summary>
    private readonly List<PopupForm> _popups = [];
    private readonly AlarmPlayer _alarm;
    /// <summary>
    /// Hidden control created on the UI thread; its BeginInvoke is the way to get from a thread-pool callback
    /// (the --exit wait) back onto the UI thread.
    /// </summary>
    private readonly Control _invoker = new();
    private HistoryForm? _history;
    private SendForm? _sendForm;
    private PushoverForm? _pushoverForm;
    /// <summary>"Pushover ..." - visible only when the server offers it.</summary>
    private readonly ToolStripMenuItem _pushoverItem;
    /// <summary>"Send message ..." - visible only when the server granted send rights.</summary>
    private readonly ToolStripMenuItem _sendItem;
    private readonly TrayPromoter? _promoter;
    private readonly System.Windows.Forms.Timer _pruneTimer = new() { Interval = 3_600_000 };   // hourly: delete old messages
    private readonly System.Windows.Forms.Timer _updateTimer = new() { Interval = 30_000 };     // pending update: retry while messages are open
    /// <summary>"Silence for ...": no pop-ups (except CRITICAL) until a chosen time.</summary>
    private readonly Silence _silence;
    private readonly ToolStripMenuItem _silenceItem, _endSilenceItem;
    /// <summary>Ends the silence when its time is over (checked every 15 s; the silence may also end while the PC sleeps).</summary>
    private readonly System.Windows.Forms.Timer _silenceTimer = new() { Interval = 15_000 };
    /// <summary>
    /// A left click opens the menu only after the double-click time, so a double click (message history) does not
    /// also open the menu.
    /// </summary>
    private readonly System.Windows.Forms.Timer _leftClickTimer = new() { Interval = SystemInformation.DoubleClickTime };
    /// <summary>Previous connection state, to show balloon tips only on transitions.</summary>
    private ConnState _lastState = ConnState.Connecting;
    /// <summary>
    /// Named event (per session) that <c>MessageRouter.exe --exit</c> sets to ask a running client to quit -
    /// used by the installer and by setup before replacing the EXE.
    /// </summary>
    private readonly EventWaitHandle _exitEvent = new(false, EventResetMode.ManualReset, Setup.ExitEventName);
    private readonly RegisteredWaitHandle _exitWait;
    /// <summary>Per-user autostart: HKCU Run key, value <see cref="RunName"/>.</summary>
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunName = "MessageRouter";

    /// <summary>Builds tray icon and menu, starts the network core and re-shows messages left open last time.</summary>
    /// <param name="cfg">Effective configuration.</param>
    /// <param name="log">Client log.</param>
    /// <remarks>Must be constructed on the UI thread (after the WinForms synchronization context exists).</remarks>
    public TrayApp(ClientConfig cfg, ILog log)
    {
        _cfg = cfg;
        _log = log;
        // force the window handle now, otherwise BeginInvoke from another thread would fail
        _invoker.CreateControl();
        _store = new LocalStore(cfg);
        // capture the UI context so ClientCore can post its events back to this thread
        _core = new ClientCore(cfg, _store, log, SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext());
        _alarm = new AlarmPlayer(() => _core.SoundFile, cfg.DataDir, log);

        _silence = new Silence(cfg.SilenceFile);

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
        // Silence for ... -> 30 minutes ... 8 hours, and "End silence" while one runs
        _silenceItem = new ToolStripMenuItem("Silence for …");
        foreach (var (label, duration) in Silence.Choices)
            _silenceItem.DropDownItems.Add(label, null, (_, _) => StartSilence(label, duration));
        _endSilenceItem = new ToolStripMenuItem("End silence", null, (_, _) => EndSilence(byUser: true)) { Visible = false };
        menu.Items.Add(_silenceItem);
        menu.Items.Add(_endSilenceItem);
        _pushoverItem = new ToolStripMenuItem("Pushover …", null, (_, _) => ShowPushover()) { Visible = false };
        menu.Items.Add(_pushoverItem);
        menu.Items.Add("About …", null, (_, _) => ShowInfo());
        menu.Items.Add("Reconnect", null, (_, _) => _core.Reconnect());
        menu.Items.Add(_autostartItem);
        if (cfg.AllowExit)
        {
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit", null, (_, _) => ExitThread());
        }

        _tray = new NotifyIcon { Icon = Art.TrayIcon(ConnState.Connecting, 0), Text = "Message Router", Visible = true, ContextMenuStrip = menu };
        _tray.MouseDoubleClick += (_, a) => { if (a.Button == MouseButtons.Left) { _leftClickTimer.Stop(); ShowHistory(); } };
        // left click opens the menu too (right click does that by itself). MouseClick, not MouseUp: MouseUp also comes
        // after the second click of a double click and would open the menu on top of the history
        _tray.MouseClick += (_, a) => { if (a.Button == MouseButtons.Left) { _leftClickTimer.Stop(); _leftClickTimer.Start(); } };
        _leftClickTimer.Tick += (_, _) => { _leftClickTimer.Stop(); ShowTrayMenu(); };
        _silenceTimer.Tick += (_, _) => { if (_silence.Until > 0 && !_silence.IsActive(Protocol.Now)) EndSilence(byUser: false); };
        _silenceTimer.Start();
        // MessageRouter.exe --exit (installer / update): end cleanly, so no orphaned tray icon stays behind
        // executeOnlyOnce: the callback runs on a thread-pool thread exactly once when the event is set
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

        // subscribe before Start(), so no early event is missed
        _core.StateChanged += OnStateChanged;
        _core.RightsChanged += OnRightsChanged;
        _core.PushoverChanged += OnPushoverChanged;
        _core.MessageArrived += OnMessageArrived;
        _core.SilenceEndRequested += () => { if (_silence.IsActive(Protocol.Now)) EndSilence(byUser: false, byAdmin: true); };
        _core.Updater.Ready += TryUpdate;
        _updateTimer.Tick += (_, _) => TryUpdate();
        _core.MessageDismissed += id => _popups.FirstOrDefault(p => p.Entry.MsgId == id)?.CloseWith(CloseReason.Dismissed);
        _core.Start();
        if (_silence.Until > 0)
        {
            if (_silence.IsActive(Protocol.Now)) { _log.Info($"Silence continues until {LocalTime(_silence.Until)}"); _core.ReportSilence(_silence.Until); }
            else EndSilence(byUser: false);           // ended while the client was not running
        }
        UpdateSilenceUi();

        // messages that were open when the client was closed are shown again
        // (History is newest first; Reverse shows the oldest first so the newest ends up on top of the stack)
        foreach (var h in _store.History.Where(h => h.State == "open").Reverse()) ShowPopup(h);
    }

    /// <summary>"Send message …" only for users the administrator allowed to send (web admin: Client sending).</summary>
    private void OnRightsChanged()
    {
        _sendItem.Visible = _core.Rights != null;
        UpdateSendItem();
        // rights withdrawn while the send window is open: close it, the server would refuse the send anyway
        if (_core.Rights is null && _sendForm is { IsDisposed: false }) _sendForm.Close();
    }

    /// <summary>Menu item: hidden without Pushover on the server; the check mark shows that messages are forwarded.</summary>
    private void OnPushoverChanged()
    {
        var p = _core.Pushover;
        _pushoverItem.Visible = p != null;
        _pushoverItem.Text = p is { KeyHint: null } ? "Add Pushover key …" : "Pushover …";
        _pushoverItem.Checked = p is { KeyHint: not null, KeyProblem: null, Forward: true };
        if (p is null && _pushoverForm is { IsDisposed: false }) _pushoverForm.Close();
    }

    /// <summary>Opens the Pushover settings (single instance).</summary>
    private void ShowPushover()
    {
        if (_core.Pushover is null) return;
        if (_pushoverForm is { IsDisposed: false }) { _pushoverForm.Activate(); return; }
        _pushoverForm = new PushoverForm(_core);
        _pushoverForm.Show();
    }

    /// <summary>The send item stays visible while offline but is disabled, with a tooltip saying why.</summary>
    private void UpdateSendItem()
    {
        bool online = _core.State == ConnState.Online;
        _sendItem.Enabled = online;
        _sendItem.ToolTipText = online ? null : "not connected to the server";
    }

    /// <summary>Opens the send window (single instance) with the current rights.</summary>
    private void ShowSend()
    {
        if (_core.Rights is not { } rights) return;
        if (_sendForm is { IsDisposed: false }) { _sendForm.Activate(); return; }
        _sendForm = new SendForm(_core, rights);
        _sendForm.Show();
    }

    /// <summary>
    /// Reflects a connection state change in menu, tooltip and icon, and shows a balloon tip on the
    /// transitions the user should know about (waiting for approval, approved, rejected, server key changed).
    /// </summary>
    private void OnStateChanged()
    {
        UpdateSendItem();
        var st = _core.State;
        _statusItem.Text = _core.StateText;
        UpdateTip();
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

    /// <summary>Tooltip of the tray icon: connection state, and the end of a running silence.</summary>
    private void UpdateTip()
    {
        var tip = _silence.IsActive(Protocol.Now)
            ? $"Message Router – silenced until {LocalTime(_silence.Until)}"
            : $"Message Router – {_core.StateText}";
        // NotifyIcon.Text throws for more than 63 characters
        _tray.Text = tip.Length > 63 ? tip[..63] : tip;
    }

    // ------------------------------------------------------------------------------------------ silence
    /// <summary>Local clock time of a Unix ms value, as HH:mm (with the date if it is not today).</summary>
    private static string LocalTime(long ms)
    {
        var t = Protocol.FromUnixMs(ms).ToLocalTime();
        return t.Date == DateTime.Today ? t.ToString("HH:mm") : t.ToString("yyyy-MM-dd HH:mm");
    }

    /// <summary>Starts (or extends) a silence from the menu.</summary>
    private void StartSilence(string label, TimeSpan duration)
    {
        _silence.Start(duration, Protocol.Now);
        _core.ReportSilence(_silence.Until);
        _log.Info($"Silence for {label}, until {LocalTime(_silence.Until)}");
        UpdateSilenceUi();
        _tray.ShowBalloonTip(5000, "Message Router",
            $"Silenced until {LocalTime(_silence.Until)}. Messages are kept in the message history; CRITICAL messages are still shown.", ToolTipIcon.Info);
    }

    /// <summary>
    /// Ends the silence (menu, time over, or the administrator in the web admin) and tells the user how many
    /// messages came in meanwhile.
    /// </summary>
    private void EndSilence(bool byUser, bool byAdmin = false)
    {
        int missed = _silence.End();
        _core.ReportSilence(0);
        _log.Info($"Silence ended ({(byAdmin ? "by the administrator" : byUser ? "by the user" : "time over")}), {missed} message(s) not shown");
        UpdateSilenceUi();
        var head = byAdmin ? "Your administrator ended the silence." : "Silence ended.";
        if (missed > 0 || byAdmin)
            _tray.ShowBalloonTip(8000, "Message Router",
                missed > 0 ? $"{head} {missed} message(s) arrived meanwhile - see the message history." : head, ToolTipIcon.Info);
    }

    /// <summary>Menu texts and tooltip for the silence state.</summary>
    private void UpdateSilenceUi()
    {
        bool on = _silence.IsActive(Protocol.Now);
        _silenceItem.Text = on ? $"Silence for … (until {LocalTime(_silence.Until)})" : "Silence for …";
        _silenceItem.Checked = on;
        _endSilenceItem.Visible = on;
        _endSilenceItem.Text = on && _silence.Missed > 0 ? $"End silence ({_silence.Missed} message(s) so far)" : "End silence";
        UpdateTip();
        UpdateIcon();
    }

    /// <summary>Opens the tray menu at the mouse like a right click does (NotifyIcon has no public method for it).</summary>
    /// <remarks>
    /// The private NotifyIcon.ShowContextMenu also makes the menu close properly when the user clicks elsewhere;
    /// if it is ever missing, the menu is shown directly at the cursor.
    /// </remarks>
    private void ShowTrayMenu()
    {
        var m = typeof(NotifyIcon).GetMethod("ShowContextMenu", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
        if (m != null) m.Invoke(_tray, null);
        else _tray.ContextMenuStrip?.Show(Cursor.Position);
    }

    /// <summary>
    /// A new message from the server: shown as a pop-up, or - during a silence and not CRITICAL - only kept in the
    /// history and reported to the server as "silenced".
    /// </summary>
    private void OnMessageArrived(HistoryEntry e)
    {
        if (_silence.Suppresses(e.Severity, Protocol.Now) && e.State == "open" && !_popups.Any(p => p.Entry.MsgId == e.MsgId))
        {
            _core.ReportClosed(e.MsgId, CloseReason.Silenced);
            _silence.CountMissed();
            UpdateSilenceUi();
            _log.Info($"Message {e.MsgId} not shown (silenced, {e.Severity.Upper()}, from {e.From})");
            return;
        }
        ShowPopup(e);
    }

    /// <summary>Redraws the tray icon (state color plus number of open popups); disposes the old icon to avoid a GDI handle leak.</summary>
    private void UpdateIcon()
    {
        var old = _tray.Icon;
        _tray.Icon = Art.TrayIcon(_core.State, _popups.Count, _silence.IsActive(Protocol.Now));
        old?.Dispose();
    }

    // ------------------------------------------------------------------------------------------ popups
    /// <summary>
    /// Shows a popup for a message (handler of <see cref="ClientCore.MessageArrived"/>; also used at start for
    /// messages still open). Starts the alarm sound for critical messages.
    /// </summary>
    private void ShowPopup(HistoryEntry e)
    {
        // the server re-delivers until it has our receipt - a message that is already on screen is not shown twice,
        // an important one is just brought to the front again
        var existing = _popups.FirstOrDefault(p => p.Entry.MsgId == e.MsgId);
        if (existing != null) { if (e.Severity >= Severity.High) existing.Activate(); return; }
        // third argument: the popup's "Mute alarm" button - silences the alarm without confirming the message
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
    /// <remarks>
    /// Restarting would close open popups (they come back after the restart, but the user would lose the
    /// alarm/position) and a half-typed message in the send window would be lost - hence the wait.
    /// </remarks>
    private void TryUpdate()
    {
        if (_core.Updater.ReadyVersion is null) { _updateTimer.Stop(); return; }
        if (_popups.Count > 0 || _sendForm is { IsDisposed: false } || _pushoverForm is { IsDisposed: false })
        {
            _updateTimer.Start();             // look again later
            return;
        }
        _updateTimer.Stop();
        if (_core.Updater.Apply()) ExitThread();
    }

    /// <summary>
    /// A popup was closed (confirmed, timed out or dismissed): stop its alarm, report the close to the server
    /// (via the outbox) and close the gap in the stack.
    /// </summary>
    private void OnPopupClosed(PopupForm p, string reason)
    {
        _popups.Remove(p);
        _alarm.Stop(p.Entry.MsgId);
        _core.ReportClosed(p.Entry.MsgId, reason);
        _log.Info($"Message {p.Entry.MsgId} closed: {reason}");
        Relayout();
        UpdateIcon();
    }

    /// <summary>
    /// Positions a new popup on the primary screen: critical ones centered (if <see cref="ClientConfig.CenterCritical"/>),
    /// all others stacked above the existing ones from the lower right corner.
    /// </summary>
    private void Layout(PopupForm p)
    {
        var area = Screen.PrimaryScreen!.WorkingArea;
        if (p.Entry.Severity == Severity.Critical && _cfg.CenterCritical)
        {
            // several critical messages: offset each by 24 px so they do not hide each other completely
            int n = _popups.Count(x => x != p && x.Entry.Severity == Severity.Critical);
            p.Location = new Point(area.Left + (area.Width - p.Width) / 2 + n * 24, area.Top + (area.Height - p.Height) / 2 + n * 24);
            return;
        }
        // stacked upwards from the lower right corner; if the screen is full, cascade
        int bottom = area.Bottom - 8;
        foreach (var other in _popups.Where(x => x != p && x.Visible && !x.UserPlaced && !(x.Entry.Severity == Severity.Critical && _cfg.CenterCritical)))
            bottom = Math.Min(bottom, other.Top - 8);
        int top = bottom - p.Height;
        if (top < area.Top) top = area.Top + 8 + (_popups.Count % 8) * 24;
        p.Location = new Point(area.Right - p.Width - 8, top);
    }

    /// <summary>
    /// Re-stacks the corner popups from the bottom after one was closed, so no gaps remain. Popups that do not
    /// fit any more keep their (cascaded) position; centered critical popups and popups the user moved or resized
    /// are not moved.
    /// </summary>
    private void Relayout()
    {
        var area = Screen.PrimaryScreen!.WorkingArea;
        int bottom = area.Bottom - 8;
        foreach (var p in _popups.Where(x => !x.UserPlaced && !(x.Entry.Severity == Severity.Critical && _cfg.CenterCritical)))
        {
            int top = bottom - p.Height;
            if (top < area.Top) break;
            p.Location = new Point(area.Right - p.Width - 8, top);
            bottom = top - 8;
        }
    }

    // ------------------------------------------------------------------------------------------ menu
    /// <summary>Opens the message history (single instance; menu item or double click on the tray icon).</summary>
    private void ShowHistory()
    {
        if (_history is { IsDisposed: false })
        {
            // Activate alone does not bring back a minimized window
            if (_history.WindowState == FormWindowState.Minimized) _history.WindowState = FormWindowState.Normal;
            _history.Activate();
            return;
        }
        _history = new HistoryForm(_store, _cfg.FontSize);
        _history.Show();
    }

    private AboutForm? _about;

    /// <summary>
    /// Opens the About window with a snapshot of connection, identity and installation details. The same
    /// sections are put into the support mail, so support sees exactly what the user saw.
    /// </summary>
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
        // no support mail configured on the server: pass null, the About window then hides the "send" button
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
        // read the values on the UI thread; only plain strings cross into the background task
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

    /// <summary>
    /// True when the per-user Run key starts this very EXE. A Run entry pointing to another copy counts as
    /// off, so toggling it on re-points autostart to the copy the user is running now.
    /// </summary>
    private static bool AutostartEnabled()
    {
        using var k = Registry.CurrentUser.OpenSubKey(RunKey);
        return k?.GetValue(RunName) is string s && s.Contains(Environment.ProcessPath!, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Menu "Start with Windows": adds or removes the HKCU Run entry for this EXE.</summary>
    private void ToggleAutostart()
    {
        using var k = Registry.CurrentUser.CreateSubKey(RunKey);
        if (AutostartEnabled()) k.DeleteValue(RunName, false);
        else k.SetValue(RunName, $"\"{Environment.ProcessPath}\"");
        _autostartItem.Checked = AutostartEnabled();
    }

    /// <summary>
    /// Tear-down when the application context ends. Popups are closed without reporting (handler removed first):
    /// they stay "open" in the local history and are shown again at the next start, and the server keeps them as
    /// unconfirmed. The core is disposed last so it can still say goodbye to the server.
    /// </summary>
    protected override void ExitThreadCore()
    {
        foreach (var p in _popups.ToList()) { p.ClosedWith -= OnPopupClosed; p.Close(); }
        _exitWait.Unregister(null);
        _exitEvent.Dispose();
        _alarm.Dispose();
        _promoter?.Dispose();
        _pruneTimer.Dispose();
        _silenceTimer.Dispose();
        _leftClickTimer.Dispose();
        _tray.Visible = false;
        _tray.Dispose();
        _core.Dispose();
        base.ExitThreadCore();
    }
}
