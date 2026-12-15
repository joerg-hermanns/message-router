// PopupForm.cs - the window that shows one received message. Created and positioned by TrayApp; it reports
// back through ClosedWith exactly once, with the reason (confirmed / timeout / dismissed), and TrayApp passes
// that on to ClientCore.ReportClosed.

using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using MessageRouter.Shared;
using CloseReason = MessageRouter.Shared.CloseReason;

namespace MessageRouter.Client;

/// <summary>
/// One message, like a small mail: the subject (title) in the window's title bar, below it sender, time and
/// severity with icon, then the formatted text. Closes after the display time (0 = only by confirming).
/// </summary>
/// <remarks>
/// Always on top. Low/medium messages appear without taking the focus (the user's typing is not interrupted);
/// high/critical ones are activated and flash in the taskbar.
/// </remarks>
internal sealed class PopupForm : Form
{
    /// <summary>The message shown (also identifies the popup in TrayApp's list).</summary>
    public HistoryEntry Entry { get; }
    /// <summary>Raised once from FormClosed with the <see cref="CloseReason"/> value.</summary>
    public event Action<PopupForm, string>? ClosedWith;

    /// <summary>One-second tick for the countdown; only started when the message has a display time.</summary>
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 1000 };
    private readonly Label _countdown;
    private readonly Button _mute;
    /// <summary>Seconds left until the popup closes itself.</summary>
    private int _remaining;
    /// <summary>True while the mouse is over the popup (countdown stopped).</summary>
    private bool _paused;
    /// <summary>Close reason; the first one set wins (see <see cref="CloseWith"/>).</summary>
    private string? _reason;
    /// <summary>High and critical messages take the focus when shown.</summary>
    private readonly bool _activate;

    /// <summary>Builds the popup for a message; the caller positions and shows it.</summary>
    /// <param name="e">The message.</param>
    /// <param name="fontSize">Font size of the message text (from the configuration).</param>
    /// <param name="onMute">Called when the user clicks "Mute alarm" (visible for critical messages only).</param>
    public PopupForm(HistoryEntry e, float fontSize, Action<PopupForm, bool>? onMute)
    {
        Entry = e;
        _activate = e.Severity >= Severity.High;
        Text = string.IsNullOrWhiteSpace(e.Title) ? $"Message from {e.From}" : e.Title;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        MinimizeBox = false;
        ControlBox = true;
        ShowInTaskbar = true;
        TopMost = true;
        StartPosition = FormStartPosition.Manual;
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = new Font("Segoe UI", 9f);
        BackColor = Color.White;
        // window/taskbar icon in the severity color, so several popups in the taskbar can be told apart
        using (var bmp = Art.SeverityIcon(e.Severity, 32)) Icon = Art.ToIcon(bmp);
        int width = 460;

        // header: icon, sender, time, severity
        var header = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Art.TintOf(e.Severity), Padding = new Padding(12, 8, 12, 8) };
        var stripe = new Panel { Dock = DockStyle.Left, Width = 6, BackColor = Art.ColorOf(e.Severity) };
        var pic = new PictureBox { Image = Art.SeverityIcon(e.Severity, 40), SizeMode = PictureBoxSizeMode.CenterImage, Width = 48, Dock = DockStyle.Left };
        var sent = Protocol.FromUnixMs(e.SentAt > 0 ? e.SentAt : e.ReceivedAt).ToLocalTime();
        var info = new Label
        {
            Dock = DockStyle.Fill, AutoSize = false, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(8, 0, 0, 0),
            Text = $"From: {e.From}\n{sent:yyyy-MM-dd HH:mm}   ·   {Art.LabelOf(e.Severity)}",
            Font = new Font("Segoe UI", 9.5f),
        };
        header.Controls.Add(info);
        header.Controls.Add(pic);
        header.Controls.Add(stripe);

        // body: formatted text
        var body = new RichTextBox
        {
            ReadOnly = true, BorderStyle = BorderStyle.None, BackColor = Color.White, DetectUrls = true,
            ScrollBars = RichTextBoxScrollBars.Vertical, Dock = DockStyle.Fill, TabStop = false,
        };
        body.Rtf = Markup.ToRtf(e.Text, e.Format, fontSize);
        body.LinkClicked += (_, a) =>
        {
            // only web links are opened - a message must not be able to launch files or other URL schemes
            if (a.LinkText is { } url && (url.StartsWith("http://") || url.StartsWith("https://")))
                try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
        };
        var bodyPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16, 12, 12, 8), BackColor = Color.White };
        bodyPanel.Controls.Add(body);

        // footer: countdown, mute, confirm
        var footer = new Panel { Dock = DockStyle.Bottom, Height = 48, BackColor = Color.FromArgb(0xF4, 0xF4, 0xF4), Padding = new Padding(12, 8, 12, 8) };
        var ok = new Button { Text = "Confirm", Dock = DockStyle.Right, Width = 110, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
        ok.Click += (_, _) => CloseWith(CloseReason.Confirmed);
        _mute = new Button { Text = "Mute alarm", Dock = DockStyle.Right, Width = 90, Visible = e.Severity == Severity.Critical };
        _mute.Click += (_, _) => { onMute?.Invoke(this, true); _mute.Enabled = false; };
        var gap = new Panel { Dock = DockStyle.Right, Width = 8 };
        _countdown = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Color.DimGray };
        // WinForms docks in reverse order of adding: the last added Right-docked control ends up rightmost
        footer.Controls.Add(_countdown);
        footer.Controls.Add(_mute);
        footer.Controls.Add(gap);
        footer.Controls.Add(ok);
        AcceptButton = ok;

        // Fill first, then Bottom/Top, so header and footer take their space before the body fills the rest
        Controls.Add(bodyPanel);
        Controls.Add(footer);
        Controls.Add(header);

        // height from the text: between 120 and 420 pixels of body
        using (var g = CreateGraphics())
        {
            var plain = Markup.ToPlain(e.Text, e.Format);
            var size = g.MeasureString(plain, new Font("Segoe UI", fontSize), width - 60);
            int bodyH = Math.Clamp((int)size.Height + 40, 110, 420);
            ClientSize = new Size(width, header.Height + footer.Height + bodyH);
        }

        _remaining = e.TimeoutSeconds;
        UpdateCountdown();
        if (e.TimeoutSeconds > 0) { _timer.Tick += OnTick; _timer.Start(); }
        FormClosing += (_, a) =>
        {
            // the X button counts as confirming
            if (_reason is null) { _reason = CloseReason.Confirmed; }
        };
        FormClosed += (_, _) => { _timer.Dispose(); ClosedWith?.Invoke(this, _reason ?? CloseReason.Confirmed); };
    }

    /// <summary>Low/medium popups must not steal the keyboard focus from the application the user is working in.</summary>
    protected override bool ShowWithoutActivation => !_activate;

    /// <summary>High/critical: bring to the front and flash the window and taskbar button.</summary>
    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        if (_activate)
        {
            Activate();
            // FLASHW_ALL (3) | FLASHW_TIMERNOFG (12): flash caption and taskbar button until the window gets the focus
            var fi = new FLASHWINFO { cbSize = (uint)Marshal.SizeOf<FLASHWINFO>(), hwnd = Handle, dwFlags = 3 | 12, uCount = 5 };
            FlashWindowEx(ref fi);
        }
    }

    /// <summary>Counts the display time down once per second and closes the popup with reason "timeout" at zero.</summary>
    private void OnTick(object? s, EventArgs e)
    {
        // while the mouse is over the window (the user is reading) the countdown stands still
        _paused = Bounds.Contains(Cursor.Position);
        if (_paused) { UpdateCountdown(); return; }
        _remaining--;
        UpdateCountdown();
        if (_remaining <= 0) CloseWith(CloseReason.Timeout);
    }

    /// <summary>Footer text: remaining time, "paused", or "Please confirm" for messages without a display time.</summary>
    private void UpdateCountdown()
    {
        if (Entry.TimeoutSeconds <= 0) { _countdown.Text = "Please confirm"; return; }
        var t = TimeSpan.FromSeconds(Math.Max(0, _remaining));
        _countdown.Text = _paused
            ? $"paused ({t:m\\:ss})"
            : $"closes in {t:m\\:ss}";
    }

    /// <summary>Closes the popup with the given reason (a <see cref="CloseReason"/> value).</summary>
    /// <param name="reason">Why it closes; ignored if a reason was already set (the first one wins).</param>
    /// <remarks>Safe to call on an already closed popup (e.g. a dismiss from the server that arrives late).</remarks>
    public void CloseWith(string reason)
    {
        if (IsDisposed) return;
        _reason ??= reason;
        Close();
    }

    /// <summary>Win32 FLASHWINFO for <see cref="FlashWindowEx"/>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct FLASHWINFO { public uint cbSize; public IntPtr hwnd; public uint dwFlags; public uint uCount; public uint dwTimeout; }

    [DllImport("user32.dll")] private static extern bool FlashWindowEx(ref FLASHWINFO pwfi);
}
