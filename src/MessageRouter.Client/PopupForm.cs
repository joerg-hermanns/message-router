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
internal sealed class PopupForm : Form
{
    public HistoryEntry Entry { get; }
    public event Action<PopupForm, string>? ClosedWith;

    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 1000 };
    private readonly Label _countdown;
    private readonly Button _mute;
    private int _remaining;
    private bool _paused;
    private string? _reason;
    private readonly bool _activate;

    public PopupForm(HistoryEntry e, float fontSize, Action<PopupForm, bool>? onMute)
    {
        Entry = e;
        _activate = e.Severity >= Severity.High;
        Text = string.IsNullOrWhiteSpace(e.Title) ? $"Nachricht von {e.From}" : e.Title;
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
        Icon = Icon.FromHandle(Art.SeverityIcon(e.Severity, 32).GetHicon());
        int width = 460;

        // header: icon, sender, time, severity
        var header = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Art.TintOf(e.Severity), Padding = new Padding(12, 8, 12, 8) };
        var stripe = new Panel { Dock = DockStyle.Left, Width = 6, BackColor = Art.ColorOf(e.Severity) };
        var pic = new PictureBox { Image = Art.SeverityIcon(e.Severity, 40), SizeMode = PictureBoxSizeMode.CenterImage, Width = 48, Dock = DockStyle.Left };
        var sent = Protocol.FromUnixMs(e.SentAt > 0 ? e.SentAt : e.ReceivedAt).ToLocalTime();
        var info = new Label
        {
            Dock = DockStyle.Fill, AutoSize = false, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(8, 0, 0, 0),
            Text = $"Von: {e.From}\n{sent:dddd, dd.MM.yyyy HH:mm}   ·   {Art.LabelOf(e.Severity)}",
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
            if (a.LinkText is { } url && (url.StartsWith("http://") || url.StartsWith("https://")))
                try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
        };
        var bodyPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16, 12, 12, 8), BackColor = Color.White };
        bodyPanel.Controls.Add(body);

        // footer: countdown, mute, confirm
        var footer = new Panel { Dock = DockStyle.Bottom, Height = 48, BackColor = Color.FromArgb(0xF4, 0xF4, 0xF4), Padding = new Padding(12, 8, 12, 8) };
        var ok = new Button { Text = "Bestätigen", Dock = DockStyle.Right, Width = 110, Font = new Font("Segoe UI", 9.5f, FontStyle.Bold) };
        ok.Click += (_, _) => CloseWith(CloseReason.Confirmed);
        _mute = new Button { Text = "Ton aus", Dock = DockStyle.Right, Width = 90, Visible = e.Severity == Severity.Critical };
        _mute.Click += (_, _) => { onMute?.Invoke(this, true); _mute.Enabled = false; };
        var gap = new Panel { Dock = DockStyle.Right, Width = 8 };
        _countdown = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Color.DimGray };
        footer.Controls.Add(_countdown);
        footer.Controls.Add(_mute);
        footer.Controls.Add(gap);
        footer.Controls.Add(ok);
        AcceptButton = ok;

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

    protected override bool ShowWithoutActivation => !_activate;

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        if (_activate)
        {
            Activate();
            var fi = new FLASHWINFO { cbSize = (uint)Marshal.SizeOf<FLASHWINFO>(), hwnd = Handle, dwFlags = 3 | 12, uCount = 5 };
            FlashWindowEx(ref fi);
        }
    }

    private void OnTick(object? s, EventArgs e)
    {
        // while the mouse is over the window (the user is reading) the countdown stands still
        _paused = Bounds.Contains(Cursor.Position);
        if (_paused) { UpdateCountdown(); return; }
        _remaining--;
        UpdateCountdown();
        if (_remaining <= 0) CloseWith(CloseReason.Timeout);
    }

    private void UpdateCountdown()
    {
        if (Entry.TimeoutSeconds <= 0) { _countdown.Text = "Bitte bestätigen"; return; }
        var t = TimeSpan.FromSeconds(Math.Max(0, _remaining));
        _countdown.Text = _paused
            ? $"angehalten ({t:m\\:ss})"
            : $"schließt in {t:m\\:ss}";
    }

    public void CloseWith(string reason)
    {
        if (IsDisposed) return;
        _reason ??= reason;
        Close();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FLASHWINFO { public uint cbSize; public IntPtr hwnd; public uint dwFlags; public uint uCount; public uint dwTimeout; }

    [DllImport("user32.dll")] private static extern bool FlashWindowEx(ref FLASHWINFO pwfi);
}
