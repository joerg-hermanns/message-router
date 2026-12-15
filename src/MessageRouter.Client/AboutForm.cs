// AboutForm.cs - the "About" window of the tray client. It is a pure view: TrayApp collects the values
// (connection, identity, keys, installation) into sections and passes callbacks for the "Show logs" and
// "Send logfile to support" buttons, so this form knows nothing about ClientCore.

using System.Drawing;
using System.Text;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>Tray menu "About …": connection, identity and keys of this client – in aligned sections, copyable.</summary>
/// <remarks>The values are a snapshot taken when the window opens; they are not refreshed while it is open.</remarks>
internal sealed class AboutForm : Form
{
    /// <summary>One line: label, value; <c>Mono</c> = fixed-width font (IDs, keys, addresses).</summary>
    public sealed record Row(string Label, string Value, bool Mono = false);
    /// <summary>A titled group of rows (e.g. "Connection", "This client").</summary>
    public sealed record Section(string Title, IReadOnlyList<Row> Rows);

    /// <summary>Builds the window (auto-sized to its content).</summary>
    /// <param name="version">Client version shown in the header.</param>
    /// <param name="sections">The values to show, in order.</param>
    /// <param name="showLogs">Handler of "Show logs"; null hides the button.</param>
    /// <param name="sendLogs">
    /// Handler of "Send logfile to support", returning true on success; null hides the button (no support mail
    /// account configured on the server).
    /// </param>
    public AboutForm(string version, IReadOnlyList<Section> sections, Action? showLogs = null, Func<Task<bool>>? sendLogs = null)
    {
        Text = "Message Router – About";
        Font = new Font("Segoe UI", 9f);
        Icon = Art.TrayIcon(ConnState.Online, 0);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        ShowInTaskbar = true;
        StartPosition = FormStartPosition.CenterScreen;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(18, 14, 18, 12);
        BackColor = SystemColors.Window;

        var mono = new Font("Consolas", 9.5f);
        var bold = new Font(Font, FontStyle.Bold);
        const int valueWidth = 560;

        // two columns: labels (auto width) and values (fixed width, long values wrap via MaximumSize)
        var grid = new TableLayoutPanel { AutoSize = true, ColumnCount = 2, Dock = DockStyle.Fill, Margin = Padding.Empty };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, valueWidth));

        // header: icon, name, version
        var head = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, 6) };
        head.Controls.Add(new PictureBox { Image = Art.TrayIcon(ConnState.Online, 0).ToBitmap(), SizeMode = PictureBoxSizeMode.Zoom, Size = new Size(32, 32), Margin = new Padding(0, 2, 10, 0) });
        head.Controls.Add(new Label { Text = "Message Router", AutoSize = true, Font = new Font("Segoe UI", 15f, FontStyle.Bold), Margin = new Padding(0, 2, 8, 0) });
        head.Controls.Add(new Label { Text = "Version " + version, AutoSize = true, ForeColor = Color.DimGray, Font = new Font("Segoe UI", 10f), Margin = new Padding(0, 12, 0, 0) });
        grid.Controls.Add(head, 0, 0);
        grid.SetColumnSpan(head, 2);

        int row = 1;
        foreach (var s in sections)
        {
            var title = new Label { Text = s.Title, AutoSize = true, Font = bold, ForeColor = Color.FromArgb(0, 84, 166), Margin = new Padding(0, 12, 0, 4) };
            grid.Controls.Add(title, 0, row);
            grid.SetColumnSpan(title, 2);
            row++;
            foreach (var r in s.Rows)
            {
                grid.Controls.Add(new Label { Text = r.Label, AutoSize = true, ForeColor = Color.DimGray, Margin = new Padding(12, 3, 16, 3) }, 0, row);
                // UseMnemonic = false: an "&" in a value (path, user name) is shown as is, not as an accelerator
                grid.Controls.Add(new Label
                {
                    Text = string.IsNullOrEmpty(r.Value) ? "–" : r.Value, AutoSize = true, UseMnemonic = false,
                    Font = r.Mono ? mono : Font, MaximumSize = new Size(valueWidth, 0), Margin = new Padding(0, r.Mono ? 2 : 3, 0, 3),
                }, 1, row);
                row++;
            }
        }

        var copy = new Button { Text = "Copy to clipboard", AutoSize = true, Margin = new Padding(0, 0, 8, 0) };
        copy.Click += (_, _) =>
        {
            var sb = new StringBuilder($"Message Router {version}\r\n");
            foreach (var s in sections)
            {
                sb.Append("\r\n").Append(s.Title).Append("\r\n");
                foreach (var r in s.Rows) sb.Append($"  {r.Label + ":",-18} {r.Value}\r\n");
            }
            try { Clipboard.SetText(sb.ToString()); copy.Text = "Copied"; } catch (Exception) { /* clipboard busy */ }
        };
        // the window is shown modeless (Show), so DialogResult would not close it – close explicitly
        var ok = new Button { Text = "OK", AutoSize = true, MinimumSize = new Size(80, 0), Margin = Padding.Empty };
        ok.Click += (_, _) => Close();
        var logs = new Button { Text = "Show logs", AutoSize = true, Margin = new Padding(0, 0, 8, 0), Visible = showLogs != null };
        logs.Click += (_, _) => showLogs?.Invoke();
        // "Send logfile to support": only when the server gave a mail account; errors only as a short note (details in client.log)
        var send = new Button { Text = "Send logfile to support", AutoSize = true, Margin = new Padding(0, 0, 8, 0), Visible = sendLogs != null };
        send.Click += async (_, _) =>
        {
            send.Enabled = false;
            send.Text = "Sending …";
            bool ok = false;
            try { ok = await sendLogs!(); }
            catch (Exception) { ok = false; }
            // the user may have closed the window while the mail was being sent
            if (IsDisposed) return;
            send.Text = "Send logfile to support";
            send.Enabled = true;
            if (ok) MessageBox.Show(this, "The log file was sent to support.", "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Information);
            else MessageBox.Show(this, "Unable to send now, please try again later.", "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        };
        // RightToLeft: the first button added (OK) ends up at the right edge
        var buttons = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.RightToLeft, WrapContents = false, Anchor = AnchorStyles.Right, Margin = new Padding(0, 16, 0, 0) };
        buttons.Controls.Add(ok);
        buttons.Controls.Add(copy);
        buttons.Controls.Add(logs);
        buttons.Controls.Add(send);
        grid.Controls.Add(buttons, 0, row);
        grid.SetColumnSpan(buttons, 2);

        Controls.Add(grid);
        AcceptButton = ok;
        CancelButton = ok;
    }

    /// <summary>"8445 BC60 … (16 groups)" in two lines of 8 groups, so it does not wrap anywhere.</summary>
    public static string TwoLines(string? fingerprint)
    {
        if (string.IsNullOrWhiteSpace(fingerprint)) return "–";
        var g = fingerprint.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return g.Length <= 8 ? fingerprint : string.Join(' ', g.Take(8)) + "\n" + string.Join(' ', g.Skip(8));
    }
}
