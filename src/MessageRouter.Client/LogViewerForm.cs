// LogViewerForm.cs - a small "tail -f" window for client.log, opened from the About window ("Show logs").
// It only reads the file (shared read access); the logger keeps writing and rotating it independently.

using System.Diagnostics;
using System.Drawing;
using System.Text;

namespace MessageRouter.Client;

/// <summary>
/// About → "Show logs": client.log, live. New lines are read twice a second and appended; with "Follow" on the view
/// stays at the end. Starts with the last <see cref="InitialBytes"/> of the file; a log rotation
/// (client.log → client.log.1) is noticed and the new file is read from its start.
/// </summary>
internal sealed class LogViewerForm : Form
{
    /// <summary>How much of the end of an existing log is loaded when the window opens.</summary>
    private const int InitialBytes = 512 * 1024;
    private const int MaxChars = 4 * 1024 * 1024;           // the view keeps at most this much (cut at the front)
    private readonly string _path;
    private readonly TextBox _text;
    private readonly CheckBox _follow;
    private readonly Label _info;
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 500 };
    private long _offset = -1;                              // read up to here; -1: not read yet
    private DateTime _created;                              // creation time of the file read (rotation check)
    private string _partial = "";                           // last line without line end yet

    /// <summary>Builds the window; reading starts when it is shown.</summary>
    /// <param name="path">Full path of client.log.</param>
    public LogViewerForm(string path)
    {
        _path = path;
        Text = "Message Router – Log";
        Font = new Font("Segoe UI", 9f);
        Icon = Art.TrayIcon(ConnState.Online, 0);
        StartPosition = FormStartPosition.CenterScreen;
        ShowInTaskbar = true;
        Size = new Size(1100, 650);
        MinimumSize = new Size(600, 300);

        _text = new TextBox
        {
            Multiline = true, ReadOnly = true, WordWrap = false, ScrollBars = ScrollBars.Both, Dock = DockStyle.Fill,
            Font = new Font("Consolas", 9.5f), BackColor = SystemColors.Window, MaxLength = 0, HideSelection = false,
        };

        _follow = new CheckBox { Text = "Follow (scroll to new lines)", Checked = true, AutoSize = true, Margin = new Padding(0, 6, 16, 0) };
        _follow.CheckedChanged += (_, _) => { if (_follow.Checked) ScrollToEnd(); };
        _info = new Label { AutoSize = true, ForeColor = Color.DimGray, Margin = new Padding(0, 7, 0, 0), UseMnemonic = false };

        var folder = new Button { Text = "Open folder", AutoSize = true, Margin = new Padding(0, 0, 8, 0) };
        folder.Click += (_, _) => OpenFolder();
        var close = new Button { Text = "Close", AutoSize = true, MinimumSize = new Size(80, 0), Margin = Padding.Empty };
        close.Click += (_, _) => Close();

        var left = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Dock = DockStyle.Left };
        left.Controls.Add(_follow);
        left.Controls.Add(_info);
        var right = new FlowLayoutPanel { AutoSize = true, WrapContents = false, FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Right };
        right.Controls.Add(close);
        right.Controls.Add(folder);
        var bar = new Panel { Dock = DockStyle.Bottom, Height = 40, Padding = new Padding(10, 6, 10, 6) };
        bar.Controls.Add(left);
        bar.Controls.Add(right);

        Controls.Add(_text);
        Controls.Add(bar);
        CancelButton = close;

        _timer.Tick += (_, _) => ReadNew();
    }

    /// <summary>First read once the window (and its handle) exists, then poll with the timer.</summary>
    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        ReadNew();
        _timer.Start();
    }

    /// <summary>Stops polling when the window closes.</summary>
    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _timer.Dispose();
        base.OnFormClosed(e);
    }

    /// <summary>Reads what was added to the file since the last call (the logger keeps writing meanwhile).</summary>
    /// <remarks>
    /// Only complete lines are shown; an unfinished last line is kept in <c>_partial</c> until its line end arrives.
    /// Internal so tests can drive it without the timer.
    /// </remarks>
    internal void ReadNew()
    {
        try
        {
            var fi = new FileInfo(_path);
            if (!fi.Exists) { _info.Text = $"{_path} does not exist (yet)"; return; }

            // rotated (new file) or shorter than before: start again with the new file
            bool rotated = _offset >= 0 && (fi.CreationTimeUtc != _created || fi.Length < _offset);
            if (rotated)
            {
                // the end of the old file (now client.log.1), written after the last read
                var old = _path + ".1";
                try
                {
                    using var o = new FileStream(old, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    if (o.Length > _offset)
                    {
                        o.Position = _offset;
                        var rest = new byte[o.Length - _offset];
                        int r = o.Read(rest, 0, rest.Length);
                        var tail = _partial + Encoding.UTF8.GetString(rest, 0, r);
                        if (tail.Length > 0) Append((tail.EndsWith('\n') ? tail : tail + "\n").ReplaceLineEndings("\r\n"));
                    }
                }
                catch (IOException) { }
                _offset = 0;
                _partial = "";
                Append($"----- log file rotated: the lines above are now in {Path.GetFileName(old)} -----\r\n");
            }
            _created = fi.CreationTimeUtc;

            // share ReadWrite|Delete so the logger can keep appending and rename the file during rotation
            using var f = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            bool first = _offset < 0;
            long start = _offset;
            if (first)
            {
                start = Math.Max(0, f.Length - InitialBytes);
                if (start > 0) _text.Text = $"----- only the last {InitialBytes / 1024} KB of {f.Length / 1024} KB shown – \"Open folder\" for the whole file -----\r\n";
            }
            if (f.Length > start)
            {
                f.Position = start;
                var buf = new byte[f.Length - start];
                int n = f.Read(buf, 0, buf.Length);
                _offset = start + n;
                var chunk = _partial + Encoding.UTF8.GetString(buf, 0, n);
                if (first && start > 0) chunk = chunk[(chunk.IndexOf('\n') + 1)..];   // started in the middle of a line: skip it
                int end = chunk.LastIndexOf('\n');
                _partial = end < 0 ? chunk : chunk[(end + 1)..];
                if (end >= 0) Append(chunk[..(end + 1)].ReplaceLineEndings("\r\n"));
            }
            else if (first) _offset = start;
            _info.Text = $"{_path}  ·  {f.Length / 1024.0:0.0} KB  ·  live";
        }
        catch (IOException ex) { _info.Text = $"cannot read {_path}: {ex.Message}"; }
        catch (UnauthorizedAccessException ex) { _info.Text = $"cannot read {_path}: {ex.Message}"; }
    }

    /// <summary>
    /// Appends text to the view. With "Follow" on it scrolls to the end; otherwise selection and scroll position
    /// are kept, so the user can read older lines while new ones arrive. Caps the view at <see cref="MaxChars"/>.
    /// </summary>
    private void Append(string s)
    {
        if (s.Length == 0) return;
        if (_text.TextLength + s.Length > MaxChars)
        {
            // too long: drop the older half
            var all = _text.Text + s;
            _text.Text = all[(all.IndexOf('\n', all.Length - MaxChars / 2) + 1)..];
            if (_follow.Checked) ScrollToEnd();
            return;
        }
        if (_follow.Checked) { _text.AppendText(s); ScrollToEnd(); return; }

        // not following: append, but keep the selection and the lines the user is looking at
        int selStart = _text.SelectionStart, selLen = _text.SelectionLength;
        int top = (int)SendMessage(_text.Handle, EmGetFirstVisibleLine, 0, 0);
        _text.AppendText(s);
        _text.Select(selStart, selLen);
        int now = (int)SendMessage(_text.Handle, EmGetFirstVisibleLine, 0, 0);
        SendMessage(_text.Handle, EmLineScroll, 0, top - now);
    }

    /// <summary>Win32 edit control messages: EM_GETFIRSTVISIBLELINE, EM_LINESCROLL.</summary>
    private const int EmGetFirstVisibleLine = 0x00CE, EmLineScroll = 0x00B6;

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

    /// <summary>Puts the caret at the end and scrolls it into view.</summary>
    private void ScrollToEnd()
    {
        _text.Select(_text.TextLength, 0);
        _text.ScrollToCaret();
    }

    /// <summary>Opens Explorer with the log file selected (or the folder, if the file does not exist yet).</summary>
    private void OpenFolder()
    {
        try
        {
            var psi = new ProcessStartInfo("explorer.exe") { UseShellExecute = false };
            if (File.Exists(_path)) psi.ArgumentList.Add($"/select,{_path}");
            else psi.ArgumentList.Add(Path.GetDirectoryName(_path)!);
            Process.Start(psi)?.Dispose();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
    }
}
