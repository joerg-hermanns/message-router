using System.Drawing;
using MessageRouter.Shared;
using CloseReason = MessageRouter.Shared.CloseReason;

namespace MessageRouter.Client;

/// <summary>Received messages of this user (stored locally, newest first).</summary>
internal sealed class HistoryForm : Form
{
    private readonly LocalStore _store;
    private readonly ListView _list;
    private readonly RichTextBox _detail;
    private readonly float _fontSize;
    private readonly ImageList _icons = new() { ImageSize = new Size(16, 16), ColorDepth = ColorDepth.Depth32Bit };

    public HistoryForm(LocalStore store, float fontSize)
    {
        _store = store;
        _fontSize = fontSize;
        Text = "Message Router – Message history";
        Size = new Size(1000, 620);
        MinimumSize = new Size(640, 400);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9f);
        Icon = Art.TrayIcon(ConnState.Online, 0);
        foreach (Severity s in Enum.GetValues<Severity>()) _icons.Images.Add(s.ToString(), Art.SeverityIcon(s, 16));

        _list = new ListView
        {
            View = View.Details, FullRowSelect = true, MultiSelect = false, Dock = DockStyle.Fill, SmallImageList = _icons,
            HideSelection = false,
        };
        // the severity icon belongs to the first column (ListView shows images only there), so severity comes first;
        // the widths are calculated from the contents in FitColumns
        _list.Columns.Add("Severity");
        _list.Columns.Add("Received");
        _list.Columns.Add("From");
        _list.Columns.Add("Subject / Text");
        _list.Columns.Add("Status");
        _list.SelectedIndexChanged += (_, _) => ShowSelected();
        _list.ClientSizeChanged += (_, _) => FitSubject();

        _detail = new RichTextBox { ReadOnly = true, Dock = DockStyle.Fill, BorderStyle = BorderStyle.None, BackColor = Color.White };
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 260 };
        split.Panel1.Controls.Add(_list);
        split.Panel2.Padding = new Padding(10);
        split.Panel2.BackColor = Color.White;
        split.Panel2.Controls.Add(_detail);
        Controls.Add(split);

        Fill();
        _store.Changed += OnChanged;
        FormClosed += (_, _) => _store.Changed -= OnChanged;
    }

    // the first Fill runs before the window exists – measure again once it does
    protected override void OnLoad(EventArgs e) { base.OnLoad(e); FitColumns(); }

    private void OnChanged() { if (IsHandleCreated) BeginInvoke(Fill); }

    private void Fill()
    {
        var selected = _list.SelectedItems.Count > 0 ? (string?)_list.SelectedItems[0].Tag : null;
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var h in _store.History)
        {
            var preview = (string.IsNullOrWhiteSpace(h.Title) ? "" : h.Title + " – ") + Markup.ToPlain(h.Text, h.Format).Replace('\n', ' ');
            var item = new ListViewItem([
                h.Severity.Upper(), Protocol.FromUnixMs(h.ReceivedAt).ToLocalTime().ToString("yyyy-MM-dd HH:mm"), h.From, preview.Length > 120 ? preview[..120] + "…" : preview, StateDe(h),
            ]) { Tag = h.MsgId, ImageKey = h.Severity.ToString() };
            if (h.State == "open") item.Font = _bold;
            _list.Items.Add(item);
            if (h.MsgId == selected) item.Selected = true;
        }
        FitColumns();
        _list.EndUpdate();
        if (_list.SelectedItems.Count == 0 && _list.Items.Count > 0) _list.Items[0].Selected = true;
    }

    private Font? _boldFont;
    private Font _bold => _boldFont ??= new Font(_list.Font, FontStyle.Bold);

    /// <summary>Severity, date, sender and status as wide as their widest entry (open messages are bold);
    /// the subject column takes the rest of the width.</summary>
    private void FitColumns()
    {
        const TextFormatFlags flags = TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine;
        int pad = LogicalToDeviceUnits(18);
        int Width(int col, int max)
        {
            int w = TextRenderer.MeasureText(_list.Columns[col].Text, _list.Font, Size.Empty, flags).Width;
            foreach (ListViewItem it in _list.Items)
                w = Math.Max(w, TextRenderer.MeasureText(it.SubItems[col].Text, it.Font ?? _list.Font, Size.Empty, flags).Width);
            return Math.Min(w + pad, max);
        }
        // first column: icon + text; at least "CRITICAL" in bold, so it does not jump when the list changes
        int sev = Math.Max(Width(0, int.MaxValue), TextRenderer.MeasureText("CRITICAL", _bold, Size.Empty, flags).Width + pad)
                  + _icons.ImageSize.Width + LogicalToDeviceUnits(6);
        _list.Columns[0].Width = sev;
        _list.Columns[1].Width = Math.Max(Width(1, int.MaxValue), TextRenderer.MeasureText("2000-00-00 00:00", _bold, Size.Empty, flags).Width + pad);
        _list.Columns[2].Width = Width(2, LogicalToDeviceUnits(280));
        _list.Columns[4].Width = Width(4, LogicalToDeviceUnits(220));
        FitSubject();
    }

    private void FitSubject()
    {
        int used = 0;
        for (int i = 0; i < _list.Columns.Count; i++) if (i != 3) used += _list.Columns[i].Width;
        _list.Columns[3].Width = Math.Max(LogicalToDeviceUnits(200), _list.ClientSize.Width - used - 4);
    }

    private static string StateDe(HistoryEntry h) => h.State switch
    {
        "open" => "open",
        CloseReason.Confirmed => "confirmed " + Time(h.ClosedAt),
        CloseReason.Timeout => "timeout",
        CloseReason.Dismissed => "confirmed elsewhere",
        _ => h.State,
    };

    private static string Time(long? ms) => ms is long v ? Protocol.FromUnixMs(v).ToLocalTime().ToString("HH:mm") : "";

    private void ShowSelected()
    {
        if (_list.SelectedItems.Count == 0) { _detail.Clear(); return; }
        var h = _store.Get((string)_list.SelectedItems[0].Tag!);
        if (h is null) return;
        var head = $"# {(string.IsNullOrWhiteSpace(h.Title) ? "(no subject)" : Escape(h.Title))}\n" +
                   $"[gray]From {Escape(h.From)} · {Protocol.FromUnixMs(h.SentAt > 0 ? h.SentAt : h.ReceivedAt).ToLocalTime():yyyy-MM-dd HH:mm} · {h.Severity.Upper()}[/gray]\n---\n";
        var text = h.Format == "plain" ? Escape(h.Text) : h.Text;
        _detail.Rtf = Markup.ToRtf(head + text, "markup", _fontSize);
    }

    private static string Escape(string s)
    {
        var sb = new System.Text.StringBuilder();
        foreach (var c in s) { if ("\\*_~`[]#-".Contains(c)) sb.Append('\\'); sb.Append(c); }
        return sb.ToString();
    }
}
