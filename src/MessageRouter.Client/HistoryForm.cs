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
        Text = "Message Router – Nachrichtenverlauf";
        Size = new Size(900, 600);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9f);
        Icon = Art.TrayIcon(ConnState.Online, 0);
        foreach (Severity s in Enum.GetValues<Severity>()) _icons.Images.Add(s.ToString(), Art.SeverityIcon(s, 16));

        _list = new ListView
        {
            View = View.Details, FullRowSelect = true, MultiSelect = false, Dock = DockStyle.Fill, SmallImageList = _icons,
            HideSelection = false,
        };
        _list.Columns.Add("Empfangen", 130);
        _list.Columns.Add("Schwere", 80);
        _list.Columns.Add("Von", 140);
        _list.Columns.Add("Betreff / Text", 380);
        _list.Columns.Add("Status", 110);
        _list.SelectedIndexChanged += (_, _) => ShowSelected();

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
                Protocol.FromUnixMs(h.ReceivedAt).ToLocalTime().ToString("dd.MM.yyyy HH:mm"),
                h.Severity.Upper(), h.From, preview.Length > 120 ? preview[..120] + "…" : preview, StateDe(h),
            ]) { Tag = h.MsgId, ImageKey = h.Severity.ToString() };
            if (h.State == "open") item.Font = new Font(_list.Font, FontStyle.Bold);
            _list.Items.Add(item);
            if (h.MsgId == selected) item.Selected = true;
        }
        _list.EndUpdate();
        if (_list.SelectedItems.Count == 0 && _list.Items.Count > 0) _list.Items[0].Selected = true;
    }

    private static string StateDe(HistoryEntry h) => h.State switch
    {
        "open" => "offen",
        CloseReason.Confirmed => "bestätigt " + Time(h.ClosedAt),
        CloseReason.Timeout => "Zeit abgelaufen",
        CloseReason.Dismissed => "anderswo bestätigt",
        _ => h.State,
    };

    private static string Time(long? ms) => ms is long v ? Protocol.FromUnixMs(v).ToLocalTime().ToString("HH:mm") : "";

    private void ShowSelected()
    {
        if (_list.SelectedItems.Count == 0) { _detail.Clear(); return; }
        var h = _store.Get((string)_list.SelectedItems[0].Tag!);
        if (h is null) return;
        var head = $"# {(string.IsNullOrWhiteSpace(h.Title) ? "(ohne Betreff)" : Escape(h.Title))}\n" +
                   $"[gray]Von {Escape(h.From)} · {Protocol.FromUnixMs(h.SentAt > 0 ? h.SentAt : h.ReceivedAt).ToLocalTime():dd.MM.yyyy HH:mm} · {h.Severity.Upper()}[/gray]\n---\n";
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
