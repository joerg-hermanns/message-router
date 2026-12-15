// SendForm.cs - the "Send message" window of the tray client, only offered to users with send rights.
// The recipient lists come from the RightsMsg that ClientCore fetched; sending goes through
// ClientCore.SendAsync over the client's existing server link (no separate sender registration needed).

using System.Drawing;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Tray menu "Send message …": the logged-on user sends to the groups the administrator allowed (client-send.json
/// on the server), or to single members of these groups. The server checks the rights again.
/// </summary>
/// <remarks>
/// The lists reflect the rights at the time the window was opened; TrayApp closes the window if the rights
/// are withdrawn. Messages are sent as plain text (no markup).
/// </remarks>
internal sealed class SendForm : Form
{
    private readonly ClientCore _core;
    /// <summary>Allowed groups; the value sent is "@group".</summary>
    private readonly CheckedListBox _groups = new() { CheckOnClick = true, IntegralHeight = false, Dock = DockStyle.Fill };
    /// <summary>All members of the allowed groups (de-duplicated), selectable individually.</summary>
    private readonly CheckedListBox _users = new() { CheckOnClick = true, IntegralHeight = false, Dock = DockStyle.Fill };
    private readonly TextBox _title = new() { Dock = DockStyle.Fill, MaxLength = Protocol.MaxTitleLength };
    private readonly TextBox _text = new() { Dock = DockStyle.Fill, Multiline = true, AcceptsReturn = true, ScrollBars = ScrollBars.Vertical, MaxLength = Protocol.MaxTextLength };
    private readonly ComboBox _severity = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130 };
    private readonly NumericUpDown _timeout = new() { Minimum = 0, Maximum = 86400, Increment = 30, Width = 90 };
    private readonly Button _send = new() { Text = "Send", AutoSize = true };
    private readonly Label _status = new() { AutoSize = true, ForeColor = Color.Firebrick, Anchor = AnchorStyles.Left };

    /// <summary>Builds the window from the user's send rights.</summary>
    /// <param name="core">Network core used for sending.</param>
    /// <param name="rights">Groups (with members) the user may send to.</param>
    public SendForm(ClientCore core, RightsMsg rights)
    {
        _core = core;
        Text = "Message Router – Send message";
        Font = new Font("Segoe UI", 9f);
        Icon = Art.TrayIcon(ConnState.Online, 0);
        Size = new Size(720, 600);
        MinimumSize = new Size(560, 480);
        StartPosition = FormStartPosition.CenterScreen;

        foreach (var g in rights.Groups.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
            _groups.Items.Add(new Target("@" + g.Name, $"@{g.Name}  ({g.Members.Count} member{(g.Members.Count == 1 ? "" : "s")})"));
        foreach (var u in rights.Groups.SelectMany(g => g.Members).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase))
            _users.Items.Add(new Target(u, u));
        // items in enum order, so SelectedIndex can be cast straight back to Severity in Send()
        foreach (Severity s in Enum.GetValues<Severity>()) _severity.Items.Add(s.Upper());
        _severity.SelectedIndex = (int)Severity.Medium;

        var to = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 2 };
        to.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        to.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        to.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        to.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        to.Controls.Add(new Label { Text = "Groups", AutoSize = true }, 0, 0);
        to.Controls.Add(new Label { Text = "Single users (members of these groups)", AutoSize = true }, 1, 0);
        to.Controls.Add(_groups, 0, 1);
        to.Controls.Add(_users, 1, 1);

        var options = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, WrapContents = false };
        options.Controls.Add(new Label { Text = "Severity", AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 7, 4, 0) });
        options.Controls.Add(_severity);
        options.Controls.Add(new Label { Text = "Display time (s)", AutoSize = true, Margin = new Padding(16, 7, 4, 0) });
        options.Controls.Add(_timeout);
        options.Controls.Add(new Label { Text = "0 = until confirmed", AutoSize = true, ForeColor = Color.DimGray, Margin = new Padding(6, 7, 0, 0) });

        // shown modeless (Show), so DialogResult would not close it – close explicitly
        var cancel = new Button { Text = "Cancel", AutoSize = true };
        cancel.Click += (_, _) => Close();
        var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft, WrapContents = false };
        buttons.Controls.Add(cancel);
        buttons.Controls.Add(_send);
        buttons.Controls.Add(_status);
        CancelButton = cancel;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(10) };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        // adds one label/control row to the two-column layout
        void Row(string label, Control c, SizeType st, float h)
        {
            layout.RowStyles.Add(new RowStyle(st, h));
            var l = new Label { Text = label, AutoSize = true, Margin = new Padding(0, 6, 8, 0) };
            layout.Controls.Add(l, 0, layout.RowStyles.Count - 1);
            layout.Controls.Add(c, 1, layout.RowStyles.Count - 1);
        }
        Row("To", to, SizeType.Percent, 40);
        Row("Subject", _title, SizeType.AutoSize, 0);
        Row("Text", _text, SizeType.Percent, 60);
        Row("", options, SizeType.AutoSize, 0);
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(buttons, 0, layout.RowStyles.Count - 1);
        layout.SetColumnSpan(buttons, 2);
        Controls.Add(layout);

        _send.Click += async (_, _) => await Send();
        // only one group allowed: pre-select it, the user just has to type
        if (_groups.Items.Count == 1) _groups.SetItemChecked(0, true);
        Shown += (_, _) => _text.Focus();
    }

    /// <summary>
    /// Validates the input, sends the message and reports the result. On success a summary is shown and the
    /// window closes; on failure the error stays in the status line and the input is kept for another try.
    /// </summary>
    private async Task Send()
    {
        var targets = _groups.CheckedItems.Cast<Target>().Concat(_users.CheckedItems.Cast<Target>()).Select(t => t.Value).ToList();
        if (targets.Count == 0) { _status.Text = "Choose at least one group or user."; return; }
        if (_text.Text.Trim().Length == 0) { _status.Text = "The text is empty."; _text.Focus(); return; }

        _send.Enabled = false;
        _status.ForeColor = Color.DimGray;
        _status.Text = "sending …";
        var res = await _core.SendAsync(new SendMsg
        {
            To = targets,
            Title = _title.Text.Trim().Length > 0 ? _title.Text.Trim() : null,
            Text = _text.Text,
            Format = "plain",
            Severity = (Severity)_severity.SelectedIndex,
            TimeoutSeconds = (int)_timeout.Value,
        });
        // the window may have been closed (or closed by TrayApp) while waiting for the server
        if (IsDisposed) return;
        _send.Enabled = true;
        if (!res.Ok)
        {
            _status.ForeColor = Color.Firebrick;
            _status.Text = "Not sent: " + res.Error;
            return;
        }
        MessageBox.Show(this, $"Sent to {res.Recipients.Count} user(s), {res.OnlineClients} client(s) online now.",
                        "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Information);
        Close();
    }

    /// <summary>List item: <c>Value</c> is sent to the server ("@group" or a UPN), <c>Label</c> is displayed.</summary>
    private sealed record Target(string Value, string Label)
    {
        public override string ToString() => Label;
    }
}
