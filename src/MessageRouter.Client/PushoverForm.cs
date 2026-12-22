// PushoverForm.cs - tray menu "Pushover ...": the user's own Pushover key and "Forward to Pushover".
// Everything is stored on the server for the user, so the window shows the same on every computer; the client keeps
// nothing. The server returns only the last characters of the key.

using System.Drawing;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>Enter, replace or delete the Pushover key, switch forwarding on and off, send a test.</summary>
internal sealed class PushoverForm : Form
{
    private readonly ClientCore _core;
    private readonly Label _state = new() { AutoSize = true, MaximumSize = new Size(440, 0), Margin = new Padding(0, 0, 0, 12) };
    private readonly Label _keyLabel = new() { AutoSize = true, Margin = new Padding(0, 0, 0, 3) };
    private readonly TextBox _key = new() { Width = 330, MaxLength = 60, PlaceholderText = "30 letters and digits", Margin = new Padding(0, 1, 6, 0) };
    private readonly Button _save = new() { Text = "Add key", AutoSize = true, Margin = Padding.Empty };
    private readonly CheckBox _forward = new() { Text = "Forward to Pushover", AutoSize = true, Checked = true, Margin = new Padding(0, 14, 0, 0) };
    /// <summary>In the order of <see cref="Severity"/>, so SelectedIndex can be cast.</summary>
    private readonly ComboBox _min = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 190, Margin = Padding.Empty };
    private readonly Button _test = new() { Text = "Send test", AutoSize = true, Margin = new Padding(0, 0, 8, 0) };
    private readonly Button _delete = new() { Text = "Delete key", AutoSize = true, Margin = new Padding(0, 0, 8, 0) };
    private readonly Label _result = new() { AutoSize = true, MaximumSize = new Size(440, 0), MinimumSize = new Size(440, 34), Margin = new Padding(0, 12, 0, 0) };
    /// <summary>A request is running.</summary>
    private bool _busy;
    /// <summary>The checkbox is being set by code, not by the user.</summary>
    private bool _showing;

    /// <summary>Builds the window; <see cref="ClientCore.Pushover"/> must not be null.</summary>
    public PushoverForm(ClientCore core)
    {
        _core = core;
        Text = "Message Router – Pushover";
        Font = new Font("Segoe UI", 9f);
        Icon = Art.TrayIcon(ConnState.Online, 0);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(18, 14, 18, 12);
        BackColor = SystemColors.Window;

        var intro = new Label
        {
            Text = "Get your messages on your phone too, through the service pushover.net. You need the Pushover app and your user key, " +
                   "shown in the app and on pushover.net. The settings apply on all your computers.",
            AutoSize = true, MaximumSize = new Size(440, 0), Margin = new Padding(0, 0, 0, 12),
        };
        var keyRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
        keyRow.Controls.Add(_key);
        keyRow.Controls.Add(_save);
        _min.Items.AddRange(["LOW – all messages", "MEDIUM and higher", "HIGH and higher", "CRITICAL only"]);
        _min.SelectedIndex = 0;
        var minRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 8, 0, 0) };
        minRow.Controls.Add(new Label { Text = "From severity", AutoSize = true, Margin = new Padding(17, 4, 8, 0) });
        minRow.Controls.Add(_min);
        // the window is shown modeless, so DialogResult would not close it
        var close = new Button { Text = "Close", AutoSize = true, Margin = Padding.Empty };
        close.Click += (_, _) => Close();
        var buttons = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Anchor = AnchorStyles.Right, Margin = new Padding(0, 10, 0, 0) };
        buttons.Controls.AddRange([_test, _delete, close]);

        var layout = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, FlowDirection = FlowDirection.TopDown, WrapContents = false, Dock = DockStyle.Fill };
        layout.Controls.AddRange([intro, _state, _keyLabel, keyRow, _forward, minRow, _result, buttons]);
        Controls.Add(layout);
        AcceptButton = _save;
        CancelButton = close;

        _key.TextChanged += (_, _) => UpdateButtons();
        _save.Click += async (_, _) =>
        {
            if (await Apply(new PushoverSetMsg { Key = _key.Text.Trim(), Forward = _forward.Checked, MinSeverity = (Severity)_min.SelectedIndex }, "Checking the key with Pushover …", "Key saved.")) _key.Clear();
        };
        _forward.CheckedChanged += async (_, _) =>
        {
            // without a key the box is only the choice for the key about to be added
            if (_showing || _core.Pushover?.KeyHint is null) { UpdateButtons(); return; }
            await Apply(new PushoverSetMsg { Forward = _forward.Checked }, "Saving …", _forward.Checked ? "Messages are forwarded." : "Messages are no longer forwarded.");
        };
        _min.SelectedIndexChanged += async (_, _) =>
        {
            if (_showing || _core.Pushover?.KeyHint is null) return;
            await Apply(new PushoverSetMsg { MinSeverity = (Severity)_min.SelectedIndex }, "Saving …", "Severity saved.");
        };
        _test.Click += async (_, _) => await Apply(new PushoverSetMsg { Test = true }, "Sending …", "Test sent – check your phone.");
        _delete.Click += async (_, _) =>
        {
            if (MessageBox.Show(this, "Delete your Pushover key? Messages are then no longer forwarded to your phone.", "Message Router",
                                MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
            await Apply(new PushoverSetMsg { Key = "" }, "Deleting …", "Key deleted.");
        };
        _core.PushoverChanged += Display;
        FormClosed += (_, _) => _core.PushoverChanged -= Display;
        Display();
    }

    /// <summary>Shows what is stored on the server (also when it was changed on another computer).</summary>
    private void Display()
    {
        if (_core.Pushover is not { } p) return;
        bool has = p.KeyHint != null;
        _state.Text = !has ? "No key stored."
            : p.KeyProblem != null ? $"Key ending in {p.KeyHint}: {p.KeyProblem} Please enter it again."
            : $"Key ending in {p.KeyHint} is stored. " + (p.Forward ? "Messages are forwarded." : "Forwarding is off.");
        _state.ForeColor = p.KeyProblem != null ? Color.Firebrick : has && p.Forward ? Color.ForestGreen : Color.DimGray;
        _keyLabel.Text = has ? "Replace with another user key" : "Your Pushover user key";
        _save.Text = has ? "Replace" : "Add key";
        _showing = true;
        // without a key the choices for the key about to be added stay as the user set them
        if (has)
        {
            _forward.Checked = p.Forward;
            _min.SelectedIndex = Math.Clamp((int)p.MinSeverity, 0, _min.Items.Count - 1);
        }
        _showing = false;
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        bool has = _core.Pushover?.KeyHint != null;
        _key.Enabled = _forward.Enabled = !_busy;
        _min.Enabled = !_busy && _forward.Checked;
        _save.Enabled = !_busy && _key.Text.Trim().Length > 0;
        _test.Enabled = _delete.Enabled = !_busy && has;
    }

    /// <summary>Sends a change to the server and shows the result; true when it was accepted.</summary>
    private async Task<bool> Apply(PushoverSetMsg m, string doing, string done)
    {
        _busy = true;
        UpdateButtons();
        _result.ForeColor = Color.DimGray;
        _result.Text = doing;
        var error = await _core.SetPushoverAsync(m);
        // the window may have been closed meanwhile
        if (IsDisposed) return error is null;
        _busy = false;
        _result.ForeColor = error is null ? Color.ForestGreen : Color.Firebrick;
        _result.Text = error ?? done;
        Display();   // also puts the checkbox back after a refused change
        return error is null;
    }
}
