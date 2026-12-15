// SupportMailClient.cs - the client side of "Send logfile to support" (README "Send logfile to support").
// ClientCore.SyncSupportMail feeds it the SMTP settings from the server whenever the status hash changes;
// TrayApp/AboutForm call SendAsync when the user clicks the button.

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// "Send logfile to support": the mail account comes from the server and is kept in client.json under "supportMail" –
/// encrypted with DPAPI for the logged-on user (only this user on this computer can read it), so it also works while
/// the server is unreachable. Sending zips client.log (and client.log.1) and mails it to the support address.
/// </summary>
/// <remarks>
/// The stored blob is DPAPI(<c>hash + "\n" + settings JSON</c>). Keeping the server's hash inside the encrypted
/// blob lets the client compare it with <see cref="StatusMsg.SupportMail"/> after a restart without fetching
/// the settings again.
/// </remarks>
public sealed class SupportMailClient
{
    /// <summary>Key in client.json under which the encrypted blob is stored.</summary>
    private const string Key = "supportMail";
    /// <summary>Additional DPAPI entropy, so other programs of the same user cannot unprotect the blob by accident.</summary>
    private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("MessageRouter client support mail v1");
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly object _lock = new();
    /// <summary>Current settings and the server's hash of them; null when none are known.</summary>
    private (SupportMailSettings Settings, string Hash)? _current;

    /// <summary>Loads a previously stored mail account from client.json (if readable for this user).</summary>
    public SupportMailClient(ClientConfig cfg, ILog log)
    {
        _cfg = cfg;
        _log = log;
        _current = Load();
    }

    /// <summary>The per-user client.json (shared with other settings; only the <see cref="Key"/> entry is touched).</summary>
    private string File => Path.Combine(_cfg.DataDir, "client.json");

    /// <summary>True when a mail account is known, i.e. the "Send logfile to support" button can be offered.</summary>
    public bool Available { get { lock (_lock) return _current != null; } }
    /// <summary>The server's hash of the settings held, or null; compared with <see cref="StatusMsg.SupportMail"/>.</summary>
    public string? Hash { get { lock (_lock) return _current?.Hash; } }

    /// <summary>Stores the settings from the server (null: removed there). True when something changed.</summary>
    public bool Set(SupportMailSettings? s, string? hash)
    {
        lock (_lock)
        {
            if (s is null || hash is null)
            {
                if (_current is null) return false;
                _current = null;
                Write(null);
                _log.Info("Send logfile to support: no mail account on the server any more - removed here");
                return true;
            }
            if (_current?.Hash == hash) return false;
            var blob = Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(hash + "\n" + s.ToJson()), Entropy, DataProtectionScope.CurrentUser));
            Write(blob);
            _current = (s, hash);
            _log.Info($"Send logfile to support: mail account received from the server ({s.Host}:{s.Port}, to {s.To}), stored encrypted in {File}");
            return true;
        }
    }

    /// <summary>Reads and decrypts the stored blob; null when there is none or it cannot be read.</summary>
    private (SupportMailSettings, string)? Load()
    {
        try
        {
            if (JsonConfig.Load(File)?[Key] is not JsonValue v || v.GetValueKind() != System.Text.Json.JsonValueKind.String) return null;
            var plain = Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(v.GetValue<string>()), Entropy, DataProtectionScope.CurrentUser));
            int nl = plain.IndexOf('\n');
            return nl > 0 && SupportMailSettings.FromJson(plain[(nl + 1)..]) is { } s ? (s, plain[..nl]) : null;
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or IOException or System.Text.Json.JsonException)
        {
            // another user's or another computer's copy, or damaged: fetched again from the server
            _log.Warn($"Send logfile to support: stored mail account not readable ({ex.Message}) - fetched again from the server");
            return null;
        }
    }

    /// <summary>Writes (or with null removes) the blob in client.json, leaving the other keys as they are.</summary>
    private void Write(string? blob)
    {
        try { JsonConfig.Update(File, new Dictionary<string, JsonNode?> { [Key] = blob is null ? null : JsonValue.Create(blob) }); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            _log.Warn($"Send logfile to support: {File} not written ({ex.Message})");
        }
    }

    /// <summary>Zips the log and mails it. False: not sent (the reason is in client.log, the user gets a short message).</summary>
    /// <param name="upn">User, for the subject line.</param>
    /// <param name="machine">Computer name, for the subject and the attachment name.</param>
    /// <param name="about">The About window's values as text, put into the mail body.</param>
    /// <param name="ct">Cancellation.</param>
    /// <remarks>Never throws except on cancellation; runs on a background thread (called via Task.Run).</remarks>
    public async Task<bool> SendAsync(string upn, string machine, string about, CancellationToken ct)
    {
        SupportMailSettings? s;
        lock (_lock) s = _current?.Settings;
        if (s is null) { _log.Warn("Send logfile to support: no mail account from the server yet"); return false; }
        try
        {
            var stamp = DateTime.Now;
            var zip = ZipLogs(stamp);
            var name = $"messagerouter-log-{Safe(machine)}-{stamp:yyyyMMdd-HHmmss}.zip";
            _log.Info($"Send logfile to support: sending {name} ({zip.Length / 1024} KB) via {s.Host}:{s.Port} to {s.To}");
            await SmtpSender.SendAsync(s, $"Message Router log: {upn} on {machine}",
                $"Log file of the Message Router client, sent by the user from the About window.\n\n{about}\n",
                [new MailAttachment(name, zip)], ct, timeout: TimeSpan.FromSeconds(60));
            _log.Info("Send logfile to support: sent");
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // whatever it is (server down, login refused, no network): the user only gets "try again later"
            _log.Warn($"Send logfile to support: not sent - {ex.Message}");
            return false;
        }
    }

    /// <summary>client.log and client.log.1 (read while the logger keeps writing) in one zip.</summary>
    /// <param name="stamp">Time of the send (currently unused inside; the caller uses it for the file name).</param>
    /// <returns>The zip file as bytes (held in memory; the log is capped by logMaxSizeMb).</returns>
    internal byte[] ZipLogs(DateTime stamp)
    {
        var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            // older file first, so the zip lists them in chronological order
            foreach (var f in new[] { _cfg.LogFile + ".1", _cfg.LogFile })
            {
                if (!System.IO.File.Exists(f)) continue;
                var e = z.CreateEntry(Path.GetFileName(f), CompressionLevel.SmallestSize);
                e.LastWriteTime = System.IO.File.GetLastWriteTime(f);
                using var src = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var dst = e.Open();
                src.CopyTo(dst);
            }
        }
        return ms.ToArray();
    }

    /// <summary>Replaces everything but ASCII letters, digits, '-' and '_' with '_' (safe in a file name).</summary>
    private static string Safe(string s) => new(s.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' ? c : '_').ToArray());
}
