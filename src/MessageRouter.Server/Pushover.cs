// Pushover.cs - forwards messages to the phones of users who want that, through the service pushover.net.
//
// The administrator stores the API token of the company's Pushover application (web admin -> Settings). Every user
// enters the own user key in the client; key and "Forward to Pushover" belong to the user (UPN), not to a computer,
// and stay on the server. Clients only ever see the last characters of the key.
//
// RouterServer.Submit queues one push per message and user in the database (table pushes); RunAsync sends them one
// after the other. Popups never wait for Pushover.

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>Settings of the administrator.</summary>
public sealed record PushoverConfig
{
    /// <summary>False: nothing is forwarded and the clients hide "Pushover ...". The users' keys are kept.</summary>
    public bool Enabled { get; init; }
    /// <summary>API token of the Pushover application (secret, never sent to a browser or client).</summary>
    public string? Token { get; init; }
    /// <summary>True: title and text; false: only title, sender and severity leave the network.</summary>
    public bool IncludeText { get; init; } = true;
    /// <summary>HTTP proxy ("http://proxy:8080"); empty = the proxy settings of the computer.</summary>
    public string? Proxy { get; init; }
}

/// <summary>What one user has set in the client.</summary>
public sealed record PushoverUser
{
    /// <summary>User (or group) key of pushover.net.</summary>
    public string Key { get; init; } = "";
    /// <summary>"Forward to Pushover".</summary>
    public bool Forward { get; init; }
    /// <summary>Only messages of this severity or higher (default: all).</summary>
    public Severity MinSeverity { get; init; }
    /// <summary>When the key was stored (Unix ms).</summary>
    public long Since { get; init; }
    /// <summary>Pushover refused the key: nothing is sent until the user saves a key again.</summary>
    public string? Error { get; init; }
}

/// <summary>Content of pushover.dat (before encryption).</summary>
public sealed class PushoverData
{
    public PushoverConfig Config { get; set; } = new();
    /// <summary>By UPN (lower case).</summary>
    public Dictionary<string, PushoverUser> Users { get; set; } = [];
}

/// <summary>Source-generated JSON context for <see cref="PushoverData"/>.</summary>
[JsonSerializable(typeof(PushoverData))]
internal partial class PushoverJson : JsonSerializerContext;

/// <summary>
/// Settings, user keys and sending. Settings and keys are stored together in the data folder (pushover.dat, DPAPI
/// of the computer - like the support mail account). Thread-safe.
/// </summary>
public sealed class PushoverService
{
    /// <summary>File name in the data folder.</summary>
    public const string FileName = "pushover.dat";
    /// <summary>Limits of the Pushover API (characters).</summary>
    public const int MaxMessage = 1024, MaxTitle = 250;
    /// <summary>A push that Pushover answers with a server error is given up after this many attempts.</summary>
    private const int MaxAttempts = 10;
    /// <summary>Key checks and tests a user may trigger within ten minutes (many wrong keys get the server's address blocked).</summary>
    private const int MaxChecks = 10;
    private const string Api = "https://api.pushover.net/1/";
    /// <summary>Appended to a text that does not fit.</summary>
    private const string Shortened = " … [shortened]";
    private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("MessageRouter pushover v1");

    private readonly string _path;
    private readonly Db _db;
    private readonly ILog _log;
    /// <summary>Guards the fields below.</summary>
    private readonly object _lock = new();
    private PushoverData _data = new();
    private readonly Dictionary<string, List<long>> _checks = [];
    private long _pausedUntil;
    private int _failures;
    private string? _problem;
    private (long Limit, long Remaining, long Reset)? _quota;
    /// <summary>One request at a time (Pushover asks for few connections); also guards <see cref="_http"/>.</summary>
    private readonly SemaphoreSlim _calling = new(1, 1);
    private HttpClient? _http;
    private string? _httpProxy;
    private readonly SemaphoreSlim _wake = new(0);

    /// <summary>Tests: replaces the network.</summary>
    internal Func<HttpMessageHandler>? HandlerFactory { get; set; }

    /// <summary>Loads pushover.dat. An unreadable file (other computer, damaged) is logged and kept as pushover.dat.bad.</summary>
    public PushoverService(string dataDir, Db db, ILog log)
    {
        _path = Path.Combine(dataDir, FileName);
        _db = db;
        _log = log;
        if (!File.Exists(_path)) return;
        try
        {
            var plain = ProtectedData.Unprotect(File.ReadAllBytes(_path), Entropy, DataProtectionScope.LocalMachine);
            _data = JsonSerializer.Deserialize(plain, PushoverJson.Default.PushoverData) ?? new();
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or JsonException)
        {
            log.Warn($"Pushover settings ({_path}) could not be read: {ex.Message} - set them again in the web admin");
            // the next save replaces the file with all the users' keys: keep a copy
            try { File.Copy(_path, _path + ".bad", true); } catch (IOException) { }
        }
    }

    // ------------------------------------------------------------------------------------------ settings
    /// <summary>The current settings (with the token).</summary>
    public PushoverConfig Config { get { lock (_lock) return _data.Config; } }
    /// <summary>True when switched on and a token is set: clients show the menu item, messages are forwarded.</summary>
    public bool Available { get { lock (_lock) return Ready(_data.Config); } }
    private static bool Ready(PushoverConfig c) => c.Enabled && !string.IsNullOrEmpty(c.Token);
    /// <summary>Why nothing can be sent at the moment, null when all is well.</summary>
    public string? Problem { get { lock (_lock) return Ready(_data.Config) ? _problem : null; } }
    /// <summary>Monthly quota as last reported by Pushover, null until the first request.</summary>
    public (long Limit, long Remaining, long Reset)? Quota { get { lock (_lock) return _quota; } }
    /// <summary>All users with a key, sorted by UPN.</summary>
    public List<(string Upn, PushoverUser User)> Users
    {
        get { lock (_lock) return _data.Users.OrderBy(u => u.Key, StringComparer.Ordinal).Select(u => (u.Key, u.Value)).ToList(); }
    }

    /// <summary>Checks settings; returns the error text or null.</summary>
    public static string? Validate(PushoverConfig c)
    {
        if (c.Enabled && string.IsNullOrEmpty(c.Token)) return "Enter the API token of your Pushover application.";
        if (!string.IsNullOrEmpty(c.Token) && !IsKey(c.Token)) return "API token: 30 letters and digits.";
        if (!string.IsNullOrEmpty(c.Proxy) && !(Uri.TryCreate(c.Proxy, UriKind.Absolute, out var u) && u.Scheme is "http" or "https"))
            return "Proxy: a URL like http://proxy.example.com:8080, or empty.";
        return null;
    }

    /// <summary>Format of application tokens, user keys and group keys.</summary>
    internal static bool IsKey(string s) => s.Length == 30 && s.All(char.IsAsciiLetterOrDigit);

    /// <summary>Stores new settings; they apply at once.</summary>
    public void Save(PushoverConfig c)
    {
        lock (_lock)
        {
            if (c.Token != _data.Config.Token) _quota = null;
            Store(new PushoverData { Config = c, Users = _data.Users });
            _pausedUntil = 0; _failures = 0; _problem = null;
        }
        // nothing old goes out when Pushover is switched on again later
        if (!Ready(c)) _db.CancelPushes("Pushover is switched off", Protocol.Now);
        _wake.Release();
    }

    /// <summary>Removes the key of a user (user or administrator).</summary>
    /// <returns>False if there was none.</returns>
    public bool RemoveUser(string upn)
    {
        lock (_lock)
        {
            if (!_data.Users.ContainsKey(upn.ToLowerInvariant())) return false;
            SetUser(upn, null);
            return true;
        }
    }

    /// <summary>The user's entry or null.</summary>
    internal PushoverUser? User(string upn) { lock (_lock) return _data.Users.GetValueOrDefault(upn.ToLowerInvariant()); }

    private void SetUser(string upn, PushoverUser? u)
    {
        lock (_lock)
        {
            var users = new Dictionary<string, PushoverUser>(_data.Users);
            if (u is null) users.Remove(upn.ToLowerInvariant()); else users[upn.ToLowerInvariant()] = u;
            Store(new PushoverData { Config = _data.Config, Users = users });
        }
    }

    /// <summary>Writes the file (temp file and rename), then makes the data current. Call with <see cref="_lock"/> held.</summary>
    private void Store(PushoverData d)
    {
        var bytes = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(d, PushoverJson.Default.PushoverData), Entropy, DataProtectionScope.LocalMachine);
        File.WriteAllBytes(_path + ".tmp", bytes);
        File.Move(_path + ".tmp", _path, true);
        _data = d;
    }

    // ------------------------------------------------------------------------------------------ clients
    /// <summary>What the user's clients show. Never contains the key, only its last four characters.</summary>
    public PushoverMsg StateOf(string upn, string? error = null)
    {
        var u = User(upn);
        return new PushoverMsg
        {
            Ok = error is null, Error = error, KeyHint = u?.Key[^4..], Forward = u?.Forward ?? false,
            MinSeverity = u?.MinSeverity ?? Severity.Low, KeyProblem = u?.Error, Hash = HashOf(u),
        };
    }

    /// <summary>Version stamp for the status answer; null when Pushover is not offered.</summary>
    public string? HashFor(string upn) => Available ? HashOf(User(upn)) : null;

    private static string HashOf(PushoverUser? u) => u is null ? "none"
        : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{u.Key}\n{u.Forward}\n{u.MinSeverity}\n{u.Error}")))[..16];

    /// <summary>
    /// A user changes the own settings in the client. A new key is checked with Pushover first, so this can take
    /// seconds - never call it with the server lock held.
    /// </summary>
    public async Task<PushoverMsg> SetAsync(string upn, string machine, PushoverSetMsg m, CancellationToken ct)
    {
        var cfg = Config;
        if (!Ready(cfg)) return StateOf(upn, "Pushover is not available on this server.");
        if (m.Key is { Length: 0 })
        {
            if (RemoveUser(upn)) _log.Info($"Pushover: key of {upn} deleted by the user on {machine}");
            return StateOf(upn);
        }
        var cur = User(upn);
        var key = m.Key?.Trim() ?? cur?.Key;
        if (key is null) return StateOf(upn, "No Pushover key stored.");
        bool check = m.Key != null && (key != cur?.Key || cur.Error != null);
        if (check)
        {
            if (!IsKey(key)) return StateOf(upn, "This is not a Pushover user key (30 letters and digits).");
            if (!MayCheck(upn)) return StateOf(upn, "Too many attempts - please try again in ten minutes.");
            var r = await Call(cfg, "users/validate.json", new() { ["user"] = key }, ct).ConfigureAwait(false);
            if (!r.Ok)
                return StateOf(upn, r.UserInvalid ? "Pushover does not know this key, or it has no active device."
                    : "The key could not be checked: " + r.Error);
        }
        var forward = m.Forward ?? cur?.Forward ?? true;
        // an undefined number from the network counts as "all"
        var min = m.MinSeverity is { } s && Enum.IsDefined(s) ? s : cur?.MinSeverity ?? Severity.Low;
        if (check || forward != cur?.Forward || min != cur.MinSeverity)
        {
            SetUser(upn, new PushoverUser { Key = key, Forward = forward, MinSeverity = min, Since = check ? Protocol.Now : cur!.Since, Error = check ? null : cur!.Error });
            _log.Info($"Pushover: {upn} on {machine} {(check ? "stored a key, " : "")}forwarding {(forward ? $"on, from {min.Upper()}" : "off")}");
        }
        if (m.Test)
        {
            if (!MayCheck(upn)) return StateOf(upn, "Too many attempts - please try again in ten minutes.");
            var r = await SendTest(cfg, key, ct).ConfigureAwait(false);
            if (!r.Ok) return StateOf(upn, "Test not sent: " + r.Error);
        }
        return StateOf(upn);
    }

    private bool MayCheck(string upn)
    {
        lock (_lock)
        {
            var now = Protocol.Now;
            if (!_checks.TryGetValue(upn, out var l)) _checks[upn] = l = [];
            l.RemoveAll(t => now - t > 600_000);
            if (l.Count >= MaxChecks) return false;
            l.Add(now);
            return true;
        }
    }

    // ------------------------------------------------------------------------------------------ web admin
    /// <summary>Checks token and connection (and reads the quota); with a user key also sends a test message to it.</summary>
    /// <returns>Null on success, else the error text.</returns>
    public async Task<string?> TestAsync(PushoverConfig c, string? userKey, CancellationToken ct)
    {
        var r = await Call(c, "apps/limits.json", null, ct).ConfigureAwait(false);
        if (r.Ok && !string.IsNullOrEmpty(userKey)) r = await SendTest(c, userKey, ct).ConfigureAwait(false);
        return r.Ok ? null : r.Error;
    }

    private Task<Reply> SendTest(PushoverConfig c, string userKey, CancellationToken ct) => Call(c, "messages.json", new()
    {
        ["user"] = userKey, ["title"] = "Message Router", ["message"] = "Test: messages can be forwarded to this device.",
    }, ct);

    // ------------------------------------------------------------------------------------------ sending
    /// <summary>
    /// Queues a new message for the recipients who forward to Pushover.
    /// </summary>
    /// <param name="messageId">The stored message.</param>
    /// <param name="severity">Its severity; users can set a minimum.</param>
    /// <param name="users">Recipients with an approved client (a deleted or rejected user gets nothing on the phone any more).</param>
    /// <returns>Number of users it is forwarded to.</returns>
    public int Enqueue(string messageId, Severity severity, IEnumerable<string> users)
    {
        List<string> to;
        lock (_lock)
        {
            if (!Ready(_data.Config) || _data.Users.Count == 0) return 0;
            to = users.Select(u => u.ToLowerInvariant()).Where(u => _data.Users.GetValueOrDefault(u) is { Forward: true, Error: null } p && severity >= p.MinSeverity).Distinct().ToList();
        }
        if (to.Count == 0) return 0;
        _db.InsertPushes(messageId, to);
        _wake.Release();
        return to.Count;
    }

    /// <summary>Sends queued pushes until cancelled.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await _wake.WaitAsync(5000, ct).ConfigureAwait(false);
                while (await ProcessAsync(Protocol.Now, ct).ConfigureAwait(false)) { }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception ex) { _log.Error($"Pushover: {ex.Message}"); }
        }
    }

    /// <summary>Sends one batch of the queue.</summary>
    /// <returns>True when there may be more to send right away.</returns>
    /// <remarks>
    /// No connection, a server error, a used up quota or a refused token concern every push, so the whole queue
    /// pauses and nothing is lost. A push is given up when its message has expired (but not within the first hour).
    /// </remarks>
    internal async Task<bool> ProcessAsync(long now, CancellationToken ct)
    {
        PushoverConfig cfg;
        lock (_lock)
        {
            cfg = _data.Config;
            if (!Ready(cfg) || now < _pausedUntil) return false;
        }
        var due = _db.PendingPushes(50);
        foreach (var p in due)
        {
            ct.ThrowIfCancellationRequested();
            var msg = _db.GetMessage(p.MessageId);
            if (msg is null) continue;
            if (now > Math.Max(msg.ExpiresAt, msg.CreatedAt + 3600_000))
            {
                Finish(p, PushStates.Failed, "not sent in time: " + (Problem ?? "Pushover not reachable"));
                continue;
            }
            // switched off or deleted since the message was queued
            if (User(p.Upn) is not { Forward: true, Error: null } user) { Finish(p, PushStates.Skipped, "forwarding switched off"); continue; }
            // late (after an interruption): not needed any more when the user has confirmed at the computer
            if (now - msg.CreatedAt > 60_000 && _db.Recipients(msg.Id).Any(r => r.Upn == p.Upn && r.State == RecipientStates.Confirmed))
            {
                Finish(p, PushStates.Skipped, "already confirmed");
                continue;
            }
            var fields = Compose(msg, cfg.IncludeText);
            fields["user"] = user.Key;
            var r = await Call(cfg, "messages.json", fields, ct).ConfigureAwait(false);
            if (r.Ok)
            {
                lock (_lock) { _failures = 0; _problem = null; }
                Finish(p, PushStates.Sent, null);
            }
            else if (r.UserInvalid)
            {
                // stop using the key: repeated bad requests would get the server's address blocked
                lock (_lock) if (User(p.Upn) is { } u && u.Key == user.Key) SetUser(p.Upn, u with { Error = "Pushover refused this key." });
                Finish(p, PushStates.Failed, r.Error);
            }
            else if (r.TokenInvalid || r.Status == 429) { Pause(now + 15 * 60_000, r.Error!); return false; }
            else if (r.Status is >= 400 and < 500) Finish(p, PushStates.Failed, r.Error);
            else
            {
                if (r.Status > 0 && _db.CountPushAttempt(p.MessageId, p.Upn) >= MaxAttempts) Finish(p, PushStates.Failed, r.Error);
                long wait;
                lock (_lock) wait = Math.Min(10_000L << Math.Min(_failures++, 5), 300_000);
                Pause(now + wait, r.Error!);
                return false;
            }
        }
        return due.Count == 50;
    }

    private void Finish(PushRow p, string state, string? error)
    {
        _db.FinishPush(p.MessageId, p.Upn, state, error, Protocol.Now);
        if (state == PushStates.Failed) _log.Warn($"Pushover: message {p.MessageId} not forwarded to {p.Upn}: {error}");
        else _log.Debug($"Pushover: message {p.MessageId} to {p.Upn}: {state}{(error is null ? "" : $" ({error})")}");
    }

    private void Pause(long until, string problem)
    {
        bool isNew;
        lock (_lock) { isNew = _problem != problem; _problem = problem; _pausedUntil = until; }
        if (isNew) _log.Warn($"Pushover: {problem} - messages wait and are sent later");
    }

    /// <summary>Title, text and priority of a message for Pushover.</summary>
    internal static Dictionary<string, string> Compose(MessageRow m, bool includeText)
    {
        var from = string.IsNullOrEmpty(m.FromLabel) ? m.Sender : m.FromLabel;
        var footer = $"From {from} ({m.Severity.Upper()})";
        var f = new Dictionary<string, string>
        {
            ["title"] = Cut(string.IsNullOrEmpty(m.Title) ? "Message Router" : m.Title, MaxTitle),
            ["priority"] = m.Severity switch { Severity.Low => "-1", Severity.Critical => "1", _ => "0" },
            ["timestamp"] = (m.CreatedAt / 1000).ToString(),
            ["message"] = footer,
        };
        if (!includeText) return f;
        if (m.Format != "plain")
        {
            var html = Html(m.Text) + "\n\n" + Escape(footer);
            if (html.Length <= MaxMessage) { f["message"] = html; f["html"] = "1"; return f; }
        }
        // too long with tags (or plain): without formatting, shortened if needed - cutting HTML would break tags
        f["message"] = Cut(Markup.ToPlain(m.Text, m.Format).TrimEnd(), MaxMessage - footer.Length - 2) + "\n\n" + footer;
        return f;
    }

    /// <summary>The message format as the few HTML tags Pushover knows.</summary>
    private static string Html(string text)
    {
        var sb = new StringBuilder();
        foreach (var line in Markup.Parse(text))
        {
            if (sb.Length > 0) sb.Append('\n');
            if (line.Kind == Markup.LineKind.Rule) { sb.Append("────────"); continue; }
            if (line.Kind == Markup.LineKind.Bullet) sb.Append("• ");
            bool head = line.Kind is Markup.LineKind.Heading1 or Markup.LineKind.Heading2;
            foreach (var r in line.Runs)
            {
                var s = Escape(r.Text);
                if (r.Color > 0) s = $"<font color=\"{Markup.ColorHex(r.Color)}\">{s}</font>";
                if (r.Style.HasFlag(Markup.Style.Underline)) s = $"<u>{s}</u>";
                if (r.Style.HasFlag(Markup.Style.Italic)) s = $"<i>{s}</i>";
                if (head || r.Style.HasFlag(Markup.Style.Bold)) s = $"<b>{s}</b>";
                sb.Append(s);
            }
        }
        return sb.ToString();
    }

    private static string Escape(string s) => s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");

    /// <summary>Shortens a text to <paramref name="max"/> characters without splitting a surrogate pair.</summary>
    private static string Cut(string s, int max)
    {
        if (s.Length <= max) return s;
        int n = max - Shortened.Length;
        if (char.IsHighSurrogate(s[n - 1])) n--;
        return s[..n] + Shortened;
    }

    // ------------------------------------------------------------------------------------------ HTTP
    /// <summary>Result of a request. Status 0: Pushover was not reached.</summary>
    private sealed record Reply(bool Ok, int Status, string? Error, bool UserInvalid = false, bool TokenInvalid = false);

    /// <summary>One request; <paramref name="fields"/> null = GET. Never throws except for cancellation by the caller.</summary>
    private async Task<Reply> Call(PushoverConfig cfg, string path, Dictionary<string, string>? fields, CancellationToken ct)
    {
        // includes the wait for the request before; the client waits about 20 s for an answer
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        bool entered = false;
        try
        {
            await _calling.WaitAsync(limit.Token).ConfigureAwait(false);
            entered = true;
            var http = Http(cfg.Proxy);
            using var req = fields is null
                ? new HttpRequestMessage(HttpMethod.Get, $"{Api}{path}?token={cfg.Token}")
                : new HttpRequestMessage(HttpMethod.Post, Api + path) { Content = new FormUrlEncodedContent(new Dictionary<string, string>(fields) { ["token"] = cfg.Token ?? "" }) };
            using var res = await http.SendAsync(req, limit.Token).ConfigureAwait(false);
            JsonObject? body = null;
            try { body = JsonNode.Parse(await res.Content.ReadAsStringAsync(limit.Token).ConfigureAwait(false)) as JsonObject; }
            catch (JsonException) { }
            // a test with a token that is not saved must not change the displayed quota
            if (cfg.Token == Config.Token) NoteQuota(res, body);
            int status = (int)res.StatusCode;
            if (res.IsSuccessStatusCode && (body?["status"] is not JsonValue v || v.ToString() == "1")) return body is null ? new(false, 502, "unexpected answer (not from Pushover?)") : new(true, status, null);
            var errors = body?["errors"] is JsonArray a ? string.Join(", ", a.Select(e => e?.ToString())) : null;
            var text = !string.IsNullOrEmpty(errors) ? $"Pushover: {errors}" : $"Pushover answered with HTTP {status}";
            return new(false, status is >= 200 and < 300 ? 400 : status, text,
                       body?["user"]?.ToString() == "invalid", body?["token"]?.ToString() == "invalid");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return new(false, 0, "no answer from api.pushover.net"); }
        catch (HttpRequestException ex) { return new(false, 0, "api.pushover.net not reachable: " + ex.Message); }
        catch (IOException ex) { return new(false, 0, "api.pushover.net not reachable: " + ex.Message); }
        finally { if (entered) _calling.Release(); }
    }

    /// <summary>The HTTP client; created again when the proxy changes. Call with <see cref="_calling"/> held.</summary>
    private HttpClient Http(string? proxy)
    {
        if (_http != null && _httpProxy == proxy) return _http;
        _http?.Dispose();
        var handler = HandlerFactory?.Invoke() ?? new SocketsHttpHandler
        {
            // no redirects: token and keys go to api.pushover.net only
            AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            Proxy = string.IsNullOrEmpty(proxy) ? null : new WebProxy(proxy),
        };
        _httpProxy = proxy;
        return _http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>Remembers the monthly quota from the answer (headers of messages.json, body of limits.json).</summary>
    private void NoteQuota(HttpResponseMessage res, JsonObject? body)
    {
        long? Get(string header, string field) =>
            res.Headers.TryGetValues(header, out var h) && long.TryParse(h.FirstOrDefault(), out var n) ? n
            : long.TryParse(body?[field]?.ToString(), out var b) ? b : null;
        if (Get("X-Limit-App-Limit", "limit") is { } l && Get("X-Limit-App-Remaining", "remaining") is { } r && Get("X-Limit-App-Reset", "reset") is { } t)
            lock (_lock) _quota = (l, r, t * 1000);
    }
}
