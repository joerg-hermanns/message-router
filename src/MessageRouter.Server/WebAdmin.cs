using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using MessageRouter.Shared;

// WebAdmin.cs - the HTTPS web admin hosted inside the server process (ASP.NET Core / Kestrel, minimal API).
// It serves the single-page UI (Web/index.html, app.js, app.css, embedded as resources) and the JSON API
// under /api that the UI calls. It also creates / loads the TLS certificate for the web admin.
//
// Security layers, in the order a request passes them:
//   1. Gate (middleware): the remote address must be allowed by access.txt (AccessList) - checked before
//      anything else, even before Windows authentication, so unknown hosts never see a logon prompt.
//      Gate also sets the security headers (CSP, nosniff, frame denial, no-referrer, no-store, HSTS) and runs
//      the anti-CSRF check for every non-GET/HEAD request (custom header X-MessageRouter: 1 plus Sec-Fetch-Site).
//   2. Windows authentication (Negotiate: Kerberos or NTLM) via UseAuthentication.
//   3. Login (middleware): the authenticated Windows identity must be, or be a member of, one of the
//      accounts / groups in server.json "web.admins".
//   Exception: /monitoring/prtg and /monitoring/health (Monitoring.cs) skip 2 and 3 - a monitor has no Windows
//      account - and check the monitoring token instead. The access list (1) still applies.
//   4. Audit: every changing API call writes "Web admin USER (IP): what" to server.log (the daily report
//      reads these lines back, see Report.cs).
// The UI itself uses only textContent (no innerHTML) and no inline script, so the strict CSP holds.

namespace MessageRouter.Server;

/// <summary>
/// Web admin (HTTPS, inside the server process): registrations, clients online, history, sending, groups, settings,
/// alarm sound, access list, log. Who may connect: access.txt (IP addresses, networks, DNS names). Who may log on:
/// Windows authentication (Kerberos / NTLM) and membership in one of the accounts or groups of web.admins.
/// </summary>
/// <remarks>
/// Created and disposed by <see cref="ServerHost"/>. All state that the pages change (groups.json, client-send.json,
/// access.txt, server.json, the alarm sound, support mail and report settings) lives in the server's data folder;
/// files are written atomically and the previous version is kept as *.bak.
/// </remarks>
internal sealed partial class WebAdmin : IAsyncDisposable
{
    private readonly ServerHost _h;
    private readonly ServerConfig _cfg;
    private readonly ILog _log;
    /// <summary>access.txt, watched for changes; decides which remote addresses may connect at all.</summary>
    private readonly AccessList _access;
    /// <summary>Monitoring token and figures for /monitoring/prtg and /monitoring/health.</summary>
    private readonly Monitoring _mon;
    /// <summary>Remote address -&gt; time of the last "wrong monitoring token" log line (at most every 10 minutes).</summary>
    private readonly ConcurrentDictionary<string, DateTime> _badTokenLogged = new();
    private WebApplication? _app;
    private X509Certificate2? _cert;
    /// <summary>Remote address -&gt; time of the last "refused" log line, so a refused host is logged at most every 10 minutes.</summary>
    private readonly ConcurrentDictionary<string, DateTime> _refusedLogged = new();
    /// <summary>web.admins entry -&gt; resolved SID (null = unknown name); cleared whenever the admin list changes.</summary>
    private readonly ConcurrentDictionary<string, SecurityIdentifier?> _sidCache = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>
    /// web.admins entries whose lookup failed, with the time (Environment.TickCount64). Tried again after
    /// <see cref="SidRetryMs"/>: a domain controller that was briefly unreachable must not lock the admins out
    /// until the next restart.
    /// </summary>
    private readonly ConcurrentDictionary<string, long> _sidFailed = new(StringComparer.OrdinalIgnoreCase);
    private const long SidRetryMs = 5 * 60_000;
    /// <summary>Anti-CSRF header that app.js sends with every request (value "1").</summary>
    private const string CsrfHeader = "X-MessageRouter";
    /// <summary>Extra entropy for DPAPI when the self-signed certificate (PFX) is stored in the data folder.</summary>
    private static readonly byte[] CertEntropy = "MessageRouter web certificate v1"u8.ToArray();

    /// <summary>SHA-256 thumbprint of the certificate in use (shown in the log and on the Overview page).</summary>
    public string? CertificateThumbprint { get; private set; }
    /// <summary>web.admins - changed by the Admins page without a restart.</summary>
    /// <remarks>Volatile: replaced as a whole by <see cref="SetAdmins"/> while requests read it.</remarks>
    private volatile IReadOnlyList<string> _admins;

    /// <summary>Prepares the web admin; creates a default access.txt when there is none. Call <see cref="StartAsync"/> to listen.</summary>
    /// <param name="host">The server host that owns the database, the UDP server and the configuration.</param>
    public WebAdmin(ServerHost host)
    {
        _h = host;
        _cfg = host.Config;
        _log = host.Log;
        if (!File.Exists(_cfg.AccessFile)) File.WriteAllText(_cfg.AccessFile, AccessList.DefaultText);
        _access = new AccessList(_cfg.AccessFile, _log);
        _admins = _cfg.WebAdmins;
        _mon = new Monitoring(host);
    }

    /// <summary>
    /// Loads (or creates) the certificate, builds the Kestrel host with the middleware chain
    /// Gate -&gt; authentication -&gt; Login -&gt; static files / API, and starts listening on web.listen:web.port.
    /// </summary>
    public async Task StartAsync()
    {
        _cert = LoadCertificate();
        CertificateThumbprint = _cert.GetCertHashString(HashAlgorithmName.SHA256);
        var b = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory, EnvironmentName = Environments.Production, Args = [],
        });
        // ASP.NET's own logging is off; the web admin logs through the server's ILog only
        b.Logging.ClearProviders();
        b.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            // the largest body is the alarm sound upload (PUT /api/sound); a little headroom on top
            k.Limits.MaxRequestBodySize = Protocol.MaxSoundSize + 64 * 1024;
            k.Listen(_cfg.WebListen, _cfg.WebPort, l =>
            {
                l.Protocols = HttpProtocols.Http1;   // Windows authentication needs HTTP/1.1 connections
                l.UseHttps(_cert);
            });
        });
        b.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();
        var app = b.Build();
        // order matters: the access list and CSRF check run before authentication, the admin check after it
        app.Use(Gate);
        app.UseAuthentication();
        app.Use(Login);
        MapStatic(app);
        MapMonitoring(app);
        MapApi(app);
        await app.StartAsync().ConfigureAwait(false);
        _app = app;
        _log.Info($"Web admin on https://{Identity.Machine}:{_cfg.WebPort}/ - certificate SHA-256 {CertificateThumbprint}, " +
                  $"access list {(_access.Active ? "on" : "OFF")}, admins: {DescribeAdmins()}");
    }

    /// <summary>Stops the web host (waits at most 3 seconds for open requests) and releases the access list watcher and the certificate.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_app != null)
        {
            try { await _app.StopAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch { }
            await _app.DisposeAsync().ConfigureAwait(false);
        }
        _access.Dispose();
        _cert?.Dispose();
    }

    // ===================================================================================== middleware
    /// <summary>The caller's address in plain form (IPv4-mapped IPv6 becomes IPv4, IPv6 scope id removed), as access.txt compares it.</summary>
    private static IPAddress? Remote(HttpContext ctx) => ctx.Connection.RemoteIpAddress is { } ip ? AccessList.Plain(ip) : null;

    /// <summary>First: only addresses from access.txt; security headers; CSRF check for changes.</summary>
    /// <remarks>
    /// Runs before authentication, so a host that is not in the access list gets a plain 403 and never a
    /// Negotiate challenge. The Content-Security-Policy allows only same-origin scripts, styles, media and
    /// data: images, no framing, no &lt;base&gt; and no form posts - app.js renders everything with DOM calls.
    /// </remarks>
    private async Task Gate(HttpContext ctx, Func<Task> next)
    {
        var ip = Remote(ctx);
        if (!_access.Check(ip))
        {
            var key = ip?.ToString() ?? "?";
            var now = DateTime.UtcNow;
            // throttle: a refused host that keeps retrying (browser, scanner) would otherwise flood server.log
            if (!_refusedLogged.TryGetValue(key, out var last) || now - last > TimeSpan.FromMinutes(10))
            {
                _refusedLogged[key] = now;
                _log.Warn($"Web admin: {key} refused (not in access.txt)");
            }
            ctx.Response.StatusCode = 403;
            ctx.Response.ContentType = "text/plain; charset=utf-8";
            await ctx.Response.WriteAsync($"Access denied: {key} is not in the access list (access.txt in the data folder of the server).");
            return;
        }
        var hd = ctx.Response.Headers;
        hd["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; media-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
        hd["X-Content-Type-Options"] = "nosniff";
        hd["X-Frame-Options"] = "DENY";
        hd["Referrer-Policy"] = "no-referrer";
        hd["Cache-Control"] = "no-store";
        hd["Strict-Transport-Security"] = "max-age=31536000";

        if (!HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method))
        {
            // the browser logs on by itself (Kerberos/NTLM) - so other sites must not be able to send changes:
            // a custom header cannot be set cross-site without CORS, which this server does not allow.
            // Sec-Fetch-Site is checked as a second line where the browser sends it ("none" = typed / bookmarked);
            // an empty value (older browsers) is accepted because the custom header alone is sufficient.
            var site = ctx.Request.Headers["Sec-Fetch-Site"].ToString();
            if (ctx.Request.Headers[CsrfHeader] != "1" || (site.Length > 0 && site is not ("same-origin" or "none")))
            {
                ctx.Response.StatusCode = 403;
                await ctx.Response.WriteAsync("Request refused (CSRF check).");
                return;
            }
        }
        await next();
    }

    /// <summary>Second: Windows logon and membership in web.admins.</summary>
    /// <remarks>
    /// Runs after UseAuthentication. An anonymous request gets the Negotiate challenge (401), which makes the
    /// browser log on with the Windows account (silently for intranet sites). An authenticated user who is not
    /// in web.admins gets 403 with a hint how to add the account; the refusal is logged.
    /// </remarks>
    private async Task Login(HttpContext ctx, Func<Task> next)
    {
        // monitoring: no Windows logon, the endpoints check the monitoring token themselves (MapMonitoring)
        if (ctx.Request.Path.StartsWithSegments("/monitoring")) { await next(); return; }
        if (ctx.User.Identity is not { IsAuthenticated: true })
        {
            await ctx.ChallengeAsync(NegotiateDefaults.AuthenticationScheme);
            return;
        }
        if (!IsAdmin(ctx, _admins))
        {
            var who = ctx.User.Identity.Name;
            _log.Warn($"Web admin: {who} from {Remote(ctx)} refused - not a member of web.admins: {DescribeAdmins()}");
            ctx.Response.StatusCode = 403;
            ctx.Response.ContentType = "text/plain; charset=utf-8";
            await ctx.Response.WriteAsync($"Access denied: {who} is not allowed to use the web admin.\n\n" +
                "Allowed are the accounts and groups in server.json → web.admins (default: the local Administrators group of the server). " +
                "Add the account or one of its groups there, e.g. \"HEGO\\\\MessageRouter-Admins\", and restart the service. Details: server.log.");
            return;
        }
        await next();
    }

    /// <summary>
    /// True when the caller's Windows account is one of <paramref name="admins"/> or a member (also nested,
    /// through the logon token) of one of the groups in it.
    /// </summary>
    /// <param name="ctx">The request; its user must be a <see cref="WindowsIdentity"/> (Negotiate logon).</param>
    /// <param name="admins">web.admins entries: account / group names or SIDs. Also used to test a new list before saving it.</param>
    private bool IsAdmin(HttpContext ctx, IEnumerable<string> admins)
    {
        if (ctx.User.Identity is not WindowsIdentity wi) return false;
        var wp = new WindowsPrincipal(wi);
        foreach (var a in admins)
        {
            // name -> SID lookups can hit the domain controller: successful ones are cached, failed ones are
            // tried again after 5 minutes (and logged only the first time)
            var name = a.Trim();
            if (!_sidCache.TryGetValue(name, out var sid))
            {
                var now = Environment.TickCount64;
                if (_sidFailed.TryGetValue(name, out var failedAt) && now - failedAt < SidRetryMs) continue;
                sid = ResolveAdminEntry(name);
                if (sid is null)
                {
                    if (_sidFailed.TryAdd(name, now)) _log.Warn($"Web admin: web.admins entry '{name}' is not a known account or group (tried again every 5 minutes)");
                    else _sidFailed[name] = now;
                    continue;
                }
                _sidCache[name] = sid;
                _sidFailed.TryRemove(name, out _);
            }
            if (sid is null) continue;
            // the account itself, or a group SID in the token (IsInRole covers nested groups)
            if (sid == wi.User || wp.IsInRole(sid)) return true;
        }
        return false;
    }

    /// <summary>
    /// Account or group name (or SID) of web.admins -&gt; SID. Built-in groups have language-dependent names
    /// ("BUILTIN\Administrators" is "VORDEFINIERT\Administratoren" on German Windows) - their usual names are
    /// mapped to the fixed SID, so the default works on every language.
    /// </summary>
    /// <param name="name">"DOMAIN\name", "name", a UPN or an SID string ("S-1-...").</param>
    /// <returns>The SID, or null when the entry is empty, malformed or not known to Windows / the domain.</returns>
    internal static SecurityIdentifier? ResolveAdminEntry(string name)
    {
        name = name.Trim();
        if (name.Length == 0) return null;
        try
        {
            if (name.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)) return new SecurityIdentifier(name);
            if (WellKnown.TryGetValue(name, out var known)) return new SecurityIdentifier(known, null);
            return (SecurityIdentifier)new NTAccount(name).Translate(typeof(SecurityIdentifier));
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or ArgumentException or SystemException)
        {
            return null;
        }
    }

    /// <summary>English and German names of the local Administrators group, mapped to its fixed SID S-1-5-32-544.</summary>
    private static readonly Dictionary<string, WellKnownSidType> WellKnown = new(StringComparer.OrdinalIgnoreCase)
    {
        ["BUILTIN\\Administrators"] = WellKnownSidType.BuiltinAdministratorsSid,
        ["Administrators"] = WellKnownSidType.BuiltinAdministratorsSid,
        ["VORDEFINIERT\\Administratoren"] = WellKnownSidType.BuiltinAdministratorsSid,
        ["BUILTIN\\Administratoren"] = WellKnownSidType.BuiltinAdministratorsSid,
        ["Administratoren"] = WellKnownSidType.BuiltinAdministratorsSid,
    };

    /// <summary>For the log: "BUILTIN\Administrators = S-1-5-32-544 (VORDEFINIERT\Administratoren)".</summary>
    private string DescribeAdmins() => string.Join(", ", _admins.Select(a =>
    {
        var sid = ResolveAdminEntry(a);
        if (sid is null) return $"{a} (UNKNOWN)";
        string local;
        try { local = sid.Translate(typeof(NTAccount)).Value; } catch (IdentityNotMappedException) { local = "?"; }
        return string.Equals(local, a, StringComparison.OrdinalIgnoreCase) ? $"{a} ({sid.Value})" : $"{a} = {local} ({sid.Value})";
    }));

    /// <summary>The logged-on Windows account ("DOMAIN\user"), or "?".</summary>
    private static string User(HttpContext ctx) => ctx.User.Identity?.Name ?? "?";

    /// <summary>
    /// Audit trail: writes "Web admin USER (IP): what" to server.log at INFO level for every change made in the web admin.
    /// </summary>
    /// <remarks>The exact format is parsed by <see cref="LogStats.Parse"/> for the "Web admin changes" section of the daily report - keep them in step.</remarks>
    private void Audit(HttpContext ctx, string what) => _log.Info($"Web admin {User(ctx)} ({Remote(ctx)}): {what}");

    // ===================================================================================== static files
    /// <summary>
    /// Maps the UI files (embedded resources "web/...") to fixed paths. They are read once at start, so a new UI
    /// needs a new build; only these four paths exist - there is no file system access from URLs.
    /// </summary>
    private static void MapStatic(WebApplication app)
    {
        var asm = Assembly.GetExecutingAssembly();
        static byte[] Res(Assembly a, string name)
        {
            using var s = a.GetManifestResourceStream("web/" + name) ?? throw new FileNotFoundException(name);
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            return ms.ToArray();
        }
        var files = new Dictionary<string, (byte[] Data, string Type)>
        {
            ["/"] = (Res(asm, "index.html"), "text/html; charset=utf-8"),
            ["/app.js"] = (Res(asm, "app.js"), "text/javascript; charset=utf-8"),
            ["/app.css"] = (Res(asm, "app.css"), "text/css; charset=utf-8"),
            ["/favicon.svg"] = (Res(asm, "favicon.svg"), "image/svg+xml"),
        };
        foreach (var (path, f) in files)
            app.MapGet(path, () => Results.Bytes(f.Data, f.Type));
    }

    // ===================================================================================== API
    /// <summary>camelCase JSON, as app.js expects it.</summary>
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>200 with <paramref name="o"/> as JSON.</summary>
    private static IResult Ok(object o) => Results.Json(o, Json);

    /// <summary>One message as a row of the history list, with the number of recipients per state.</summary>
    private static object MessageSummary(Db db, MessageRow m)
    {
        var rec = db.Recipients(m.Id);
        return new
        {
            m.Id, m.CreatedAt, m.Sender, m.FromLabel, m.Targets, m.Title, severity = m.Severity.Upper(), timeout = m.TimeoutSec,
            preview = Markup.ToPlain(m.Text).ReplaceLineEndings(" ") is var p && p.Length > 160 ? p[..160] + "…" : p,
            recipients = rec.Count,
            confirmed = rec.Count(r => r.State == RecipientStates.Confirmed),
            received = rec.Count(r => r.State == RecipientStates.Received),
            pending = rec.Count(r => r.State == RecipientStates.Pending),
            timeouts = rec.Count(r => r.State == RecipientStates.Timeout),
            expired = rec.Count(r => r.State == RecipientStates.Expired),
        };
    }
    /// <summary>Error response <c>{ error }</c>; app.js shows the text in a toast or notice.</summary>
    private static IResult Bad(string error, int status = 400) => Results.Json(new { error }, Json, statusCode: status);

    /// <summary>
    /// Maps /monitoring/prtg and /monitoring/health (no Windows logon - see Login - but the monitoring token, as query
    /// parameter "token" or header X-MessageRouter-Token). Without a token set, or with a wrong one: 403.
    /// </summary>
    private void MapMonitoring(WebApplication app)
    {
        bool TokenOk(HttpContext ctx)
        {
            var given = ctx.Request.Query["token"].ToString();
            if (given.Length == 0) given = ctx.Request.Headers["X-MessageRouter-Token"].ToString();
            if (_mon.Check(given)) return true;
            // throttled like the access list refusals; the given token is not logged
            var key = Remote(ctx)?.ToString() ?? "?";
            var now = DateTime.UtcNow;
            if (!_badTokenLogged.TryGetValue(key, out var last) || now - last > TimeSpan.FromMinutes(10))
            {
                _badTokenLogged[key] = now;
                _log.Warn(_mon.Token.Length == 0
                    ? $"Monitoring: request from {key} refused - monitoring is off (no token set in the web admin)"
                    : $"Monitoring: request from {key} refused - token missing or wrong");
            }
            return false;
        }

        // GET /monitoring/prtg?token=...[&format=xml] - PRTG sensor "HTTP Data Advanced"
        //     &user=upn or &group=name - messages of one user / group in 1 hour ... 365 days (RecipientStats)
        app.MapGet("/monitoring/prtg", (HttpContext ctx) =>
        {
            bool xml = ctx.Request.Query["format"] == "xml";
            IResult Error(string msg, int status) => xml
                ? Results.Text($"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<prtg>\n  <error>1</error>\n  <text>{System.Security.SecurityElement.Escape(msg)}</text>\n</prtg>\n", "application/xml", Encoding.UTF8, status)
                : Results.Text(Monitoring.PrtgError(msg), "application/json", Encoding.UTF8, status);
            if (!TokenOk(ctx)) return Error("Message Router: monitoring token missing or wrong", 403);

            var user = ctx.Request.Query["user"].ToString().Trim();
            var group = ctx.Request.Query["group"].ToString().Trim().TrimStart('@');
            if (user.Length > 0 || group.Length > 0)
            {
                var (users, groups) = RecipientStats.Collect(_h.Db, _h.Server.Groups, Protocol.Now);
                var (list, name, what) = user.Length > 0 ? (users, user, "user") : (groups, group, "group");
                // an unknown name (typo in the sensor URL) is an error, not a quiet 0
                var row = list.FirstOrDefault(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
                if (row is null) return Error($"Message Router: unknown {what} {name}", 404);
                var label = user.Length > 0 ? row.Name : "@" + row.Name;
                return xml ? Results.Text(RecipientStats.PrtgXml(label, row.Counts), "application/xml", Encoding.UTF8)
                           : Results.Text(RecipientStats.PrtgJson(label, row.Counts), "application/json", Encoding.UTF8);
            }
            var m = _mon.Collect();
            return xml ? Results.Text(Monitoring.PrtgXml(m), "application/xml", Encoding.UTF8)
                       : Results.Text(Monitoring.PrtgJson(m), "application/json", Encoding.UTF8);
        });

        // GET /monitoring/health?token=... - plain JSON { status: ok|warning|error, problems, warnings, text, figures ... };
        // HTTP 503 on error, so simple monitors (Uptime Kuma ...) need no JSON parsing
        app.MapGet("/monitoring/health", (HttpContext ctx) =>
        {
            if (!TokenOk(ctx)) return Bad("monitoring token missing or wrong", 403);
            var m = _mon.Collect();
            return Results.Json(Monitoring.HealthJson(m), Json, statusCode: m.Health == Metrics.Error ? 503 : 200);
        });
    }

    /// <summary>
    /// Maps the JSON API under /api. All endpoints are behind Gate and Login (see the file header); request bodies
    /// are JSON (bound to the DTO classes at the end of this file) unless noted otherwise. Errors are
    /// <c>{ error: "text" }</c> with a 4xx/5xx status. Every changing endpoint writes an <see cref="Audit"/> line.
    /// </summary>
    private void MapApi(WebApplication app)
    {
        var db = _h.Db;
        var api = app.MapGroup("/api");

        // GET /api/stats/recipients - messages per user and per group in 1 hour ... 365 days (page Statistics).
        // Response: { periods: [{key, label}], historyDays, users: [{name, counts}], groups: [{name, description, counts}] }
        api.MapGet("/stats/recipients", () =>
        {
            var (users, groups) = RecipientStats.Collect(db, _h.Server.Groups, Protocol.Now);
            return Ok(new
            {
                periods = RecipientStats.Periods.Select(p => new { key = p.Key, label = p.Label }),
                historyDays = _h.Config.HistoryDays,
                users = users.Select(r => new { name = r.Name, counts = r.Counts }),
                groups = groups.Select(r => new { name = r.Name, description = _h.Server.Groups.DescriptionOf(r.Name), exists = _h.Server.Groups.All.ContainsKey(r.Name), counts = r.Counts }),
            });
        });

        // GET /api/me - who is logged on and facts about the server (shown in the header and on Overview).
        // Response: { user, address, server: { machine, version, udpPort, webPort, fingerprint, certificate, dataDir } }
        api.MapGet("/me", (HttpContext ctx) => Ok(new
        {
            user = User(ctx),
            address = Remote(ctx)?.ToString(),
            server = new
            {
                machine = Identity.Machine,
                version = AppInfo.Version,
                udpPort = _h.Server.Port,
                webPort = _cfg.WebPort,
                fingerprint = _h.Key.Fingerprint,
                certificate = CertificateThumbprint,
                dataDir = _cfg.DataDir,
            },
        }));

        // GET /api/overview - counters for the Overview cards.
        // Response: { pending, clients, senders, sessionsOnline, usersOnline, messages24h, groups, groupsError, accessActive, sound }
        api.MapGet("/overview", () =>
        {
            var regs = db.Registrations();
            var sessions = db.OnlineSessions();
            long day = Protocol.Now - 86_400_000L;
            // counted from the newest 1000 history entries only - enough for a "last 24 h" card
            var recent = db.History(1000).Where(m => m.CreatedAt >= day).ToList();
            return Ok(new
            {
                pending = regs.Count(r => r.Status == RegStatus.Pending),
                clients = regs.Count(r => r.Kind != "sender" && r.Status == RegStatus.Approved),
                senders = regs.Count(r => r.Kind == "sender" && r.Status == RegStatus.Approved),
                sessionsOnline = sessions.Count,
                usersOnline = sessions.Select(s => s.Upn).Distinct(StringComparer.OrdinalIgnoreCase).Count(),
                messages24h = recent.Count,
                groups = _h.Server.Groups.All.Count,
                groupsError = _h.Server.Groups.LoadError,
                accessActive = _access.Active,
                sound = _h.Server.Sound.Info.Hash != null,
            });
        });

        // GET /api/dashboard?days=N - statistics of the last N days (7..90, default 14) for the Overview page.
        // Response: { days, from, perDay: [ { day: "yyyy-MM-dd" (server time), low, medium, high, critical } ], messages,
        //             recipients, states: { confirmed, received, pending, timeout, expired }, confirmMedianMs,
        //             topSenders: [ { sender, count } ], missed: [ { upn, timeout, expired } ],
        //             versions: [ { version, count, older } ], serverVersion }
        api.MapGet("/dashboard", (int? days) =>
        {
            int n = Math.Clamp(days ?? 14, 7, 90);
            var today = DateTime.Now.Date;
            var first = today.AddDays(-(n - 1));
            long from = new DateTimeOffset(first).ToUnixTimeMilliseconds(), to = Protocol.Now + 1;
            // one bucket per calendar day (server time); a day without messages still gets its (empty) bar
            var buckets = Enumerable.Range(0, n).Select(i => first.AddDays(i)).ToDictionary(d => d, _ => new int[4]);
            foreach (var (at, sev) in db.MessageTimes(from))
            {
                var d = DateTimeOffset.FromUnixTimeMilliseconds(at).LocalDateTime.Date;
                if (!buckets.TryGetValue(d, out var c)) continue;
                int i = Enum.TryParse<Severity>(sev, out var sv) ? sv switch { Severity.Low => 0, Severity.Medium => 1, Severity.High => 2, _ => 3 } : 1;
                c[i]++;
            }
            var states = db.RecipientStateCounts(from, to);
            int St(string k) => states.TryGetValue(k, out var v) ? v : 0;
            var delays = db.ConfirmDelays(from, to);
            delays.Sort();
            var offer = _h.Server.Update.Current;
            string newest = offer?.Version ?? AppInfo.Version;
            return Ok(new
            {
                days = n,
                from,
                perDay = buckets.OrderBy(x => x.Key).Select(x => new
                {
                    day = x.Key.ToString("yyyy-MM-dd"), low = x.Value[0], medium = x.Value[1], high = x.Value[2], critical = x.Value[3],
                }),
                messages = buckets.Values.Sum(c => c.Sum()),
                recipients = states.Values.Sum(),
                states = new
                {
                    confirmed = St(RecipientStates.Confirmed), received = St(RecipientStates.Received), pending = St(RecipientStates.Pending),
                    timeout = St(RecipientStates.Timeout), expired = St(RecipientStates.Expired),
                },
                confirmMedianMs = delays.Count == 0 ? (long?)null : delays[delays.Count / 2],
                topSenders = db.MessageCounts(from, to).GroupBy(x => x.Sender, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new { sender = g.Key, count = g.Sum(x => x.Count) }).OrderByDescending(x => x.count).Take(5),
                missed = db.MissedByUser(from, to).GroupBy(x => x.Upn)
                    .Select(g => new
                    {
                        upn = g.Key,
                        timeout = g.Where(x => x.State == RecipientStates.Timeout).Sum(x => x.Count),
                        expired = g.Where(x => x.State == RecipientStates.Expired).Sum(x => x.Count),
                    })
                    .OrderByDescending(x => x.timeout + x.expired).Take(5),
                // online clients by version; older = below the offered update (or below the server version if none is offered)
                versions = db.OnlineSessions().GroupBy(x => string.IsNullOrEmpty(x.Version) ? "?" : x.Version)
                    .Select(g => new { version = g.Key, count = g.Count(), older = g.Key == "?" || AppInfo.IsNewer(newest, g.Key) })
                    .OrderByDescending(x => x.count),
                serverVersion = AppInfo.Version,
            });
        });

        // -------------------------------------------------------------------------- registrations
        // GET /api/registrations?status=pending|approved|rejected|all - registered client and sender keys (Approvals page).
        // Response: [ { keyId, shortId, kind, identity, machine, osUser, status, createdAt, decidedAt, lastSeen, lastAddress, fingerprint, online } ]
        api.MapGet("/registrations", (string? status) =>
        {
            var online = db.OnlineSessions().Select(s => s.KeyId).ToHashSet();
            return Ok(db.Registrations(string.IsNullOrEmpty(status) || status == "all" ? null : status).Select(r => new
            {
                r.KeyId, r.ShortId, r.Kind, r.Identity, r.Machine, r.OsUser, r.Status, r.CreatedAt, r.DecidedAt, r.LastSeen, r.LastAddress,
                fingerprint = Fingerprint.Of(r.PublicKey),
                online = online.Contains(r.KeyId),
            }));
        });

        // POST /api/registrations/{keyId}/approve|reject - decide on a registration. No body. Response: { ok: true }; 404 if unknown.
        api.MapPost("/registrations/{keyId}/{action}", (HttpContext ctx, string keyId, string action) =>
        {
            var r = db.GetRegistration(keyId);
            if (r is null) return Bad("Registration not found.", 404);
            var status = action switch { "approve" => RegStatus.Approved, "reject" => RegStatus.Rejected, _ => null };
            if (status is null) return Bad("Unknown action.");
            db.SetStatus(r.KeyId, status);
            Audit(ctx, $"{action} {r.Kind} {r.ShortId} {r.Identity} ({r.Machine})");
            return Ok(new { ok = true });
        });

        // POST /api/registrations/bulk - approve, reject or delete several registrations at once.
        // Body: BulkRequest { action: approve|reject|delete, keyIds: [...] }. Response: { ok: true, done: N } (unknown keys are skipped).
        api.MapPost("/registrations/bulk", (HttpContext ctx, BulkRequest req) =>
        {
            var keys = (req.KeyIds ?? []).Distinct().ToList();
            if (req.Action is not ("approve" or "reject" or "delete")) return Bad("Unknown action.");
            if (keys.Count == 0) return Bad("Nothing selected.");
            int done = 0;
            foreach (var k in keys)
            {
                var r = db.GetRegistration(k);
                if (r is null) continue;
                if (req.Action == "delete") db.DeleteRegistration(r.KeyId);
                else db.SetStatus(r.KeyId, req.Action == "approve" ? RegStatus.Approved : RegStatus.Rejected);
                Audit(ctx, $"{(req.Action == "delete" ? "deleted" : req.Action)} {r.Kind} {r.ShortId} {r.Identity} ({r.Machine})");
                done++;
            }
            return Ok(new { ok = true, done });
        });

        // DELETE /api/registrations/{keyId} - forget a registration (the client must register and be approved again).
        // Response: { ok: true }; 404 if unknown.
        api.MapDelete("/registrations/{keyId}", (HttpContext ctx, string keyId) =>
        {
            var r = db.GetRegistration(keyId);
            if (r is null) return Bad("Registration not found.", 404);
            db.DeleteRegistration(r.KeyId);
            Audit(ctx, $"deleted {r.Kind} {r.ShortId} {r.Identity} ({r.Machine})");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- sessions, history
        // GET /api/sessions[?all=true] - running client instances (Clients online page); all=true includes offline ones.
        // Response: [ { instanceId, upn, machine, port, addresses, observed, version, startedAt, lastSeen, online,
        //              silencedUntil (Unix ms, 0 = not silenced), silenceEnding (an admin asked to end it, not done yet) } ]
        api.MapGet("/sessions", (bool? all) =>
            Ok((all == true ? db.AllSessions() : db.OnlineSessions()).Select(s =>
            {
                var sil = s.Online ? _h.Server.SilenceOf(s.InstanceId) : null;
                return new
                {
                    s.InstanceId, s.Upn, s.Machine, s.Port, s.Addresses, s.Observed, s.Version, s.StartedAt, s.LastSeen, s.Online,
                    silencedUntil = sil?.Until ?? 0, silenceEnding = sil?.EndRequested ?? false,
                };
            })));

        // POST /api/sessions/{instanceId}/end-silence - end the "Silence for ..." of a client (Clients online page).
        // The client gets the request at once and with every heartbeat answer until it reports the end.
        api.MapPost("/sessions/{instanceId}/end-silence", (HttpContext ctx, string instanceId) =>
        {
            if (!_h.Server.EndSilence(instanceId, User(ctx))) return Bad("This client is not silenced (any more) or not online.");
            Audit(ctx, $"ended the silence of client {instanceId}");
            return Ok(new { ok = true });
        });

        // GET /api/messages?limit=N&user=UPN - message history, newest first (limit 1..2000, default 200; user = only messages to that UPN).
        // Response: [ { id, createdAt, sender, fromLabel, targets, title, severity, timeout, preview, recipients,
        //              confirmed, received, pending, timeouts, expired } ] - preview: plain text, at most 160 characters.
        api.MapGet("/messages", (int? limit, string? user) =>
            Ok(db.History(Math.Clamp(limit ?? 200, 1, 2000), string.IsNullOrWhiteSpace(user) ? null : user.Trim()).Select(m => MessageSummary(db, m))));

        // GET /api/messages/search?q=&severity=&sender=&user=&state=&offset=&limit= - one page of the history with filters
        // (Messages page). state: open|confirmed|timeout|expired; limit 10..200 (default 50).
        // Response: { total, offset, limit, items: [ same as GET /api/messages ], senders: [ { sender, count } ] }
        api.MapGet("/messages/search", (string? q, string? severity, string? sender, string? user, string? state, int? offset, int? limit) =>
        {
            Severity? sev = Enum.TryParse<Severity>(severity, true, out var sv) ? sv : null;
            var f = new HistoryFilter(q, sev, string.IsNullOrWhiteSpace(sender) ? null : sender, string.IsNullOrWhiteSpace(user) ? null : user,
                                      state is "open" or "confirmed" or "timeout" or "expired" ? state : null);
            int lim = Math.Clamp(limit ?? 50, 10, 200), off = Math.Max(0, offset ?? 0);
            var list = db.SearchHistory(f, off, lim, out int total);
            return Ok(new
            {
                total, offset = off, limit = lim,
                items = list.Select(m => MessageSummary(db, m)),
                senders = db.Senders().Select(x => new { sender = x.Sender, count = x.Count }),
            });
        });

        // GET /api/messages/{id} - one message with the delivery state per recipient and per client (same data as a sender's query).
        // Response: { id, createdAt, sender, fromLabel, targets, title, text, format, severity, timeout, expiresAt, recipients: [...] }; 404 if unknown.
        api.MapGet("/messages/{id}", (string id) =>
        {
            var m = db.GetMessage(id);
            if (m is null) return Bad("Message not found.", 404);
            var q = RouterServer.BuildQueryResult(db, m);
            return Ok(new
            {
                m.Id, m.CreatedAt, m.Sender, m.FromLabel, m.Targets, m.Title, m.Text, m.Format, severity = m.Severity.Upper(),
                timeout = m.TimeoutSec, m.ExpiresAt, q.Recipients,
                // forwarded to Pushover: [{ upn, state: pending|sent|failed|skipped, doneAt, error }]
                pushes = db.Pushes(m.Id).Select(p => new { p.Upn, p.State, p.DoneAt, p.Error }),
            });
        });

        // POST /api/send - send a message from the web admin (sender shows as "web:USER").
        // Body: SendRequest { to: "upn, @group, ...", title, text, severity: LOW|MEDIUM|HIGH|CRITICAL, timeout (s, 0 = until confirmed),
        //       format: "markup"|"plain", from (optional label) }.
        // Response: { ok, id, recipients: [upn], unknown: [upn never seen], online: number of clients online }.
        api.MapPost("/send", (HttpContext ctx, SendRequest req) =>
        {
            if (!SeverityExt.TryParse(req.Severity, out var sev)) return Bad("Severity: LOW, MEDIUM, HIGH or CRITICAL.");
            var to = Groups.SplitTargets(req.To ?? "").ToList();
            var res = _h.Server.SendFromWeb(User(ctx), new SendMsg
            {
                To = to, Title = req.Title, Text = req.Text ?? "", Format = req.Format == "plain" ? "plain" : "markup",
                Severity = sev, TimeoutSeconds = req.Timeout ?? 0, FromLabel = string.IsNullOrWhiteSpace(req.From) ? null : req.From.Trim(),
            });
            if (!res.Ok) return Bad(res.Error ?? "error");
            Audit(ctx, $"sent message {res.MsgId} to {string.Join(", ", to)}");
            return Ok(new { ok = true, id = res.MsgId, recipients = res.Recipients, unknown = res.UnknownUsers, online = res.OnlineClients });
        });

        // -------------------------------------------------------------------------- monitoring (PRTG)
        // GET /api/monitoring - token and the current figures (collected now, not cached) with the PRTG channels.
        // Response: { token: "" = off, accessActive, cacheSeconds, health: HealthJson, channels: [ { name, value, unit, warn, error } ] }
        api.MapGet("/monitoring", () =>
        {
            var m = _mon.Collect(useCache: false);
            return Ok(new
            {
                token = _mon.Token, accessActive = _access.Active, cacheSeconds = Monitoring.CacheSeconds,
                health = Monitoring.HealthJson(m),
                channels = Monitoring.Channels(m).Select(c => new
                {
                    name = c.Name, value = c.Value,
                    unit = c.Extra.FirstOrDefault(x => x.Key == "customunit").Value as string ?? c.Unit,
                    // the value is beyond the channel's limit (what PRTG would show yellow / red)
                    warn = c.Extra.Any(x => x.Key == "limitmaxwarning") && c.Value > Convert.ToDouble(c.Extra.First(x => x.Key == "limitmaxwarning").Value, System.Globalization.CultureInfo.InvariantCulture),
                    error = c.Extra.Any(x => x.Key == "limitmaxerror") && c.Value > Convert.ToDouble(c.Extra.First(x => x.Key == "limitmaxerror").Value, System.Globalization.CultureInfo.InvariantCulture),
                }),
            });
        });

        // POST /api/monitoring/token - create a new token (the old URL stops working). Response: { token }.
        api.MapPost("/monitoring/token", (HttpContext ctx) =>
        {
            var t = _mon.NewToken();
            Audit(ctx, "created a new monitoring token (PRTG)");
            return Ok(new { token = t });
        });

        // DELETE /api/monitoring/token - switch monitoring off: /monitoring/... answers 403. Response: { ok: true }.
        api.MapDelete("/monitoring/token", (HttpContext ctx) =>
        {
            _mon.SwitchOff();
            Audit(ctx, "switched monitoring (PRTG) off");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- groups
        // GET /api/groups - the groups of groups.json, each with the UPNs it resolves to today.
        // Response: { groups: [ { name, description, members: [..], resolved: [upn] } ], known: [all known UPNs], error: load error of groups.json or null }
        api.MapGet("/groups", () =>
        {
            var g = _h.Server.Groups;
            var known = db.KnownUpns();
            return Ok(new
            {
                groups = g.All.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).Select(kv => new
                {
                    name = kv.Key, description = g.DescriptionOf(kv.Key), members = kv.Value, resolved = g.Resolve(["@" + kv.Key], known).Users.ToList(),
                }),
                known = known.Order(StringComparer.OrdinalIgnoreCase),
                error = g.LoadError,
            });
        });

        // PUT /api/groups - replace groups.json. Body: GroupsRequest { groups: [ { name, description, members: [..] } ] }. Response: { ok: true }.
        // A group with a description is written as { "description": ..., "members": [..] }, one without as a plain array.
        // The file is rewritten with a standard header (comments of a hand-edited file are lost); the groups
        // watcher picks the change up, so it applies without a restart.
        api.MapPut("/groups", (HttpContext ctx, GroupsRequest req) =>
        {
            var list = req.Groups ?? [];
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            // pass 1: names valid and unique (needed before pass 2 can check "@group" references)
            foreach (var g in list)
            {
                g.Name = (g.Name ?? "").Trim().TrimStart('@');
                if (!GroupName().IsMatch(g.Name)) return Bad($"Group name '{g.Name}': letters, digits, '.', '_' and '-' only (max. 64).");
                if (!names.Add(g.Name)) return Bad($"Group '{g.Name}' exists twice.");
            }
            // pass 2: members cleaned up and each one a UPN, a * pattern or a reference to a group of this list
            foreach (var g in list)
            {
                g.Description = Groups.CleanDescription(g.Description);
                g.Members = (g.Members ?? []).Select(m => m.Trim()).Where(m => m.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                foreach (var m in g.Members)
                {
                    if (m.StartsWith('@')) { if (!names.Contains(m[1..])) return Bad($"Group '{g.Name}': unknown group {m}."); }
                    else if (!m.Contains('@') && !m.Contains('*')) return Bad($"Group '{g.Name}': '{m}' is neither a UPN (user@domain), a pattern with * nor @group.");
                }
            }
            Backup(_cfg.GroupsFile);
            WriteAtomic(_cfg.GroupsFile, Groups.Format(list.Select(g => (g.Name!, g.Description!, (IReadOnlyList<string>)g.Members!))));
            Audit(ctx, $"saved groups.json ({list.Count} groups)");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- client sending (client-send.json)
        // GET /api/sendrights - who may send from the tray client and to which groups.
        // Response: { rules: [ { who: [..], groups: [..], senders: [UPNs the "who" resolves to] } ], groups: [all group names],
        //            known: [all known UPNs], error: load error of client-send.json or null }
        api.MapGet("/sendrights", () =>
        {
            var r = _h.Server.SendRights;
            var g = _h.Server.Groups;
            var known = db.KnownUpns();
            return Ok(new
            {
                rules = r.Rules.Select(x => new
                {
                    who = x.Who, groups = x.Groups,
                    senders = g.Resolve(x.Who, known).Users.ToList(),
                }),
                groups = g.All.Keys.Order(StringComparer.OrdinalIgnoreCase),
                known = known.Order(StringComparer.OrdinalIgnoreCase),
                error = r.LoadError,
            });
        });

        // GET /api/sendrights/check?upn=user@domain - what one user may send, by the saved rules.
        // Response: { upn, canSend, groups: [group names], users: [single UPNs reachable] }; 400 if not a UPN.
        api.MapGet("/sendrights/check", (string? upn) =>
        {
            upn = (upn ?? "").Trim();
            if (!upn.Contains('@')) return Bad("UPN expected (user@domain).");
            var a = _h.Server.SendRights.For(upn, db.KnownUpns());
            return Ok(new { upn, canSend = a.CanSend, groups = a.Groups.Keys, users = a.Users });
        });

        // PUT /api/sendrights - replace client-send.json. Body: SendRightsRequest { rules: [ { who: [..], groups: [..] } ] }.
        // Response: { ok: true }; 400 with all validation errors joined by "; ". Applies without a restart (file watcher).
        api.MapPut("/sendrights", (HttpContext ctx, SendRightsRequest req) =>
        {
            var rules = (req.Rules ?? []).Select(r => new SendRights.Rule(
                (r.Who ?? []).Select(w => w.Trim()).Where(w => w.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                (r.Groups ?? []).Select(x => x.Trim().TrimStart('@')).Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList()))
                .ToList();
            var errors = SendRights.Validate(rules, _h.Server.Groups.All);
            if (errors.Count > 0) return Bad(string.Join("; ", errors));
            var sb = new StringBuilder();
            sb.Append("{\n  // Who may send messages from the client (tray menu \"Send message …\") and to which groups.\n");
            sb.Append("  // \"who\": UPNs, patterns (*@domain) or @groups of groups.json; \"groups\": the groups they may send to –\n");
            sb.Append("  // also to single members of these groups. Edited in the web admin (page \"Client sending\"); applies immediately.\n");
            sb.Append("  \"rules\": [");
            for (int i = 0; i < rules.Count; i++)
            {
                sb.Append(i == 0 ? "\n" : ",\n");
                sb.Append("    { \"who\": [").Append(string.Join(", ", rules[i].Who.Select(w => JsonSerializer.Serialize(w))))
                  .Append("], \"groups\": [").Append(string.Join(", ", rules[i].Groups.Select(x => JsonSerializer.Serialize(x)))).Append("] }");
            }
            sb.Append(rules.Count > 0 ? "\n  ]\n}\n" : "]\n}\n");
            Backup(_cfg.SendRightsFile);
            WriteAtomic(_cfg.SendRightsFile, sb.ToString());
            Audit(ctx, $"saved client-send.json ({rules.Count} rules)");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- settings
        // inactive clients: how many days without contact before a client is deleted (applies without a restart)
        // GET /api/settings/inactive[?days=N] - the current setting and, for N days (default: the current setting),
        // the clients that would be deleted now (preview while typing).
        // Response: { days, checkedDays, candidates: [ { shortId, identity, machine, status, lastSeen } ] }
        api.MapGet("/settings/inactive", (int? days) =>
        {
            int d = Math.Clamp(days ?? _h.Server.InactiveClientDays, 0, 3650);
            var list = d > 0 ? db.InactiveClients(Protocol.Now - d * 86400_000L) : [];
            return Ok(new
            {
                days = _h.Server.InactiveClientDays,
                checkedDays = d,
                candidates = list.Select(r => new { r.ShortId, r.Identity, r.Machine, r.Status, lastSeen = r.LastSeen ?? r.CreatedAt }),
            });
        });

        // PUT /api/settings/inactive - set inactiveClientDays in server.json (0 = never) and delete the inactive clients at once.
        // Body: InactiveRequest { days }. Response: { ok, deleted: number of clients deleted }.
        api.MapPut("/settings/inactive", (HttpContext ctx, InactiveRequest req) =>
        {
            if (req.Days is not int d || d < 0 || d > 3650) return Bad("Days: 0 (never) to 3650.");
            var text = File.Exists(_cfg.ConfigFile) ? File.ReadAllText(_cfg.ConfigFile) : ServerConfig.DefaultConfigJson;
            // SetTopLevel edits just this one value in the text, so the comments in server.json survive
            var updated = ServerConfig.SetTopLevel(text, "inactiveClientDays", d.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Backup(_cfg.ConfigFile);
            WriteAtomic(_cfg.ConfigFile, updated);
            _h.Server.InactiveClientDays = d;
            Audit(ctx, $"set inactiveClientDays = {d}");
            int deleted = 0;
            // the UDP server's lock: registrations and sessions must not change while clients are deleted
            lock (_h.Server.Gate) deleted = _h.Server.DeleteInactiveClients(Protocol.Now);
            return Ok(new { ok = true, deleted });
        });

        // -------------------------------------------------------------------------- support mail ("Send logfile to support")
        // GET /api/settings/supportmail - the SMTP account the clients use to mail their log. The password is never returned.
        // Response: { configured, host, port, security: starttls|ssl|none, user, hasPassword, from, to }
        api.MapGet("/settings/supportmail", () =>
        {
            var m = _h.Server.SupportMail.Current;
            return Ok(new
            {
                configured = m != null,
                host = m?.Host ?? "", port = m?.Port ?? 587, security = m?.Security ?? SupportMailSettings.SecurityStartTls,
                user = m?.User ?? "", hasPassword = !string.IsNullOrEmpty(m?.Password),
                from = m?.From ?? "", to = m?.To ?? "",
            });
        });

        // PUT /api/settings/supportmail - save the account (stored DPAPI-encrypted; clients get it with their next report to the server).
        // Body: SupportMailRequest (empty password = keep the saved one). Response: { ok: true }; 400 with the validation error.
        api.MapPut("/settings/supportmail", (HttpContext ctx, SupportMailRequest req) =>
        {
            var (s, error) = SupportMailFrom(req);
            if (s is null) return Bad(error!);
            _h.Server.SupportMail.Save(s);
            Audit(ctx, $"set the support mail: {s.Host}:{s.Port} {s.Security}, user {(string.IsNullOrEmpty(s.User) ? "-" : s.User)}, from {s.From} to {s.To}");
            return Ok(new { ok = true });
        });

        // DELETE /api/settings/supportmail - remove the account (clients drop their copy and hide the button). Response: { ok: true }.
        api.MapDelete("/settings/supportmail", (HttpContext ctx) =>
        {
            _h.Server.SupportMail.Clear();
            Audit(ctx, "removed the support mail settings");
            return Ok(new { ok = true });
        });

        // sends a test mail from the server with the values of the form (not saved); a missing password = the saved one
        // POST /api/settings/supportmail/test - Body: SupportMailRequest. Response: { ok: true }; 502 with the SMTP error.
        api.MapPost("/settings/supportmail/test", async (HttpContext ctx, SupportMailRequest req) =>
        {
            var (s, error) = SupportMailFrom(req);
            if (s is null) return Bad(error!);
            // a tiny zip like the one a client sends, so attachment filters on the mail path are tested too
            var zip = new MemoryStream();
            using (var z = new System.IO.Compression.ZipArchive(zip, System.IO.Compression.ZipArchiveMode.Create, true))
            using (var w = new StreamWriter(z.CreateEntry("test.log").Open()))
                w.Write($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} INFO  Test of the support mail from the web admin ({User(ctx)})\r\n");
            try
            {
                await SmtpSender.SendAsync(s, $"Message Router: test of the support mail ({Identity.Machine})",
                    $"Test mail from the Message Router web admin on {Identity.Machine}, sent by {User(ctx)} at {DateTime.Now:yyyy-MM-dd HH:mm:ss}.\n\n" +
                    "Clients send their log file (zipped) to this address with \"Send logfile to support\" in the About window.",
                    [new MailAttachment("test-log.zip", zip.ToArray())], ctx.RequestAborted, timeout: TimeSpan.FromSeconds(40));
            }
            catch (SmtpFailedException ex) { Audit(ctx, $"support mail test to {s.To} failed: {ex.Message}"); return Bad(ex.Message, 502); }
            catch (IOException ex) { Audit(ctx, $"support mail test to {s.To} failed: {ex.Message}"); return Bad(ex.Message, 502); }
            Audit(ctx, $"support mail test sent to {s.To} via {s.Host}:{s.Port}");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- Pushover
        // GET /api/settings/pushover - settings, quota and the users with a key. Neither the token nor a key is returned.
        // Response: { enabled, hasToken, includeText, proxy, problem, quota: { limit, remaining, reset (ms) } | null,
        //             users: [{ upn, forward, minSeverity, since, error }] }
        api.MapGet("/settings/pushover", () =>
        {
            var p = _h.Server.Pushover;
            var c = p.Config;
            return Ok(new
            {
                enabled = c.Enabled, hasToken = !string.IsNullOrEmpty(c.Token), includeText = c.IncludeText, proxy = c.Proxy ?? "", problem = p.Problem,
                quota = p.Quota is { } q ? new { limit = q.Limit, remaining = q.Remaining, reset = q.Reset } : null,
                users = p.Users.Select(u => new { upn = u.Upn, forward = u.User.Forward, minSeverity = u.User.MinSeverity.Upper(), since = u.User.Since, error = u.User.Error }),
            });
        });

        // PUT /api/settings/pushover - Body: PushoverRequest (empty token = keep the saved one). Applies at once.
        api.MapPut("/settings/pushover", (HttpContext ctx, PushoverRequest req) =>
        {
            var c = PushoverFrom(req);
            if (PushoverService.Validate(c) is { } e) return Bad(e);
            _h.Server.Pushover.Save(c);
            Audit(ctx, $"set Pushover: {(c.Enabled ? "on" : "off")}, {(c.IncludeText ? "with" : "without")} message text, proxy {(string.IsNullOrEmpty(c.Proxy) ? "-" : c.Proxy)}{(string.IsNullOrWhiteSpace(req.Token) ? "" : ", new token")}");
            return Ok(new { ok = true });
        });

        // POST /api/settings/pushover/test - checks token and connection with the values of the form (not saved); with
        // userKey also sends a test message to it. Response: { ok: true }; 502 with the error.
        api.MapPost("/settings/pushover/test", async (HttpContext ctx, PushoverRequest req) =>
        {
            var c = PushoverFrom(req) with { Enabled = true };
            if (PushoverService.Validate(c) is { } e) return Bad(e);
            var key = (req.UserKey ?? "").Trim();
            if (key.Length > 0 && !PushoverService.IsKey(key)) return Bad("User key: 30 letters and digits.");
            var error = await _h.Server.Pushover.TestAsync(c, key, ctx.RequestAborted);
            Audit(ctx, $"tested Pushover: {error ?? "ok"}");
            return error is null ? Ok(new { ok = true }) : Bad(error, 502);
        });

        // DELETE /api/settings/pushover/users?upn=... - removes the key of a user. Response: { ok: true }; 404 if there is none.
        api.MapDelete("/settings/pushover/users", (HttpContext ctx, string upn) =>
        {
            if (!_h.Server.Pushover.RemoveUser(upn)) return Bad("This user has no Pushover key.", 404);
            Audit(ctx, $"removed the Pushover key of {upn}");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- daily report
        // GET /api/settings/report - schedule and state of the daily report (see ReportService).
        // Response: { enabled, time: "HH:mm", to, mailConfigured, defaultTo: support mail recipients, lastSent, lastAttempt, lastError }
        api.MapGet("/settings/report", () =>
        {
            var r = _h.Server.Report.Settings;
            var mail = _h.Server.SupportMail.Current;
            return Ok(new
            {
                enabled = r.Enabled, time = r.Time, to = r.To ?? "",
                mailConfigured = mail != null, defaultTo = mail?.To ?? "",
                lastSent = r.LastSent, lastAttempt = r.LastAttempt, lastError = r.LastError,
            });
        });

        // PUT /api/settings/report - Body: ReportRequest { enabled, time: "HH:mm", to (empty = support mail recipients) }.
        // Response: { ok: true }; 400 for a bad time or address. Saved to report.json, applies without a restart.
        api.MapPut("/settings/report", (HttpContext ctx, ReportRequest req) =>
        {
            var time = (req.Time ?? "").Trim();
            if (ReportSettings.CheckTime(time) is { } e) return Bad(e);
            var to = string.Join(", ", SupportMailSettings.SplitAddresses(req.To));
            // reuse the address check of the mail settings: a dummy account that differs only in the recipients
            if (to.Length > 0 && new SupportMailSettings { Host = "x", From = "a@b.c", To = to }.Validate() is { } bad) return Bad(bad);
            _h.Server.Report.Configure(req.Enabled, time, to);
            Audit(ctx, $"set the daily report: {(req.Enabled ? $"on, at {time}" : "off")}, to {(to.Length == 0 ? "the support mail recipients" : to)}");
            return Ok(new { ok = true });
        });

        // the report for the last N hours (default 24), as text, without sending it
        // GET /api/report/preview?hours=N (1..168) - Response: { subject, text }
        api.MapGet("/report/preview", (int? hours) =>
        {
            var now = DateTime.Now;
            var r = _h.Server.Report.Build(now.AddHours(-Math.Clamp(hours ?? 24, 1, 24 * 7)), now);
            return Ok(new { subject = r.Subject, text = r.ToText() });
        });

        // POST /api/report/send - build the report for the last N hours and mail it now. Does not change the schedule
        // (LastSent stays), so the next scheduled report still covers its full period.
        // Body: ReportSendRequest { hours (1..168, default 24), to (empty = configured recipients) }.
        // Response: { ok, subject }; 502 with the mail error.
        api.MapPost("/report/send", async (HttpContext ctx, ReportSendRequest req) =>
        {
            var now = DateTime.Now;
            var r = _h.Server.Report.Build(now.AddHours(-Math.Clamp(req.Hours ?? 24, 1, 24 * 7)), now);
            var error = await _h.Server.Report.SendAsync(r, req.To, false, ctx.RequestAborted);
            Audit(ctx, error is null ? $"sent the report{(string.IsNullOrWhiteSpace(req.To) ? "" : " to " + req.To)}" : $"report not sent: {error}");
            return error is null ? Ok(new { ok = true, subject = r.Subject }) : Bad(error, 502);
        });

        // GET /api/config - server.json as text (comments included), or the default text if the file does not exist.
        // Response: { text, path }
        api.MapGet("/config", () => Ok(new { text = File.Exists(_cfg.ConfigFile) ? File.ReadAllText(_cfg.ConfigFile) : ServerConfig.DefaultConfigJson, path = _cfg.ConfigFile }));

        // PUT /api/config - save server.json, optionally restart the server.
        // Body: ConfigRequest { text, apply (true = restart afterwards) }. Response: { ok, restarting, webPort }.
        // Refused (400) when the text does not load, when it would switch the web admin off, or when web.admins
        // would no longer include the caller. web.admins and inactiveClientDays apply at once, the rest after a restart.
        api.MapPut("/config", (HttpContext ctx, ConfigRequest req) =>
        {
            var text = (req.Text ?? "").Replace("\r\n", "\n");
            ServerConfig test;
            // validate with the real loader: write the text to a throw-away folder and load it from there
            var tmpDir = Path.Combine(Path.GetTempPath(), "mr-cfg-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(tmpDir);
                File.WriteAllText(Path.Combine(tmpDir, "server.json"), text);
                test = ServerConfig.Load(tmpDir);
            }
            catch (Exception ex) when (ex is JsonException or InvalidDataException or FormatException) { return Bad(ex.Message.StartsWith("server.json") ? ex.Message : $"server.json: {ex.Message}"); }
            finally { try { Directory.Delete(tmpDir, true); } catch { } }
            if (test.WebPort == 0) return Bad("web.port 0 would switch off the web admin – do that in the file on the server.");
            if (!IsAdmin(ctx, test.WebAdmins)) return Bad($"web.admins would lock you ({User(ctx)}) out.");
            Backup(_cfg.ConfigFile);
            WriteAtomic(_cfg.ConfigFile, text);
            SetAdmins(test.WebAdmins);   // applies at once, the rest after the restart
            _h.Server.InactiveClientDays = test.InactiveClientDays;
            Audit(ctx, "saved server.json" + (req.Apply ? " and restarted the server" : ""));
            if (req.Apply) RestartSoon();
            return Ok(new { ok = true, restarting = req.Apply, webPort = test.WebPort });
        });

        // POST /api/restart - restart the server inside the running process (ServerHost.RequestRestart). No body. Response: { ok: true }.
        api.MapPost("/restart", (HttpContext ctx) =>
        {
            Audit(ctx, "restarted the server");
            RestartSoon();
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- web admins
        // GET /api/admins - the web.admins entries, resolved, and the caller's own account and groups (to pick from).
        // Response: { entries: [AccountInfo], me: { user, sid, groups: [AccountInfo of type "group"] } }
        api.MapGet("/admins", (HttpContext ctx) =>
        {
            // Login has already ensured a Windows logon, so the cast is safe here
            var wi = (WindowsIdentity)ctx.User.Identity!;
            return Ok(new
            {
                entries = _admins.Select(a => Account(a, wi)),
                me = new
                {
                    user = wi.Name, sid = wi.User?.Value,
                    groups = (wi.Groups ?? []).OfType<SecurityIdentifier>().Select(g => Account(g.Value, wi))
                        .Where(g => g.Type is "group").OrderBy(g => g.Account, StringComparer.OrdinalIgnoreCase).ToList(),
                },
            });
        });

        // GET /api/admins/check?name=X - resolve one candidate entry before it is added to the list.
        // Response: AccountInfo { value, sid, account, type, you }; 404 if not a known account or group.
        api.MapGet("/admins/check", (HttpContext ctx, string? name) =>
        {
            var a = Account((name ?? "").Trim(), (WindowsIdentity)ctx.User.Identity!);
            return a.Sid is null ? Bad($"'{name}' is not a known account or group.", 404) : Ok(a);
        });

        // GET /api/admins/search?q=text - search-as-you-type in Active Directory (at least 2 characters, at most 25 hits).
        // Response: { results: [ { name, display, type } ], error } - an AD failure is reported in "error" with status 200,
        // so the page can show it without a toast.
        api.MapGet("/admins/search", (string? q) =>
        {
            q = (q ?? "").Trim();
            if (q.Length < 2) return Ok(new { results = Array.Empty<object>(), error = (string?)null });
            try { return Ok(new { results = SearchDirectory(q), error = (string?)null }); }
            catch (Exception ex) { return Ok(new { results = Array.Empty<object>(), error = $"Active Directory search not available: {ex.Message}" }); }
        });

        // PUT /api/admins - replace web.admins in server.json; applies at once (no restart).
        // Body: AdminsRequest { entries: [names or SIDs] }. Response: { ok: true }; 400 for unknown entries,
        // 409 when the new list would not include the caller (self lock-out protection).
        api.MapPut("/admins", (HttpContext ctx, AdminsRequest req) =>
        {
            var list = (req.Entries ?? []).Select(e => e.Trim()).Where(e => e.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (list.Count == 0) return Bad("At least one account or group is needed.");
            var unknown = list.Where(e => ResolveAdminEntry(e) is null).ToList();
            if (unknown.Count > 0) return Bad($"Not a known account or group: {string.Join(", ", unknown)}");
            if (!IsAdmin(ctx, list)) return Bad($"This list would lock you ({User(ctx)}) out – keep an entry that includes you.", 409);
            var text = File.Exists(_cfg.ConfigFile) ? File.ReadAllText(_cfg.ConfigFile) : ServerConfig.DefaultConfigJson;
            var updated = ServerConfig.SetWebAdmins(text, list);
            // SetWebAdmins edits the text in place; load the result once to be sure the edit produced exactly this list
            var tmpDir = Path.Combine(Path.GetTempPath(), "mr-cfg-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(tmpDir);
                File.WriteAllText(Path.Combine(tmpDir, "server.json"), updated);
                if (!ServerConfig.Load(tmpDir).WebAdmins.SequenceEqual(list)) return Bad("server.json could not be updated – edit web.admins under Settings.");
            }
            catch (Exception ex) when (ex is JsonException or InvalidDataException) { return Bad($"server.json: {ex.Message}"); }
            finally { try { Directory.Delete(tmpDir, true); } catch { } }
            Backup(_cfg.ConfigFile);
            WriteAtomic(_cfg.ConfigFile, updated);
            SetAdmins(list);
            Audit(ctx, $"saved web.admins: {string.Join(", ", list)}");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- client update
        // GET /api/update - the client update on offer (signed MessageRouter.exe in the update folder) and the online clients by version.
        // Response: { folder, file, version, size, hash, keyId, problem, spreadMinutes, versions: [ { version, count, older, selfUpdate } ] }
        api.MapGet("/update", () =>
        {
            var u = _h.Server.Update;
            var offer = u.Current;
            var online = db.OnlineSessions();
            return Ok(new
            {
                folder = u.Dir,
                file = u.FilePath,
                version = offer?.Version,
                size = offer?.Data.Length ?? 0,
                hash = offer?.Hash,
                keyId = offer?.KeyId,
                problem = u.Problem,
                spreadMinutes = _cfg.ClientUpdateSpreadMinutes,
                // online clients by version: which are current, which will update
                versions = online.GroupBy(s => string.IsNullOrEmpty(s.Version) ? "?" : s.Version)
                                 .Select(g => new
                                 {
                                     version = g.Key,
                                     count = g.Count(),
                                     older = offer != null && AppInfo.IsNewer(offer.Version, g.Key),
                                     // clients before 1.3.0 have no self update (and before 1.2.0 report no version)
                                     selfUpdate = System.Version.TryParse(g.Key, out var v) && v >= new System.Version(1, 3, 0),
                                 })
                                 .OrderByDescending(x => x.count),
            });
        });

        // -------------------------------------------------------------------------- alarm sound
        // GET /api/sound - the alarm sound for CRITICAL messages. Response: { hash, size, ext } (hash null = none set).
        api.MapGet("/sound", () =>
        {
            var (hash, size, ext) = _h.Server.Sound.Info;
            return Ok(new { hash, size, ext });
        });

        // GET /api/sound/file - the sound itself (audio/wav or audio/mpeg) for the player on the Settings page; 404 if none.
        // app.js appends ?h=HASH only to defeat caching; the parameter is ignored here.
        api.MapGet("/sound/file", () =>
        {
            var s = _h.Server.Sound;
            var data = s.Data;
            if (data is null) return Results.NotFound();
            return Results.Bytes(data, s.Info.Ext == "mp3" ? "audio/mpeg" : "audio/wav");
        });

        // PUT /api/sound - upload a new sound. Body: the raw file bytes (not JSON); header X-File-Name: URL-encoded
        // file name (its extension decides .wav / .mp3). Response: { ok: true }; 400 for a wrong type or an invalid file.
        api.MapPut("/sound", async (HttpContext ctx) =>
        {
            var name = ctx.Request.Headers["X-File-Name"].ToString();
            var ext = Path.GetExtension(Uri.UnescapeDataString(name)).ToLowerInvariant();
            if (!SoundStore.Extensions.Contains(ext)) return Bad("Only .wav and .mp3 files.");
            // the upload goes to a temp file first; SoundStore.Set checks it (extension, size) and copies it into the data folder
            var tmp = Path.Combine(Path.GetTempPath(), $"mr-sound-{Guid.NewGuid():N}{ext}");
            try
            {
                await using (var fs = File.Create(tmp)) await ctx.Request.Body.CopyToAsync(fs);
                _h.Server.Sound.Set(tmp);
            }
            catch (ArgumentException ex) { return Bad(ex.Message); }
            finally { try { File.Delete(tmp); } catch { } }
            Audit(ctx, $"set the alarm sound ({name})");
            return Ok(new { ok = true });
        });

        // DELETE /api/sound - remove the sound (clients fall back to their built-in one). Response: { ok: true }.
        api.MapDelete("/sound", (HttpContext ctx) =>
        {
            _h.Server.Sound.Clear();
            Audit(ctx, "removed the alarm sound");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- access list
        // GET /api/access - access.txt with the current DNS resolution of each entry.
        // Response: { enabled, active, entries: [ { value, note, dns, ips, error } ], problems: [invalid lines], myAddress, file }
        api.MapGet("/access", (HttpContext ctx) => Ok(new
        {
            enabled = _access.Enabled, active = _access.Active, entries = _access.Status(), problems = _access.Problems,
            myAddress = Remote(ctx)?.ToString(), file = _cfg.AccessFile,
        }));

        // PUT /api/access - replace access.txt. Body: AccessRequest { enabled, entries: [ { value, note } ] }.
        // Response: { ok: true }; 400 for an invalid entry, 409 when the caller's own address would be locked out.
        api.MapPut("/access", (HttpContext ctx, AccessRequest req) =>
        {
            var entries = new List<AccessList.Entry>();
            foreach (var e in req.Entries ?? [])
            {
                // '#' starts a comment in access.txt and a note must stay on its line - strip both from notes;
                // duplicate values are dropped silently
                var (entry, err) = AccessList.ParseEntry(e.Value ?? "", (e.Note ?? "").Replace("#", "").ReplaceLineEndings(" "));
                if (err != null) return Bad(err);
                if (entry != null && entries.All(x => !x.Value.Equals(entry.Value, StringComparison.OrdinalIgnoreCase))) entries.Add(entry);
            }
            if (!_access.WouldAllow(req.Enabled, entries, Remote(ctx)))
                return Bad($"This list would lock out your own address {Remote(ctx)} – add it first.", 409);
            _access.Save(req.Enabled, entries);
            Audit(ctx, $"saved access.txt ({(req.Enabled ? "on" : "off")}, {entries.Count} entries)");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- log
        // GET /api/log?lines=N - the last N lines of server.log (10..5000, default 300). Response: { lines: [..] }
        api.MapGet("/log", (int? lines) => Ok(new { lines = Tail(_cfg.LogFile, Math.Clamp(lines ?? 300, 10, 5000)) }));
    }

    /// <summary>Replaces the admin list at run time and drops the cached SID lookups, so the new entries are resolved fresh.</summary>
    private void SetAdmins(IReadOnlyList<string> admins)
    {
        _admins = admins;
        _sidCache.Clear();
        _sidFailed.Clear();
        _log.Info($"Web admin: admins are now {DescribeAdmins()}");
    }

    /// <summary>A web.admins entry as the Admins page shows it.</summary>
    /// <param name="Value">The entry as written in web.admins.</param>
    /// <param name="Sid">Its SID, or null when it cannot be resolved.</param>
    /// <param name="Account">"DOMAIN\name" as this server sees the SID, or null.</param>
    /// <param name="Type">"user", "group", "computer", "other" or "unknown".</param>
    /// <param name="You">True when the entry includes the caller (own account or one of the caller's groups).</param>
    public sealed record AccountInfo(string Value, string? Sid, string? Account, string Type, bool You);

    /// <summary>An entry of web.admins (name or SID): its SID, account name on this server, type, and whether it includes the caller.</summary>
    private static AccountInfo Account(string value, WindowsIdentity wi)
    {
        var sid = ResolveAdminEntry(value);
        if (sid is null) return new AccountInfo(value, null, null, "unknown", false);
        var (account, type) = LookupSid(sid);
        bool you = sid == wi.User || new WindowsPrincipal(wi).IsInRole(sid);
        return new AccountInfo(value, sid.Value, account, type, you);
    }

    /// <summary>
    /// SID -&gt; "DOMAIN\name" and account type via the Win32 LookupAccountSid (P/Invoke), because .NET's
    /// SecurityIdentifier.Translate gives the name but not the SID_NAME_USE type.
    /// </summary>
    /// <returns>The account name and "user", "group" (group, alias, well-known group), "computer" or "other"; (null, "unknown") if the lookup fails.</returns>
    private static (string? Account, string Type) LookupSid(SecurityIdentifier sid)
    {
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var name = new StringBuilder(256);
        var domain = new StringBuilder(256);
        int cn = name.Capacity, cd = domain.Capacity;
        if (!LookupAccountSid(null, bytes, name, ref cn, domain, ref cd, out int use)) return (null, "unknown");
        var account = domain.Length > 0 ? $"{domain}\\{name}" : name.ToString();
        // SID_NAME_USE: 1 SidTypeUser, 2 SidTypeGroup, 4 SidTypeAlias (local group), 5 SidTypeWellKnownGroup, 9 SidTypeComputer
        var type = use switch { 1 => "user", 2 or 4 or 5 => "group", 9 => "computer", _ => "other" };
        return (account, type);
    }

    /// <summary>Win32 LookupAccountSidW (advapi32). <paramref name="system"/> null = the local computer (which asks the domain as needed).</summary>
    [System.Runtime.InteropServices.DllImport("advapi32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupAccountSid(string? system, byte[] sid, StringBuilder name, ref int cchName, StringBuilder domain, ref int cchDomain, out int use);

    /// <summary>Users and groups in the server's AD domain whose logon name, name or display name starts with <paramref name="q"/>.</summary>
    /// <remarks>
    /// Runs as the service account against the default naming context of the server's domain (RootDSE). A
    /// "DOMAIN\" prefix in the query is ignored; the rest is escaped for the LDAP filter (RFC 4515) so the
    /// user's input cannot change the filter. Throws when there is no domain or AD is not reachable.
    /// </remarks>
    /// <returns>Up to 25 anonymous objects { name: "DOMAIN\name", display, type }.</returns>
    private static List<object> SearchDirectory(string q)
    {
        // LDAP filter escaping: \ * ( ) NUL -> \xx
        static string Esc(string s) => new(s.SelectMany(c => c switch
        {
            '\\' => "\\5c", '*' => "\\2a", '(' => "\\28", ')' => "\\29", '\0' => "\\00", _ => c.ToString(),
        }).ToArray());
        var e = Esc(q.Contains('\\') ? q[(q.LastIndexOf('\\') + 1)..] : q);
        if (e.Length == 0) return [];
        using var rootDse = new System.DirectoryServices.DirectoryEntry("LDAP://RootDSE");
        var nc = rootDse.Properties["defaultNamingContext"].Value as string ?? throw new InvalidOperationException("no domain");
        using var root = new System.DirectoryServices.DirectoryEntry("LDAP://" + nc);
        using var ds = new System.DirectoryServices.DirectorySearcher(root)
        {
            Filter = $"(&(|(objectCategory=person)(objectCategory=group))(|(sAMAccountName={e}*)(cn={e}*)(displayName={e}*)))",
            SizeLimit = 25,
            ClientTimeout = TimeSpan.FromSeconds(8),
        };
        ds.PropertiesToLoad.AddRange(["objectSid", "displayName", "objectClass"]);
        var list = new List<object>();
        using var results = ds.FindAll();
        foreach (System.DirectoryServices.SearchResult r in results)
        {
            if (r.Properties["objectSid"] is not { Count: > 0 } sp || sp[0] is not byte[] sb) continue;
            var sid = new SecurityIdentifier(sb, 0);
            // name and type through LookupAccountSid, so the result has the same "DOMAIN\name" form as web.admins entries
            var (account, type) = LookupSid(sid);
            if (account is null) continue;
            var display = r.Properties["displayName"] is { Count: > 0 } dp ? dp[0]?.ToString() : null;
            list.Add(new { name = account, display, type });
        }
        return list;
    }

    /// <summary>Valid group name: starts with a letter or digit, then letters, digits, '.', '_', '-'; 1 to 64 characters.</summary>
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
    private static partial Regex GroupName();

    /// <summary>Asks the host to restart the server (fire and forget), one second later so the HTTP response is delivered first.</summary>
    private void RestartSoon() => _ = Task.Run(async () =>
    {
        await Task.Delay(1000).ConfigureAwait(false);   // let the answer reach the browser first
        _h.RequestRestart();
    });

    /// <summary>Keeps the current version of a file as FILE.bak (one generation) before it is overwritten.</summary>
    private static void Backup(string path)
    {
        if (File.Exists(path)) File.Copy(path, path + ".bak", overwrite: true);
    }

    /// <summary>
    /// Writes UTF-8 without BOM to FILE.tmp and then renames it over the file, so the file watchers of the server
    /// never see a half-written file.
    /// </summary>
    private static void WriteAtomic(string path, string text)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, text, new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>
    /// The last <paramref name="lines"/> lines of a text file that the logger may be writing at the same time.
    /// </summary>
    /// <remarks>
    /// Reads only the end of the file, estimating 300 bytes per line, so a big log is not read completely; when the
    /// lines are longer than that, fewer lines than requested come back.
    /// </remarks>
    private static List<string> Tail(string path, int lines)
    {
        if (!File.Exists(path)) return [];
        // shared read: the logger keeps the file open for writing (and may rotate = delete/rename it)
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        long start = Math.Max(0, fs.Length - lines * 300L);
        fs.Seek(start, SeekOrigin.Begin);
        using var sr = new StreamReader(fs, Encoding.UTF8);
        var all = sr.ReadToEnd().Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        if (start > 0 && all.Count > 0) all.RemoveAt(0);   // first line is cut
        if (all.Count > 0 && all[^1].Length == 0) all.RemoveAt(all.Count - 1);
        return all.Count > lines ? all[^lines..] : all;
    }

    // ===================================================================================== certificate
    /// <summary>
    /// The TLS certificate of the web admin:
    /// <list type="number">
    /// <item>web.certificate set in server.json: that certificate (by thumbprint, with private key) from LocalMachine\My or CurrentUser\My.</item>
    /// <item>Otherwise the self-signed certificate stored DPAPI-encrypted (machine scope) in the data folder - reused while it is
    /// valid for more than 30 days and covers all current DNS names.</item>
    /// <item>Otherwise a new self-signed certificate (RSA 2048, 5 years, server authentication) is created and stored.</item>
    /// </list>
    /// </summary>
    /// <exception cref="InvalidOperationException">web.certificate is set but no matching certificate with private key exists.</exception>
    private X509Certificate2 LoadCertificate()
    {
        if (_cfg.WebCertificate is { } thumb)
        {
            foreach (var loc in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
            {
                using var store = new X509Store(StoreName.My, loc);
                store.Open(OpenFlags.ReadOnly);
                var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumb, validOnly: false);
                var c = found.FirstOrDefault(x => x.HasPrivateKey);
                if (c != null) return c;
            }
            throw new InvalidOperationException($"web.certificate {thumb}: no certificate with private key in LocalMachine\\My");
        }

        var names = DnsNames();
        if (File.Exists(_cfg.WebCertFile))
        {
            try
            {
                var c = Import(ProtectedData.Unprotect(File.ReadAllBytes(_cfg.WebCertFile), CertEntropy, DataProtectionScope.LocalMachine));
                // renew when it expires within 30 days, or when the machine got a name the certificate does not cover
                var san = c.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault()?.EnumerateDnsNames().ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
                if (c.NotAfter > DateTime.Now.AddDays(30) && names.All(san.Contains)) return c;
                c.Dispose();
                _log.Info("Web admin: self-signed certificate renewed (expires soon or new names)");
            }
            catch (CryptographicException ex) { _log.Warn($"Web admin: {_cfg.WebCertFile} unreadable ({ex.Message}) - creating a new certificate"); }
        }

        // new self-signed certificate: all DNS names plus the loopback addresses as SANs, end entity, EKU server authentication
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN=Message Router {Identity.Machine}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sanb = new SubjectAlternativeNameBuilder();
        foreach (var n in names) sanb.AddDnsName(n);
        sanb.AddIpAddress(IPAddress.Loopback);
        sanb.AddIpAddress(IPAddress.IPv6Loopback);
        req.CertificateExtensions.Add(sanb.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        // valid from yesterday so a client clock slightly behind does not reject it
        using var created = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddYears(5));
        var pfx = created.Export(X509ContentType.Pkcs12);
        File.WriteAllBytes(_cfg.WebCertFile, ProtectedData.Protect(pfx, CertEntropy, DataProtectionScope.LocalMachine));
        _log.Info($"Web admin: self-signed certificate created for {string.Join(", ", names)}");
        return Import(pfx);
    }

    /// <summary>Loads a PFX with a persisted private key (machine key set when running elevated / as the service, else the user's).</summary>
    private static X509Certificate2 Import(byte[] pfx) =>
        // Windows TLS (SChannel) needs the private key in a key container, not an ephemeral one
        X509CertificateLoader.LoadPkcs12(pfx, null, ServiceControl.IsAdmin() ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet);

    /// <summary>
    /// The names the self-signed certificate must cover: computer name, localhost, the default server name of the
    /// protocol, the FQDN, the machine identity and the extra names of web.names - lower case, without duplicates.
    /// </summary>
    private List<string> DnsNames()
    {
        var names = new List<string> { Environment.MachineName.ToLowerInvariant(), "localhost", Protocol.DefaultServerName };
        try { names.Add(Dns.GetHostEntry("").HostName.ToLowerInvariant()); } catch { }
        if (!string.IsNullOrEmpty(Identity.Machine)) names.Add(Identity.Machine.ToLowerInvariant());
        names.AddRange(_cfg.WebNames.Select(n => n.Trim().ToLowerInvariant()).Where(n => n.Length > 0));
        return names.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    // ===================================================================================== request bodies
    // JSON bodies of the API (camelCase in JSON). All properties are nullable / optional: the endpoints validate and
    // answer with a readable error instead of relying on model binding errors.

    /// <summary>Body of POST /api/send.</summary>
    public sealed class SendRequest
    {
        public string? To { get; set; }
        public string? Title { get; set; }
        public string? Text { get; set; }
        public string? Severity { get; set; }
        public int? Timeout { get; set; }
        public string? Format { get; set; }
        public string? From { get; set; }
    }

    /// <summary>One group in PUT /api/groups; the endpoint trims and normalizes Name and Members in place.</summary>
    public sealed class GroupDto
    {
        public string? Name { get; set; }
        /// <summary>Optional one-line description (max. 200 characters); "" = none.</summary>
        public string? Description { get; set; }
        public List<string>? Members { get; set; }
    }

    /// <summary>Body of PUT /api/groups: the complete new group list.</summary>
    public sealed class GroupsRequest { public List<GroupDto>? Groups { get; set; } }

    /// <summary>One rule of PUT /api/sendrights: who (UPNs, patterns, @groups) may send to which groups.</summary>
    public sealed class SendRuleDto
    {
        public List<string>? Who { get; set; }
        public List<string>? Groups { get; set; }
    }

    /// <summary>Body of PUT /api/settings/inactive (days without contact; 0 = never delete).</summary>
    public sealed class InactiveRequest { public int? Days { get; set; } }

    /// <summary>Body of PUT /api/settings/report.</summary>
    public sealed class ReportRequest
    {
        public bool Enabled { get; set; }
        public string? Time { get; set; }
        public string? To { get; set; }
    }

    /// <summary>Body of POST /api/report/send.</summary>
    public sealed class ReportSendRequest
    {
        public int? Hours { get; set; }
        /// <summary>Empty: the configured recipients.</summary>
        public string? To { get; set; }
    }

    /// <summary>Body of PUT /api/settings/supportmail and POST /api/settings/supportmail/test.</summary>
    public sealed class SupportMailRequest
    {
        public string? Host { get; set; }
        public int? Port { get; set; }
        public string? Security { get; set; }
        public string? User { get; set; }
        /// <summary>Null or empty: keep the saved password (it is never sent to the browser).</summary>
        public string? Password { get; set; }
        /// <summary>True: remove the saved password (an empty Password alone keeps it).</summary>
        public bool ClearPassword { get; set; }
        public string? From { get; set; }
        /// <summary>One or more addresses, separated by commas or semicolons.</summary>
        public string? To { get; set; }
    }

    /// <summary>
    /// Turns the form values into validated <see cref="SupportMailSettings"/>. Password rules: no user -&gt; no
    /// password; ClearPassword -&gt; none; an empty password -&gt; the saved one (the browser never gets it back).
    /// </summary>
    /// <returns>The settings, or null and the validation error.</returns>
    private (SupportMailSettings? Settings, string? Error) SupportMailFrom(SupportMailRequest r)
    {
        var saved = _h.Server.SupportMail.Current;
        var user = (r.User ?? "").Trim();
        var s = new SupportMailSettings
        {
            Host = (r.Host ?? "").Trim(),
            Port = r.Port ?? 0,
            Security = (r.Security ?? "").Trim().ToLowerInvariant(),
            User = user.Length == 0 ? null : user,
            Password = user.Length == 0 || r.ClearPassword ? null : !string.IsNullOrEmpty(r.Password) ? r.Password : saved?.Password,
            From = (r.From ?? "").Trim(),
            To = string.Join(", ", SupportMailSettings.SplitAddresses(r.To)),
        };
        return s.Validate() is { } e ? (null, e) : (s, null);
    }

    /// <summary>Body of PUT /api/settings/pushover and POST /api/settings/pushover/test.</summary>
    public sealed class PushoverRequest
    {
        public bool Enabled { get; set; }
        /// <summary>Null or empty: keep the saved token (it is never sent to the browser).</summary>
        public string? Token { get; set; }
        public bool IncludeText { get; set; } = true;
        public string? Proxy { get; set; }
        /// <summary>Test only: also send a test message to this user key.</summary>
        public string? UserKey { get; set; }
    }

    private PushoverConfig PushoverFrom(PushoverRequest r) => new()
    {
        Enabled = r.Enabled, IncludeText = r.IncludeText, Proxy = (r.Proxy ?? "").Trim(),
        Token = string.IsNullOrWhiteSpace(r.Token) ? _h.Server.Pushover.Config.Token : r.Token.Trim(),
    };

    /// <summary>Body of POST /api/registrations/bulk.</summary>
    public sealed class BulkRequest
    {
        /// <summary>approve, reject or delete.</summary>
        public string? Action { get; set; }
        public List<string>? KeyIds { get; set; }
    }

    /// <summary>Body of PUT /api/sendrights: the complete new rule list.</summary>
    public sealed class SendRightsRequest { public List<SendRuleDto>? Rules { get; set; } }

    /// <summary>Body of PUT /api/config.</summary>
    public sealed class ConfigRequest
    {
        /// <summary>The complete server.json text (JSON with comments).</summary>
        public string? Text { get; set; }
        /// <summary>True: restart the server after saving.</summary>
        public bool Apply { get; set; }
    }

    /// <summary>Body of PUT /api/admins: the new web.admins list (names or SIDs).</summary>
    public sealed class AdminsRequest { public List<string>? Entries { get; set; } }

    /// <summary>One access.txt line: an IP address, a CIDR network or a DNS name, with an optional note.</summary>
    public sealed class AccessEntryDto
    {
        public string? Value { get; set; }
        public string? Note { get; set; }
    }

    /// <summary>Body of PUT /api/access. Enabled = false keeps the entries but lets every address in.</summary>
    public sealed class AccessRequest
    {
        public bool Enabled { get; set; }
        public List<AccessEntryDto>? Entries { get; set; }
    }
}
