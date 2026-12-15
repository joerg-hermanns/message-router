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

namespace MessageRouter.Server;

/// <summary>
/// Web admin (HTTPS, inside the server process): registrations, clients online, history, sending, groups, settings,
/// alarm sound, access list, log. Who may connect: access.txt (IP addresses, networks, DNS names). Who may log on:
/// Windows authentication (Kerberos / NTLM) and membership in one of the accounts or groups of web.admins.
/// </summary>
internal sealed partial class WebAdmin : IAsyncDisposable
{
    private readonly ServerHost _h;
    private readonly ServerConfig _cfg;
    private readonly ILog _log;
    private readonly AccessList _access;
    private WebApplication? _app;
    private X509Certificate2? _cert;
    private readonly ConcurrentDictionary<string, DateTime> _refusedLogged = new();
    private readonly ConcurrentDictionary<string, SecurityIdentifier?> _sidCache = new(StringComparer.OrdinalIgnoreCase);
    private const string CsrfHeader = "X-MessageRouter";
    private static readonly byte[] CertEntropy = "MessageRouter web certificate v1"u8.ToArray();

    public string? CertificateThumbprint { get; private set; }
    /// <summary>web.admins – changed by the Admins page without a restart.</summary>
    private volatile IReadOnlyList<string> _admins;

    public WebAdmin(ServerHost host)
    {
        _h = host;
        _cfg = host.Config;
        _log = host.Log;
        if (!File.Exists(_cfg.AccessFile)) File.WriteAllText(_cfg.AccessFile, AccessList.DefaultText);
        _access = new AccessList(_cfg.AccessFile, _log);
        _admins = _cfg.WebAdmins;
    }

    public async Task StartAsync()
    {
        _cert = LoadCertificate();
        CertificateThumbprint = _cert.GetCertHashString(HashAlgorithmName.SHA256);
        var b = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory, EnvironmentName = Environments.Production, Args = [],
        });
        b.Logging.ClearProviders();
        b.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = Protocol.MaxSoundSize + 64 * 1024;
            k.Listen(_cfg.WebListen, _cfg.WebPort, l =>
            {
                l.Protocols = HttpProtocols.Http1;   // Windows authentication needs HTTP/1.1 connections
                l.UseHttps(_cert);
            });
        });
        b.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme).AddNegotiate();
        var app = b.Build();
        app.Use(Gate);
        app.UseAuthentication();
        app.Use(Login);
        MapStatic(app);
        MapApi(app);
        await app.StartAsync().ConfigureAwait(false);
        _app = app;
        _log.Info($"Web admin on https://{Identity.Machine}:{_cfg.WebPort}/ - certificate SHA-256 {CertificateThumbprint}, " +
                  $"access list {(_access.Active ? "on" : "OFF")}, admins: {DescribeAdmins()}");
    }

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
    private static IPAddress? Remote(HttpContext ctx) => ctx.Connection.RemoteIpAddress is { } ip ? AccessList.Plain(ip) : null;

    /// <summary>First: only addresses from access.txt; security headers; CSRF check for changes.</summary>
    private async Task Gate(HttpContext ctx, Func<Task> next)
    {
        var ip = Remote(ctx);
        if (!_access.Check(ip))
        {
            var key = ip?.ToString() ?? "?";
            var now = DateTime.UtcNow;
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
            // the browser logs on by itself (Kerberos/NTLM) – so other sites must not be able to send changes:
            // a custom header cannot be set cross-site without CORS, which this server does not allow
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
    private async Task Login(HttpContext ctx, Func<Task> next)
    {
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

    private bool IsAdmin(HttpContext ctx, IEnumerable<string> admins)
    {
        if (ctx.User.Identity is not WindowsIdentity wi) return false;
        var wp = new WindowsPrincipal(wi);
        foreach (var a in admins)
        {
            var sid = _sidCache.GetOrAdd(a.Trim(), name =>
            {
                var r = ResolveAdminEntry(name);
                if (r is null) _log.Warn($"Web admin: web.admins entry '{name}' is not a known account or group");
                return r;
            });
            if (sid is null) continue;
            if (sid == wi.User || wp.IsInRole(sid)) return true;
        }
        return false;
    }

    /// <summary>
    /// Account or group name (or SID) of web.admins → SID. Built-in groups have language-dependent names
    /// ("BUILTIN\Administrators" is "VORDEFINIERT\Administratoren" on German Windows) – their usual names are
    /// mapped to the fixed SID, so the default works on every language.
    /// </summary>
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

    private static string User(HttpContext ctx) => ctx.User.Identity?.Name ?? "?";

    private void Audit(HttpContext ctx, string what) => _log.Info($"Web admin {User(ctx)} ({Remote(ctx)}): {what}");

    // ===================================================================================== static files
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
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private static IResult Ok(object o) => Results.Json(o, Json);
    private static IResult Bad(string error, int status = 400) => Results.Json(new { error }, Json, statusCode: status);

    private void MapApi(WebApplication app)
    {
        var db = _h.Db;
        var api = app.MapGroup("/api");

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

        api.MapGet("/overview", () =>
        {
            var regs = db.Registrations();
            var sessions = db.OnlineSessions();
            long day = Protocol.Now - 86_400_000L;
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

        // -------------------------------------------------------------------------- registrations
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

        api.MapDelete("/registrations/{keyId}", (HttpContext ctx, string keyId) =>
        {
            var r = db.GetRegistration(keyId);
            if (r is null) return Bad("Registration not found.", 404);
            db.DeleteRegistration(r.KeyId);
            Audit(ctx, $"deleted {r.Kind} {r.ShortId} {r.Identity} ({r.Machine})");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- sessions, history
        api.MapGet("/sessions", (bool? all) =>
            Ok((all == true ? db.AllSessions() : db.OnlineSessions()).Select(s => new
            {
                s.InstanceId, s.Upn, s.Machine, s.Port, s.Addresses, s.Observed, s.Version, s.StartedAt, s.LastSeen, s.Online,
            })));

        api.MapGet("/messages", (int? limit, string? user) =>
            Ok(db.History(Math.Clamp(limit ?? 200, 1, 2000), string.IsNullOrWhiteSpace(user) ? null : user.Trim()).Select(m =>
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
            })));

        api.MapGet("/messages/{id}", (string id) =>
        {
            var m = db.GetMessage(id);
            if (m is null) return Bad("Message not found.", 404);
            var q = RouterServer.BuildQueryResult(db, m);
            return Ok(new
            {
                m.Id, m.CreatedAt, m.Sender, m.FromLabel, m.Targets, m.Title, m.Text, m.Format, severity = m.Severity.Upper(),
                timeout = m.TimeoutSec, m.ExpiresAt, q.Recipients,
            });
        });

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

        // -------------------------------------------------------------------------- groups
        api.MapGet("/groups", () =>
        {
            var g = _h.Server.Groups;
            var known = db.KnownUpns();
            return Ok(new
            {
                groups = g.All.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).Select(kv => new
                {
                    name = kv.Key, members = kv.Value, resolved = g.Resolve(["@" + kv.Key], known).Users.ToList(),
                }),
                known = known.Order(StringComparer.OrdinalIgnoreCase),
                error = g.LoadError,
            });
        });

        api.MapPut("/groups", (HttpContext ctx, GroupsRequest req) =>
        {
            var list = req.Groups ?? [];
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var g in list)
            {
                g.Name = (g.Name ?? "").Trim().TrimStart('@');
                if (!GroupName().IsMatch(g.Name)) return Bad($"Group name '{g.Name}': letters, digits, '.', '_' and '-' only (max. 64).");
                if (!names.Add(g.Name)) return Bad($"Group '{g.Name}' exists twice.");
            }
            foreach (var g in list)
            {
                g.Members = (g.Members ?? []).Select(m => m.Trim()).Where(m => m.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                foreach (var m in g.Members)
                {
                    if (m.StartsWith('@')) { if (!names.Contains(m[1..])) return Bad($"Group '{g.Name}': unknown group {m}."); }
                    else if (!m.Contains('@') && !m.Contains('*')) return Bad($"Group '{g.Name}': '{m}' is neither a UPN (user@domain), a pattern with * nor @group.");
                }
            }
            var sb = new StringBuilder();
            sb.Append("{\n  // Groups: name → members. A member is a UPN, a pattern with * (matches the UPNs of approved clients)\n");
            sb.Append("  // or another group \"@name\". Senders address a group as \"@name\". Changes apply immediately (no restart).\n");
            for (int i = 0; i < list.Count; i++)
            {
                var g = list[i];
                sb.Append("  ").Append(JsonSerializer.Serialize(g.Name)).Append(": [")
                  .Append(string.Join(", ", g.Members!.Select(m => JsonSerializer.Serialize(m))))
                  .Append(i < list.Count - 1 ? "],\n" : "]\n");
            }
            sb.Append("}\n");
            Backup(_cfg.GroupsFile);
            WriteAtomic(_cfg.GroupsFile, sb.ToString());
            Audit(ctx, $"saved groups.json ({list.Count} groups)");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- client sending (client-send.json)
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

        api.MapGet("/sendrights/check", (string? upn) =>
        {
            upn = (upn ?? "").Trim();
            if (!upn.Contains('@')) return Bad("UPN expected (user@domain).");
            var a = _h.Server.SendRights.For(upn, db.KnownUpns());
            return Ok(new { upn, canSend = a.CanSend, groups = a.Groups.Keys, users = a.Users });
        });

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

        api.MapPut("/settings/inactive", (HttpContext ctx, InactiveRequest req) =>
        {
            if (req.Days is not int d || d < 0 || d > 3650) return Bad("Days: 0 (never) to 3650.");
            var text = File.Exists(_cfg.ConfigFile) ? File.ReadAllText(_cfg.ConfigFile) : ServerConfig.DefaultConfigJson;
            var updated = ServerConfig.SetTopLevel(text, "inactiveClientDays", d.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Backup(_cfg.ConfigFile);
            WriteAtomic(_cfg.ConfigFile, updated);
            _h.Server.InactiveClientDays = d;
            Audit(ctx, $"set inactiveClientDays = {d}");
            int deleted = 0;
            lock (_h.Server.Gate) deleted = _h.Server.DeleteInactiveClients(Protocol.Now);
            return Ok(new { ok = true, deleted });
        });

        // -------------------------------------------------------------------------- support mail ("Send logfile to support")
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

        api.MapPut("/settings/supportmail", (HttpContext ctx, SupportMailRequest req) =>
        {
            var (s, error) = SupportMailFrom(req);
            if (s is null) return Bad(error!);
            _h.Server.SupportMail.Save(s);
            Audit(ctx, $"set the support mail: {s.Host}:{s.Port} {s.Security}, user {(string.IsNullOrEmpty(s.User) ? "-" : s.User)}, from {s.From} to {s.To}");
            return Ok(new { ok = true });
        });

        api.MapDelete("/settings/supportmail", (HttpContext ctx) =>
        {
            _h.Server.SupportMail.Clear();
            Audit(ctx, "removed the support mail settings");
            return Ok(new { ok = true });
        });

        // sends a test mail from the server with the values of the form (not saved); a missing password = the saved one
        api.MapPost("/settings/supportmail/test", async (HttpContext ctx, SupportMailRequest req) =>
        {
            var (s, error) = SupportMailFrom(req);
            if (s is null) return Bad(error!);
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

        // -------------------------------------------------------------------------- daily report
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

        api.MapPut("/settings/report", (HttpContext ctx, ReportRequest req) =>
        {
            var time = (req.Time ?? "").Trim();
            if (ReportSettings.CheckTime(time) is { } e) return Bad(e);
            var to = string.Join(", ", SupportMailSettings.SplitAddresses(req.To));
            if (to.Length > 0 && new SupportMailSettings { Host = "x", From = "a@b.c", To = to }.Validate() is { } bad) return Bad(bad);
            _h.Server.Report.Configure(req.Enabled, time, to);
            Audit(ctx, $"set the daily report: {(req.Enabled ? $"on, at {time}" : "off")}, to {(to.Length == 0 ? "the support mail recipients" : to)}");
            return Ok(new { ok = true });
        });

        // the report for the last N hours (default 24), as text, without sending it
        api.MapGet("/report/preview", (int? hours) =>
        {
            var now = DateTime.Now;
            var r = _h.Server.Report.Build(now.AddHours(-Math.Clamp(hours ?? 24, 1, 24 * 7)), now);
            return Ok(new { subject = r.Subject, text = r.ToText() });
        });

        api.MapPost("/report/send", async (HttpContext ctx, ReportSendRequest req) =>
        {
            var now = DateTime.Now;
            var r = _h.Server.Report.Build(now.AddHours(-Math.Clamp(req.Hours ?? 24, 1, 24 * 7)), now);
            var error = await _h.Server.Report.SendAsync(r, req.To, false, ctx.RequestAborted);
            Audit(ctx, error is null ? $"sent the report{(string.IsNullOrWhiteSpace(req.To) ? "" : " to " + req.To)}" : $"report not sent: {error}");
            return error is null ? Ok(new { ok = true, subject = r.Subject }) : Bad(error, 502);
        });

        api.MapGet("/config", () => Ok(new { text = File.Exists(_cfg.ConfigFile) ? File.ReadAllText(_cfg.ConfigFile) : ServerConfig.DefaultConfigJson, path = _cfg.ConfigFile }));

        api.MapPut("/config", (HttpContext ctx, ConfigRequest req) =>
        {
            var text = (req.Text ?? "").Replace("\r\n", "\n");
            ServerConfig test;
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

        api.MapPost("/restart", (HttpContext ctx) =>
        {
            Audit(ctx, "restarted the server");
            RestartSoon();
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- web admins
        api.MapGet("/admins", (HttpContext ctx) =>
        {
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

        api.MapGet("/admins/check", (HttpContext ctx, string? name) =>
        {
            var a = Account((name ?? "").Trim(), (WindowsIdentity)ctx.User.Identity!);
            return a.Sid is null ? Bad($"'{name}' is not a known account or group.", 404) : Ok(a);
        });

        api.MapGet("/admins/search", (string? q) =>
        {
            q = (q ?? "").Trim();
            if (q.Length < 2) return Ok(new { results = Array.Empty<object>(), error = (string?)null });
            try { return Ok(new { results = SearchDirectory(q), error = (string?)null }); }
            catch (Exception ex) { return Ok(new { results = Array.Empty<object>(), error = $"Active Directory search not available: {ex.Message}" }); }
        });

        api.MapPut("/admins", (HttpContext ctx, AdminsRequest req) =>
        {
            var list = (req.Entries ?? []).Select(e => e.Trim()).Where(e => e.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (list.Count == 0) return Bad("At least one account or group is needed.");
            var unknown = list.Where(e => ResolveAdminEntry(e) is null).ToList();
            if (unknown.Count > 0) return Bad($"Not a known account or group: {string.Join(", ", unknown)}");
            if (!IsAdmin(ctx, list)) return Bad($"This list would lock you ({User(ctx)}) out – keep an entry that includes you.", 409);
            var text = File.Exists(_cfg.ConfigFile) ? File.ReadAllText(_cfg.ConfigFile) : ServerConfig.DefaultConfigJson;
            var updated = ServerConfig.SetWebAdmins(text, list);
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
        api.MapGet("/sound", () =>
        {
            var (hash, size, ext) = _h.Server.Sound.Info;
            return Ok(new { hash, size, ext });
        });

        api.MapGet("/sound/file", () =>
        {
            var s = _h.Server.Sound;
            var data = s.Data;
            if (data is null) return Results.NotFound();
            return Results.Bytes(data, s.Info.Ext == "mp3" ? "audio/mpeg" : "audio/wav");
        });

        api.MapPut("/sound", async (HttpContext ctx) =>
        {
            var name = ctx.Request.Headers["X-File-Name"].ToString();
            var ext = Path.GetExtension(Uri.UnescapeDataString(name)).ToLowerInvariant();
            if (!SoundStore.Extensions.Contains(ext)) return Bad("Only .wav and .mp3 files.");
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

        api.MapDelete("/sound", (HttpContext ctx) =>
        {
            _h.Server.Sound.Clear();
            Audit(ctx, "removed the alarm sound");
            return Ok(new { ok = true });
        });

        // -------------------------------------------------------------------------- access list
        api.MapGet("/access", (HttpContext ctx) => Ok(new
        {
            enabled = _access.Enabled, active = _access.Active, entries = _access.Status(), problems = _access.Problems,
            myAddress = Remote(ctx)?.ToString(), file = _cfg.AccessFile,
        }));

        api.MapPut("/access", (HttpContext ctx, AccessRequest req) =>
        {
            var entries = new List<AccessList.Entry>();
            foreach (var e in req.Entries ?? [])
            {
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
        api.MapGet("/log", (int? lines) => Ok(new { lines = Tail(_cfg.LogFile, Math.Clamp(lines ?? 300, 10, 5000)) }));
    }

    private void SetAdmins(IReadOnlyList<string> admins)
    {
        _admins = admins;
        _sidCache.Clear();
        _log.Info($"Web admin: admins are now {DescribeAdmins()}");
    }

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

    private static (string? Account, string Type) LookupSid(SecurityIdentifier sid)
    {
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var name = new StringBuilder(256);
        var domain = new StringBuilder(256);
        int cn = name.Capacity, cd = domain.Capacity;
        if (!LookupAccountSid(null, bytes, name, ref cn, domain, ref cd, out int use)) return (null, "unknown");
        var account = domain.Length > 0 ? $"{domain}\\{name}" : name.ToString();
        var type = use switch { 1 => "user", 2 or 4 or 5 => "group", 9 => "computer", _ => "other" };
        return (account, type);
    }

    [System.Runtime.InteropServices.DllImport("advapi32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupAccountSid(string? system, byte[] sid, StringBuilder name, ref int cchName, StringBuilder domain, ref int cchDomain, out int use);

    /// <summary>Users and groups in the server's AD domain whose logon name, name or display name starts with <paramref name="q"/>.</summary>
    private static List<object> SearchDirectory(string q)
    {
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
            var (account, type) = LookupSid(sid);
            if (account is null) continue;
            var display = r.Properties["displayName"] is { Count: > 0 } dp ? dp[0]?.ToString() : null;
            list.Add(new { name = account, display, type });
        }
        return list;
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
    private static partial Regex GroupName();

    private void RestartSoon() => _ = Task.Run(async () =>
    {
        await Task.Delay(1000).ConfigureAwait(false);   // let the answer reach the browser first
        _h.RequestRestart();
    });

    private static void Backup(string path)
    {
        if (File.Exists(path)) File.Copy(path, path + ".bak", overwrite: true);
    }

    private static void WriteAtomic(string path, string text)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, text, new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
    }

    private static List<string> Tail(string path, int lines)
    {
        if (!File.Exists(path)) return [];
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
                var san = c.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault()?.EnumerateDnsNames().ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
                if (c.NotAfter > DateTime.Now.AddDays(30) && names.All(san.Contains)) return c;
                c.Dispose();
                _log.Info("Web admin: self-signed certificate renewed (expires soon or new names)");
            }
            catch (CryptographicException ex) { _log.Warn($"Web admin: {_cfg.WebCertFile} unreadable ({ex.Message}) - creating a new certificate"); }
        }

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
        using var created = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddYears(5));
        var pfx = created.Export(X509ContentType.Pkcs12);
        File.WriteAllBytes(_cfg.WebCertFile, ProtectedData.Protect(pfx, CertEntropy, DataProtectionScope.LocalMachine));
        _log.Info($"Web admin: self-signed certificate created for {string.Join(", ", names)}");
        return Import(pfx);
    }

    private static X509Certificate2 Import(byte[] pfx) =>
        // Windows TLS (SChannel) needs the private key in a key container, not an ephemeral one
        X509CertificateLoader.LoadPkcs12(pfx, null, ServiceControl.IsAdmin() ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet);

    private List<string> DnsNames()
    {
        var names = new List<string> { Environment.MachineName.ToLowerInvariant(), "localhost", Protocol.DefaultServerName };
        try { names.Add(Dns.GetHostEntry("").HostName.ToLowerInvariant()); } catch { }
        if (!string.IsNullOrEmpty(Identity.Machine)) names.Add(Identity.Machine.ToLowerInvariant());
        names.AddRange(_cfg.WebNames.Select(n => n.Trim().ToLowerInvariant()).Where(n => n.Length > 0));
        return names.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    // ===================================================================================== request bodies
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

    public sealed class GroupDto
    {
        public string? Name { get; set; }
        public List<string>? Members { get; set; }
    }

    public sealed class GroupsRequest { public List<GroupDto>? Groups { get; set; } }

    public sealed class SendRuleDto
    {
        public List<string>? Who { get; set; }
        public List<string>? Groups { get; set; }
    }

    public sealed class InactiveRequest { public int? Days { get; set; } }

    public sealed class ReportRequest
    {
        public bool Enabled { get; set; }
        public string? Time { get; set; }
        public string? To { get; set; }
    }

    public sealed class ReportSendRequest
    {
        public int? Hours { get; set; }
        /// <summary>Empty: the configured recipients.</summary>
        public string? To { get; set; }
    }

    public sealed class SupportMailRequest
    {
        public string? Host { get; set; }
        public int? Port { get; set; }
        public string? Security { get; set; }
        public string? User { get; set; }
        /// <summary>Null or empty: keep the saved password (it is never sent to the browser).</summary>
        public string? Password { get; set; }
        public bool ClearPassword { get; set; }
        public string? From { get; set; }
        public string? To { get; set; }
    }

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

    public sealed class SendRightsRequest { public List<SendRuleDto>? Rules { get; set; } }

    public sealed class ConfigRequest
    {
        public string? Text { get; set; }
        public bool Apply { get; set; }
    }

    public sealed class AdminsRequest { public List<string>? Entries { get; set; } }

    public sealed class AccessEntryDto
    {
        public string? Value { get; set; }
        public string? Note { get; set; }
    }

    public sealed class AccessRequest
    {
        public bool Enabled { get; set; }
        public List<AccessEntryDto>? Entries { get; set; }
    }
}
