using System.Globalization;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using MessageRouter.Shared;

// Monitoring.cs - figures for PRTG (or any other monitor that reads JSON / XML), fetched over the web admin port:
//   GET /monitoring/prtg?token=...             PRTG sensor "HTTP Data Advanced" (JSON; &format=xml for XML)
//   GET /monitoring/prtg?token=...&user=upn    messages of one user / group per period (RecipientStats.cs)
//   GET /monitoring/health?token=...           plain JSON with status ok / warning / error (HTTP 503 on error)
// The token can also come as header X-MessageRouter-Token. These two URLs skip the Windows logon (a monitor has
// no Windows account), but not the access list: the PRTG probe must be in access.txt. The token is kept
// encrypted (DPAPI, machine scope) in monitoring.dat in the data folder; no token = the endpoints are off.
//
// The channel "Health" is 0 = OK, 1 = warning, 2 = error, with limits, so the sensor turns yellow / red by itself
// (PRTG takes the limits over when it creates a channel). The sensor message is only that status ("0", "1" or "2");
// what is wrong is shown on the settings page and in /monitoring/health.

namespace MessageRouter.Server;

/// <summary>Current state and figures of the server, as PRTG shows them.</summary>
public sealed class Metrics
{
    public const int Ok = 0, Warning = 1, Error = 2;

    public int Health { get; set; }
    /// <summary>Reasons for an error (sensor red).</summary>
    public List<string> Problems { get; } = [];
    /// <summary>Reasons for a warning (sensor yellow).</summary>
    public List<string> Warnings { get; } = [];
    public string Server { get; set; } = "";
    public string Version { get; set; } = "";
    /// <summary>Time the figures were collected (ISO 8601, local time with offset).</summary>
    public string Collected { get; set; } = "";
    /// <summary>Seconds since the server (re)started.</summary>
    public long UptimeSeconds { get; set; }

    // clients - now
    public int ClientsOnline { get; set; }
    public int UsersOnline { get; set; }
    /// <summary>Online clients in "Silence for ..." (only CRITICAL messages are shown there).</summary>
    public int ClientsSilenced { get; set; }
    /// <summary>Online clients older than the client update on offer (they update themselves soon).</summary>
    public int ClientsOutdated { get; set; }
    public int RegistrationsWaiting { get; set; }
    public int ApprovedClients { get; set; }
    public int ApprovedSenders { get; set; }

    // messages - last 24 hours
    public int Messages24h { get; set; }
    public int Critical24h { get; set; }
    public int High24h { get; set; }
    public int Recipients24h { get; set; }
    public int Confirmed24h { get; set; }
    /// <summary>Recipients whose message expired before it reached a screen.</summary>
    public int NotDelivered24h { get; set; }
    /// <summary>Recipients who saw the message but did not confirm it in time.</summary>
    public int NotConfirmed24h { get; set; }
    /// <summary>Share of the recipients whose message reached a screen, in percent (100 when there were none).</summary>
    public double DeliveryRate24h { get; set; } = 100;
    /// <summary>Median time from sending to confirming, in seconds (0 when nothing was confirmed).</summary>
    public long MedianConfirmSeconds24h { get; set; }
    /// <summary>Recipients waiting for delivery now (offline queue: their client is not online).</summary>
    public int WaitingForDelivery { get; set; }

    // server - last 24 hours / now
    public int ErrorsLogged24h { get; set; }
    public int WarningsLogged24h { get; set; }
    public int SendsRefused24h { get; set; }
    /// <summary>Load errors of groups.json, client-send.json and the client update.</summary>
    public int ConfigProblems { get; set; }
    public int Groups { get; set; }
    public double DatabaseMb { get; set; }

    /// <summary>The PRTG sensor message: only the status, "0" = OK, "1" = warning, "2" = error (since 1.5.17).</summary>
    public string SensorText => Health.ToString(CultureInfo.InvariantCulture);

    /// <summary>State, then what is wrong or a short summary (web admin, /monitoring/health); plain ASCII, max. 2000 characters.</summary>
    public string Text
    {
        get
        {
            var head = Health switch { Error => "Error", Warning => "Warning", _ => "OK" };
            head += Problems.Count + Warnings.Count > 0
                ? ": " + string.Join("; ", Problems.Concat(Warnings))
                : $" - {ClientsOnline} client(s) online, {Messages24h} message(s) in 24 h";
            var s = $"{head} - Message Router {Version} ({Server})";
            return s.Length > 2000 ? s[..2000] : s;
        }
    }
}

/// <summary>
/// The monitoring token (monitoring.dat) and the figures behind /monitoring/prtg and /monitoring/health.
/// </summary>
/// <remarks>
/// Collecting reads the database and the server.log files of the last 24 hours; the result is cached for
/// <see cref="CacheSeconds"/>, so a monitor polling every 30 s (or several sensors) costs little. Thread-safe.
/// </remarks>
internal sealed class Monitoring
{
    public const string FileName = "monitoring.dat";
    /// <summary>Figures are collected again only after this time.</summary>
    public const int CacheSeconds = 25;
    private static readonly byte[] Entropy = "MessageRouter monitoring token v1"u8.ToArray();

    private readonly ServerHost _h;
    private readonly string _path;
    private readonly object _lock = new();
    private string _token = "";
    private (long At, Metrics M)? _cache;

    /// <summary>Loads the token, if any. An unreadable file (other computer, damaged) is logged; monitoring is then off.</summary>
    public Monitoring(ServerHost host)
    {
        _h = host;
        _path = Path.Combine(host.Config.DataDir, FileName);
        try
        {
            if (File.Exists(_path))
                _token = Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(_path), Entropy, DataProtectionScope.LocalMachine)).Trim();
        }
        catch (Exception ex)
        {
            host.Log.Warn($"Monitoring token ({_path}) could not be read: {ex.Message} - create a new one in the web admin");
        }
    }

    /// <summary>The token, "" = monitoring is off.</summary>
    public string Token { get { lock (_lock) return _token; } }

    /// <summary>Creates a new random token (the old one stops working) and stores it.</summary>
    public string NewToken()
    {
        // 24 random bytes, URL-safe base64 without padding: 32 characters
        var t = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        lock (_lock)
        {
            var tmp = _path + ".tmp";
            File.WriteAllBytes(tmp, ProtectedData.Protect(Encoding.UTF8.GetBytes(t), Entropy, DataProtectionScope.LocalMachine));
            File.Move(tmp, _path, true);
            _token = t;
        }
        return t;
    }

    /// <summary>Removes the token: the monitoring endpoints answer 403 from now on.</summary>
    public void SwitchOff()
    {
        lock (_lock)
        {
            if (File.Exists(_path)) File.Delete(_path);
            _token = "";
        }
    }

    /// <summary>True when <paramref name="given"/> is the token (constant-time compare); always false while monitoring is off.</summary>
    public bool Check(string? given)
    {
        var t = Token;
        return t.Length > 0 && given is { Length: > 0 }
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(given), Encoding.UTF8.GetBytes(t));
    }

    /// <summary>The current figures, from the cache if they are younger than <see cref="CacheSeconds"/>.</summary>
    /// <param name="useCache">False = always collect (the web admin preview).</param>
    public Metrics Collect(bool useCache = true)
    {
        lock (_lock)
            if (useCache && _cache is { } c && Environment.TickCount64 - c.At < CacheSeconds * 1000L) return c.M;
        var m = CollectNow();
        lock (_lock) _cache = (Environment.TickCount64, m);
        return m;
    }

    /// <summary>Collects all figures and decides the health. A failure (database unreadable ...) is an error, not an exception.</summary>
    private Metrics CollectNow()
    {
        var now = DateTime.Now;
        var srv = _h.Server;
        var m = new Metrics
        {
            Server = Identity.Machine,
            Version = AppInfo.Version,
            Collected = DateTimeOffset.Now.ToString("yyyy-MM-ddTHH:mm:sszzz", CultureInfo.InvariantCulture),
            UptimeSeconds = (long)(DateTime.UtcNow - srv.StartedAt).TotalSeconds,
        };
        try
        {
            var db = _h.Db;
            long to = Protocol.Now, from = to - 86_400_000L;

            var online = db.OnlineSessions();
            m.ClientsOnline = online.Count;
            m.UsersOnline = online.Select(s => s.Upn).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            m.ClientsSilenced = online.Count(s => srv.SilenceOf(s.InstanceId) != null);
            var offered = srv.Update.Current?.Version;
            m.ClientsOutdated = offered is null ? 0 : online.Count(s => AppInfo.IsNewer(offered, s.Version));
            var regs = db.Registrations();
            m.RegistrationsWaiting = regs.Count(r => r.Status == RegStatus.Pending);
            m.ApprovedClients = regs.Count(r => r.Status == RegStatus.Approved && r.Kind == Kinds.Client);
            m.ApprovedSenders = regs.Count(r => r.Status == RegStatus.Approved && r.Kind == Kinds.Sender);

            var msgs = db.MessageCounts(from, to);
            m.Messages24h = msgs.Sum(x => x.Count);
            m.Critical24h = msgs.Where(x => x.Severity.Equals("critical", StringComparison.OrdinalIgnoreCase)).Sum(x => x.Count);
            m.High24h = msgs.Where(x => x.Severity.Equals("high", StringComparison.OrdinalIgnoreCase)).Sum(x => x.Count);
            var states = db.RecipientStateCounts(from, to);
            int St(string s) => states.GetValueOrDefault(s);
            m.Recipients24h = states.Values.Sum();
            m.Confirmed24h = St(RecipientStates.Confirmed);
            m.NotDelivered24h = St(RecipientStates.Expired);
            m.NotConfirmed24h = St(RecipientStates.Timeout);
            // "reached a screen" = everything but expired and still pending (same as the daily report)
            if (m.Recipients24h > 0)
                m.DeliveryRate24h = Math.Round(100.0 * (m.Recipients24h - St(RecipientStates.Expired) - St(RecipientStates.Pending)) / m.Recipients24h, 1);
            var delays = db.ConfirmDelays(from, to).Order().ToList();
            m.MedianConfirmSeconds24h = delays.Count == 0 ? 0 : delays[delays.Count / 2] / 1000;
            m.WaitingForDelivery = db.OpenRecipients(to).Count(x => x.Rec.State == RecipientStates.Pending);

            var log = LogStats.Parse(LogStats.ReadLogFiles(_h.Config.LogFile, _h.Config.LogKeep), now.AddDays(-1), now);
            m.ErrorsLogged24h = log.ErrorCount;
            m.WarningsLogged24h = log.ProblemCount - log.ErrorCount;
            m.SendsRefused24h = log.SendsRefused.Count;

            var config = new List<string>();
            if (srv.Groups.LoadError is { } g) config.Add("groups.json: " + g);
            if (srv.SendRights.LoadError is { } r) config.Add("client-send.json: " + r);
            if (srv.Update.Problem is { } u) config.Add("client update: " + u);
            if (srv.Pushover.Problem is { } po) config.Add("Pushover: " + po);
            m.ConfigProblems = config.Count;
            m.Groups = srv.Groups.All.Count;
            long bytes = 0;
            foreach (var f in new[] { _h.Config.DbFile, _h.Config.DbFile + "-wal" })
                if (File.Exists(f)) bytes += new FileInfo(f).Length;
            m.DatabaseMb = Math.Round(bytes / 1048576.0, 2);

            // warnings: things an admin should look at, but delivery works
            foreach (var c in config) m.Warnings.Add(Short(c));
            if (m.ErrorsLogged24h > 0) m.Warnings.Add($"{m.ErrorsLogged24h} error(s) in server.log (24 h)");
            if (m.RegistrationsWaiting > 0) m.Warnings.Add($"{m.RegistrationsWaiting} registration(s) waiting for approval");
        }
        catch (Exception ex)
        {
            m.Problems.Add("figures could not be collected: " + Short(ex.Message));
        }
        m.Health = m.Problems.Count > 0 ? Metrics.Error : m.Warnings.Count > 0 ? Metrics.Warning : Metrics.Ok;
        return m;
    }

    /// <summary>One line, at most 200 characters (for the problem and warning texts).</summary>
    private static string Short(string s)
    {
        s = s.ReplaceLineEndings(" ");
        return s.Length > 200 ? s[..200] + "..." : s;
    }

    // ------------------------------------------------------------------------------------------- PRTG format
    /// <summary>One PRTG channel: name, value, unit and the optional fields (limits, custom unit ...), in file order.</summary>
    public sealed record Channel(string Name, double Value, string Unit = "Count", params (string Key, object Value)[] Extra)
    {
        /// <summary>True when the value is shown with decimals.</summary>
        public bool IsFloat { get; init; }
    }

    /// <summary>The channels of the sensor, Health first. Limits make PRTG turn the sensor yellow / red by itself.</summary>
    public static List<Channel> Channels(Metrics m)
    {
        static (string, object)[] Warn() => [("limitmode", 1), ("limitmaxwarning", 0)];
        return
        [
            new("Health", m.Health, "Custom", ("customunit", "0=OK 1=Warn 2=Err"), ("limitmode", 1), ("limitmaxwarning", 0), ("limitmaxerror", 1),
                ("limitwarningmsg", "Message Router needs attention"), ("limiterrormsg", "Message Router has a problem")),
            new("Uptime", m.UptimeSeconds, "TimeSeconds"),
            new("Clients online", m.ClientsOnline),
            new("Users online", m.UsersOnline),
            new("Clients silenced", m.ClientsSilenced),
            new("Clients outdated", m.ClientsOutdated),
            new("Registrations waiting", m.RegistrationsWaiting, "Count", Warn()),
            new("Approved clients", m.ApprovedClients),
            new("Approved senders", m.ApprovedSenders),
            new("Messages 24h", m.Messages24h),
            new("Critical messages 24h", m.Critical24h),
            new("High messages 24h", m.High24h),
            new("Recipients 24h", m.Recipients24h),
            new("Confirmed 24h", m.Confirmed24h),
            new("Not delivered 24h", m.NotDelivered24h),
            new("Not confirmed 24h", m.NotConfirmed24h),
            new("Delivery rate 24h", m.DeliveryRate24h, "Percent") { IsFloat = true },
            new("Median time to confirm 24h", m.MedianConfirmSeconds24h, "TimeSeconds"),
            new("Waiting for delivery", m.WaitingForDelivery),
            new("Errors logged 24h", m.ErrorsLogged24h, "Count", Warn()),
            new("Warnings logged 24h", m.WarningsLogged24h),
            new("Client sends refused 24h", m.SendsRefused24h),
            new("Configuration problems", m.ConfigProblems, "Count", Warn()),
            new("Groups", m.Groups),
            new("Database size", m.DatabaseMb, "Custom", ("customunit", "MB")) { IsFloat = true },
        ];
    }

    /// <summary>The PRTG JSON: <c>{ "prtg": { "result": [ channels ], "text": "..." } }</c>.</summary>
    public static string PrtgJson(Metrics m)
    {
        var result = new JsonArray();
        foreach (var c in Channels(m))
        {
            var o = new JsonObject { ["channel"] = c.Name, ["value"] = c.IsFloat ? JsonValue.Create(c.Value) : JsonValue.Create((long)c.Value), ["unit"] = c.Unit };
            if (c.IsFloat) { o["float"] = 1; o["decimalmode"] = "All"; }
            foreach (var (k, v) in c.Extra) o[k] = JsonValue.Create(v);
            result.Add(o);
        }
        return new JsonObject { ["prtg"] = new JsonObject { ["result"] = result, ["text"] = m.SensorText } }.ToJsonString();
    }

    /// <summary>A PRTG error answer (sensor shows the text as error).</summary>
    public static string PrtgError(string text) => new JsonObject { ["prtg"] = new JsonObject { ["error"] = 1, ["text"] = text } }.ToJsonString();

    /// <summary>XML element names of the channel fields (PRTG's XML is case-sensitive).</summary>
    private static readonly Dictionary<string, string> XmlNames = new()
    {
        ["customunit"] = "CustomUnit", ["limitmode"] = "LimitMode", ["limitmaxwarning"] = "LimitMaxWarning", ["limitmaxerror"] = "LimitMaxError",
        ["limitwarningmsg"] = "LimitWarningMsg", ["limiterrormsg"] = "LimitErrorMsg",
    };

    /// <summary>The same as <see cref="PrtgJson"/> in PRTG's XML format.</summary>
    public static string PrtgXml(Metrics m)
    {
        static string F(object v) => v is double d ? d.ToString("0.##", CultureInfo.InvariantCulture) : Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
        var sb = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<prtg>\n");
        foreach (var c in Channels(m))
        {
            sb.Append("  <result>\n");
            sb.Append($"    <Channel>{SecurityElement.Escape(c.Name)}</Channel>\n");
            sb.Append($"    <Value>{(c.IsFloat ? F(c.Value) : F((long)c.Value))}</Value>\n");
            sb.Append($"    <Unit>{c.Unit}</Unit>\n");
            if (c.IsFloat) sb.Append("    <Float>1</Float>\n    <DecimalMode>All</DecimalMode>\n");
            foreach (var (k, v) in c.Extra) sb.Append($"    <{XmlNames[k]}>{SecurityElement.Escape(F(v))}</{XmlNames[k]}>\n");
            sb.Append("  </result>\n");
        }
        sb.Append($"  <text>{m.SensorText}</text>\n</prtg>\n");
        return sb.ToString();
    }

    /// <summary>Plain JSON (not PRTG-specific), e.g. for Uptime Kuma or scripts: status, reasons and all figures.</summary>
    public static object HealthJson(Metrics m) => new
    {
        status = m.Health switch { Metrics.Error => "error", Metrics.Warning => "warning", _ => "ok" },
        problems = m.Problems, warnings = m.Warnings, text = m.Text,
        m.Server, m.Version, m.Collected, m.UptimeSeconds,
        m.ClientsOnline, m.UsersOnline, m.ClientsSilenced, m.ClientsOutdated, m.RegistrationsWaiting, m.ApprovedClients, m.ApprovedSenders,
        m.Messages24h, m.Critical24h, m.High24h, m.Recipients24h, m.Confirmed24h, m.NotDelivered24h, m.NotConfirmed24h,
        m.DeliveryRate24h, m.MedianConfirmSeconds24h, m.WaitingForDelivery,
        m.ErrorsLogged24h, m.WarningsLogged24h, m.SendsRefused24h, m.ConfigProblems, m.Groups, m.DatabaseMb,
    };
}
