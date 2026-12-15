using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>Settings and state of the daily report, kept in report.json in the data folder (applies without a restart).</summary>
public sealed class ReportSettings
{
    public bool Enabled { get; set; }
    /// <summary>Local time of day "HH:mm" at which the report is sent.</summary>
    public string Time { get; set; } = "07:00";
    /// <summary>Recipients (comma separated); empty = the recipients of the support mail.</summary>
    public string? To { get; set; }
    /// <summary>End of the period of the last report sent (the next one starts there).</summary>
    public DateTime? LastSent { get; set; }
    public DateTime? LastAttempt { get; set; }
    public string? LastError { get; set; }

    public static string? CheckTime(string? t) =>
        TimeSpan.TryParseExact(t ?? "", @"hh\:mm", CultureInfo.InvariantCulture, out var ts) && ts < TimeSpan.FromDays(1) ? null : "Time: HH:mm, e.g. 07:00.";

    public TimeSpan TimeOfDay => TimeSpan.ParseExact(Time, @"hh\:mm", CultureInfo.InvariantCulture);
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ReportSettings))]
internal partial class ReportJson : JsonSerializerContext;

/// <summary>
/// Daily statistics mail: what the server did and which problems occurred since the last report, sent with the
/// mail account of "Send logfile to support" at a set time; the web admin can preview it and send it at any time.
/// </summary>
public sealed class ReportService
{
    private static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan MaxPeriod = TimeSpan.FromDays(7);
    private readonly ServerConfig _cfg;
    private readonly Db _db;
    private readonly RouterServer _server;
    private readonly ILog _log;
    private readonly string _path;
    private readonly object _lock = new();
    private readonly SemaphoreSlim _sending = new(1, 1);
    private ReportSettings _settings;

    public ReportService(ServerConfig cfg, Db db, RouterServer server, ILog log)
    {
        _cfg = cfg; _db = db; _server = server; _log = log;
        _path = Path.Combine(cfg.DataDir, "report.json");
        _settings = Load();
    }

    public ReportSettings Settings { get { lock (_lock) return Clone(_settings); } }

    private ReportSettings Load()
    {
        try
        {
            if (File.Exists(_path) && JsonSerializer.Deserialize(File.ReadAllText(_path), ReportJson.Default.ReportSettings) is { } s
                && ReportSettings.CheckTime(s.Time) is null) return s;
        }
        catch (Exception ex) when (ex is IOException or JsonException) { _log.Warn($"Daily report: {_path} not readable ({ex.Message}) - report off"); }
        return new ReportSettings();
    }

    private static ReportSettings Clone(ReportSettings s) =>
        JsonSerializer.Deserialize(JsonSerializer.Serialize(s, ReportJson.Default.ReportSettings), ReportJson.Default.ReportSettings)!;

    private void Save()
    {
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_settings, ReportJson.Default.ReportSettings));
        File.Move(tmp, _path, true);
    }

    /// <summary>Changes enabled / time / recipients (from the web admin).</summary>
    public void Configure(bool enabled, string time, string? to)
    {
        lock (_lock)
        {
            _settings.Enabled = enabled;
            _settings.Time = time;
            _settings.To = string.IsNullOrWhiteSpace(to) ? null : to;
            // a report turned on later starts with the last 24 hours, not with a long-forgotten period
            if (enabled && (_settings.LastSent is null || DateTime.Now - _settings.LastSent > MaxPeriod)) _settings.LastSent = null;
            Save();
        }
    }

    /// <summary>Builds the report for [from, to) from server.log and the database.</summary>
    public Report Build(DateTime from, DateTime to)
    {
        var log = LogStats.Parse(LogStats.ReadLogFiles(_cfg.LogFile, _cfg.LogKeep), from, to);
        var db = DbStats.Read(_db, new DateTimeOffset(from).ToUnixTimeMilliseconds(), new DateTimeOffset(to).ToUnixTimeMilliseconds());
        var problems = new List<string>();
        if (_server.Groups.LoadError is { } g) problems.Add("groups.json: " + g);
        if (_server.SendRights.LoadError is { } r) problems.Add("client-send.json: " + r);
        if (_server.Update.Problem is { } u) problems.Add("client update: " + u);
        return Report.Build(new Report.Input(from, to, Identity.Machine, AppInfo.Version, log, db, _server.Update.Current?.Version,
            _server.SupportMail.Current != null, problems, _cfg.LogLevel <= LogLevel.Info));
    }

    /// <summary>Period of the next scheduled report: since the last one (at most 7 days), else the last 24 hours.</summary>
    public (DateTime From, DateTime To) NextPeriod(DateTime now)
    {
        var last = Settings.LastSent;
        var from = last is { } l && now - l <= MaxPeriod && l < now ? l : now.AddDays(-1);
        return (from, now);
    }

    /// <summary>Address list: the report's own, else the support mail's.</summary>
    public string? Recipients(SupportMailSettings mail) => Settings.To ?? mail.To;

    /// <summary>Sends a report; the error text is returned (and logged) when it fails.</summary>
    public async Task<string?> SendAsync(Report report, string? toOverride, bool scheduled, CancellationToken ct)
    {
        var mail = _server.SupportMail.Current;
        if (mail is null) return "No mail account set (Settings, Send logfile to support).";
        var to = string.IsNullOrWhiteSpace(toOverride) ? Recipients(mail) : toOverride;
        var m = SupportMailSettings.FromJson(mail.ToJson())!;
        m.To = string.Join(", ", SupportMailSettings.SplitAddresses(to));
        if (m.Validate() is { } invalid) return invalid;
        await _sending.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await SmtpSender.SendAsync(m, report.Subject, report.ToText(), [], ct, timeout: TimeSpan.FromSeconds(60), html: report.ToHtml()).ConfigureAwait(false);
            _log.Info($"Daily report sent to {m.To}{(scheduled ? "" : " (on request)")}: {report.Headline}");
            return null;
        }
        catch (Exception ex) when (ex is IOException or SmtpFailedException)
        {
            _log.Warn($"Daily report not sent to {m.To}: {ex.Message}" + (scheduled ? $" - next attempt in {RetryAfter.TotalMinutes:0} min" : ""));
            return ex.Message;
        }
        finally { _sending.Release(); }
    }

    /// <summary>Checks once a minute whether the report is due; a failed one is tried again every 30 minutes.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        try
        {
            do
            {
                try { await TickAsync(DateTime.Now, ct).ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OperationCanceledException) { _log.Error($"Daily report: {ex.Message}"); }
            }
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false));
        }
        catch (OperationCanceledException) { }
    }

    internal bool IsDue(DateTime now)
    {
        var s = Settings;
        if (!s.Enabled) return false;
        var due = now.Date + s.TimeOfDay;
        if (now < due) return false;                                             // not yet today
        if (s.LastSent is { } l && l >= due) return false;                       // today's report is out
        return s.LastAttempt is not { } a || now - a >= RetryAfter || a < due;   // waiting after a failure
    }

    internal async Task TickAsync(DateTime now, CancellationToken ct)
    {
        if (!IsDue(now)) return;
        var (from, to) = NextPeriod(now);
        var error = await SendAsync(Build(from, to), null, true, ct).ConfigureAwait(false);
        lock (_lock)
        {
            _settings.LastAttempt = now;
            _settings.LastError = error;
            if (error is null) _settings.LastSent = to;
            Save();
        }
    }
}
