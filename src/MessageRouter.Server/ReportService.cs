using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using MessageRouter.Shared;

// ReportService.cs - schedule and delivery of the daily report mail (its content: Report.cs).
// Settings and state live in report.json in the data folder. A background loop (RunAsync) checks once a minute
// whether the report is due; it is sent over the SMTP account of "Send logfile to support". The web admin can
// change the settings, preview a report and send one on demand (WebAdmin.cs, /api/settings/report, /api/report/*).
//
// Schedule rules (all in the server's local time):
//   - due once a day at Time, as soon as the clock has passed it (also later that day, e.g. after a restart);
//   - the report covers the period since the end of the last report sent (LastSent), at most 7 days back,
//     else the last 24 hours;
//   - after a failure (LastError) the next try is 30 minutes after the last attempt, until it is sent;
//   - a report sent on demand from the web admin does not change LastSent, so it does not shift the schedule.

namespace MessageRouter.Server;

/// <summary>Settings and state of the daily report, kept in report.json in the data folder (applies without a restart).</summary>
public sealed class ReportSettings
{
    /// <summary>True: the report is sent every day at <see cref="Time"/>.</summary>
    public bool Enabled { get; set; }
    /// <summary>Local time of day "HH:mm" at which the report is sent.</summary>
    public string Time { get; set; } = "07:00";
    /// <summary>Recipients (comma separated); empty = the recipients of the support mail.</summary>
    public string? To { get; set; }
    /// <summary>End of the period of the last report sent (the next one starts there).</summary>
    public DateTime? LastSent { get; set; }
    /// <summary>When the scheduler last tried to send (successful or not); drives the 30 minute retry.</summary>
    public DateTime? LastAttempt { get; set; }
    /// <summary>Error of the last scheduled attempt, null after a success (shown in the web admin).</summary>
    public string? LastError { get; set; }

    /// <summary>Validates a time of day in the form "HH:mm" (00:00 to 23:59).</summary>
    /// <returns>null when valid, else the error text for the web admin.</returns>
    public static string? CheckTime(string? t) =>
        TimeSpan.TryParseExact(t ?? "", @"hh\:mm", CultureInfo.InvariantCulture, out var ts) && ts < TimeSpan.FromDays(1) ? null : "Time: HH:mm, e.g. 07:00.";

    /// <summary><see cref="Time"/> as a time span since midnight; only valid after <see cref="CheckTime"/> accepted Time.</summary>
    public TimeSpan TimeOfDay => TimeSpan.ParseExact(Time, @"hh\:mm", CultureInfo.InvariantCulture);
}

/// <summary>Source-generated JSON (de)serializer for report.json (camelCase, indented, nulls left out).</summary>
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ReportSettings))]
internal partial class ReportJson : JsonSerializerContext;

/// <summary>
/// Daily statistics mail: what the server did and which problems occurred since the last report, sent with the
/// mail account of "Send logfile to support" at a set time; the web admin can preview it and send it at any time.
/// </summary>
public sealed class ReportService
{
    /// <summary>Wait after a failed scheduled send before the next try.</summary>
    private static readonly TimeSpan RetryAfter = TimeSpan.FromMinutes(30);
    /// <summary>Longest period one report covers; an older LastSent is ignored.</summary>
    private static readonly TimeSpan MaxPeriod = TimeSpan.FromDays(7);
    private readonly ServerConfig _cfg;
    private readonly Db _db;
    private readonly RouterServer _server;
    private readonly ILog _log;
    private readonly string _path;
    /// <summary>Guards <see cref="_settings"/> and report.json (web admin requests and the timer loop run in parallel).</summary>
    private readonly object _lock = new();
    /// <summary>One mail at a time: a manual send and the scheduled one must not overlap.</summary>
    private readonly SemaphoreSlim _sending = new(1, 1);
    private ReportSettings _settings;

    /// <summary>Loads report.json (or starts with the report off). Call <see cref="RunAsync"/> to start the schedule.</summary>
    public ReportService(ServerConfig cfg, Db db, RouterServer server, ILog log)
    {
        _cfg = cfg; _db = db; _server = server; _log = log;
        _path = Path.Combine(cfg.DataDir, "report.json");
        _settings = Load();
    }

    /// <summary>A copy of the current settings and state (callers can read it without holding the lock).</summary>
    public ReportSettings Settings { get { lock (_lock) return Clone(_settings); } }

    /// <summary>Reads report.json; a missing, unreadable or invalid file gives default settings (report off).</summary>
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

    /// <summary>Deep copy through a JSON round trip.</summary>
    private static ReportSettings Clone(ReportSettings s) =>
        JsonSerializer.Deserialize(JsonSerializer.Serialize(s, ReportJson.Default.ReportSettings), ReportJson.Default.ReportSettings)!;

    /// <summary>Writes report.json atomically (temp file + rename). Call with <see cref="_lock"/> held.</summary>
    private void Save()
    {
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_settings, ReportJson.Default.ReportSettings));
        File.Move(tmp, _path, true);
    }

    /// <summary>Changes enabled / time / recipients (from the web admin).</summary>
    /// <param name="enabled">Send the report every day.</param>
    /// <param name="time">"HH:mm", already checked with <see cref="ReportSettings.CheckTime"/>.</param>
    /// <param name="to">Recipients, comma separated; empty = the support mail recipients.</param>
    public void Configure(bool enabled, string time, string? to)
    {
        lock (_lock)
        {
            _settings.Enabled = enabled;
            _settings.Time = time;
            _settings.To = string.IsNullOrWhiteSpace(to) ? null : to;
            // a report turned on later starts with the last 24 hours, not with a long-forgotten period
            if (enabled && _settings.LastSent is { } last && DateTime.Now - last > MaxPeriod) _settings.LastSent = null;
            Save();
        }
    }

    /// <summary>Builds the report for [from, to) from server.log and the database.</summary>
    /// <remarks>Reads all rotated log files - this can take a moment with large logs; it is not cached.</remarks>
    /// <param name="from">Start of the period (local time).</param>
    /// <param name="to">End of the period (local time).</param>
    public Report Build(DateTime from, DateTime to)
    {
        var log = LogStats.Parse(LogStats.ReadLogFiles(_cfg.LogFile, _cfg.LogKeep), from, to);
        var db = DbStats.Read(_db, new DateTimeOffset(from).ToUnixTimeMilliseconds(), new DateTimeOffset(to).ToUnixTimeMilliseconds());
        // configuration problems the server knows about, listed under "Needs a look"
        var problems = new List<string>();
        if (_server.Groups.LoadError is { } g) problems.Add("groups.json: " + g);
        if (_server.SendRights.LoadError is { } r) problems.Add("client-send.json: " + r);
        if (_server.Update.Problem is { } u) problems.Add("client update: " + u);
        if (_server.Pushover.Problem is { } p) problems.Add("Pushover: " + p);
        return Report.Build(new Report.Input(from, to, Identity.Machine, AppInfo.Version, log, db, _server.Update.Current?.Version,
            _server.SupportMail.Current != null, problems, _cfg.LogLevel <= LogLevel.Info));
    }

    /// <summary>Period of the next scheduled report: since the last one (at most 7 days), else the last 24 hours.</summary>
    public (DateTime From, DateTime To) NextPeriod(DateTime now)
    {
        var last = Settings.LastSent;
        // continue seamlessly after the last report; a LastSent in the future (clock set back) or older than 7 days is ignored
        var from = last is { } l && now - l <= MaxPeriod && l < now ? l : now.AddDays(-1);
        return (from, now);
    }

    /// <summary>Address list: the report's own, else the support mail's.</summary>
    public string? Recipients(SupportMailSettings mail) => Settings.To ?? mail.To;

    /// <summary>Sends a report; the error text is returned (and logged) when it fails.</summary>
    /// <remarks>
    /// Sends text and HTML parts over the support mail account. Every failure is logged as a warning, a missing
    /// account and invalid recipients included. Does not touch LastSent / LastAttempt -
    /// that is <see cref="TickAsync"/>'s job for scheduled reports.
    /// </remarks>
    /// <param name="report">The built report.</param>
    /// <param name="toOverride">Recipients for this mail only; empty = <see cref="Recipients"/>.</param>
    /// <param name="scheduled">True for the daily send (changes only the log text).</param>
    /// <param name="ct">Cancels waiting for the send slot and the SMTP conversation.</param>
    /// <returns>null on success, else the error text.</returns>
    public async Task<string?> SendAsync(Report report, string? toOverride, bool scheduled, CancellationToken ct)
    {
        var retry = scheduled ? $" - next attempt in {RetryAfter.TotalMinutes:0} min" : "";
        var mail = _server.SupportMail.Current;
        if (mail is null)
        {
            const string NoAccount = "No mail account set (Settings, Send logfile to support).";
            _log.Warn($"Daily report not sent: {NoAccount}{retry}");
            return NoAccount;
        }
        var to = string.IsNullOrWhiteSpace(toOverride) ? Recipients(mail) : toOverride;
        // a copy of the account (JSON round trip) with the report's recipients - the shared settings stay untouched
        var m = SupportMailSettings.FromJson(mail.ToJson())!;
        m.To = string.Join(", ", SupportMailSettings.SplitAddresses(to));
        if (m.Validate() is { } invalid)
        {
            _log.Warn($"Daily report not sent: {invalid}{retry}");
            return invalid;
        }
        await _sending.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await SmtpSender.SendAsync(m, report.Subject, report.ToText(), [], ct, timeout: TimeSpan.FromSeconds(60), html: report.ToHtml()).ConfigureAwait(false);
            _log.Info($"Daily report sent to {m.To}{(scheduled ? "" : " (on request)")}: {report.Headline}");
            return null;
        }
        catch (Exception ex) when (ex is IOException or SmtpFailedException)
        {
            _log.Warn($"Daily report not sent to {m.To}: {ex.Message}{retry}");
            return ex.Message;
        }
        finally { _sending.Release(); }
    }

    /// <summary>Checks once a minute whether the report is due; a failed one is tried again every 30 minutes.</summary>
    /// <remarks>
    /// Runs until <paramref name="ct"/> is cancelled (server stop / restart). The first check happens right away,
    /// so a report missed while the server was down goes out at start. Exceptions of one tick are logged and do
    /// not end the loop.
    /// </remarks>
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

    /// <summary>
    /// True when a scheduled report should be sent at <paramref name="now"/>: enabled, today's time has passed,
    /// no report has been sent today, and no failed attempt within the last 30 minutes (an attempt from before
    /// today's due time does not count). "Sent today" also covers a report that went out before the time was
    /// moved to later in the day, so changing the time never gives a second report on the same day.
    /// </summary>
    internal bool IsDue(DateTime now)
    {
        var s = Settings;
        if (!s.Enabled) return false;
        var due = now.Date + s.TimeOfDay;
        if (now < due) return false;                                             // not yet today
        if (s.LastSent is { } l && (l >= due || l.Date == now.Date)) return false; // today's report is out
        return s.LastAttempt is not { } a || now - a >= RetryAfter || a < due;   // waiting after a failure
    }

    /// <summary>
    /// One scheduler step: when due, builds the report for <see cref="NextPeriod"/>, sends it and records the
    /// attempt. On success LastSent becomes the end of the period, which is the start of the next report.
    /// A report that cannot be built (e.g. a database error) counts as a failed attempt too, so it is retried
    /// after 30 minutes and not every minute.
    /// </summary>
    internal async Task TickAsync(DateTime now, CancellationToken ct)
    {
        if (!IsDue(now)) return;
        var (from, to) = NextPeriod(now);
        Report report;
        string? error;
        try { report = Build(from, to); error = null; }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _log.Error($"Daily report could not be built: {ex.Message} - next attempt in {RetryAfter.TotalMinutes:0} min");
            report = null!;
            error = "Report could not be built: " + ex.Message;
        }
        if (error is null) error = await SendAsync(report, null, true, ct).ConfigureAwait(false);
        lock (_lock)
        {
            _settings.LastAttempt = now;
            _settings.LastError = error;
            if (error is null) _settings.LastSent = to;
            Save();
        }
    }
}
