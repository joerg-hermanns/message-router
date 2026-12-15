using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using MessageRouter.Shared;

// Report.cs - content of the daily report mail (scheduling and sending: ReportService.cs).
//   LogStats : parses server.log (and its rotated copies) for one period - counts events by matching the
//              known log texts, and groups WARN/ERROR lines into "problems" by a normalized text.
//   DbStats  : message, delivery and client numbers from the database for the same period.
//   Report   : builds sections from both and renders them as plain text (preview, text part of the mail)
//              and as HTML with inline styles (mail clients ignore style sheets).
// The log parser depends on the exact wording of log lines written elsewhere (RouterServer, WebAdmin.Audit,
// ServerHost ...): when such a text changes, the matching pattern here must change with it.

namespace MessageRouter.Server;

/// <summary>What server.log says about a period: events counted, warnings and errors grouped.</summary>
/// <remarks>
/// Only INFO lines carry the events (logons, registrations, updates, admin actions): with "logging.level" above INFO
/// most counters stay 0 - the report says so in a note.
/// </remarks>
public sealed class LogStats
{
    /// <summary>Log entries (lines with a timestamp) inside the period; continuation lines are not counted.</summary>
    public int LinesRead { get; set; }
    public int ServerStarts { get; set; }
    public int ServerStops { get; set; }
    /// <summary>"Client online:" lines (a client instance started and logged on).</summary>
    public int ClientLogons { get; set; }
    /// <summary>Distinct UPNs of the client logons.</summary>
    public HashSet<string> Users { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Distinct computers of the client logons.</summary>
    public HashSet<string> Machines { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>"Client back online:" - a known instance came back after a break.</summary>
    public int Reconnects { get; set; }
    /// <summary>"Client signed off:" - a client closed cleanly.</summary>
    public int SignOffs { get; set; }
    /// <summary>Sum of the N of "N client(s) without contact" lines - clients that vanished without signing off.</summary>
    public int LostContact { get; set; }
    /// <summary>"kind identity on machine" of each new registration that waits for approval.</summary>
    public List<string> NewRegistrations { get; } = [];
    public int AutoApproved { get; set; }
    /// <summary>"Key ... now registers as ..." - a known key came back with a different identity.</summary>
    public int IdentityChanges { get; set; }
    public int DeletedInactive { get; set; }
    public Dictionary<string, int> UpdateDownloads { get; } = [];          // version -> downloads
    /// <summary>"who on machine to targets: reason" of each refused send from a tray client.</summary>
    public List<string> SendsRefused { get; } = [];
    /// <summary>The audit lines of the web admin (see WebAdmin.Audit), oldest first.</summary>
    public List<(DateTime At, string Admin, string What)> AdminActions { get; } = [];
    public int SupportMailTests { get; set; }
    /// <summary>Grouped WARN/ERROR lines: errors first, then by count, most frequent first.</summary>
    public List<Problem> Problems { get; } = [];

    /// <summary>
    /// One kind of warning or error: all WARN/ERROR lines whose normalized text (<see cref="Normalize"/>) is equal.
    /// </summary>
    /// <param name="level">"WARN" or "ERROR".</param>
    /// <param name="key">The normalized text, variable parts replaced by *.</param>
    public sealed class Problem(string level, string key)
    {
        public string Level { get; } = level;
        public string Key { get; } = key;
        /// <summary>Number of lines of this kind in the period.</summary>
        public int Count { get; set; }
        public DateTime First { get; set; }
        public DateTime Last { get; set; }
        /// <summary>The most recent line of this kind, as written (cut at 300 characters) - shown in the report.</summary>
        public string Example { get; set; } = "";
    }

    /// <summary>All warning and error lines in the period.</summary>
    public int ProblemCount => Problems.Sum(p => p.Count);
    /// <summary>The error lines in the period.</summary>
    public int ErrorCount => Problems.Where(p => p.Level == "ERROR").Sum(p => p.Count);

    // Line format of FileLog: "yyyy-MM-dd HH:mm:ss LEVEL text" with the level padded to 5 characters.
    // The patterns below match the start of known INFO texts (after the level).
    private static readonly Regex LineRx = new(@"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (DEBUG|INFO |WARN |ERROR) (.*)$", RegexOptions.Compiled);
    private static readonly Regex Online = new(@"^Client online: (\S+) on (\S+) ", RegexOptions.Compiled);
    private static readonly Regex Waiting = new(@"^New (client|sender) waiting for approval: (\S+) \((\S+?),", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex Offline = new(@"^(\d+) client\(s\) without contact", RegexOptions.Compiled);
    private static readonly Regex Update = new(@"^Client update (\S+): download by ", RegexOptions.Compiled);
    private static readonly Regex Refused = new(@"^Client send refused: (\S+) on (\S+) to (.*) - (.*)$", RegexOptions.Compiled);
    private static readonly Regex Admin = new(@"^Web admin (\S+) \(([^)]*)\): (.*)$", RegexOptions.Compiled);

    /// <summary>Reads the log lines (oldest first) that lie in [from, to).</summary>
    /// <remarks>
    /// Each entry is classified by the first matching known text (one counter per line at most). Independently of
    /// that, every WARN/ERROR entry is grouped under "LEVEL + normalized text", so the same warning with different
    /// user names, addresses or numbers counts as one kind with a count, first / last time and the latest example.
    /// </remarks>
    /// <param name="lines">Log lines in time order, e.g. from <see cref="ReadLogFiles"/>.</param>
    /// <param name="from">Start of the period (local time, inclusive).</param>
    /// <param name="to">End of the period (local time, exclusive).</param>
    public static LogStats Parse(IEnumerable<string> lines, DateTime from, DateTime to)
    {
        var st = new LogStats();
        var problems = new Dictionary<string, Problem>();
        foreach (var line in lines)
        {
            var m = LineRx.Match(line);
            if (!m.Success) continue;                                      // continuation of a multi-line entry (stack trace)
            if (!DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var at)
                || at < from || at >= to) continue;
            st.LinesRead++;
            var level = m.Groups[2].Value.Trim();
            var text = m.Groups[3].Value;
            Match x;
            if (text.StartsWith("Message Router Server ") && text.Contains(" listening on ")) st.ServerStarts++;
            else if (text == "Message Router Server stopped") st.ServerStops++;
            else if ((x = Online.Match(text)).Success) { st.ClientLogons++; st.Users.Add(x.Groups[1].Value); st.Machines.Add(x.Groups[2].Value); }
            else if (text.StartsWith("Client back online: ")) st.Reconnects++;
            else if (text.StartsWith("Client signed off: ")) st.SignOffs++;
            else if ((x = Offline.Match(text)).Success) st.LostContact += int.Parse(x.Groups[1].Value, CultureInfo.InvariantCulture);
            else if ((x = Waiting.Match(text)).Success) st.NewRegistrations.Add($"{x.Groups[1].Value.ToLowerInvariant()} {x.Groups[2].Value} on {x.Groups[3].Value}");
            else if (text.StartsWith("New ") && text.Contains(" approved automatically")) st.AutoApproved++;
            else if (text.StartsWith("Key ") && text.Contains(" now registers as ")) st.IdentityChanges++;
            else if (text.StartsWith("Client deleted - no contact")) st.DeletedInactive++;
            else if ((x = Update.Match(text)).Success) st.UpdateDownloads[x.Groups[1].Value] = st.UpdateDownloads.GetValueOrDefault(x.Groups[1].Value) + 1;
            else if ((x = Refused.Match(text)).Success) st.SendsRefused.Add($"{x.Groups[1].Value} on {x.Groups[2].Value} to {x.Groups[3].Value}: {x.Groups[4].Value}");
            else if ((x = Admin.Match(text)).Success)
            {
                st.AdminActions.Add((at, x.Groups[1].Value, x.Groups[3].Value));
                if (x.Groups[3].Value.StartsWith("support mail test")) st.SupportMailTests++;
            }

            // group warnings and errors; the level is part of the key, so a WARN and an ERROR with the same text stay apart
            if (level is "WARN" or "ERROR")
            {
                var key = level + " " + Normalize(text);
                if (!problems.TryGetValue(key, out var p)) problems[key] = p = new Problem(level, Normalize(text)) { First = at };
                p.Count++;
                p.Last = at;
                p.Example = text.Length > 300 ? text[..300] + " ..." : text;
            }
        }
        st.Problems.AddRange(problems.Values.OrderByDescending(p => p.Level == "ERROR").ThenByDescending(p => p.Count));
        return st;
    }

    /// <summary>Text with the variable parts (names, addresses, numbers, ids) replaced by *, so equal problems group.</summary>
    /// <remarks>
    /// Works word by word (split at spaces). A word counts as variable when, without surrounding brackets, commas and
    /// quotes, it contains a digit, '@' (UPN), '\' (DOMAIN\user), '/' (path, CIDR), an inner '.' (host name, file
    /// name, IP), or is a hex string of 8+ characters (key id, hash). Consecutive variable words collapse into one *.
    /// Example: "Client 1a2b3c4d at 10.0.0.5:5000 timed out" -&gt; "Client * at * timed out".
    /// </remarks>
    internal static string Normalize(string text)
    {
        var words = text.Split(' ');
        var sb = new StringBuilder();
        bool lastStar = false;
        foreach (var w in words)
        {
            var core = w.Trim('(', ')', ',', ';', '[', ']', '"', '\'');
            bool variable = core.Length > 0 && (core.Any(char.IsAsciiDigit) || core.Contains('@') || core.Contains('\\') || core.Contains('/')
                || core.TrimEnd('.', ':').Contains('.') || (core.Length >= 8 && core.All(char.IsAsciiHexDigit)));
            if (variable)
            {
                if (!lastStar) sb.Append(sb.Length > 0 ? " *" : "*");
                lastStar = true;
                continue;
            }
            sb.Append(sb.Length > 0 ? " " : "").Append(w);
            lastStar = false;
        }
        return sb.ToString();
    }

    /// <summary>The lines of server.log and its rotated copies (server.log.N ... server.log.1, server.log), oldest first.</summary>
    /// <remarks>
    /// Read with shared access while the logger writes. Each file is read completely before its lines are yielded,
    /// so a rotation during the read cannot mix files. ASCII is enough: the log is plain 7-bit ASCII. A file that
    /// cannot be read is skipped.
    /// </remarks>
    /// <param name="logFile">Path of server.log.</param>
    /// <param name="keep">Number of rotated copies (server.json "logKeep").</param>
    public static IEnumerable<string> ReadLogFiles(string logFile, int keep)
    {
        for (int i = keep; i >= 0; i--)
        {
            var f = i == 0 ? logFile : $"{logFile}.{i}";
            if (!File.Exists(f)) continue;
            List<string> lines = [];
            try
            {
                using var s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var r = new StreamReader(s, Encoding.ASCII);
                while (r.ReadLine() is { } l) lines.Add(l);
            }
            catch (IOException) { }
            foreach (var l in lines) yield return l;
        }
    }
}

/// <summary>Numbers from the database for the report period, and the state at the end of it.</summary>
public sealed class DbStats
{
    /// <summary>Messages created in the period, counted per severity and sender.</summary>
    public List<(string Severity, string Sender, int Count)> Messages { get; init; } = [];
    /// <summary>Recipients of those messages by state (pending, received, confirmed, timeout, expired).</summary>
    public Dictionary<string, int> RecipientStates { get; init; } = [];
    /// <summary>Time from sending to confirmation, per confirmed recipient (ms).</summary>
    public List<long> ConfirmDelaysMs { get; init; } = [];
    /// <summary>Recipients that timed out or never got the message (expired), per user and state.</summary>
    public List<(string Upn, string State, int Count)> Missed { get; init; } = [];
    /// <summary>Client sessions that were alive at some time in the period.</summary>
    public List<SessionRow> ActiveSessions { get; init; } = [];
    /// <summary>Sessions online now (state at the time the report is built, not at the end of the period).</summary>
    public List<SessionRow> OnlineSessions { get; init; } = [];
    /// <summary>Registrations waiting for approval now.</summary>
    public List<Registration> Pending { get; init; } = [];
    public int ApprovedClients { get; init; }
    public int ApprovedSenders { get; init; }

    /// <summary>Collects the numbers for [from, to).</summary>
    /// <param name="db">The server database.</param>
    /// <param name="from">Start of the period, Unix time in ms.</param>
    /// <param name="to">End of the period, Unix time in ms.</param>
    public static DbStats Read(Db db, long from, long to) => new()
    {
        Messages = db.MessageCounts(from, to),
        RecipientStates = db.RecipientStateCounts(from, to),
        ConfirmDelaysMs = db.ConfirmDelays(from, to),
        Missed = db.MissedByUser(from, to),
        ActiveSessions = db.SessionsActiveIn(from, to),
        OnlineSessions = db.OnlineSessions(),
        Pending = db.Registrations(RegStatus.Pending),
        ApprovedClients = db.Registrations(RegStatus.Approved).Count(r => r.Kind == Kinds.Client),
        ApprovedSenders = db.Registrations(RegStatus.Approved).Count(r => r.Kind == Kinds.Sender),
    };
}

/// <summary>The report: sections of key/value rows and tables, rendered as plain text and as HTML.</summary>
public sealed class Report
{
    /// <summary>One section of the report.</summary>
    /// <param name="Title">Section heading.</param>
    /// <param name="Rows">Label / value rows; an empty label continues the previous row (used for lists).</param>
    /// <param name="Head">Column headings of the optional table below the rows.</param>
    /// <param name="Table">Table rows (one string per column); only rendered together with <paramref name="Head"/>.</param>
    /// <param name="Note">Small print under the section, e.g. "only the first 15".</param>
    public sealed record Section(string Title, List<(string Label, string Value)> Rows, string[]? Head = null, List<string[]>? Table = null, string? Note = null);

    /// <summary>Mail subject: date, server and "OK" or the number of points that need a look.</summary>
    public string Subject { get; init; } = "";
    /// <summary>One sentence at the top of the report.</summary>
    public string Headline { get; init; } = "";
    /// <summary>True when something needs a look (the HTML headline box is yellow instead of green).</summary>
    public bool Attention { get; init; }
    public List<Section> Sections { get; } = [];

    /// <summary>Everything <see cref="Build"/> needs, gathered by ReportService.</summary>
    /// <param name="From">Start of the period (local time).</param>
    /// <param name="To">End of the period (local time).</param>
    /// <param name="Server">Server computer name.</param>
    /// <param name="Version">Server version.</param>
    /// <param name="Log">What server.log says about the period.</param>
    /// <param name="Db">What the database says about the period.</param>
    /// <param name="OfferedVersion">Version of the client update on offer, or null.</param>
    /// <param name="SupportMail">True when the support mail account is set.</param>
    /// <param name="ConfigProblems">Load errors of groups.json, client-send.json and the client update.</param>
    /// <param name="InfoLogged">False when logging.level is above INFO, so the log based numbers are incomplete.</param>
    public sealed record Input(DateTime From, DateTime To, string Server, string Version, LogStats Log, DbStats Db,
                               string? OfferedVersion, bool SupportMail, IReadOnlyList<string> ConfigProblems, bool InfoLogged);

    /// <summary>
    /// Builds the report. First a list of points that "need a look" (errors, waiting approvals, missed messages,
    /// configuration problems, restarts, refused sends, outdated clients) - it decides the subject and headline -
    /// then the sections Summary, Messages, (Recipients who missed messages), Clients, (Waiting for approval),
    /// (Client sends refused), Warnings and errors, Web admin changes and Server. Long tables are cut with a note.
    /// </summary>
    public static Report Build(Input i)
    {
        var log = i.Log;
        var db = i.Db;
        int messages = db.Messages.Sum(m => m.Count);
        int st(string s) => db.RecipientStates.GetValueOrDefault(s);
        int recipients = db.RecipientStates.Values.Sum();
        int missed = st(RecipientStates.Expired) + st(RecipientStates.Timeout);
        // online clients older than the update on offer (they should update by themselves soon)
        var outdated = i.OfferedVersion is null ? [] : db.OnlineSessions.Where(s => AppInfo.IsNewer(i.OfferedVersion, s.Version)).ToList();

        // what needs a look, most important first
        var attention = new List<string>();
        if (log.ErrorCount > 0) attention.Add($"{log.ErrorCount} error(s) in server.log");
        if (db.Pending.Count > 0) attention.Add($"{db.Pending.Count} registration(s) waiting for approval");
        if (missed > 0) attention.Add($"{missed} of {recipients} recipient(s) did not get or did not confirm a message");
        foreach (var c in i.ConfigProblems) attention.Add(c);
        // fewer stops than starts = the process ended without logging "stopped" (crash, kill, power loss)
        if (log.ServerStarts > 0)
            attention.Add($"server (re)started {log.ServerStarts} time(s)" +
                          (log.ServerStops < log.ServerStarts ? $", {log.ServerStarts - log.ServerStops} time(s) without a clean stop before" : ""));
        if (log.SendsRefused.Count > 0) attention.Add($"{log.SendsRefused.Count} client send(s) refused");
        if (outdated.Count > 0) attention.Add($"{outdated.Count} online client(s) older than the offered version {i.OfferedVersion}");

        string period = $"{i.From:yyyy-MM-dd HH:mm} - {i.To:yyyy-MM-dd HH:mm}";
        var headline = attention.Count == 0
            ? $"All quiet: {messages} message(s) to {recipients} recipient(s), no problems."
            : $"{messages} message(s), {log.ProblemCount} warning(s)/error(s) - {attention.Count} point(s) need a look.";
        var r = new Report
        {
            Subject = $"Message Router report {i.To:yyyy-MM-dd} ({i.Server}): " +
                      (attention.Count == 0 ? $"OK, {messages} message(s)" : $"{attention.Count} point(s) need a look, {messages} message(s)"),
            Headline = headline,
            Attention = attention.Count > 0,
        };

        r.Sections.Add(new("Summary",
        [
            ("Server", $"{i.Server} (version {i.Version})"),
            ("Period", period),
            // the attention points as a list: label only on the first row
            .. attention.Select((a, n) => (n == 0 ? "Needs a look" : "", a)),
            .. attention.Count == 0 ? [("Needs a look", "nothing")] : Array.Empty<(string, string)>(),
        ], Note: i.InfoLogged ? null : "The log level (server.json logging.level) is above INFO: logons, updates and web admin actions are not in server.log and missing below."));

        // messages
        // sorted, so delays[Count / 2] is the median and delays[^1] the slowest
        var delays = db.ConfirmDelaysMs.OrderBy(x => x).ToList();
        string Dur(long ms) => ms < 60_000 ? $"{ms / 1000} s" : ms < 3_600_000 ? $"{ms / 60_000} min" : $"{ms / 3_600_000.0:0.0} h";
        var msgRows = new List<(string, string)>
        {
            ("Messages", messages.ToString(CultureInfo.InvariantCulture)),
            ("By severity", messages == 0 ? "-" : string.Join(", ", db.Messages.GroupBy(m => m.Severity.ToUpperInvariant())
                .OrderBy(g => Array.IndexOf(["CRITICAL", "HIGH", "MEDIUM", "LOW"], g.Key)).Select(g => $"{g.Key} {g.Sum(x => x.Count)}"))),
            ("Recipients", recipients == 0 ? "-" :
                $"{recipients}: {st(RecipientStates.Confirmed)} confirmed, {st(RecipientStates.Received)} shown (not confirmed yet), " +
                $"{st(RecipientStates.Pending)} still waiting, {st(RecipientStates.Timeout)} timeout, {st(RecipientStates.Expired)} not delivered"),
            // "shown" = reached a screen: confirmed, received or timed out (only expired and still pending did not)
            ("Delivery rate", recipients == 0 ? "-" : $"{100.0 * (recipients - st(RecipientStates.Expired) - st(RecipientStates.Pending)) / recipients:0.#} % shown on a screen"),
            ("Time to confirm", delays.Count == 0 ? "-" : $"median {Dur(delays[delays.Count / 2])}, slowest {Dur(delays[^1])}"),
        };
        var senders = db.Messages.GroupBy(m => m.Sender).Select(g => new[] { g.Key, g.Sum(x => x.Count).ToString(CultureInfo.InvariantCulture) })
            .OrderByDescending(x => int.Parse(x[1], CultureInfo.InvariantCulture)).Take(10).ToList();
        r.Sections.Add(new("Messages", msgRows, senders.Count > 0 ? ["Sender", "Messages"] : null, senders.Count > 0 ? senders : null));
        if (db.Missed.Count > 0)
            r.Sections.Add(new("Recipients who missed messages", [], ["User", "Not delivered", "Timeout"],
                db.Missed.GroupBy(x => x.Upn).Select(g => new[]
                {
                    g.Key, g.Where(x => x.State == RecipientStates.Expired).Sum(x => x.Count).ToString(CultureInfo.InvariantCulture),
                    g.Where(x => x.State == RecipientStates.Timeout).Sum(x => x.Count).ToString(CultureInfo.InvariantCulture),
                }).Take(15).ToList(), db.Missed.Select(x => x.Upn).Distinct().Count() > 15 ? "only the first 15 users" : null));

        // clients
        // versions online, newest first (AppInfo.IsNewer compares version numbers, not strings)
        var versions = db.OnlineSessions.GroupBy(s => s.Version).OrderByDescending(g => g.Key, Comparer<string>.Create((a, b) =>
            AppInfo.IsNewer(a, b) ? 1 : AppInfo.IsNewer(b, a) ? -1 : 0))
            .Select(g => $"{g.Key} x{g.Count()}");
        r.Sections.Add(new("Clients",
        [
            ("Online now", $"{db.OnlineSessions.Count} client(s), {db.OnlineSessions.Select(s => s.Upn).Distinct(StringComparer.OrdinalIgnoreCase).Count()} user(s)"),
            ("Active in the period", $"{db.ActiveSessions.Select(s => s.Upn).Distinct(StringComparer.OrdinalIgnoreCase).Count()} user(s) on " +
                                     $"{db.ActiveSessions.Select(s => s.Machine).Distinct(StringComparer.OrdinalIgnoreCase).Count()} computer(s)"),
            ("Logons", $"{log.ClientLogons} (back online after a break: {log.Reconnects}, signed off: {log.SignOffs}, lost contact: {log.LostContact})"),
            ("Versions online", db.OnlineSessions.Count == 0 ? "-" : string.Join(", ", versions)),
            ("Client update", i.OfferedVersion is null ? "none offered" :
                $"{i.OfferedVersion} offered, {log.UpdateDownloads.GetValueOrDefault(i.OfferedVersion)} download(s) in the period, {outdated.Count} online client(s) still older"),
            ("Registered", $"{db.ApprovedClients} client(s), {db.ApprovedSenders} sender(s) approved; {db.Pending.Count} waiting"),
            ("Registrations", $"{log.NewRegistrations.Count} new waiting, {log.AutoApproved} approved automatically, {log.IdentityChanges} changed identity, {log.DeletedInactive} deleted as inactive"),
        ]));
        if (db.Pending.Count > 0)
            r.Sections.Add(new("Waiting for approval", [], ["Kind", "Identity", "Computer", "Since"],
                db.Pending.OrderBy(p => p.CreatedAt).Take(20).Select(p => new[]
                {
                    p.Kind, p.Identity, p.Machine, DateTimeOffset.FromUnixTimeMilliseconds(p.CreatedAt).LocalDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
                }).ToList()));
        if (log.SendsRefused.Count > 0)
            r.Sections.Add(new("Client sends refused", [], ["Who, to whom, why"], log.SendsRefused.Take(15).Select(x => new[] { x }).ToList(),
                log.SendsRefused.Count > 15 ? $"and {log.SendsRefused.Count - 15} more" : null));

        // problems
        r.Sections.Add(log.Problems.Count == 0
            ? new("Warnings and errors", [("server.log", "none in the period")])
            : new("Warnings and errors", [("server.log", $"{log.ProblemCount} line(s): {log.ErrorCount} error(s), {log.ProblemCount - log.ErrorCount} warning(s), {log.Problems.Count} kind(s)")],
                ["Level", "Count", "Last", "Last message"],
                log.Problems.Take(20).Select(p => new[] { p.Level, p.Count.ToString(CultureInfo.InvariantCulture), p.Last.ToString("MM-dd HH:mm", CultureInfo.InvariantCulture), p.Example }).ToList(),
                log.Problems.Count > 20 ? $"and {log.Problems.Count - 20} more kind(s) - see server.log" : null));

        // web admin (the newest 25 changes)
        r.Sections.Add(log.AdminActions.Count == 0
            ? new("Web admin changes", [("Changes", "none")])
            : new("Web admin changes", [("Changes", $"{log.AdminActions.Count} by {string.Join(", ", log.AdminActions.Select(a => a.Admin).Distinct(StringComparer.OrdinalIgnoreCase))}")],
                ["Time", "Admin", "Change"],
                log.AdminActions.TakeLast(25).Select(a => new[] { a.At.ToString("MM-dd HH:mm", CultureInfo.InvariantCulture), a.Admin, a.What }).ToList(),
                log.AdminActions.Count > 25 ? $"only the last 25 of {log.AdminActions.Count}" : null));

        r.Sections.Add(new("Server",
        [
            ("Starts / stops", $"{log.ServerStarts} / {log.ServerStops}"),
            ("Log lines in the period", log.LinesRead.ToString(CultureInfo.InvariantCulture)),
            ("Support mail", i.SupportMail ? "set (clients can send their log)" : "not set"),
        ]));
        return r;
    }

    // ------------------------------------------------------------------------------------------ rendering
    /// <summary>
    /// Plain text: headline, then each section with an underlined title, aligned "Label: value" rows and a table with
    /// columns padded to their widest cell (at most 60 characters, longer cells cut with "..."; the last column is
    /// never cut or padded). Used for the preview in the web admin and as the text part of the mail.
    /// </summary>
    public string ToText()
    {
        var sb = new StringBuilder();
        sb.Append(Headline).Append("\n\n");
        foreach (var s in Sections)
        {
            sb.Append(s.Title).Append('\n').Append(new string('=', s.Title.Length)).Append('\n');
            int w = s.Rows.Count == 0 ? 0 : s.Rows.Max(x => x.Label.Length) + 2;
            foreach (var (label, value) in s.Rows) sb.Append(label.Length == 0 ? new string(' ', w) : (label + ":").PadRight(w)).Append(value).Append('\n');
            if (s.Table is { Count: > 0 } t && s.Head is { } head)
            {
                if (s.Rows.Count > 0) sb.Append('\n');
                var widths = head.Select((hd, c) => Math.Min(60, Math.Max(hd.Length, t.Max(row => row[c].Length)))).ToArray();
                string Line(string[] cells) => string.Join("  ", cells.Select((v, c) => c == cells.Length - 1 ? v : Cut(v, widths[c]).PadRight(widths[c]))).TrimEnd();
                sb.Append(Line(head)).Append('\n').Append(Line(widths.Select(x => new string('-', x)).ToArray())).Append('\n');
                foreach (var row in t) sb.Append(Line(row)).Append('\n');
            }
            if (s.Note != null) sb.Append("(").Append(s.Note).Append(")\n");
            sb.Append('\n');
        }
        return sb.ToString();
    }

    /// <summary>Cuts <paramref name="v"/> to <paramref name="w"/> characters, ending in "..." when it was longer.</summary>
    private static string Cut(string v, int w) => v.Length <= w ? v : v[..(w - 3)] + "...";

    /// <summary>
    /// HTML part of the mail: the same content as <see cref="ToText"/>, all styles inline (mail clients drop
    /// &lt;style&gt; blocks and external CSS). Every text is HTML-encoded - log lines and user names may contain
    /// anything. ERROR / WARN cells are coloured.
    /// </summary>
    public string ToHtml()
    {
        static string E(string s) => WebUtility.HtmlEncode(s);
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>").Append(E(Subject)).Append("</title></head>")
          .Append("<body style=\"font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1f2933;background:#f5f6f8;margin:0;padding:16px\">")
          .Append("<div style=\"max-width:900px;margin:0 auto\">")
          .Append("<h1 style=\"font-size:20px;margin:0 0 6px\">Message Router report</h1>")
          .Append($"<div style=\"padding:10px 14px;border-radius:8px;margin:10px 0 16px;background:{(Attention ? "#fffbeb;border:1px solid #fcd34d" : "#ecfdf5;border:1px solid #6ee7b7")}\">")
          .Append(E(Headline)).Append("</div>");
        const string td = "padding:5px 10px;border-bottom:1px solid #e3e6ea;vertical-align:top;text-align:left";
        foreach (var s in Sections)
        {
            sb.Append("<h2 style=\"font-size:16px;margin:18px 0 6px\">").Append(E(s.Title)).Append("</h2>")
              .Append("<div style=\"background:#fff;border:1px solid #e3e6ea;border-radius:8px;padding:6px 8px\">");
            if (s.Rows.Count > 0)
            {
                sb.Append("<table style=\"border-collapse:collapse;width:100%\">");
                foreach (var (label, value) in s.Rows)
                    sb.Append($"<tr><th style=\"{td};width:190px;color:#475569;font-weight:600;white-space:nowrap\">").Append(E(label))
                      .Append($"</th><td style=\"{td}\">").Append(E(value)).Append("</td></tr>");
                sb.Append("</table>");
            }
            if (s.Table is { Count: > 0 } t && s.Head is { } head)
            {
                sb.Append("<table style=\"border-collapse:collapse;width:100%;margin-top:6px\"><tr>");
                foreach (var hd in head) sb.Append($"<th style=\"{td};background:#f8fafc;color:#475569;font-size:12px\">").Append(E(hd)).Append("</th>");
                sb.Append("</tr>");
                foreach (var row in t)
                {
                    sb.Append("<tr>");
                    for (int c = 0; c < row.Length; c++)
                    {
                        var style = row[c] == "ERROR" ? ";color:#b91c1c;font-weight:600" : row[c] == "WARN" ? ";color:#b45309;font-weight:600" : "";
                        sb.Append($"<td style=\"{td}{style}{(c < row.Length - 1 ? ";white-space:nowrap" : "")}\">").Append(E(row[c])).Append("</td>");
                    }
                    sb.Append("</tr>");
                }
                sb.Append("</table>");
            }
            if (s.Note != null) sb.Append("<div style=\"color:#6b7280;font-size:12px;padding:6px 10px\">").Append(E(s.Note)).Append("</div>");
            sb.Append("</div>");
        }
        sb.Append("<p style=\"color:#6b7280;font-size:12px;margin-top:18px\">Sent by the Message Router server. Settings: web admin, Settings &rarr; Daily report.</p>")
          .Append("</div></body></html>");
        return sb.ToString();
    }
}
