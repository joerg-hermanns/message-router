using System.Globalization;
using System.Security;
using System.Text;
using System.Text.Json.Nodes;

// RecipientStats.cs - how many messages each user and each group got in the last hour, 8 hours, day, 7, 30 and
// 365 days. Shown on the web admin page "Statistics" and per user or group as a PRTG sensor:
//   GET /monitoring/prtg?token=...&user=anna@hego.intra      six channels "Messages 1 hour" ... "Messages 365 days"
//   GET /monitoring/prtg?token=...&group=it                  the same for a group (with or without @)
//
// A user "got" a message when it was addressed to them (a recipients row) - whether it reached a client or not.
// A group got a message when the sender named it (@group in the recipients of the message, as stored in
// messages.targets); a group inside a group is not counted for the inner group. Counts only cover the history
// that is kept (historyDays, default 365).

namespace MessageRouter.Server;

/// <summary>Messages per user and per group in fixed periods.</summary>
public static class RecipientStats
{
    /// <summary>The periods: key (API), label (web admin, PRTG channel name) and length.</summary>
    public static readonly (string Key, string Label, TimeSpan Span)[] Periods =
    [
        ("1h", "1 hour", TimeSpan.FromHours(1)), ("8h", "8 hours", TimeSpan.FromHours(8)), ("1d", "1 day", TimeSpan.FromDays(1)),
        ("7d", "7 days", TimeSpan.FromDays(7)), ("30d", "30 days", TimeSpan.FromDays(30)), ("365d", "365 days", TimeSpan.FromDays(365)),
    ];

    /// <summary>One user or group with a count per period (same order as <see cref="Periods"/>).</summary>
    public sealed record Row(string Name, long[] Counts);

    /// <summary>
    /// Counts for all users and groups. Lists every known user (registered clients) and every configured group,
    /// also with zero messages, plus users and groups that only appear in the history.
    /// </summary>
    /// <param name="now">Current time, Unix ms.</param>
    public static (List<Row> Users, List<Row> Groups) Collect(Db db, Groups groups, long now)
    {
        var since = Periods.Select(p => now - (long)p.Span.TotalMilliseconds).ToArray();
        var users = new Dictionary<string, long[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var upn in db.KnownUpns()) users[upn] = new long[Periods.Length];
        foreach (var (upn, counts) in db.RecipientCountsSince(since)) users[upn] = counts;

        var grp = new Dictionary<string, long[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in groups.All.Keys) grp[name] = new long[Periods.Length];
        foreach (var (at, targets) in db.TargetsSince(since.Min()))
        {
            // a group named twice in one message counts once
            foreach (var g in GroupsIn(targets))
            {
                if (!grp.TryGetValue(g, out var c)) grp[g] = c = new long[Periods.Length];
                for (int i = 0; i < since.Length; i++) if (at >= since[i]) c[i]++;
            }
        }
        static List<Row> Sorted(Dictionary<string, long[]> d) =>
            d.Select(kv => new Row(kv.Key, kv.Value)).OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
        return (Sorted(users), Sorted(grp));
    }

    /// <summary>Group names (without @) in the stored recipients of a message ("@it, bob@hego.intra" -&gt; it).</summary>
    public static IEnumerable<string> GroupsIn(string targets) =>
        targets.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
               .Where(t => t.StartsWith('@') && t.Length > 1).Select(t => t[1..]).Distinct(StringComparer.OrdinalIgnoreCase);

    /// <summary>PRTG JSON for one user or group: a channel per period; the sensor message is the name.</summary>
    public static string PrtgJson(string name, long[] counts)
    {
        var result = new JsonArray();
        for (int i = 0; i < Periods.Length; i++)
            result.Add(new JsonObject { ["channel"] = "Messages " + Periods[i].Label, ["value"] = counts[i], ["unit"] = "Count" });
        return new JsonObject { ["prtg"] = new JsonObject { ["result"] = result, ["text"] = name } }.ToJsonString();
    }

    /// <summary>The same as <see cref="PrtgJson"/> in PRTG's XML format.</summary>
    public static string PrtgXml(string name, long[] counts)
    {
        var sb = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<prtg>\n");
        for (int i = 0; i < Periods.Length; i++)
            sb.Append($"  <result>\n    <Channel>Messages {Periods[i].Label}</Channel>\n    <Value>{counts[i].ToString(CultureInfo.InvariantCulture)}</Value>\n    <Unit>Count</Unit>\n  </result>\n");
        sb.Append($"  <text>{SecurityElement.Escape(name)}</text>\n</prtg>\n");
        return sb.ToString();
    }
}
