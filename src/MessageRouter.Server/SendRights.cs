// SendRights.cs - who may send messages from the tray client, and to whom (client-send.json).
// Senders (mrsend) are not affected: an approved sender may send to anybody.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// Which logged-on users may send messages from the client (tray menu "Send message …"), and to which groups:
/// client-send.json in the data folder, re-read automatically when it changes.
/// <code>
/// { "rules": [ { "who": ["@it", "max@hego.de", "*@hego.de"], "groups": ["oncall", "all"] } ] }
/// </code>
/// "who": UPNs, *-patterns or @groups of groups.json. "groups": the groups these users may send to. A client sends to
/// those groups – or to single users who are members of one of them, never to anybody else.
/// </summary>
public sealed class SendRights
{
    private readonly string _path;
    private readonly Groups _groups;
    /// <summary>Last write time of the file when it was last read.</summary>
    private DateTime _stamp = DateTime.MinValue;
    private List<Rule> _rules = [];
    private readonly object _lock = new();
    /// <summary>Error of the last read of client-send.json, or null; the previous rules stay in use meanwhile.</summary>
    public string? LoadError { get; private set; }

    /// <summary>One rule of client-send.json.</summary>
    /// <param name="Who">Users the rule applies to: UPNs, *-patterns or @groups.</param>
    /// <param name="Groups">Group names (without "@") these users may send to.</param>
    public sealed record Rule(List<string> Who, List<string> Groups);

    /// <summary>What one user may do: the groups (with their members) and the single users allowed as targets.</summary>
    /// <param name="Groups">Allowed groups (name as written in groups.json) with their resolved members.</param>
    /// <param name="Users">Union of all members: the single users that may be addressed directly.</param>
    public sealed record Allowed(SortedDictionary<string, List<string>> Groups, SortedSet<string> Users)
    {
        /// <summary>True when the user may send at all (at least one allowed group).</summary>
        public bool CanSend => Groups.Count > 0;

        /// <summary>Changes when the rights change - the client fetches the details only then.</summary>
        /// <remarks>
        /// First 16 hex characters of a SHA-256 over the sorted groups and members, so it also changes when the
        /// members of a group change (new approved client matching a pattern). "" when the user cannot send.
        /// </remarks>
        public string Hash
        {
            get
            {
                if (!CanSend) return "";
                var sb = new StringBuilder();
                foreach (var (g, m) in Groups) sb.Append(g).Append(':').AppendJoin(',', m).Append(';');
                return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())))[..16];
            }
        }
    }

    /// <param name="path">Path of client-send.json.</param>
    /// <param name="groups">The groups the rules refer to.</param>
    public SendRights(string path, Groups groups) { _path = path; _groups = groups; }

    /// <summary>The current rules, up to date with the file.</summary>
    public IReadOnlyList<Rule> Rules
    {
        get { Refresh(); lock (_lock) return _rules; }
    }

    /// <summary>Re-reads client-send.json if its last write time changed (same scheme as <see cref="Groups.Refresh"/>).</summary>
    public void Refresh()
    {
        lock (_lock)
        {
            var stamp = File.Exists(_path) ? File.GetLastWriteTimeUtc(_path) : DateTime.MinValue;
            if (stamp == _stamp) return;
            _stamp = stamp;
            try
            {
                _rules = Parse(JsonConfig.Load(_path));
                LoadError = null;
            }
            catch (Exception ex)
            {
                LoadError = $"client-send.json: {ex.Message}";   // keep the last good rules
            }
        }
    }

    /// <summary>
    /// Reads the "rules" array. "who" and "groups" may each be an array or a single string with several entries
    /// separated by , ; or blanks. Non-object entries are ignored; a missing file gives no rules (nobody may send).
    /// </summary>
    public static List<Rule> Parse(JsonObject? o)
    {
        var list = new List<Rule>();
        if (o?["rules"] is not JsonArray rules) return list;
        foreach (var r in rules.OfType<JsonObject>())
        {
            static List<string> Strs(JsonNode? n) => n switch
            {
                JsonArray a => a.Select(x => x?.ToString().Trim() ?? "").Where(x => x.Length > 0).ToList(),
                JsonValue v => Groups.SplitTargets(v.ToString()).ToList(),
                _ => [],
            };
            list.Add(new Rule(Strs(r["who"]), Strs(r["groups"]).Select(g => g.TrimStart('@')).ToList()));
        }
        return list;
    }

    /// <summary>Errors of a rule set (unknown groups, invalid entries) – used before saving from the web admin.</summary>
    public static List<string> Validate(IEnumerable<Rule> rules, IReadOnlyDictionary<string, List<string>> groups)
    {
        var errors = new List<string>();
        int i = 0;
        foreach (var r in rules)
        {
            i++;
            if (r.Who.Count == 0) errors.Add($"rule {i}: nobody in \"who\"");
            if (r.Groups.Count == 0) errors.Add($"rule {i}: no group in \"groups\"");
            foreach (var w in r.Who)
            {
                if (w.StartsWith('@')) { if (!groups.ContainsKey(w[1..])) errors.Add($"rule {i}: unknown group {w}"); }
                else if (!w.Contains('@')) errors.Add($"rule {i}: '{w}' is neither a UPN, a pattern like *@domain nor an @group");
            }
            foreach (var g in r.Groups.Where(g => !groups.ContainsKey(g)))
                errors.Add($"rule {i}: unknown group @{g}");
        }
        return errors;
    }

    /// <summary>The rights of <paramref name="upn"/>: allowed groups (resolved members) and allowed single users.</summary>
    /// <param name="upn">The user asking.</param>
    /// <param name="knownUpns">UPNs of approved clients (for patterns in "who" and in the groups).</param>
    /// <remarks>All rules that match the user add up. Groups that do not exist (any more) are skipped.</remarks>
    public Allowed For(string upn, IReadOnlyCollection<string> knownUpns)
    {
        var groups = new SortedDictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var users = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        // the user himself counts as known, so a "who" pattern like *@domain matches him even before the
        // KnownUpns cache has caught up with his approval
        var known = knownUpns.Contains(upn, StringComparer.OrdinalIgnoreCase) ? knownUpns : [.. knownUpns, upn];
        var all = _groups.All;
        foreach (var rule in Rules)
        {
            if (!_groups.Resolve(rule.Who, known).Users.Contains(upn)) continue;
            foreach (var g in rule.Groups)
            {
                if (groups.ContainsKey(g) || !all.ContainsKey(g)) continue;
                // key: the group name as spelled in groups.json (shown in the client), not as in the rule
                var members = _groups.Resolve(["@" + g], known).Users.ToList();
                groups[all.Keys.First(k => k.Equals(g, StringComparison.OrdinalIgnoreCase))] = members;
                users.UnionWith(members);
            }
        }
        return new Allowed(groups, users);
    }

    /// <summary>
    /// One page of the rights for <see cref="RightsMsg"/>: the entries (one per group member, one for a group without
    /// members) from <paramref name="offset"/> on, as many as fit into <paramref name="budget"/> bytes of names - at
    /// least one, so every page makes progress.
    /// </summary>
    /// <returns>The groups of this page (in order, members split across pages as needed) and the offset of the next
    /// page, 0 when this page reaches the end.</returns>
    public static (List<(string Group, List<string> Members)> Groups, int Next) Page(Allowed allowed, int offset, int budget)
    {
        var entries = allowed.Groups.SelectMany(g => g.Value.Count == 0
            ? [(g.Key, (string?)null)]
            : g.Value.Select(m => (g.Key, (string?)m))).ToList();
        var page = new List<(string Group, List<string> Members)>();
        int i = Math.Max(0, offset), used = 0;
        for (; i < entries.Count; i++)
        {
            var (group, member) = entries[i];
            bool newGroup = page.Count == 0 || !page[^1].Group.Equals(group, StringComparison.OrdinalIgnoreCase);
            // JSON overhead estimated: ~30 bytes per group object, quotes and comma per member
            int cost = (member?.Length + 3 ?? 0) + (newGroup ? group.Length + 30 : 0);
            if (used > 0 && used + cost > budget) break;
            used += cost;
            if (newGroup) page.Add((group, []));
            if (member != null) page[^1].Members.Add(member);
        }
        return (page, i < entries.Count ? i : 0);
    }

    /// <summary>Null when every target is allowed, else the reason.</summary>
    /// <remarks>
    /// Allowed: "@group" of an allowed group, or a single UPN that is a member of one. Patterns are always
    /// refused (they could reach users outside the allowed groups).
    /// </remarks>
    public static string? Check(Allowed allowed, IEnumerable<string> targets)
    {
        if (!allowed.CanSend) return "you are not allowed to send messages";
        var bad = new List<string>();
        foreach (var t in targets.SelectMany(Groups.SplitTargets))
        {
            if (t.StartsWith('@')) { if (!allowed.Groups.ContainsKey(t[1..])) bad.Add(t); }
            else if (t.Contains('*') || t.Contains('?') || !allowed.Users.Contains(t)) bad.Add(t);
        }
        return bad.Count == 0 ? null : $"not allowed for you: {string.Join(", ", bad)}";
    }

    /// <summary>client-send.json written by "init": explained, with no active rule (nobody may send from the client).</summary>
    public const string DefaultJson = """
        {
          // Who may send messages from the client (tray menu "Send message …") and to which groups.
          // "who":    UPNs, patterns (*@hego.de) or @groups of groups.json
          // "groups": groups of groups.json these users may send to – also to single members of these groups.
          // Edited in the web admin (page "Client sending") or here; changes apply immediately.
          "rules": [
            // { "who": ["@it"], "groups": ["oncall", "all"] }
          ]
        }
        """;
}
