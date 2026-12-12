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
    private DateTime _stamp = DateTime.MinValue;
    private List<Rule> _rules = [];
    private readonly object _lock = new();
    public string? LoadError { get; private set; }

    public sealed record Rule(List<string> Who, List<string> Groups);

    /// <summary>What one user may do: the groups (with their members) and the single users allowed as targets.</summary>
    public sealed record Allowed(SortedDictionary<string, List<string>> Groups, SortedSet<string> Users)
    {
        public bool CanSend => Groups.Count > 0;

        /// <summary>Changes when the rights change – the client fetches the details only then.</summary>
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

    public SendRights(string path, Groups groups) { _path = path; _groups = groups; }

    public IReadOnlyList<Rule> Rules
    {
        get { Refresh(); lock (_lock) return _rules; }
    }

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
    public Allowed For(string upn, IReadOnlyCollection<string> knownUpns)
    {
        var groups = new SortedDictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var users = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var known = knownUpns.Contains(upn, StringComparer.OrdinalIgnoreCase) ? knownUpns : [.. knownUpns, upn];
        var all = _groups.All;
        foreach (var rule in Rules)
        {
            if (!_groups.Resolve(rule.Who, known).Users.Contains(upn)) continue;
            foreach (var g in rule.Groups)
            {
                if (groups.ContainsKey(g) || !all.ContainsKey(g)) continue;
                var members = _groups.Resolve(["@" + g], known).Users.ToList();
                groups[all.Keys.First(k => k.Equals(g, StringComparison.OrdinalIgnoreCase))] = members;
                users.UnionWith(members);
            }
        }
        return new Allowed(groups, users);
    }

    /// <summary>Null when every target is allowed, else the reason.</summary>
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
