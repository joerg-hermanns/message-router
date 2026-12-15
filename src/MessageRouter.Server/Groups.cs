// Groups.cs - recipient groups (groups.json) and the resolution of message targets to user UPNs.

using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>Groups from groups.json, re-read automatically when the file changes.</summary>
/// <remarks>
/// File format: <c>{ "name": ["member", ...] }</c>. A member is a UPN, a pattern with * / ? (matched against the
/// UPNs of approved clients) or another group "@name". Group names are case-insensitive; a leading "@" in the
/// name is ignored. Thread-safe.
/// </remarks>
public sealed class Groups
{
    private readonly string _path;
    /// <summary>Last write time of the file when it was last read (MinValue = missing).</summary>
    private DateTime _stamp = DateTime.MinValue;
    /// <summary>Current groups; replaced as a whole on reload, never changed in place (so readers need no lock).</summary>
    private Dictionary<string, List<string>> _groups = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    /// <summary>Error of the last read of groups.json, or null; the previous groups stay in use meanwhile.</summary>
    public string? LoadError { get; private set; }

    /// <param name="path">Path of groups.json.</param>
    public Groups(string path) { _path = path; }

    /// <summary>All groups (name -&gt; members as written), up to date with the file.</summary>
    public IReadOnlyDictionary<string, List<string>> All
    {
        get { Refresh(); lock (_lock) return _groups; }
    }

    /// <summary>
    /// Re-reads groups.json if its last write time changed. Cheap enough to call on every use (one file stat).
    /// </summary>
    public void Refresh()
    {
        lock (_lock)
        {
            var stamp = File.Exists(_path) ? File.GetLastWriteTimeUtc(_path) : DateTime.MinValue;
            if (stamp == _stamp) return;
            // remember the stamp even if parsing fails: a broken file is reported once, not on every call
            _stamp = stamp;
            try
            {
                var o = JsonConfig.Load(_path) ?? new JsonObject();
                var d = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                foreach (var (name, val) in o)
                {
                    var key = name.TrimStart('@');
                    // an array of members, or a single string as a one-member group
                    d[key] = val switch
                    {
                        JsonArray a => a.Select(x => x?.ToString().Trim() ?? "").Where(x => x.Length > 0).ToList(),
                        null => [],
                        _ => [val.ToString().Trim()],
                    };
                }
                _groups = d;
                LoadError = null;
            }
            catch (Exception ex)
            {
                LoadError = $"groups.json: {ex.Message}";   // keep the last good groups
            }
        }
    }

    /// <summary>
    /// Resolves the targets of a message. "user@domain" = one user, "@group" = the members of a group,
    /// "*"-patterns match the known UPNs (approved clients).
    /// </summary>
    /// <param name="targets">Targets as given; each entry may itself hold several separated by , ; or whitespace.</param>
    /// <param name="knownUpns">UPNs of approved clients, for the patterns.</param>
    /// <returns>The users (lower-case, sorted, distinct) plus unknown groups and invalid entries, for error messages.</returns>
    /// <remarks>
    /// A plain UPN is accepted even if no client is registered for it yet - the message then waits in the offline
    /// queue in case the user's client appears. Nested groups are followed up to depth 16; a cycle is skipped.
    /// </remarks>
    public Resolution Resolve(IEnumerable<string> targets, IReadOnlyCollection<string> knownUpns)
    {
        Refresh();
        var res = new Resolution();
        var groups = All;
        var visiting = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // recursive: groups expand into their members; "visiting" holds the groups on the current path
        void Add(string target, int depth)
        {
            target = target.Trim();
            if (target.Length == 0) return;
            if (target.StartsWith('@'))
            {
                var name = target[1..];
                if (!groups.TryGetValue(name, out var members)) { res.UnknownGroups.Add(target); return; }
                if (depth > 16 || !visiting.Add(name)) return;            // cycle
                foreach (var m in members) Add(m, depth + 1);
                visiting.Remove(name);
                return;
            }
            if (target.Contains('*') || target.Contains('?'))
            {
                var rx = WildcardRegex(target);
                foreach (var upn in knownUpns.Where(u => rx.IsMatch(u))) res.Users.Add(upn.ToLowerInvariant());
                return;
            }
            if (!target.Contains('@')) { res.Invalid.Add(target); return; }
            res.Users.Add(target.ToLowerInvariant());
        }

        foreach (var t in targets.SelectMany(SplitTargets)) Add(t, 0);
        return res;
    }

    /// <summary>Splits a target list like "a@x.de, @it; b@x.de" into single entries.</summary>
    public static IEnumerable<string> SplitTargets(string s) =>
        s.Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>
    /// Regex for a wildcard pattern: * = any characters, ? = one character, everything else literal; whole
    /// string, case-insensitive. Also used for the autoApprove patterns.
    /// </summary>
    public static Regex WildcardRegex(string pattern) =>
        new("^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>Result of <see cref="Resolve"/>.</summary>
    public sealed class Resolution
    {
        /// <summary>Resolved user UPNs, lower-case.</summary>
        public SortedSet<string> Users { get; } = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>"@name" targets (or members) naming a group that does not exist.</summary>
        public List<string> UnknownGroups { get; } = [];
        /// <summary>Entries that are neither a UPN, a pattern nor a group.</summary>
        public List<string> Invalid { get; } = [];
    }
}
