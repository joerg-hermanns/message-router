using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>Groups from groups.json, re-read automatically when the file changes.</summary>
public sealed class Groups
{
    private readonly string _path;
    private DateTime _stamp = DateTime.MinValue;
    private Dictionary<string, List<string>> _groups = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    public string? LoadError { get; private set; }

    public Groups(string path) { _path = path; }

    public IReadOnlyDictionary<string, List<string>> All
    {
        get { Refresh(); lock (_lock) return _groups; }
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
                var o = JsonConfig.Load(_path) ?? new JsonObject();
                var d = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                foreach (var (name, val) in o)
                {
                    var key = name.TrimStart('@');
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
    public Resolution Resolve(IEnumerable<string> targets, IReadOnlyCollection<string> knownUpns)
    {
        Refresh();
        var res = new Resolution();
        var groups = All;
        var visiting = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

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

    public static IEnumerable<string> SplitTargets(string s) =>
        s.Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public static Regex WildcardRegex(string pattern) =>
        new("^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public sealed class Resolution
    {
        public SortedSet<string> Users { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> UnknownGroups { get; } = [];
        public List<string> Invalid { get; } = [];
    }
}
