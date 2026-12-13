using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// Access list: the web admin may only be used from these IP addresses, networks or DNS names.
/// The list lives in a plain text file in the data folder (access.txt), so it can be edited with any editor – also
/// while the service is stopped, e.g. after locking yourself out. Changes to the file apply within a few seconds.
///
///     # comment
///     enabled: yes
///     192.168.10.0/24          # office network
///     203.0.113.7              # single address
///     admin-pc.hego.intra      # DNS name – resolved regularly, so dynamic addresses work
///
/// DNS names are resolved (A and AAAA) every <see cref="DnsRefresh"/> and additionally right away when a request from
/// an unknown address arrives (at most every <see cref="MissRefresh"/>). If a name cannot be resolved, its last
/// addresses stay valid for <see cref="StaleMax"/>. "enabled: no" or an empty list = no restriction.
/// </summary>
public sealed partial class AccessList : IDisposable
{
    public static readonly TimeSpan DnsRefresh = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan MissRefresh = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan StaleMax = TimeSpan.FromHours(1);
    private static readonly TimeSpan FileCheck = TimeSpan.FromSeconds(2);

    public const string Header = """
        # Message Router access list – the web admin may only be used from these addresses.
        # One entry per line: IP address, network (CIDR, e.g. 192.168.10.0/24) or DNS name (e.g. admin-pc.hego.intra).
        # Text after # is a comment. "enabled: no" (or no entries) = no restriction.
        # Locked out? Edit this file on the server (also while the service is stopped) – changes apply within seconds.
        """;

    /// <summary>New installations: only the server itself.</summary>
    public const string DefaultText = Header + "\n\nenabled: yes\n\n127.0.0.1                 # this server\n::1                       # this server (IPv6)\n";

    public sealed record Entry(string Value, string Note, IPNetwork? Network)
    {
        public bool IsDns => Network is null;
    }

    private sealed class Resolved
    {
        public HashSet<IPAddress> Ips = [];
        public DateTime At, Tried;
        public string? Error;
    }

    public sealed record EntryStatus(string Value, string Note, bool Dns, List<string> Ips, string? Error);

    private readonly string _path;
    private readonly ILog _log;
    private readonly Func<string, IPAddress[]> _resolve;
    private readonly Func<DateTime> _clock;
    private readonly object _lock = new();
    private readonly Timer? _timer;
    private DateTime? _mtime;
    private DateTime _checked = DateTime.MinValue, _lastMiss = DateTime.MinValue;
    private Dictionary<string, Resolved> _resolved = new(StringComparer.OrdinalIgnoreCase);

    public bool Enabled { get; private set; }
    public IReadOnlyList<Entry> Entries { get; private set; } = [];
    public IReadOnlyList<string> Problems { get; private set; } = [];

    /// <summary>Restriction in force? An empty list never locks anybody out.</summary>
    public bool Active { get { lock (_lock) return Enabled && Entries.Count > 0; } }

    public AccessList(string path, ILog log, Func<string, IPAddress[]>? resolve = null, bool background = true, Func<DateTime>? clock = null)
    {
        _path = path;
        _log = log;
        _resolve = resolve ?? Dns.GetHostAddresses;
        _clock = clock ?? (() => DateTime.UtcNow);
        Reload(force: true);
        if (background) _timer = new Timer(_ => Loop(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
    }

    public void Dispose() => _timer?.Dispose();

    // ------------------------------------------------------------------------------------ parsing
    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$")]
    private static partial Regex HostName();

    [GeneratedRegex(@"^enabled\s*[:=]\s*(\S+)$", RegexOptions.IgnoreCase)]
    private static partial Regex EnabledLine();

    public static (Entry? Entry, string? Error) ParseEntry(string value, string note = "")
    {
        value = value.Trim();
        note = note.Trim();
        if (value.Length == 0) return (null, null);
        if (TryParseNetwork(value, out var net)) return (new Entry(value, note, net), null);
        if (IPAddress.TryParse(value, out var ip))
        {
            ip = Plain(ip);
            return (new Entry(value, note, new IPNetwork(ip, ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128)), null);
        }
        var host = value.ToLowerInvariant();
        if (host.Contains('/') || host.Contains(':') || !HostName().IsMatch(host) || Regex.IsMatch(host, @"^[\d.]+$"))
            return (null, $"'{value}' is neither an IP address, a network nor a DNS name");
        return (new Entry(host.TrimEnd('.'), note, null), null);
    }

    /// <summary>"192.168.10.7/24" is accepted like "192.168.10.0/24" (host bits are ignored).</summary>
    private static bool TryParseNetwork(string value, out IPNetwork net)
    {
        net = default;
        int slash = value.IndexOf('/');
        if (slash < 0 || !IPAddress.TryParse(value[..slash], out var ip) || !int.TryParse(value[(slash + 1)..], out var prefix)) return false;
        ip = Plain(ip);
        int bits = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix < 0 || prefix > bits) return false;
        var bytes = ip.GetAddressBytes();
        for (int i = 0; i < bytes.Length; i++)
        {
            int keep = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - keep));
        }
        net = new IPNetwork(new IPAddress(bytes), prefix);
        return true;
    }

    public static (bool Enabled, List<Entry> Entries, List<string> Problems) ParseText(string text)
    {
        bool enabled = true;
        var entries = new List<Entry>();
        var problems = new List<string>();
        int n = 0;
        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            n++;
            int hash = raw.IndexOf('#');
            var line = (hash >= 0 ? raw[..hash] : raw).Trim();
            var note = hash >= 0 ? raw[(hash + 1)..] : "";
            if (line.Length == 0) continue;
            var m = EnabledLine().Match(line);
            if (m.Success)
            {
                enabled = m.Groups[1].Value.ToLowerInvariant() is "yes" or "true" or "1" or "on";
                continue;
            }
            var (e, err) = ParseEntry(line, note);
            if (err != null) problems.Add($"line {n}: {err}");
            else if (e != null && entries.All(x => !x.Value.Equals(e.Value, StringComparison.OrdinalIgnoreCase))) entries.Add(e);
        }
        return (enabled, entries, problems);
    }

    public static string RenderText(bool enabled, IEnumerable<Entry> entries)
    {
        var list = entries.ToList();
        int width = Math.Max(24, list.Count == 0 ? 0 : list.Max(e => e.Value.Length));
        var sb = new StringBuilder(Header).Append("\n\n").Append($"enabled: {(enabled ? "yes" : "no")}\n\n");
        foreach (var e in list)
            sb.Append(e.Note.Length > 0 ? $"{e.Value.PadRight(width)}  # {e.Note.Replace("\n", " ")}\n" : $"{e.Value}\n");
        return sb.ToString();
    }

    // ------------------------------------------------------------------------------------ file
    private void Reload(bool force = false)
    {
        var now = _clock();
        lock (_lock)
        {
            if (!force && now - _checked < FileCheck) return;
            _checked = now;
        }
        DateTime? mtime = File.Exists(_path) ? File.GetLastWriteTimeUtc(_path) : null;
        lock (_lock) if (!force && mtime == _mtime) return;
        var text = "";
        if (mtime != null)
        {
            try { text = File.ReadAllText(_path); }
            catch (IOException ex) { _log.Error($"Access list {_path} could not be read: {ex.Message} - no restriction"); }
        }
        var (enabled, entries, problems) = ParseText(text);
        foreach (var p in problems) _log.Error($"Access list: {p} (ignored)");
        lock (_lock)
        {
            _mtime = mtime;
            Enabled = enabled;
            Entries = entries;
            Problems = problems;
            var names = entries.Where(e => e.IsDns).Select(e => e.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
            _resolved = _resolved.Where(kv => names.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        }
        if (mtime != null || !force)
            _log.Info($"Access list loaded: {(Active ? "on" : "off")}, {entries.Count} entries" + (problems.Count > 0 ? $", {problems.Count} invalid" : ""));
        RefreshDns(onlyMissing: true);
    }

    public void Save(bool enabled, IEnumerable<Entry> entries)
    {
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, RenderText(enabled, entries), new UTF8Encoding(false));
        File.Move(tmp, _path, overwrite: true);
        Reload(force: true);
    }

    // ------------------------------------------------------------------------------------ DNS
    private void RefreshDns(bool onlyMissing = false, IEnumerable<string>? names = null)
    {
        List<string> todo;
        lock (_lock)
            todo = names?.ToList() ?? Entries.Where(e => e.IsDns && (!onlyMissing || !_resolved.ContainsKey(e.Value))).Select(e => e.Value).ToList();
        foreach (var name in todo) ResolveName(name);
    }

    private void ResolveName(string name)
    {
        var now = _clock();
        try
        {
            var ips = _resolve(name).Select(Plain).ToHashSet();
            if (ips.Count == 0) throw new SocketException((int)SocketError.HostNotFound);
            lock (_lock)
            {
                if (_resolved.TryGetValue(name, out var old) && old.Ips.Count > 0 && !old.Ips.SetEquals(ips))
                    _log.Info($"Access list: {name} now resolves to {string.Join(", ", ips)} (was {string.Join(", ", old.Ips)})");
                _resolved[name] = new Resolved { Ips = ips, At = now, Tried = now };
            }
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            lock (_lock)
            {
                var old = _resolved.GetValueOrDefault(name) ?? new Resolved();
                var keep = old.At != default && now - old.At < StaleMax ? old.Ips : [];
                if (old.Error is null)
                    _log.Warn($"Access list: {name} could not be resolved ({ex.Message})" + (keep.Count > 0 ? " - keeping its last addresses for now" : ""));
                _resolved[name] = new Resolved { Ips = keep, At = old.At, Tried = now, Error = ex.Message };
            }
        }
    }

    private void Loop()
    {
        try
        {
            Reload();
            var now = _clock();
            List<string> due;
            lock (_lock)
                due = Entries.Where(e => e.IsDns && now - (_resolved.GetValueOrDefault(e.Value)?.Tried ?? DateTime.MinValue) >= DnsRefresh)
                             .Select(e => e.Value).ToList();
            if (due.Count > 0) RefreshDns(names: due);
        }
        catch (Exception ex) { _log.Warn($"Access list refresh failed: {ex.Message}"); }
    }

    // ------------------------------------------------------------------------------------ check
    public static IPAddress Plain(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) return ip.MapToIPv4();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0) return new IPAddress(ip.GetAddressBytes());
        return ip;
    }

    private Entry? Match(IPAddress ip)
    {
        lock (_lock)
        {
            foreach (var e in Entries)
            {
                if (e.Network is { } net) { if (net.BaseAddress.AddressFamily == ip.AddressFamily && net.Contains(ip)) return e; }
                else if (_resolved.TryGetValue(e.Value, out var r) && r.Ips.Contains(ip)) return e;
            }
        }
        return null;
    }

    /// <summary>Allowed? Unknown addresses trigger one fresh DNS lookup (rate limited).</summary>
    public bool Check(IPAddress? address)
    {
        Reload();
        if (!Active) return true;
        if (address is null) return false;
        var ip = Plain(address);
        if (Match(ip) != null) return true;
        bool hasDns;
        lock (_lock) hasDns = Entries.Any(e => e.IsDns);
        if (!hasDns) return false;
        var now = _clock();
        lock (_lock)
        {
            if (now - _lastMiss < MissRefresh) return false;
            _lastMiss = now;
        }
        RefreshDns();
        return Match(ip) != null;
    }

    /// <summary>Lock-out guard for the web admin: would this new list still let <paramref name="address"/> in?</summary>
    public bool WouldAllow(bool enabled, IReadOnlyCollection<Entry> entries, IPAddress? address)
    {
        if (!enabled || entries.Count == 0) return true;
        if (address is null) return false;
        var ip = Plain(address);
        foreach (var e in entries)
        {
            if (e.Network is { } net) { if (net.BaseAddress.AddressFamily == ip.AddressFamily && net.Contains(ip)) return true; }
            else
            {
                try { if (_resolve(e.Value).Select(Plain).Contains(ip)) return true; }
                catch (Exception ex) when (ex is SocketException or ArgumentException) { }
            }
        }
        return false;
    }

    public List<EntryStatus> Status()
    {
        lock (_lock)
            return Entries.Select(e =>
            {
                var r = e.IsDns ? _resolved.GetValueOrDefault(e.Value) : null;
                return new EntryStatus(e.Value, e.Note, e.IsDns, r?.Ips.Select(i => i.ToString()).Order().ToList() ?? [], r?.Error);
            }).ToList();
    }
}
