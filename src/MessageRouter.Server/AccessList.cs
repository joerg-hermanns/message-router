// AccessList.cs - IP based access restriction for the web admin (access.txt in the data folder).
// The web admin checks incoming requests with Check; the UDP service is not affected.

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
    /// <summary>Regular re-resolution interval of DNS entries.</summary>
    public static readonly TimeSpan DnsRefresh = TimeSpan.FromSeconds(60);
    /// <summary>Minimum interval between extra lookups triggered by requests from unknown addresses.</summary>
    public static readonly TimeSpan MissRefresh = TimeSpan.FromSeconds(15);
    /// <summary>How long the last addresses of a name stay valid while it cannot be resolved.</summary>
    public static readonly TimeSpan StaleMax = TimeSpan.FromHours(1);
    /// <summary>Minimum interval between checks of the file's write time.</summary>
    private static readonly TimeSpan FileCheck = TimeSpan.FromSeconds(2);

    /// <summary>Explanation written at the top of access.txt (also when the web admin saves it).</summary>
    public const string Header = """
        # Message Router access list – the web admin may only be used from these addresses.
        # One entry per line: IP address, network (CIDR, e.g. 192.168.10.0/24) or DNS name (e.g. admin-pc.hego.intra).
        # Text after # is a comment. "enabled: no" (or no entries) = no restriction.
        # Locked out? Edit this file on the server (also while the service is stopped) – changes apply within seconds.
        """;

    /// <summary>New installations: only the server itself.</summary>
    public const string DefaultText = Header + "\n\nenabled: yes\n\n127.0.0.1                 # this server\n::1                       # this server (IPv6)\n";

    /// <summary>One line of the list.</summary>
    /// <param name="Value">As written (DNS names lower-case, without trailing dot).</param>
    /// <param name="Note">Comment after # on the same line.</param>
    /// <param name="Network">The network for an address or CIDR entry (single address = /32 or /128); null for a DNS name.</param>
    public sealed record Entry(string Value, string Note, IPNetwork? Network)
    {
        /// <summary>True for a DNS name (resolved at run time).</summary>
        public bool IsDns => Network is null;
    }

    /// <summary>Resolution state of one DNS name.</summary>
    private sealed class Resolved
    {
        /// <summary>Addresses currently accepted for the name (may be the last known ones after a failure).</summary>
        public HashSet<IPAddress> Ips = [];
        /// <summary>At: last successful resolution; Tried: last attempt (success or not).</summary>
        public DateTime At, Tried;
        /// <summary>Error of the last attempt, null after a success.</summary>
        public string? Error;
    }

    /// <summary>State of one entry for display in the web admin.</summary>
    public sealed record EntryStatus(string Value, string Note, bool Dns, List<string> Ips, string? Error);

    private readonly string _path;
    private readonly ILog _log;
    /// <summary>DNS lookup; replaceable for tests.</summary>
    private readonly Func<string, IPAddress[]> _resolve;
    /// <summary>UTC clock; replaceable for tests.</summary>
    private readonly Func<DateTime> _clock;
    private readonly object _lock = new();
    /// <summary>Background refresh every 5 s (file changes, DNS); null when created without background work.</summary>
    private readonly Timer? _timer;
    /// <summary>Write time of the file when it was last loaded; null = file missing.</summary>
    private DateTime? _mtime;
    /// <summary>Last file check, and last extra DNS lookup triggered by an unknown address.</summary>
    private DateTime _checked = DateTime.MinValue, _lastMiss = DateTime.MinValue;
    /// <summary>Resolution state per DNS name of the list.</summary>
    private Dictionary<string, Resolved> _resolved = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The "enabled:" setting of the file (default yes).</summary>
    public bool Enabled { get; private set; }
    /// <summary>The valid entries of the file (duplicates removed).</summary>
    public IReadOnlyList<Entry> Entries { get; private set; } = [];
    /// <summary>Lines that could not be parsed (they are ignored).</summary>
    public IReadOnlyList<string> Problems { get; private set; } = [];

    /// <summary>Restriction in force? An empty list never locks anybody out.</summary>
    public bool Active { get { lock (_lock) return Enabled && Entries.Count > 0; } }

    /// <summary>Loads the list and (by default) starts the background refresh.</summary>
    /// <param name="path">Path of access.txt.</param>
    /// <param name="log">Log for changes and problems.</param>
    /// <param name="resolve">DNS lookup (default <see cref="Dns.GetHostAddresses(string)"/>).</param>
    /// <param name="background">Start the 5-second refresh timer (false in tests).</param>
    /// <param name="clock">UTC clock (default DateTime.UtcNow).</param>
    public AccessList(string path, ILog log, Func<string, IPAddress[]>? resolve = null, bool background = true, Func<DateTime>? clock = null)
    {
        _path = path;
        _log = log;
        _resolve = resolve ?? Dns.GetHostAddresses;
        _clock = clock ?? (() => DateTime.UtcNow);
        Reload(force: true);
        if (background) _timer = new Timer(_ => Loop(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
    }

    /// <summary>Stops the background timer.</summary>
    public void Dispose() => _timer?.Dispose();

    // ------------------------------------------------------------------------------------ parsing
    /// <summary>A syntactically valid DNS name (lower-case labels, optional trailing dot, at most 253 characters).</summary>
    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$")]
    private static partial Regex HostName();

    [GeneratedRegex(@"^enabled\s*[:=]\s*(\S+)$", RegexOptions.IgnoreCase)]
    private static partial Regex EnabledLine();

    /// <summary>Parses one entry: network (CIDR), single IP address or DNS name.</summary>
    /// <returns>(entry, null) when valid; (null, error text) when invalid; (null, null) for an empty value.</returns>
    /// <remarks>
    /// Pure digits-and-dots strings are rejected as DNS names: "192.168.1" is far more likely a typo of an
    /// address than a host name.
    /// </remarks>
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
        // clear the host bits byte by byte (IPNetwork refuses a base address with host bits set)
        for (int i = 0; i < bytes.Length; i++)
        {
            int keep = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - keep));
        }
        net = new IPNetwork(new IPAddress(bytes), prefix);
        return true;
    }

    /// <summary>Parses the whole file: "enabled:" line, entries with optional # comments, problems with line numbers.</summary>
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

    /// <summary>Writes the file text for a list (header, enabled line, one entry per line with its comment aligned).</summary>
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
    /// <summary>
    /// Reloads the file if its write time changed (checked at most every <see cref="FileCheck"/>), or always
    /// with <paramref name="force"/>. A missing or unreadable file means no restriction - the list must never
    /// lock the admin out because of a file problem.
    /// </summary>
    /// <remarks>File I/O and DNS run outside the lock; only the state swap is locked.</remarks>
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
            // keep the resolution state of names still in the list, drop the others
            var names = entries.Where(e => e.IsDns).Select(e => e.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
            _resolved = _resolved.Where(kv => names.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        }
        if (mtime != null || !force)
            _log.Info($"Access list loaded: {(Active ? "on" : "off")}, {entries.Count} entries" + (problems.Count > 0 ? $", {problems.Count} invalid" : ""));
        // resolve names that are new in the list right away
        RefreshDns(onlyMissing: true);
    }

    /// <summary>Writes a new list (web admin; UTF-8 without BOM, via a temp file) and loads it at once.</summary>
    public void Save(bool enabled, IEnumerable<Entry> entries)
    {
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, RenderText(enabled, entries), new UTF8Encoding(false));
        File.Move(tmp, _path, overwrite: true);
        Reload(force: true);
    }

    // ------------------------------------------------------------------------------------ DNS
    /// <summary>Resolves the given names, or all DNS entries (only those never resolved with <paramref name="onlyMissing"/>).</summary>
    private void RefreshDns(bool onlyMissing = false, IEnumerable<string>? names = null)
    {
        List<string> todo;
        lock (_lock)
            todo = names?.ToList() ?? Entries.Where(e => e.IsDns && (!onlyMissing || !_resolved.ContainsKey(e.Value))).Select(e => e.Value).ToList();
        foreach (var name in todo) ResolveName(name);
    }

    /// <summary>
    /// Resolves one name and stores the result. On failure the last addresses are kept for up to
    /// <see cref="StaleMax"/> after the last success (a short DNS outage must not lock the admin out); the
    /// failure is logged only once until the name resolves again.
    /// </summary>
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

    /// <summary>Timer callback: reload the file if changed and re-resolve names whose last attempt is older than <see cref="DnsRefresh"/>.</summary>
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
    /// <summary>
    /// Canonical form for comparisons: IPv4-mapped IPv6 (::ffff:a.b.c.d, as seen on a dual-stack socket) becomes
    /// IPv4, and the scope id (%12) of link-local IPv6 addresses is dropped.
    /// </summary>
    public static IPAddress Plain(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) return ip.MapToIPv4();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0) return new IPAddress(ip.GetAddressBytes());
        return ip;
    }

    /// <summary>The first entry that allows <paramref name="ip"/> (already <see cref="Plain"/>), or null.</summary>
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
        // Unknown address: maybe a DNS entry has just changed its address (DHCP). Resolve all names again now
        // - synchronously, in the request - but rate limited so unknown clients cannot cause a DNS flood.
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
    /// <remarks>DNS names are resolved fresh (not from the cache), because the new list may contain new names.</remarks>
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

    /// <summary>Every entry with its current addresses (DNS) and last error, for the web admin.</summary>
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
