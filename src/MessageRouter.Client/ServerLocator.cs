// ServerLocator.cs - decides which host:port ClientCore connects to. ClientCore calls Refresh() in its
// connection loop (every minute while unreachable, every hour while connected) and Invalidate() on network
// changes; when Refresh reports a change, ClientCore drops its link and reconnects to the new address.
// See README.md, section "Finding the server via DNS (moving the server)".

using System.Text.Json.Nodes;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Which server the client connects to. With "serverFromDns" (default) it asks DNS (<see cref="DnsDiscovery"/>):
/// a server found there is used and written into client.json, so the server can move without touching the clients.
/// Without a DNS record the server from the configuration is used (after an earlier find: the one found then).
/// The server key check stays as it is – DNS only says where the server is, not which key it has.
/// </summary>
/// <remarks>Thread-safe; DNS lookups are synchronous and run on the caller's (connection loop) thread.</remarks>
public sealed class ServerLocator
{
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly IDnsRecords _dns;
    /// <summary>DNS search domains to try (from the network configuration; injectable for tests).</summary>
    private readonly Func<IReadOnlyList<string>> _domains;
    /// <summary>Clock (injectable for tests).</summary>
    private readonly Func<DateTime> _now;
    private readonly object _lock = new();
    /// <summary>Server used when DNS has no record: the configured one, or the last one found in DNS (see <see cref="Remember"/>).</summary>
    private (string Host, int Port) _fallback;
    /// <summary>Time of the last DNS lookup; MinValue forces a lookup.</summary>
    private DateTime _lookedUp = DateTime.MinValue;
    /// <summary>Last logged result plus problems, so the log is written only when the outcome changes.</summary>
    private string? _lastNote;

    /// <summary>Starts with the configured server; no DNS lookup until the first <see cref="Refresh"/>.</summary>
    /// <param name="cfg">Client configuration.</param>
    /// <param name="log">Client log.</param>
    /// <param name="dns">DNS resolver (default: Windows DNS API); tests pass a fake.</param>
    /// <param name="domains">Search domains provider (default: <see cref="DnsDiscovery.SearchDomains"/>).</param>
    /// <param name="now">UTC clock (default: <see cref="DateTime.UtcNow"/>).</param>
    public ServerLocator(ClientConfig cfg, ILog log, IDnsRecords? dns = null, Func<IReadOnlyList<string>>? domains = null, Func<DateTime>? now = null)
    {
        _cfg = cfg;
        _log = log;
        _dns = dns ?? new WindowsDns();
        _domains = domains ?? DnsDiscovery.SearchDomains;
        _now = now ?? (() => DateTime.UtcNow);
        _fallback = cfg.Endpoint;
        (Host, Port) = _fallback;
    }

    /// <summary>Host name or address to connect to.</summary>
    public string Host { get; private set; }
    /// <summary>UDP port to connect to.</summary>
    public int Port { get; private set; }
    /// <summary>The DNS record the server comes from, or null (configuration).</summary>
    public string? Source { get; private set; }
    /// <summary>Server for display: name, with the port when it is not the default one.</summary>
    public string Display => Port == Protocol.DefaultPort ? Host : $"{Host}:{Port}";

    /// <summary>Look again on the next <see cref="Refresh"/> (network changed).</summary>
    public void Invalidate() { lock (_lock) _lookedUp = DateTime.MinValue; }

    /// <summary>Asks DNS unless that was done less than <paramref name="maxAge"/> ago. True: the server changed.</summary>
    public bool Refresh(TimeSpan maxAge)
    {
        if (!_cfg.ServerFromDns) return false;
        lock (_lock)
        {
            var now = _now();
            if (now - _lookedUp < maxAge) return false;
            _lookedUp = now;

            var domains = _domains();
            DnsServer? found;
            var problems = new List<string>();
            try { found = DnsDiscovery.Find(_dns, domains, problems); }
            catch (Exception ex) { found = null; _log.Warn($"DNS lookup of the server failed: {ex.Message}"); }

            (string Host, int Port) target;
            string? source;
            if (found != null)
            {
                // a record without port (TXT with only a name) keeps the port currently in use
                target = (found.Host, found.Port ?? Port);
                source = found.Source;
                if (target != _fallback) Remember(target, source);
            }
            else
            {
                // no record (or DNS failed): never strand the client - fall back to the last known good server
                target = _fallback;
                source = null;
            }

            var note = source is null
                ? $"No server in DNS (SRV {DnsDiscovery.SrvPrefix}<domain> or TXT {DnsDiscovery.TxtKey}=; searched: {(domains.Count > 0 ? string.Join(", ", domains) : "no DNS domain")}) - using {Show(target)} from the configuration"
                : $"Server from DNS ({source}): {Show(target)}";
            // logged when something changes, not at every lookup: the problems first, then the result
            var key = note + "\n" + string.Join("\n", problems);
            if (key != _lastNote)
            {
                foreach (var p in problems) _log.Warn($"DNS lookup of the server: {p}");
                _log.Info(note);
                _lastNote = key;
            }

            bool changed = target != (Host, Port);
            if (changed) _log.Info($"Server changes from {Display} to {Show(target)}");
            (Host, Port) = target;
            Source = source;
            return changed;
        }
    }

    /// <summary>Formats an endpoint like <see cref="Display"/>.</summary>
    private static string Show((string Host, int Port) e) => e.Port == Protocol.DefaultPort ? e.Host : $"{e.Host}:{e.Port}";

    /// <summary>Writes the server found into client.json: it stays the server when DNS has no record later.</summary>
    /// <remarks>
    /// Only the per-user client.json is changed (the company MessageRouter.json next to the EXE may be on a
    /// read-only share). Failure to save is logged and otherwise harmless: the server found is still used now.
    /// </remarks>
    private void Remember((string Host, int Port) target, string source)
    {
        var file = Path.Combine(_cfg.DataDir, "client.json");
        try
        {
            JsonConfig.Update(file, new Dictionary<string, JsonNode?> { ["server"] = target.Host, ["port"] = target.Port });
            _fallback = target;
            _log.Info($"Configuration changed by DNS ({source}): server {target.Host}, port {target.Port} in {file}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            _log.Warn($"Server from DNS not saved in {file}: {ex.Message}");
        }
    }
}
