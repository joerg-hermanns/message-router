using System.Text.Json.Nodes;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Which server the client connects to. With "serverFromDns" (default) it asks DNS (<see cref="DnsDiscovery"/>):
/// a server found there is used and written into client.json, so the server can move without touching the clients.
/// Without a DNS record the server from the configuration is used (after an earlier find: the one found then).
/// The server key check stays as it is – DNS only says where the server is, not which key it has.
/// </summary>
public sealed class ServerLocator
{
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly IDnsRecords _dns;
    private readonly Func<IReadOnlyList<string>> _domains;
    private readonly Func<DateTime> _now;
    private readonly object _lock = new();
    private (string Host, int Port) _fallback;
    private DateTime _lookedUp = DateTime.MinValue;
    private string? _lastNote;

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

    public string Host { get; private set; }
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
                target = (found.Host, found.Port ?? Port);
                source = found.Source;
                if (target != _fallback) Remember(target, source);
            }
            else
            {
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

    private static string Show((string Host, int Port) e) => e.Port == Protocol.DefaultPort ? e.Host : $"{e.Host}:{e.Port}";

    /// <summary>Writes the server found into client.json: it stays the server when DNS has no record later.</summary>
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
