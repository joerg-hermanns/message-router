using System.Net;
using System.Text.Json.Nodes;
using MessageRouter.Shared;

namespace MessageRouter.Server;

public sealed class ServerConfig
{
    public string DataDir { get; init; } = "";
    public IPAddress Listen { get; init; } = IPAddress.IPv6Any;
    public int Port { get; init; } = Protocol.DefaultPort;
    public int HeartbeatSeconds { get; init; } = 25;
    public int OfflineAfterSeconds { get; init; } = 90;
    public int OfflineQueueHours { get; init; } = 24;
    /// <summary>
    /// Messages with display time 0 (until confirmed): a recipient who has not confirmed this many hours after receiving
    /// counts as "timeout" in the delivery state (a later confirmation still counts). 0 = wait until the message expires.
    /// </summary>
    public int ConfirmTimeoutHours { get; init; } = 8;
    /// <summary>Clients (registrations) that have not contacted the server for this many days are deleted (0 = never).</summary>
    public int InactiveClientDays { get; init; } = 90;
    /// <summary>Folder with MessageRouter.exe for the client update ("" = data folder\update).</summary>
    public string ClientUpdateFolder { get; init; } = "";
    /// <summary>Clients download a new version at a random time within this many minutes (spreads the load).</summary>
    public int ClientUpdateSpreadMinutes { get; init; } = 1;
    public int HistoryDays { get; init; } = 365;
    public int MaxTextLength { get; init; } = Protocol.MaxTextLength;
    public List<string> AutoApprove { get; init; } = [];
    public LogLevel LogLevel { get; init; } = LogLevel.Info;
    public int LogMaxSizeMb { get; init; } = 5;
    public int LogKeep { get; init; } = 5;
    /// <summary>Web admin: HTTPS port (0 = off), listen address, certificate thumbprint (empty = self-signed), allowed accounts/groups.</summary>
    public int WebPort { get; init; } = DefaultWebPort;
    public IPAddress WebListen { get; init; } = IPAddress.IPv6Any;
    public string? WebCertificate { get; init; }
    public List<string> WebAdmins { get; init; } = [DefaultWebAdmin];
    public List<string> WebNames { get; init; } = [];
    /// <summary>Keep the Windows firewall rules for the ports in sync (needs administrator rights).</summary>
    public bool ManageFirewall { get; init; } = true;

    public const int DefaultWebPort = 47843;
    public const string DefaultWebAdmin = @"BUILTIN\Administrators";

    public string ConfigFile => Path.Combine(DataDir, "server.json");
    public string GroupsFile => Path.Combine(DataDir, "groups.json");
    public string SendRightsFile => Path.Combine(DataDir, "client-send.json");
    public string KeyFile => Path.Combine(DataDir, "server.key");
    public string DbFile => Path.Combine(DataDir, "messagerouter.db");
    public string SoundDir => Path.Combine(DataDir, "sound");
    public string UpdateDir => string.IsNullOrWhiteSpace(ClientUpdateFolder) ? Path.Combine(DataDir, "update")
                                 : Path.GetFullPath(Environment.ExpandEnvironmentVariables(ClientUpdateFolder), DataDir);
    public string LogFile => Path.Combine(DataDir, "server.log");
    public string AccessFile => Path.Combine(DataDir, "access.txt");
    public string WebCertFile => Path.Combine(DataDir, "web-cert.bin");

    public static string DefaultDataDir =>
        Environment.GetEnvironmentVariable("MR_DATA") is { Length: > 0 } d ? d
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MessageRouter");

    public static ServerConfig Load(string dataDir)
    {
        var path = Path.Combine(dataDir, "server.json");
        var o = JsonConfig.Load(path) ?? new JsonObject();
        var listenStr = o.Str("listen", "::")!;
        if (!IPAddress.TryParse(listenStr, out var listen)) throw new InvalidDataException($"server.json: listen '{listenStr}' is not an IP address");
        var log = o["logging"] as JsonObject ?? new JsonObject();
        var web = o["web"] as JsonObject ?? new JsonObject();
        var webListenStr = web.Str("listen", "::")!;
        if (!IPAddress.TryParse(webListenStr, out var webListen)) throw new InvalidDataException($"server.json: web.listen '{webListenStr}' is not an IP address");
        var webAdmins = web.ContainsKey("admins") ? web.StrList("admins") : [DefaultWebAdmin];
        var levelStr = log.Str("level", "INFO")!.ToUpperInvariant();
        var level = levelStr switch
        {
            "DEBUG" => LogLevel.Debug,
            "WARNING" or "WARN" => LogLevel.Warning,
            "ERROR" or "CRITICAL" => LogLevel.Error,
            _ => LogLevel.Info,
        };
        var cfg = new ServerConfig
        {
            DataDir = dataDir,
            Listen = listen,
            Port = o.Int("port", Protocol.DefaultPort),
            HeartbeatSeconds = Math.Clamp(o.Int("heartbeatSeconds", 25), 5, 300),
            OfflineAfterSeconds = o.Int("offlineAfterSeconds", 0),
            OfflineQueueHours = Math.Max(0, o.Int("offlineQueueHours", 24)),
            ConfirmTimeoutHours = Math.Clamp(o.Int("confirmTimeoutHours", 8), 0, 24 * 30),
            InactiveClientDays = Math.Clamp(o.Int("inactiveClientDays", 90), 0, 3650),
            ClientUpdateFolder = o.Str("clientUpdateFolder", "") ?? "",
            ClientUpdateSpreadMinutes = Math.Clamp(o.Int("clientUpdateSpreadMinutes", 1), 0, 24 * 60),
            HistoryDays = Math.Max(1, o.Int("historyDays", 365)),
            MaxTextLength = Math.Clamp(o.Int("maxTextLength", Protocol.MaxTextLength), 100, 30000),
            AutoApprove = o.StrList("autoApprove"),
            LogLevel = level,
            LogMaxSizeMb = Math.Max(0, log.Int("maxSizeMb", 5)),
            LogKeep = Math.Max(0, log.Int("keep", 5)),
            WebPort = web.Int("port", DefaultWebPort),
            WebListen = webListen,
            WebCertificate = web.Str("certificate") is { Length: > 0 } wc ? wc.Replace(" ", "").ToUpperInvariant() : null,
            WebAdmins = webAdmins,
            WebNames = web.StrList("names"),
            ManageFirewall = o.Bool("firewall", true),
        };
        if (cfg.WebPort is < 0 or > 65535) throw new InvalidDataException("server.json: web.port must be between 0 (off) and 65535");

        if (cfg.Port is < 1 or > 65535) throw new InvalidDataException("server.json: port must be between 1 and 65535");
        if (cfg.OfflineAfterSeconds <= 0) cfg = cfg.With(offlineAfter: cfg.HeartbeatSeconds * 3 + 15);
        return cfg;
    }

    private ServerConfig With(int offlineAfter) => new()
    {
        DataDir = DataDir, Listen = Listen, Port = Port, HeartbeatSeconds = HeartbeatSeconds, OfflineAfterSeconds = offlineAfter,
        OfflineQueueHours = OfflineQueueHours, ConfirmTimeoutHours = ConfirmTimeoutHours, InactiveClientDays = InactiveClientDays, ClientUpdateFolder = ClientUpdateFolder, ClientUpdateSpreadMinutes = ClientUpdateSpreadMinutes, HistoryDays = HistoryDays, MaxTextLength = MaxTextLength, AutoApprove = AutoApprove,
        LogLevel = LogLevel, LogMaxSizeMb = LogMaxSizeMb, LogKeep = LogKeep,
        WebPort = WebPort, WebListen = WebListen, WebCertificate = WebCertificate, WebAdmins = WebAdmins, WebNames = WebNames, ManageFirewall = ManageFirewall,
    };

    // ------------------------------------------------------------------ changing single values in the text (keeps comments)
    /// <summary>Sets a top-level value ("firewall": false) in the text of server.json, keeping comments.</summary>
    public static string SetTopLevel(string text, string key, string rawJson)
    {
        var rx = new System.Text.RegularExpressions.Regex($"(\"{key}\"\\s*:\\s*)(true|false|-?\\d+|\"[^\"]*\")");
        if (rx.IsMatch(text)) return rx.Replace(text, m => m.Groups[1].Value + rawJson, 1);
        int brace = text.IndexOf('{');
        if (brace < 0) throw new InvalidDataException("server.json: no JSON object");
        return text.Insert(brace + 1, $"\n  \"{key}\": {rawJson},");
    }

    /// <summary>Replaces web.admins in the text of server.json, keeping comments.</summary>
    public static string SetWebAdmins(string text, IEnumerable<string> admins)
    {
        var json = System.Text.Json.JsonSerializer.Serialize(admins.ToList(),
            new System.Text.Json.JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        json = json.Replace("\",\"", "\", \"");
        var rx = new System.Text.RegularExpressions.Regex("(\"admins\"\\s*:\\s*)\\[[^\\]]*\\]");
        if (rx.IsMatch(text)) return rx.Replace(text, m => m.Groups[1].Value + json, 1);
        var web = new System.Text.RegularExpressions.Regex("\"web\"\\s*:\\s*\\{");
        var mw = web.Match(text);
        if (mw.Success) return text.Insert(mw.Index + mw.Length, $"\n    \"admins\": {json},");
        int brace = text.IndexOf('{');
        if (brace < 0) throw new InvalidDataException("server.json: no JSON object");
        return text.Insert(brace + 1, $"\n  \"web\": {{ \"admins\": {json} }},");
    }

    public const string DefaultConfigJson = """
        {
          // Message Router server – changes need a restart of the service (MessageRouterServer service restart)
          "listen": "::",                 // all addresses IPv4 + IPv6; "0.0.0.0" = IPv4 only; or one address of this server
          "port": 47800,                  // UDP port the clients and senders use
          "heartbeatSeconds": 25,         // clients report every N seconds (keeps firewall state for the answers alive)
          "offlineAfterSeconds": 0,       // 0 = 3 × heartbeat + 15 s without report → client offline
          "offlineQueueHours": 24,        // messages for users that are offline are kept this long and delivered when they come online (0 = only online users)
          "clientUpdateFolder": "",       // client update: MessageRouter.exe in this folder ("" = data folder\update); older clients update themselves
          "clientUpdateSpreadMinutes": 1, // clients download a new version at a random time within these minutes (a failed download is retried later and later)
          "inactiveClientDays": 90,       // clients that have not reported for this many days are deleted (must register again; 0 = never)
          "confirmTimeoutHours": 8,       // display time 0 (until confirmed): not confirmed after this many hours = "timeout" in the delivery state (0 = never)
          "historyDays": 365,             // messages older than this are deleted from the history
          "maxTextLength": 8000,          // longest message text in characters
          "autoApprove": [],              // UPN patterns of clients approved without admin, e.g. ["*@hego.de"] – empty: every client needs "approve"
          "logging": { "level": "INFO", "maxSizeMb": 5, "keep": 5 },
          "firewall": true,               // keep the Windows firewall rules for the ports in sync (false: rules managed elsewhere, e.g. GPO)
          "web": {                        // web admin (HTTPS) – who may connect from where: access.txt in the data folder
            "port": 47843,                // TCP port, 0 = web admin off
            "listen": "::",
            "certificate": "",            // thumbprint of a certificate in LocalMachine\\My; empty = self-signed (created automatically)
            "names": [],                  // extra DNS names for the self-signed certificate, e.g. ["messagerouter.example.domain"]
            "admins": ["BUILTIN\\Administrators"]   // Windows accounts / groups (or SIDs) allowed to use the web admin; BUILTIN\\Administrators works on every Windows language
          }
        }
        """;

    public const string DefaultGroupsJson = """
        {
          // Groups: name → members. A member is a UPN, a pattern with * (matches the UPNs of approved clients)
          // or another group "@name". Senders address a group as "@name". Changes apply immediately (no restart).
          "it": ["admin1@hego.intra", "admin2@hego.intra"],
          "all": ["*"],
          "oncall": ["@it", "head-of-it@hego.intra"]
        }
        """;
}
