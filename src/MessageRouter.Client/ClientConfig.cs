using System.Text.Json.Nodes;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Settings in layers: built-in defaults ← MessageRouter.json next to the EXE (company default, e.g. on a share)
/// ← %LOCALAPPDATA%\MessageRouter\client.json (per user) ← command line.
/// </summary>
public sealed class ClientConfig
{
    public string DataDir { get; init; } = "";
    public string Server { get; init; } = Protocol.DefaultServerName;
    public int Port { get; init; } = Protocol.DefaultPort;
    public string? ServerFingerprint { get; init; }
    public float FontSize { get; init; } = 10f;
    public bool CenterCritical { get; init; } = true;
    /// <summary>Keep the tray icon visible in the taskbar (Windows 11).</summary>
    public bool PinTrayIcon { get; init; } = true;
    public int HistoryKeep { get; init; } = 500;
    /// <summary>Delete received messages older than this many days (0 = keep, only <see cref="HistoryKeep"/> limits).</summary>
    public int HistoryDays { get; init; } = 90;
    public LogLevel LogLevel { get; init; } = LogLevel.Info;
    /// <summary>client.log is renamed to client.log.1 (the one older file kept) when it reaches this size.</summary>
    public int LogMaxSizeMb { get; init; } = 16;
    /// <summary>Install a newer client version offered by the server (server: update folder) by itself.</summary>
    public bool AutoUpdate { get; init; } = true;
    /// <summary>false: the user cannot end the client (no "Exit" in the menu, autostart not switchable).</summary>
    public bool AllowExit { get; init; } = true;
    /// <summary>
    /// Look the server up in DNS (SRV _mrouter._udp / TXT MESSAGEROUTER=) and use it instead of <see cref="Server"/>;
    /// <see cref="Server"/> is the fallback. Off when --server is given on the command line.
    /// </summary>
    public bool ServerFromDns { get; init; } = true;

    /// <summary>Server and port the client actually connects to ("name:port" in server wins over port).</summary>
    public (string Host, int Port) Endpoint
    {
        get
        {
            try { var (h, p) = Net.SplitHostPort(Server, Port); return (h.ToLowerInvariant(), p); }
            catch (FormatException) { return (Server.Trim().ToLowerInvariant(), Port); }
        }
    }

    public string KeyFile => Path.Combine(DataDir, "client.key");
    public string PinFile => Path.Combine(DataDir, "server.pin");
    public string HistoryFile => Path.Combine(DataDir, "history.json");
    public string OutboxFile => Path.Combine(DataDir, "outbox.json");
    public string LogFile => Path.Combine(DataDir, "client.log");
    public string SoundBase => Path.Combine(DataDir, "alarm");

    public static string DefaultDataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MessageRouter");

    public static ClientConfig Load(string[] args)
    {
        string? Arg(string name)
        {
            int i = Array.IndexOf(args, name);
            return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
        }

        var dataDir = Path.GetFullPath(Arg("--data") ?? DefaultDataDir);
        Directory.CreateDirectory(dataDir);
        var exeDir = AppContext.BaseDirectory;
        var layers = new List<JsonObject?>
        {
            JsonConfig.Load(Path.Combine(exeDir, "MessageRouter.json")),
            JsonConfig.Load(Path.Combine(dataDir, "client.json")),
        };
        if (Arg("--config") is { } extra) layers.Add(JsonConfig.Load(extra) ?? throw new FileNotFoundException(extra));
        var o = JsonConfig.Merge([.. layers]);
        if (Arg("--server") is { } srv) o["server"] = srv;
        if (Arg("--port") is { } prt) o["port"] = prt;

        return new ClientConfig
        {
            DataDir = dataDir,
            Server = o.Str("server", Protocol.DefaultServerName)!,
            Port = o.Int("port", Protocol.DefaultPort),
            ServerFingerprint = o.Str("serverFingerprint"),
            FontSize = Math.Clamp(o.Int("fontSize", 10), 7, 24),
            CenterCritical = o.Bool("centerCritical", true),
            PinTrayIcon = o.Bool("pinTrayIcon", true),
            HistoryKeep = Math.Clamp(o.Int("historyKeep", 500), 10, 10000),
            HistoryDays = Math.Clamp(o.Int("historyDays", 90), 0, 3650),
            LogLevel = o.Str("logLevel", "INFO")!.ToUpperInvariant() == "DEBUG" ? LogLevel.Debug : LogLevel.Info,
            AllowExit = o.Bool("allowExit", true),
            LogMaxSizeMb = Math.Clamp(o.Int("logMaxSizeMb", 16), 1, 1024),
            AutoUpdate = o.Bool("autoUpdate", true),
            ServerFromDns = Arg("--server") is null && o.Bool("serverFromDns", true),
        };
    }
}
