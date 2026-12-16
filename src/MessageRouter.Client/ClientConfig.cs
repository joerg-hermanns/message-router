// ClientConfig.cs - the effective settings of the tray client, built once at start-up by Program.cs and then
// passed (read-only) to ClientCore, TrayApp, Updater and the other components. Also defines where the client
// keeps its per-user files (key, server pin, history, outbox, log, alarm sound).

using System.Text.Json.Nodes;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Settings in layers, each later one overriding single keys of the earlier ones:
/// built-in defaults -&gt; MessageRouter.json next to the EXE (company default, e.g. on a share)
/// -&gt; %LOCALAPPDATA%\MessageRouter\client.json (per user) -&gt; <c>--config file</c> -&gt; command line
/// (<c>--server</c>, <c>--port</c>).
/// </summary>
/// <remarks>
/// Immutable after <see cref="Load"/> (init-only properties); changing a setting needs a client restart.
/// JSON keys are the camelCase property names (e.g. <c>"historyDays"</c>). Numeric values are clamped to sane
/// ranges in <see cref="Load"/> rather than rejected, so a typo in a config file never stops the client.
/// </remarks>
public sealed class ClientConfig
{
    /// <summary>Folder for all per-user files; <see cref="DefaultDataDir"/> unless <c>--data</c> is given.</summary>
    public string DataDir { get; init; } = "";
    /// <summary>Configured server name or address, optionally "name:port"; a fallback when <see cref="ServerFromDns"/> finds one.</summary>
    public string Server { get; init; } = Protocol.DefaultServerName;
    /// <summary>UDP port of the server (used when <see cref="Server"/> has no port).</summary>
    public int Port { get; init; } = Protocol.DefaultPort;
    /// <summary>
    /// Expected server key fingerprint. When set, a server with another key is refused; when empty, the first key
    /// seen is pinned in <see cref="PinFile"/> (trust on first use).
    /// </summary>
    public string? ServerFingerprint { get; init; }
    /// <summary>Font size (points) of the popup text; clamped to 7..24.</summary>
    public float FontSize { get; init; } = 10f;
    /// <summary>Show critical messages centered on the screen instead of in the corner above the tray.</summary>
    public bool CenterCritical { get; init; } = true;
    /// <summary>Keep the tray icon visible in the taskbar (Windows 11).</summary>
    public bool PinTrayIcon { get; init; } = true;
    /// <summary>Maximum number of messages kept in the local history; clamped to 10..10000.</summary>
    public int HistoryKeep { get; init; } = 500;
    /// <summary>Delete received messages older than this many days (0 = keep, only <see cref="HistoryKeep"/> limits).</summary>
    public int HistoryDays { get; init; } = 90;
    /// <summary>Log detail: <c>"DEBUG"</c> in the config enables debug lines, anything else means Info.</summary>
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
    /// <summary>
    /// Set by "--configure --scope machine" when it changes the server (a new random value each time). A client
    /// that sees a value it has not seen before forgets its pinned server key (<see cref="PinFile"/>), because the
    /// pin of every user still belongs to the old server; see <see cref="ApplyServerKeyReset"/>.
    /// </summary>
    public string? ServerKeyReset { get; init; }

    /// <summary>Server and port the client actually connects to ("name:port" in server wins over port).</summary>
    public (string Host, int Port) Endpoint
    {
        get
        {
            try { var (h, p) = Net.SplitHostPort(Server, Port); return (h.ToLowerInvariant(), p); }
            catch (FormatException) { return (Server.Trim().ToLowerInvariant(), Port); }
        }
    }

    /// <summary>The client's private key, DPAPI-protected for the current Windows user.</summary>
    public string KeyFile => Path.Combine(DataDir, "client.key");
    /// <summary>Server key fingerprint pinned on first contact (used when <see cref="ServerFingerprint"/> is not configured).</summary>
    public string PinFile => Path.Combine(DataDir, "server.pin");
    /// <summary>The last <see cref="ServerKeyReset"/> value this user's client has applied.</summary>
    public string PinResetFile => Path.Combine(DataDir, "server.pin.reset");
    /// <summary>End of a running "Silence for ..." and the number of messages missed meanwhile (see <see cref="Silence"/>).</summary>
    public string SilenceFile => Path.Combine(DataDir, "silence.txt");

    /// <summary>
    /// Deletes the pinned server key once per new <see cref="ServerKeyReset"/> value (the administrator moved all
    /// users of this computer to another server). Returns true when the pin was deleted.
    /// </summary>
    public bool ApplyServerKeyReset()
    {
        if (string.IsNullOrWhiteSpace(ServerKeyReset)) return false;
        try
        {
            if (File.Exists(PinResetFile) && File.ReadAllText(PinResetFile).Trim() == ServerKeyReset.Trim()) return false;
            Directory.CreateDirectory(DataDir);
            bool deleted = File.Exists(PinFile);
            if (deleted) File.Delete(PinFile);
            File.WriteAllText(PinResetFile, ServerKeyReset.Trim());
            return deleted;
        }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }
    /// <summary>Received messages (see <see cref="LocalStore"/>).</summary>
    public string HistoryFile => Path.Combine(DataDir, "history.json");
    /// <summary>Popup closes not yet reported to the server (see <see cref="LocalStore"/>).</summary>
    public string OutboxFile => Path.Combine(DataDir, "outbox.json");
    /// <summary>The client log (rotated at <see cref="LogMaxSizeMb"/>).</summary>
    public string LogFile => Path.Combine(DataDir, "client.log");
    /// <summary>Path of the alarm sound without extension; the file is <c>alarm.wav</c> or <c>alarm.mp3</c>.</summary>
    public string SoundBase => Path.Combine(DataDir, "alarm");

    /// <summary>%LOCALAPPDATA%\MessageRouter - per user and per machine (not roaming, the key is DPAPI-bound to the machine anyway).</summary>
    public static string DefaultDataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MessageRouter");

    /// <summary>Builds the effective configuration from all layers.</summary>
    /// <param name="args">
    /// Command line. Recognised here: <c>--data dir</c> (other data folder, e.g. for tests or a second instance),
    /// <c>--config file</c> (one more JSON layer, must exist), <c>--server name[:port]</c> and <c>--port n</c>.
    /// </param>
    /// <returns>The configuration; the data folder has been created.</returns>
    /// <exception cref="FileNotFoundException">The file given with <c>--config</c> does not exist.</exception>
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
        // lowest priority first: company file next to the EXE, then the user's own file; a missing file is a null layer
        var layers = new List<JsonObject?>
        {
            JsonConfig.Load(Path.Combine(exeDir, "MessageRouter.json")),
            JsonConfig.Load(Path.Combine(dataDir, "client.json")),
        };
        if (Arg("--config") is { } extra) layers.Add(JsonConfig.Load(extra) ?? throw new FileNotFoundException(extra));
        var o = JsonConfig.Merge([.. layers]);
        // command line options win over every file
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
            // an explicit --server is a deliberate choice (tests, special setups): do not let DNS override it
            ServerFromDns = Arg("--server") is null && o.Bool("serverFromDns", true),
            ServerKeyReset = o.Str("serverKeyReset"),
        };
    }
}
