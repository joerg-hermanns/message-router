using System.Security.Cryptography;
using System.ServiceProcess;
using MessageRouter.Server;
using MessageRouter.Shared;

Console.OutputEncoding = System.Text.Encoding.UTF8;
return Cli.Run(args);

internal sealed class ServerHost : IDisposable
{
    public required ServerConfig Config { get; init; }
    public required FileLog Log { get; init; }
    public required KeyPair Key { get; init; }
    public required Db Db { get; init; }
    public required RouterServer Server { get; init; }
    public required string DataDir { get; init; }
    public WebAdmin? Web { get; private set; }
    private readonly CancellationTokenSource _restart = new();

    /// <summary>Asks <see cref="RunLoopAsync"/> to start the server again with the current configuration (web admin "Apply").</summary>
    public void RequestRestart() => _restart.Cancel();

    public static ServerHost Create(string dataDir, bool console)
    {
        if (!File.Exists(Path.Combine(dataDir, "server.json"))) Admin.Init(dataDir, null);
        var cfg = ServerConfig.Load(dataDir);
        var log = new FileLog(cfg.LogFile, cfg.LogLevel, cfg.LogMaxSizeMb * 1024L * 1024, cfg.LogKeep, console);
        var key = KeyPair.LoadOrCreate(cfg.KeyFile, DataProtectionScope.LocalMachine, out _);
        var db = new Db(cfg.DbFile);
        return new ServerHost { Config = cfg, Log = log, Key = key, Db = db, Server = new RouterServer(cfg, key, db, log), DataDir = dataDir };
    }

    public async Task RunAsync(CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _restart.Token);
        Log.Info($"Message Router Server {AppInfo.Version} starting - data folder {DataDir}" +
                 (Environment.UserInteractive ? "" : " (Windows service)"));
        if (ServiceControl.IsAdmin())
        {
            try { Firewall.Sync(Config, Environment.ProcessPath!, m => Log.Info(m)); }
            catch (Exception ex) { Log.Warn($"Firewall rules not checked: {ex.Message}"); }
        }
        if (Config.WebPort > 0)
        {
            try
            {
                Web = new WebAdmin(this);
                await Web.StartAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log.Error($"Web admin could not be started (port {Config.WebPort}): {ex.Message}"); Log.Debug(ex.ToString());
                Web = null;
            }
        }
        try { await Server.RunAsync(linked.Token).ConfigureAwait(false); }
        finally
        {
            if (Web != null) await Web.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Runs the server until <paramref name="ct"/> is cancelled; a restart request from the web admin starts it again.</summary>
    public static async Task RunLoopAsync(string dataDir, bool console, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            using var host = Create(dataDir, console);
            await host.RunAsync(ct).ConfigureAwait(false);
            if (ct.IsCancellationRequested) break;
            host.Log.Info("Restarting with the new configuration ...");
        }
    }

    public void Dispose()
    {
        Server.Dispose();
        Db.Dispose();
        Key.Dispose();
    }
}

internal static class Cli
{
    private const string Usage = """
        Message Router Server

        MessageRouterServer init [--port N]             create data folder, configuration and server key
        MessageRouterServer run                         run in the foreground (testing; Ctrl+C stops)
        MessageRouterServer service install [--user ACCOUNT [--password PW]] [--no-firewall] [--no-start]
        MessageRouterServer service remove|start|stop|restart|status
        MessageRouterServer fingerprint                 fingerprint of the server key
        MessageRouterServer set-port N                  change the UDP port (then run service install again, for the firewall)

        MessageRouterServer clients [pending|approved|rejected]   registered clients and senders
        MessageRouterServer approve <ID|UPN|--all-pending>        approve a client / sender
        MessageRouterServer reject  <ID|UPN|--all-pending>        reject
        MessageRouterServer delete  <ID>                          delete a registration
        MessageRouterServer online [--all]                        clients online and since when
        MessageRouterServer groups                                groups and their resolved members
        MessageRouterServer history [--limit N] [--user UPN]      sent messages
        MessageRouterServer show <message-ID>                     message with delivery per client
        MessageRouterServer sound set <file.wav|.mp3> | clear | show   alarm sound for CRITICAL
        MessageRouterServer client-update set <MessageRouter.exe> | clear | show   newest client (clients update themselves)

        Options: --data <folder> (default: %ProgramData%\MessageRouter, or environment variable MR_DATA)
        """;

    public static int Run(string[] argv)
    {
        var args = argv.ToList();
        string dataDir = Take(args, "--data") ?? ServerConfig.DefaultDataDir;
        dataDir = Path.GetFullPath(dataDir);

        if (args.Count == 0 && !Environment.UserInteractive)
        {
            ServiceBase.Run(new RouterService(dataDir));
            return 0;
        }
        if (args.Count == 0 || args[0] is "-h" or "--help" or "help" or "/?")
        {
            Console.WriteLine(Usage);
            return args.Count == 0 ? 1 : 0;
        }

        try
        {
            switch (args[0])
            {
                case "service-run":
                    ServiceBase.Run(new RouterService(dataDir));
                    return 0;

                case "init":
                    Admin.Init(dataDir, TakeInt(args, "--port"));
                    return 0;

                case "run":
                {
                    using var cts = new CancellationTokenSource();
                    Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
                    ServerHost.RunLoopAsync(dataDir, console: true, cts.Token).GetAwaiter().GetResult();
                    return 0;
                }

                case "service":
                {
                    if (args.Count < 2) { Console.Error.WriteLine("service install|remove|start|stop|restart|status"); return 1; }
                    var user = Take(args, "--user");
                    var pw = Take(args, "--password");
                    bool fw = !Flag(args, "--no-firewall");
                    bool start = !Flag(args, "--no-start");
                    return ServiceControl.Run(args[1], dataDir, user, pw, fw, start);
                }

                case "fingerprint":
                {
                    var cfg = ServerConfig.Load(dataDir);
                    if (!File.Exists(cfg.KeyFile)) { Console.Error.WriteLine("No server key – run 'init' first."); return 2; }
                    using var key = KeyPair.Load(cfg.KeyFile, DataProtectionScope.LocalMachine);
                    Console.WriteLine(key.Fingerprint);
                    return 0;
                }

                case "set-port":
                    if (args.Count < 2 || !int.TryParse(args[1], out var port) || port is < 1 or > 65535)
                    { Console.Error.WriteLine("set-port <1-65535>"); return 1; }
                    Admin.SetPort(dataDir, port);
                    Console.WriteLine("Then: MessageRouterServer service install (updates the firewall rule and restarts).");
                    Console.WriteLine("Clients need the new port in their configuration (\"port\" or \"server\": \"name:port\").");
                    return 0;

                case "clients":
                    using (var db = OpenDb(dataDir)) Admin.Clients(db, args.ElementAtOrDefault(1));
                    return 0;

                case "approve" or "reject":
                    if (args.Count < 2) { Console.Error.WriteLine($"{args[0]} <ID|UPN|--all-pending>"); return 1; }
                    using (var db = OpenDb(dataDir))
                        return Admin.Decide(db, args[1], args[0] == "approve" ? RegStatus.Approved : RegStatus.Rejected);

                case "delete":
                    if (args.Count < 2) { Console.Error.WriteLine("delete <ID>"); return 1; }
                    using (var db = OpenDb(dataDir)) return Admin.Delete(db, args[1]);

                case "online":
                    using (var db = OpenDb(dataDir)) Admin.Online(db, Flag(args, "--all"));
                    return 0;

                case "groups":
                {
                    var cfg = ServerConfig.Load(dataDir);
                    using var db = OpenDb(dataDir);
                    Admin.ShowGroups(new Groups(cfg.GroupsFile), db);
                    return 0;
                }

                case "history":
                {
                    int limit = TakeInt(args, "--limit") ?? 30;
                    var upn = Take(args, "--user");
                    using var db = OpenDb(dataDir);
                    Admin.History(db, limit, upn);
                    return 0;
                }

                case "show":
                    if (args.Count < 2) { Console.Error.WriteLine("show <message-ID>"); return 1; }
                    using (var db = OpenDb(dataDir)) return Admin.Show(db, args[1]);

                case "client-update":
                {
                    var cfg = ServerConfig.Load(dataDir);
                    var store = new UpdateStore(cfg.UpdateDir, NullLog.Instance);
                    switch (args.ElementAtOrDefault(1))
                    {
                        case "set" when args.Count >= 3:
                            string v;
                            try { v = store.Set(args[2]); }
                            catch (ArgumentException ex) { Console.Error.WriteLine(ex.Message); return 1; }
                            Console.WriteLine($"Client update: version {v} in {store.FilePath}. Older clients update themselves within {cfg.ClientUpdateSpreadMinutes} minutes.");
                            return 0;
                        case "clear":
                            store.Clear();
                            Console.WriteLine("Client update removed – clients are not updated.");
                            return 0;
                        default:
                            var o = store.Current;
                            Console.WriteLine(o is null ? $"no client update offered ({store.Problem ?? $"put MessageRouter.exe into {store.Dir}"})"
                                                        : $"version {o.Version}: {store.FilePath}  ({o.Data.Length} bytes, SHA-256 {o.Hash}, signed with release key {o.KeyId})");
                            return 0;
                    }
                }
                case "sound":
                {
                    var cfg = ServerConfig.Load(dataDir);
                    var store = new SoundStore(cfg.SoundDir);
                    switch (args.ElementAtOrDefault(1))
                    {
                        case "set" when args.Count >= 3:
                            store.Set(args[2]);
                            Console.WriteLine($"Alarm sound set ({store.Info.Size} bytes). Clients load it when they next register.");
                            return 0;
                        case "clear":
                            store.Clear();
                            Console.WriteLine("Alarm sound removed – clients use their built-in sound.");
                            return 0;
                        default:
                            var (hash, size, ext) = store.Info;
                            Console.WriteLine(hash is null ? "no alarm sound stored (clients use their built-in sound)"
                                                           : $"{store.FilePath}  ({size} bytes, {ext}, SHA-256 {hash})");
                            return 0;
                    }
                }

                default:
                    Console.Error.WriteLine($"Unknown command '{args[0]}'.\n");
                    Console.WriteLine(Usage);
                    return 1;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or CryptographicException
                                       or ArgumentException or System.Text.Json.JsonException)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            if (ex is UnauthorizedAccessException or CryptographicException)
                Console.Error.WriteLine("(run as administrator – the data folder is readable by administrators only)");
            return 2;
        }
    }

    private static Db OpenDb(string dataDir)
    {
        var cfg = ServerConfig.Load(dataDir);
        if (!File.Exists(cfg.DbFile)) throw new IOException($"No database in {dataDir} – run 'init' or 'service install' first.");
        return new Db(cfg.DbFile);
    }

    private static string? Take(List<string> args, string name)
    {
        int i = args.IndexOf(name);
        if (i < 0 || i + 1 >= args.Count) return null;
        var v = args[i + 1];
        args.RemoveRange(i, 2);
        return v;
    }

    private static int? TakeInt(List<string> args, string name) => Take(args, name) is { } s && int.TryParse(s, out var v) ? v : null;

    private static bool Flag(List<string> args, string name) => args.Remove(name);
}
