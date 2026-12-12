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

    public static ServerHost Create(string dataDir, bool console)
    {
        if (!File.Exists(Path.Combine(dataDir, "server.json"))) Admin.Init(dataDir, null);
        var cfg = ServerConfig.Load(dataDir);
        var log = new FileLog(cfg.LogFile, cfg.LogLevel, cfg.LogMaxSizeMb * 1024L * 1024, cfg.LogKeep, console);
        var key = KeyPair.LoadOrCreate(cfg.KeyFile, DataProtectionScope.LocalMachine, out _);
        var db = new Db(cfg.DbFile);
        return new ServerHost { Config = cfg, Log = log, Key = key, Db = db, Server = new RouterServer(cfg, key, db, log) };
    }

    public Task RunAsync(CancellationToken ct) => Server.RunAsync(ct);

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

        MessageRouterServer init [--port N]             Datenordner, Konfiguration, Server-Schlüssel anlegen
        MessageRouterServer run                         im Vordergrund starten (Test; Strg+C beendet)
        MessageRouterServer service install [--user KONTO [--password PW]] [--no-firewall] [--no-start]
        MessageRouterServer service remove|start|stop|restart|status
        MessageRouterServer fingerprint                 Fingerprint des Server-Schlüssels
        MessageRouterServer set-port N                  UDP-Port ändern (danach: service install erneut, wegen Firewall)

        MessageRouterServer clients [pending|approved|rejected]   registrierte Clients und Sender
        MessageRouterServer approve <ID|UPN|--all-pending>        Client / Sender bestätigen
        MessageRouterServer reject  <ID|UPN|--all-pending>        ablehnen
        MessageRouterServer delete  <ID>                          Registrierung löschen
        MessageRouterServer online [--all]                        angemeldete Clients und seit wann
        MessageRouterServer groups                                Gruppen und aufgelöste Mitglieder
        MessageRouterServer history [--limit N] [--user UPN]      gesendete Nachrichten
        MessageRouterServer show <Nachrichten-ID>                 Nachricht mit Zustellung je Client
        MessageRouterServer sound set <datei.wav|.mp3> | clear | show   Alarmton für CRITICAL

        Optionen: --data <Ordner> (Standard: %ProgramData%\MessageRouter, oder Umgebungsvariable MR_DATA)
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
                    using var host = ServerHost.Create(dataDir, console: true);
                    using var cts = new CancellationTokenSource();
                    Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
                    host.RunAsync(cts.Token).GetAwaiter().GetResult();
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
                    if (!File.Exists(cfg.KeyFile)) { Console.Error.WriteLine("Kein Server-Schlüssel – zuerst 'init'."); return 2; }
                    using var key = KeyPair.Load(cfg.KeyFile, DataProtectionScope.LocalMachine);
                    Console.WriteLine(key.Fingerprint);
                    return 0;
                }

                case "set-port":
                    if (args.Count < 2 || !int.TryParse(args[1], out var port) || port is < 1 or > 65535)
                    { Console.Error.WriteLine("set-port <1-65535>"); return 1; }
                    Admin.SetPort(dataDir, port);
                    Console.WriteLine("Danach: MessageRouterServer service install (passt die Firewall-Regel an und startet neu).");
                    Console.WriteLine("Clients brauchen den neuen Port in ihrer Konfiguration (\"port\" oder \"server\": \"name:port\").");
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
                    if (args.Count < 2) { Console.Error.WriteLine("show <Nachrichten-ID>"); return 1; }
                    using (var db = OpenDb(dataDir)) return Admin.Show(db, args[1]);

                case "sound":
                {
                    var cfg = ServerConfig.Load(dataDir);
                    var store = new SoundStore(cfg.SoundDir);
                    switch (args.ElementAtOrDefault(1))
                    {
                        case "set" when args.Count >= 3:
                            store.Set(args[2]);
                            Console.WriteLine($"Alarmton gesetzt ({store.Info.Size} Bytes). Clients laden ihn bei der nächsten Anmeldung.");
                            return 0;
                        case "clear":
                            store.Clear();
                            Console.WriteLine("Alarmton entfernt – Clients verwenden ihren eingebauten Ton.");
                            return 0;
                        default:
                            var (hash, size, ext) = store.Info;
                            Console.WriteLine(hash is null ? "kein Alarmton hinterlegt (Clients verwenden ihren eingebauten Ton)"
                                                           : $"{store.FilePath}  ({size} Bytes, {ext}, SHA-256 {hash})");
                            return 0;
                    }
                }

                default:
                    Console.Error.WriteLine($"Unbekannter Befehl '{args[0]}'.\n");
                    Console.WriteLine(Usage);
                    return 1;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or CryptographicException
                                       or ArgumentException or System.Text.Json.JsonException)
        {
            Console.Error.WriteLine($"Fehler: {ex.Message}");
            if (ex is UnauthorizedAccessException or CryptographicException)
                Console.Error.WriteLine("(als Administrator ausführen – der Datenordner ist nur für Administratoren lesbar)");
            return 2;
        }
    }

    private static Db OpenDb(string dataDir)
    {
        var cfg = ServerConfig.Load(dataDir);
        if (!File.Exists(cfg.DbFile)) throw new IOException($"Keine Datenbank in {dataDir} – zuerst 'init' oder 'service install'.");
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
