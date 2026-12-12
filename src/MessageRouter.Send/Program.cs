using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using MessageRouter.Shared;

Console.OutputEncoding = new UTF8Encoding(false);
return await Sender.Run(args);

/// <summary>
/// mrsend.exe – sends a message to users (UPN) or groups (@name) through the Message Router server.
/// Authenticates like a client: own key pair, registration, approval by the administrator on the server.
/// </summary>
internal static class Sender
{
    public const int ExitOk = 0, ExitUsage = 1, ExitError = 2, ExitNotApproved = 3, ExitNotDelivered = 4;

    private const string Usage = """
        mrsend – Nachricht über den Message Router senden

        mrsend send --to <UPN|@Gruppe>[,…] [--title "Betreff"] [--severity LOW|MEDIUM|HIGH|CRITICAL]
                    [--timeout Sekunden] [--from "Absendername"] [--plain]
                    (--text "Text" | --text-file Datei | --text-file - )   (- = von stdin, UTF-8)
        mrsend send --message-file nachricht.json   alle Felder in einer UTF-8-JSON-Datei (für Skripte):
                    { "to": ["@it"], "title": "…", "text": "Zeile 1\nZeile 2", "severity": "HIGH", "timeout": 0,
                      "from": "…", "format": "plain|markup", "wait": 30, "waitConfirm": false }
                    [--wait Sekunden]        warten, bis die Nachricht bei allen Empfängern angekommen ist
                    [--wait-confirm]         mit --wait: auf die Bestätigung warten statt auf die Ankunft
        mrsend status <Nachrichten-ID>       Zustellstatus je Empfänger und Client
        mrsend register                      beim Server registrieren (danach dort: MessageRouterServer approve <ID>)
        mrsend info                          Identität, Schlüssel, Server
        mrsend configure --server NAME [--port N] [--fingerprint FP] [--name SENDERNAME]
                                             Einstellungen in mrsend.json neben der EXE schreiben (für Softwareverteilung;
                                             braucht Schreibrecht auf den Programmordner). --fingerprint none entfernt ihn.

        Allgemein: --server NAME[:PORT]  --port N  --fingerprint FP  --name SENDERNAME  --data ORDNER  --quiet
        --timeout 0 = anzeigen, bis der Benutzer bestätigt. Text: **fett** *kursiv* __unterstrichen__ # Überschrift - Liste [red]…[/red]
        Einstellungen auch in mrsend.json neben der EXE: { "server": "…", "port": 47800, "name": "…", "serverFingerprint": "…" }

        Exit-Codes: 0 ok · 1 Aufruf falsch · 2 Fehler / Server nicht erreichbar · 3 Sender nicht bestätigt · 4 nicht (rechtzeitig) zugestellt
        """;

    private static bool _quiet;

    public static async Task<int> Run(string[] argv)
    {
        var a = new Args(argv);
        if (a.Command is null or "help" or "-h" or "--help" or "/?") { Console.WriteLine(Usage); return a.Command is null ? ExitUsage : ExitOk; }
        _quiet = a.Flag("--quiet");
        try
        {
            if (a.Command == "configure") return Configure(a);
            var cfg = Config(a);
            Directory.CreateDirectory(cfg.DataDir);
            using var key = KeyPair.LoadOrCreate(Path.Combine(cfg.DataDir, "sender.key"), DataProtectionScope.CurrentUser, out bool created);
            if (created) Info($"Neuer Sender-Schlüssel erzeugt ({cfg.DataDir}).");

            switch (a.Command)
            {
                case "info":
                    Console.WriteLine($"Sender-Name   : {cfg.Name}");
                    Console.WriteLine($"Windows-Konto : {Identity.OsUser}");
                    Console.WriteLine($"Rechner       : {Identity.Machine}");
                    Console.WriteLine($"Sender-ID     : {key.ShortId}");
                    Console.WriteLine($"Fingerprint   : {key.Fingerprint}");
                    Console.WriteLine($"Server        : {cfg.Server}:{cfg.Port}");
                    Console.WriteLine($"Datenordner   : {cfg.DataDir}");
                    return ExitOk;

                case "register":
                {
                    using var link = await Connect(cfg, key);
                    var st = await Register(link, cfg, key);
                    return st == RegStatus.Approved ? ExitOk : ExitNotApproved;
                }

                case "send":
                    return await Send(a, cfg, key);

                case "status":
                {
                    var id = a.Positional(1) ?? throw new UsageException("status <Nachrichten-ID>");
                    using var link = await Connect(cfg, key);
                    if (await Register(link, cfg, key, silent: true) != RegStatus.Approved) return ExitNotApproved;
                    var q = await link.RequestAsync<QueryResultMsg>(new QueryMsg { MsgId = id });
                    if (!q.Ok) { Console.Error.WriteLine(q.Error); return ExitError; }
                    PrintStatus(q);
                    return ExitOk;
                }

                default:
                    throw new UsageException($"unbekannter Befehl '{a.Command}'");
            }
        }
        catch (UsageException ex) { Console.Error.WriteLine($"Fehler: {ex.Message}\n\n{Usage}"); return ExitUsage; }
        catch (ServerKeyMismatchException ex)
        {
            Console.Error.WriteLine($"Fehler: {ex.Message}\nWenn der Server neu eingerichtet wurde: --fingerprint angeben oder die Datei server.pin im Datenordner löschen.");
            return ExitError;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or System.Net.Sockets.SocketException or ServerErrorException
                                       or CryptographicException or UnauthorizedAccessException or InvalidDataException)
        {
            Console.Error.WriteLine($"Fehler: {ex.Message}");
            return ExitError;
        }
    }

    // ------------------------------------------------------------------------------------------ send
    private static async Task<int> Send(Args a, SenderConfig cfg, KeyPair key)
    {
        // --message-file: all fields in one UTF-8 JSON file – no quoting problems with titles and multi-line texts
        // (e.g. from Windows PowerShell 5.1). Options on the command line override single fields.
        if (a.Value("--message-file") is { } mf)
        {
            var o = (mf == "-" ? JsonNode.Parse(ReadStdin(), documentOptions: JsonConfig.DocOptions)
                               : JsonNode.Parse(File.ReadAllText(mf, Encoding.UTF8), documentOptions: JsonConfig.DocOptions)) as JsonObject
                    ?? throw new UsageException("--message-file: JSON-Objekt erwartet");
            foreach (var target in o.StrList("to")) a.Add("--to", target);
            foreach (var (k, opt) in new[] { ("title", "--title"), ("text", "--text-raw"), ("severity", "--severity"), ("timeout", "--timeout"),
                                             ("from", "--from"), ("wait", "--wait") })
                if (a.Value(opt) is null && o[k] is { } v && v.ToString() is { Length: > 0 } s) a.Add(opt, s);
            if (o.Str("format") == "plain" && !a.Flag("--plain")) a.AddFlag("--plain");
            if (o.Bool("waitConfirm", false)) a.AddFlag("--wait-confirm");
        }
        var to = a.Values("--to").SelectMany(t => t.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList();
        if (to.Count == 0) throw new UsageException("--to fehlt");
        var text = a.Value("--text") ?? a.Value("--text-raw");
        var file = a.Value("--text-file");
        if (file != null)
        {
            if (text != null) throw new UsageException("--text und --text-file nicht zusammen");
            text = file == "-" ? ReadStdin() : File.ReadAllText(file, Encoding.UTF8);
        }
        else if (text is null && Console.IsInputRedirected) text = ReadStdin();
        if (string.IsNullOrWhiteSpace(text)) throw new UsageException("kein Text (--text, --text-file oder stdin)");
        text = text.Replace("\r\n", "\n").TrimEnd('\n', ' ', '\t');
        // a literal "\n" in --text (e.g. from a command line) is a line break
        if (a.Value("--text") != null) text = text.Replace("\\n", "\n");

        if (!SeverityExt.TryParse(a.Value("--severity"), out var sev)) throw new UsageException("--severity: LOW, MEDIUM, HIGH oder CRITICAL");
        int timeout = 0;
        if (a.Value("--timeout") is { Length: > 0 } ts && !int.TryParse(ts, out timeout)) throw new UsageException("--timeout: Sekunden (0 = bis zur Bestätigung)");
        int wait = 0;
        if (a.Value("--wait") is { Length: > 0 } ws && !int.TryParse(ws, out wait)) throw new UsageException("--wait: Sekunden");
        bool waitConfirm = a.Flag("--wait-confirm");

        using var link = await Connect(cfg, key);
        if (await Register(link, cfg, key, silent: true) != RegStatus.Approved) return ExitNotApproved;

        var res = await link.RequestAsync<SendResultMsg>(new SendMsg
        {
            To = to, Title = a.Value("--title") is { Length: > 0 } t ? t : null, Text = text, Severity = sev,
            TimeoutSeconds = timeout, FromLabel = a.Value("--from"), Format = a.Flag("--plain") ? "plain" : "markup",
        });
        if (!res.Ok) { Console.Error.WriteLine($"Fehler: {res.Error}"); return ExitError; }
        Info($"Nachricht {res.MsgId} gesendet an {res.Recipients.Count} Benutzer ({res.OnlineClients} Client(s) online).");
        if (res.UnknownUsers.Count > 0) Info($"Hinweis: noch nie angemeldet: {string.Join(", ", res.UnknownUsers)} – wird zugestellt, sobald sie online sind.");
        if (_quiet) Console.WriteLine(res.MsgId);
        if (wait <= 0) return ExitOk;

        var until = DateTime.UtcNow.AddSeconds(wait);
        QueryResultMsg q;
        while (true)
        {
            await Task.Delay(1500);
            q = await link.RequestAsync<QueryResultMsg>(new QueryMsg { MsgId = res.MsgId! });
            bool done = q.Recipients.All(r => waitConfirm ? r.State == "confirmed" : r.State is "received" or "confirmed" or "timeout");
            if (done || DateTime.UtcNow >= until) break;
        }
        if (!_quiet) PrintStatus(q);
        bool ok = q.Recipients.All(r => waitConfirm ? r.State == "confirmed" : r.State is "received" or "confirmed" or "timeout");
        return ok ? ExitOk : ExitNotDelivered;
    }

    private static string ReadStdin()
    {
        using var reader = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static void PrintStatus(QueryResultMsg q)
    {
        static string T(long? ms) => ms is long v ? Protocol.FromUnixMs(v).ToLocalTime().ToString("dd.MM. HH:mm:ss") : "–";
        Console.WriteLine($"Nachricht {q.MsgId}:");
        foreach (var r in q.Recipients)
        {
            var de = r.State switch
            {
                "pending" => "offen", "received" => "angekommen", "confirmed" => "bestätigt",
                "timeout" => "angezeigt, Zeit abgelaufen", "expired" => "nicht zugestellt", _ => r.State,
            };
            Console.WriteLine($"  {r.Upn,-35} {de,-26} angekommen {T(r.ReceivedAt)}  bestätigt {T(r.ConfirmedAt)}");
            foreach (var c in r.Clients)
                Console.WriteLine($"      {c.Machine,-31} gesendet {T(c.SentAt)}  angekommen {T(c.ReceivedAt)}  geschlossen {T(c.ClosedAt)} {c.CloseReason}");
        }
    }

    // ------------------------------------------------------------------------------------------ connection
    private static async Task<ServerLink> Connect(SenderConfig cfg, KeyPair key)
    {
        var link = new ServerLink(key, new LinkOptions
        {
            Server = cfg.Server, Port = cfg.Port, ServerFingerprint = cfg.Fingerprint, PinFile = Path.Combine(cfg.DataDir, "server.pin"),
        });
        try { await link.ConnectAsync(); return link; }
        catch { link.Dispose(); throw; }
    }

    private static async Task<string> Register(ServerLink link, SenderConfig cfg, KeyPair key, bool silent = false)
    {
        var st = await link.RequestAsync<StatusMsg>(new RegisterMsg
        {
            Kind = Kinds.Sender, Identity = cfg.Name, Machine = Identity.Machine, OsUser = Identity.OsUser, InstanceId = Protocol.NewId(),
        }, includeKey: true);
        switch (st.Status)
        {
            case RegStatus.Approved:
                if (!silent) Info($"Sender '{cfg.Name}' ist bestätigt (ID {key.ShortId}).");
                break;
            case RegStatus.Pending:
                Console.Error.WriteLine($"Sender '{cfg.Name}' ({Identity.OsUser} auf {Identity.Machine}) wartet auf Bestätigung.");
                Console.Error.WriteLine($"Auf dem Server als Administrator: MessageRouterServer approve {key.ShortId}");
                Console.Error.WriteLine($"Fingerprint zum Vergleich: {key.Fingerprint}");
                break;
            default:
                Console.Error.WriteLine($"Sender '{cfg.Name}' wurde vom Administrator abgelehnt (ID {key.ShortId}).");
                break;
        }
        return st.Status;
    }

    private static void Info(string s) { if (!_quiet) Console.WriteLine(s); }

    // ------------------------------------------------------------------------------------------ config
    private static int Configure(Args a)
    {
        var values = new Dictionary<string, JsonNode?>();
        if (a.Value("--server") is { } server)
        {
            if (string.IsNullOrWhiteSpace(server)) throw new UsageException("--server: Name fehlt");
            Net.SplitHostPort(server.Trim(), Protocol.DefaultPort);
            values["server"] = server.Trim();
        }
        if (a.Value("--port") is { } port)
        {
            if (!int.TryParse(port, out var p) || p is < 1 or > 65535) throw new UsageException("--port: 1–65535");
            values["port"] = p;
        }
        if (a.Value("--fingerprint") is { } fp)
        {
            try { values["serverFingerprint"] = fp.Trim() is "" or "none" or "-" ? null : JsonConfig.CheckFingerprint(fp); }
            catch (FormatException ex) { throw new UsageException(ex.Message); }
        }
        if (a.Value("--name") is { } name) values["name"] = string.IsNullOrWhiteSpace(name) ? null : name.Trim();
        if (a.Value("--data") is { } data) values["dataDir"] = string.IsNullOrWhiteSpace(data) ? null : data.Trim();
        if (values.Count == 0) throw new UsageException("configure: --server, --port, --fingerprint, --name oder --data angeben");

        var file = Path.Combine(AppContext.BaseDirectory, "mrsend.json");
        try { JsonConfig.Update(file, values); }
        catch (UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Fehler: keine Schreibrechte auf {file} – als Administrator ausführen.");
            return ExitError;
        }
        Info($"Konfiguration geschrieben: {file}");
        foreach (var (k, v) in values) Info($"  {k} = {(v is null ? "(entfernt)" : v.ToJsonString())}");
        if (values.ContainsKey("server"))
        {
            // the remembered key belongs to the old server
            var pin = Path.Combine(Config(new Args([])).DataDir, "server.pin");
            if (File.Exists(pin)) { File.Delete(pin); Info($"  gemerkter Server-Schlüssel gelöscht ({pin})"); }
        }
        return ExitOk;
    }

    private sealed record SenderConfig(string Server, int Port, string? Fingerprint, string Name, string DataDir);

    private static SenderConfig Config(Args a)
    {
        var file = JsonConfig.Load(Path.Combine(AppContext.BaseDirectory, "mrsend.json")) ?? new JsonObject();
        var dataDir = a.Value("--data") ?? file.Str("dataDir")
                      ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MessageRouter", "sender");
        var defaultName = $"{Environment.UserName}@{Environment.MachineName}".ToLowerInvariant();
        return new SenderConfig(
            a.Value("--server") ?? file.Str("server") ?? Protocol.DefaultServerName,
            int.TryParse(a.Value("--port"), out var p) ? p : file.Int("port", Protocol.DefaultPort),
            a.Value("--fingerprint") ?? file.Str("serverFingerprint"),
            a.Value("--name") ?? file.Str("name") ?? defaultName,
            Path.GetFullPath(Environment.ExpandEnvironmentVariables(dataDir)));
    }

    private sealed class UsageException(string m) : Exception(m);

    /// <summary>Minimal parser: first word = command, "--name value", repeatable options, flags.</summary>
    private sealed class Args
    {
        private readonly List<string> _a;
        public string? Command => _a.FirstOrDefault();
        public Args(string[] a) { _a = [.. a]; }
        public string? Positional(int i) => _a.Where((x, j) => j == 0 || !x.StartsWith("--")).ElementAtOrDefault(i);
        public string? Value(string name) => Values(name).LastOrDefault();
        public List<string> Values(string name)
        {
            var r = new List<string>();
            for (int i = 0; i < _a.Count - 1; i++) if (_a[i] == name) r.Add(_a[i + 1]);
            return r;
        }
        public bool Flag(string name) => _a.Contains(name);
        public void Add(string name, string value) { _a.Add(name); _a.Add(value); }
        public void AddFlag(string name) => _a.Add(name);
    }
}
