// Program.cs (MessageRouter.Send) - the command line sender mrsend.exe for scripts, monitoring systems and
// scheduled tasks (README "Sending messages").
//
// Each call is short-lived: connect to the server (encrypted UDP link from the shared library), register
// with the sender key (Kind = sender), run one command and exit with an exit code scripts can test.
// The sender key lives in %LOCALAPPDATA%\MessageRouter\sender (DPAPI-protected per Windows user); the
// administrator approves it once on the server, exactly like a client.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using MessageRouter.Send;
using MessageRouter.Shared;

// UTF-8 without BOM, so piped output (message ID with --quiet) is clean for the calling script
Console.OutputEncoding = new UTF8Encoding(false);
return await Sender.Run(args);

/// <summary>
/// mrsend.exe – sends a message to users (UPN) or groups (@name) through the Message Router server.
/// Authenticates like a client: own key pair, registration, approval by the administrator on the server.
/// </summary>
internal static class Sender
{
    /// <summary>Process exit codes (documented in the usage text).</summary>
    public const int ExitOk = 0, ExitUsage = 1, ExitError = 2, ExitNotApproved = 3, ExitNotDelivered = 4;

    private const string Usage = """
        mrsend – send a message through the Message Router

        mrsend send --to <UPN|@group>[,…] [--title "Subject"] [--severity LOW|MEDIUM|HIGH|CRITICAL]
                    [--timeout seconds] [--from "sender name"] [--plain]
                    (--text "text" | --text-file file | --text-file - )   (- = from stdin, UTF-8)
        mrsend send --message-file message.json   all fields in one UTF-8 JSON file (for scripts):
                    { "to": ["@it"], "title": "…", "text": "Line 1\nLine 2", "severity": "HIGH", "timeout": 0,
                      "from": "…", "format": "plain|markup", "wait": 30, "waitConfirm": false }
                    [--wait seconds]         wait until the message has been delivered to all recipients
                    [--wait-confirm]         with --wait: wait for the confirmation instead of delivery
        mrsend prtg --to <UPN|@group>[,…] --status "%status" --device "%device" --sensor "%shortname" … --message "%message"
                                             alarm of PRTG Network Monitor (notification "Execute Program"): title, text and
                                             severity are built from the values. --message must be last. Guide:
                                             https://github.com/joerg-hermanns/message-router/blob/main/docs/PRTG.md
        mrsend status <message ID>           delivery status per recipient and client
        mrsend register                      register with the server (then on the server: MessageRouterServer approve <ID>)
        mrsend info                          identity, key, server
        mrsend configure --server NAME [--port N] [--fingerprint FP] [--name SENDERNAME]
                                             write settings to mrsend.json next to the EXE (for software deployment;
                                             needs write access to the program folder). --fingerprint none removes it.

        General: --server NAME[:PORT]  --port N  --fingerprint FP  --name SENDERNAME  --data FOLDER  --log FILE  --quiet
        --timeout 0 = show until the user confirms. Text: **bold** *italic* __underline__ # heading - list [red]…[/red]
        Settings can also go in mrsend.json next to the EXE: { "server": "…", "port": 47800, "name": "…", "serverFingerprint": "…" }

        Exit codes: 0 ok · 1 invalid usage · 2 error / server unreachable · 3 sender not approved · 4 not delivered (in time)
        """;

    /// <summary>--quiet: no informational output; "send" then prints only the message ID.</summary>
    private static bool _quiet;
    /// <summary>--log FILE (always on for "prtg"): results and errors, for callers that do not show the output.</summary>
    private static ILog _log = NullLog.Instance;

    /// <summary>Parses the command and runs it.</summary>
    /// <param name="argv">Command line: command word first, then options.</param>
    /// <returns>One of the Exit* codes. Expected failures (network, server errors, usage) are reported on stderr, not thrown.</returns>
    public static async Task<int> Run(string[] argv)
    {
        var a = new Args(argv);
        if (a.Command == "prtg")
        {
            try { a = FromPrtg(Prtg.Parse(Prtg.RawCommandLine())); }
            catch (FormatException ex)
            {
                // the settings are not known to be right here, but the log is the only place an administrator can see it
                _log = LogFor(new Args([]), Config(new Args([])), always: true);
                Err($"Error: prtg: {ex.Message}");
                return ExitUsage;
            }
        }
        if (a.Command is null or "help" or "-h" or "--help" or "/?") { Console.WriteLine(Usage); return a.Command is null ? ExitUsage : ExitOk; }
        if (a.Command is "version" or "--version") { Console.WriteLine($"mrsend {AppInfo.Version}"); return ExitOk; }
        _quiet = a.Flag("--quiet");
        try
        {
            // configure only writes mrsend.json - it needs neither a key nor the server
            if (a.Command == "configure") return Configure(a);
            var cfg = Config(a);
            _log = LogFor(a, cfg, always: a.Flag(PrtgFlag));
            Directory.CreateDirectory(cfg.DataDir);
            using var key = KeyPair.LoadOrCreate(Path.Combine(cfg.DataDir, "sender.key"), DataProtectionScope.CurrentUser, out bool created);
            if (created) Info($"New sender key created ({cfg.DataDir}).");

            switch (a.Command)
            {
                case "info":
                    Console.WriteLine($"Sender name   : {cfg.Name}");
                    Console.WriteLine($"Windows user  : {Identity.OsUser}");
                    Console.WriteLine($"Computer      : {Identity.Machine}");
                    Console.WriteLine($"Sender-ID     : {key.ShortId}");
                    Console.WriteLine($"Fingerprint   : {key.Fingerprint}");
                    Console.WriteLine($"Server        : {cfg.Server}:{cfg.Port}");
                    Console.WriteLine($"Data folder   : {cfg.DataDir}");
                    return ExitOk;

                case "register":
                {
                    using var link = await Connect(cfg, key);
                    var st = await Register(link, cfg, key);
                    return st == RegStatus.Approved ? ExitOk : ExitNotApproved;
                }

                case "send":
                    if (a.Flag(PrtgFlag)) _log.Info($"PRTG alarm to {string.Join(", ", a.Values("--to"))}: {a.Value("--title")}");
                    return await Send(a, cfg, key);

                case "status":
                {
                    var id = a.Positional(1) ?? throw new UsageException("status <message ID>");
                    using var link = await Connect(cfg, key);
                    if (await Register(link, cfg, key, silent: true) != RegStatus.Approved) return ExitNotApproved;
                    var q = await link.RequestAsync<QueryResultMsg>(new QueryMsg { MsgId = id });
                    if (!q.Ok) { Err(q.Error); return ExitError; }
                    PrintStatus(q);
                    return ExitOk;
                }

                default:
                    throw new UsageException($"unknown command '{a.Command}'");
            }
        }
        catch (UsageException ex) { Err($"Error: {ex.Message}"); Console.Error.WriteLine($"\n{Usage}"); return ExitUsage; }
        catch (ServerKeyMismatchException ex)
        {
            Err($"Error: {ex.Message}\nIf the server was set up again: pass --fingerprint or delete the file server.pin in the data folder.");
            return ExitError;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or System.Net.Sockets.SocketException or ServerErrorException
                                       or CryptographicException or UnauthorizedAccessException or InvalidDataException
                                       or PacketTooLargeException)
        {
            Err($"Error: {ex.Message}");
            return ExitError;
        }
    }

    // ------------------------------------------------------------------------------------------ send
    /// <summary>
    /// "send": collects the message from options / message file / stdin, registers, sends and optionally
    /// polls the delivery status until all recipients have received (or confirmed) it or <c>--wait</c> expires.
    /// </summary>
    /// <returns><see cref="ExitOk"/>, <see cref="ExitNotApproved"/>, <see cref="ExitError"/> (server refused) or
    /// <see cref="ExitNotDelivered"/> (not all recipients reached within --wait).</returns>
    private static async Task<int> Send(Args a, SenderConfig cfg, KeyPair key)
    {
        // --message-file: all fields in one UTF-8 JSON file – no quoting problems with titles and multi-line texts
        // (e.g. from Windows PowerShell 5.1). Options on the command line override single fields.
        if (a.Value("--message-file") is { } mf)
        {
            var o = (mf == "-" ? JsonNode.Parse(ReadStdin(), documentOptions: JsonConfig.DocOptions)
                               : JsonNode.Parse(File.ReadAllText(mf, Encoding.UTF8), documentOptions: JsonConfig.DocOptions)) as JsonObject
                    ?? throw new UsageException("--message-file: JSON object expected");
            // The file's fields are turned into synthetic command line options, so the rest of Send() has one code
            // path. "text" maps to --text-raw (not --text) so a literal backslash-n in the JSON text is not
            // turned into a line break - JSON already has a proper "\n" escape.
            foreach (var target in o.StrList("to")) a.Add("--to", target);
            foreach (var (k, opt) in new[] { ("title", "--title"), ("text", "--text-raw"), ("severity", "--severity"), ("timeout", "--timeout"),
                                             ("from", "--from"), ("wait", "--wait") })
                if (a.Value(opt) is null && o[k] is { } v && v.ToString() is { Length: > 0 } s) a.Add(opt, s);
            if (o.Str("format") == "plain" && !a.Flag("--plain")) a.AddFlag("--plain");
            if (o.Bool("waitConfirm", false)) a.AddFlag("--wait-confirm");
        }
        // --to may be repeated and each value may hold a comma/semicolon separated list
        var to = a.Values("--to").SelectMany(t => t.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList();
        if (to.Count == 0) throw new UsageException("--to missing");
        var text = a.Value("--text") ?? a.Value("--text-raw");
        var file = a.Value("--text-file");
        if (file != null)
        {
            if (text != null) throw new UsageException("--text and --text-file cannot be combined");
            text = file == "-" ? ReadStdin() : File.ReadAllText(file, Encoding.UTF8);
        }
        // no text option but something piped in (e.g. "command | mrsend send --to @it"): use stdin
        else if (text is null && Console.IsInputRedirected) text = ReadStdin();
        if (string.IsNullOrWhiteSpace(text)) throw new UsageException("no text (--text, --text-file or stdin)");
        text = text.Replace("\r\n", "\n").TrimEnd('\n', ' ', '\t');
        // a literal "\n" in --text (e.g. from a command line) is a line break
        if (a.Value("--text") != null) text = text.Replace("\\n", "\n");

        if (!SeverityExt.TryParse(a.Value("--severity"), out var sev)) throw new UsageException("--severity: LOW, MEDIUM, HIGH or CRITICAL");
        int timeout = 0;
        if (a.Value("--timeout") is { Length: > 0 } ts && !int.TryParse(ts, out timeout)) throw new UsageException("--timeout: seconds (0 = until confirmed)");
        int wait = 0;
        if (a.Value("--wait") is { Length: > 0 } ws && !int.TryParse(ws, out wait)) throw new UsageException("--wait: seconds");
        bool waitConfirm = a.Flag("--wait-confirm");

        // every call registers again: the server identifies the sender by its key, and the answer tells whether it is approved
        using var link = await Connect(cfg, key);
        if (await Register(link, cfg, key, silent: true) != RegStatus.Approved) return ExitNotApproved;

        var res = await link.RequestAsync<SendResultMsg>(new SendMsg
        {
            To = to, Title = a.Value("--title") is { Length: > 0 } t ? t : null, Text = text, Severity = sev,
            TimeoutSeconds = timeout, FromLabel = a.Value("--from"), Format = a.Flag("--plain") ? "plain" : "markup",
        });
        if (!res.Ok) { Err($"Error: {res.Error}"); return ExitError; }
        Info($"Message {res.MsgId} sent to {res.Recipients.Count} user(s) ({res.OnlineClients} client(s) online).");
        if (res.UnknownUsers.Count > 0) Info($"Note: never signed in yet: {string.Join(", ", res.UnknownUsers)} – will be delivered as soon as they are online.");
        if (_quiet) Console.WriteLine(res.MsgId);
        if (wait <= 0) return ExitOk;

        // poll the status every 1.5 s. Delivered = received, confirmed or shown-and-timed-out; with
        // --wait-confirm only an explicit confirmation counts.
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

    /// <summary>Reads all of stdin as UTF-8 (independent of the console code page).</summary>
    private static string ReadStdin()
    {
        using var reader = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    /// <summary>Prints the delivery status of a message: one line per recipient, below it one line per client (machine).</summary>
    private static void PrintStatus(QueryResultMsg q)
    {
        static string T(long? ms) => ms is long v ? Protocol.FromUnixMs(v).ToLocalTime().ToString("dd.MM. HH:mm:ss") : "–";
        Console.WriteLine($"Message {q.MsgId}:");
        foreach (var r in q.Recipients)
        {
            var de = r.State switch
            {
                "pending" => "pending", "received" => "received", "confirmed" => "confirmed",
                "timeout" => "shown, timed out", "expired" => "not delivered", _ => r.State,
            };
            Console.WriteLine($"  {r.Upn,-35} {de,-26} received {T(r.ReceivedAt)}  confirmed {T(r.ConfirmedAt)}");
            foreach (var c in r.Clients)
                Console.WriteLine($"      {c.Machine,-31} sent {T(c.SentAt)}  received {T(c.ReceivedAt)}  closed {T(c.ClosedAt)} {c.CloseReason}");
        }
    }

    // ------------------------------------------------------------------------------------------ connection
    /// <summary>
    /// Opens the encrypted link to the server. Without a configured fingerprint the first server key seen is
    /// pinned in server.pin (trust on first use) and checked on every later call.
    /// </summary>
    private static async Task<ServerLink> Connect(SenderConfig cfg, KeyPair key)
    {
        var link = new ServerLink(key, new LinkOptions
        {
            Server = cfg.Server, Port = cfg.Port, ServerFingerprint = cfg.Fingerprint, PinFile = Path.Combine(cfg.DataDir, "server.pin"),
        });
        try { await link.ConnectAsync(); return link; }
        catch { link.Dispose(); throw; }
    }

    /// <summary>Registers the sender (public key, name, machine) and reports the approval state.</summary>
    /// <param name="link">Connected link.</param>
    /// <param name="cfg">Sender settings (the name is the sender identity shown to recipients and admins).</param>
    /// <param name="key">Sender key; its short ID is what the administrator approves.</param>
    /// <param name="silent">Suppress the "approved" note (used before send/status); problems are always printed.</param>
    /// <returns>The <see cref="RegStatus"/> value from the server.</returns>
    private static async Task<string> Register(ServerLink link, SenderConfig cfg, KeyPair key, bool silent = false)
    {
        var st = await link.RequestAsync<StatusMsg>(new RegisterMsg
        {
            Kind = Kinds.Sender, Identity = cfg.Name, Machine = Identity.Machine, OsUser = Identity.OsUser, InstanceId = Protocol.NewId(),
            Version = AppInfo.Version,
        }, includeKey: true);
        switch (st.Status)
        {
            case RegStatus.Approved:
                if (!silent) Info($"Sender '{cfg.Name}' is approved (ID {key.ShortId}).");
                break;
            case RegStatus.Pending:
                Err($"Sender '{cfg.Name}' ({Identity.OsUser} on {Identity.Machine}) is waiting for approval.");
                Err($"On the server, as administrator: MessageRouterServer approve {key.ShortId}");
                Err($"Fingerprint for comparison: {key.Fingerprint}");
                break;
            default:
                Err($"Sender '{cfg.Name}' was rejected by the administrator (ID {key.ShortId}).");
                break;
        }
        return st.Status;
    }

    /// <summary>Informational output, suppressed by --quiet.</summary>
    private static void Info(string s) { if (!_quiet) Console.WriteLine(s); _log.Info(s); }

    /// <summary>Error output (stderr and log).</summary>
    private static void Err(string? s) { Console.Error.WriteLine(s); _log.Error((s ?? "").Replace("\n", " ")); }

    /// <summary>The log file: --log, else for "prtg" mrsend.log in the data folder, else none.</summary>
    private static ILog LogFor(Args a, SenderConfig cfg, bool always) =>
        a.Value("--log") is { Length: > 0 } f ? new FileLog(Path.GetFullPath(Environment.ExpandEnvironmentVariables(f)), maxBytes: 1024 * 1024, keep: 2) { Shared = true }
        : always ? new FileLog(Path.Combine(cfg.DataDir, "mrsend.log"), maxBytes: 1024 * 1024, keep: 2) { Shared = true } : NullLog.Instance;

    // ------------------------------------------------------------------------------------------ PRTG
    /// <summary>Internal marker: the arguments come from "mrsend prtg".</summary>
    private const string PrtgFlag = "--from-prtg";

    /// <summary>Turns the values of a "prtg" call into the arguments of "send".</summary>
    private static Args FromPrtg(Dictionary<string, string> v)
    {
        var alarm = Prtg.Compose(v);
        var a = new Args(["send"]);
        a.AddFlag(PrtgFlag);
        foreach (var o in new[] { "to", "server", "port", "fingerprint", "name", "data", "log" })
            if (v.TryGetValue(o, out var s)) a.Add("--" + o, s);
        a.Add("--from", v.GetValueOrDefault("from") is { Length: > 0 } f ? f : "PRTG");
        a.Add("--title", alarm.Title);
        a.Add("--text-raw", alarm.Text);
        // --severity-ended keeps the all-clear of a template with a fixed severity from looking like an alarm
        a.Add("--severity", alarm.Ended && v.GetValueOrDefault("severity-ended") is { Length: > 0 } end ? end
                          : v.GetValueOrDefault("severity") is { Length: > 0 } sev ? sev : alarm.Severity.ToString());
        a.Add("--timeout", v.GetValueOrDefault("timeout") is { Length: > 0 } t ? t : alarm.TimeoutSeconds.ToString());
        return a;
    }

    // ------------------------------------------------------------------------------------------ config
    /// <summary>"configure": validates the given settings and writes them into mrsend.json next to the EXE (other keys stay).</summary>
    private static int Configure(Args a)
    {
        var values = new Dictionary<string, JsonNode?>();
        if (a.Value("--server") is { } server)
        {
            if (string.IsNullOrWhiteSpace(server)) throw new UsageException("--server: name missing");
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
        if (values.Count == 0) throw new UsageException("configure: specify --server, --port, --fingerprint, --name or --data");

        var file = Path.Combine(AppContext.BaseDirectory, "mrsend.json");
        try { JsonConfig.Update(file, values); }
        catch (UnauthorizedAccessException)
        {
            Err($"Error: no write access to {file} – run as administrator.");
            return ExitError;
        }
        Info($"Configuration written: {file}");
        foreach (var (k, v) in values) Info($"  {k} = {(v is null ? "(removed)" : v.ToJsonString())}");
        if (values.ContainsKey("server"))
        {
            // the remembered key belongs to the old server
            var pin = Path.Combine(Config(new Args([])).DataDir, "server.pin");
            if (File.Exists(pin)) { File.Delete(pin); Info($"  remembered server key deleted ({pin})"); }
        }
        return ExitOk;
    }

    /// <summary>Effective sender settings.</summary>
    private sealed record SenderConfig(string Server, int Port, string? Fingerprint, string Name, string DataDir);

    /// <summary>
    /// Builds the settings: command line options win over mrsend.json next to the EXE, which wins over the
    /// defaults (server "messagerouter", default port, name "user@machine", data folder under %LOCALAPPDATA%).
    /// </summary>
    /// <remarks>Unlike the tray client, mrsend does not look the server up in DNS.</remarks>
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

    /// <summary>Wrong command line; reported with <see cref="ExitUsage"/> and the usage text.</summary>
    private sealed class UsageException(string m) : Exception(m);

    /// <summary>Minimal parser: first word = command, "--name value", repeatable options, flags.</summary>
    /// <remarks>Mutable: <c>Add</c>/<c>AddFlag</c> let a message file inject options after parsing.</remarks>
    private sealed class Args
    {
        private readonly List<string> _a;
        /// <summary>First argument (the command word), or null for an empty command line.</summary>
        public string? Command => _a.FirstOrDefault();
        public Args(string[] a) { _a = [.. a]; }
        /// <summary>Options without a value; every other "--option" takes the next argument as its value.</summary>
        private static readonly HashSet<string> Flags = ["--quiet", "--plain", "--wait-confirm", "--help", "--version", PrtgFlag];
        /// <summary>
        /// i-th positional argument (index 0 = the command): an argument that is neither an option nor the value
        /// of one, so "status --server host ID" and "status ID --server host" both give ID as Positional(1).
        /// </summary>
        public string? Positional(int i)
        {
            var r = new List<string>();
            for (int j = 0; j < _a.Count; j++)
            {
                if (j > 0 && _a[j].StartsWith("--"))
                {
                    if (!Flags.Contains(_a[j])) j++;   // skip the option's value
                    continue;
                }
                r.Add(_a[j]);
            }
            return r.ElementAtOrDefault(i);
        }
        /// <summary>Value of the last occurrence of an option (later ones win), or null.</summary>
        public string? Value(string name) => Values(name).LastOrDefault();
        /// <summary>Values of all occurrences of a repeatable option, in order.</summary>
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
