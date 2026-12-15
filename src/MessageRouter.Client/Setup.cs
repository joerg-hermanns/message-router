// Setup.cs - the non-interactive command line of MessageRouter.exe used by software distribution and
// installers (README "Setup from the command line (software distribution)"). Program.Main checks
// IsSetup first; a setup call runs here and ends the process without starting the tray client.

using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Command line setup for software distribution – never shows a window, result via exit code and console output:
///   MessageRouter.exe --configure --server NAME [--port N] [--fingerprint FP] [--history-days N] [--allow-exit yes|no] [--scope machine|user]
///   MessageRouter.exe --autostart on|off [--all-users]
///   MessageRouter.exe --exit
/// The commands can be combined in one call; they run in the order --exit, --configure, --autostart and stop
/// at the first failure. <see cref="IsSetup"/> tells whether the arguments contain a setup command at all.
/// </summary>
internal static class Setup
{
    /// <summary>Exit codes: success, wrong arguments (help is printed), operation failed.</summary>
    public const int Ok = 0, UsageError = 1, Failed = 2;
    /// <summary>Autostart entry: HKCU or HKLM Run key, value <see cref="RunName"/> (same as TrayApp uses).</summary>
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunName = "MessageRouter";

    /// <summary>Usage text printed for --help and after a usage error.</summary>
    public const string Help = """
        MessageRouter.exe – command line setup (no window, result in exit code: 0 ok, 1 usage error, 2 failed)

          --configure --server NAME [--port N] [--fingerprint FP] [--history-days N] [--allow-exit yes|no]
                      [--scope machine|user]
              Set the server. --scope machine (default): MessageRouter.json next to the EXE – applies to all users,
              needs write access to the program folder (software deployment / administrator).
              --scope user: %LOCALAPPDATA%\MessageRouter\client.json of the logged-on user.
              --fingerprint none removes a configured fingerprint.
              --history-days N: delete received messages after N days (default 90, 0 = keep).
              --allow-exit no: the user cannot end the client (no "Exit" in the tray menu, autostart locked).
          --autostart on|off [--all-users]
              Start automatically at logon for the logged-on user (HKCU\...\Run).
              --all-users: for all users of the computer (HKLM\...\Run, as administrator).
          --exit
              End the running client of the logged-on user (e.g. before an update). Waits up to 15 seconds;
              exit code 2 if a client is still running then.
          --help
        """;

    /// <summary>True when the command line contains a setup command (then <see cref="Run"/> handles it instead of starting the client).</summary>
    public static bool IsSetup(string[] args) =>
        args.Any(a => a is "--configure" or "--autostart" or "--exit" or "--help" or "-h" or "/?");

    /// <summary>Set by --exit: every running client of this Windows session ends (Local\ = per session).</summary>
    public const string ExitEventName = "Local\\MessageRouterClient-Exit";

    /// <summary>Runs the setup commands found in <paramref name="args"/>.</summary>
    /// <returns><see cref="Ok"/>, <see cref="UsageError"/> or <see cref="Failed"/> - the process exit code.</returns>
    public static int Run(string[] args)
    {
        AttachConsole(-1);   // WinExe: write into the calling console (cmd, PowerShell, deployment log)
        try
        {
            if (args.Any(a => a is "--help" or "-h" or "/?")) { Out(Help); return Ok; }
            int rc = Ok;
            if (args.Contains("--exit")) rc = ExitRunning();
            if (rc == Ok && args.Contains("--configure")) rc = Configure(args);
            if (rc == Ok && args.Contains("--autostart")) rc = Autostart(args);
            return rc;
        }
        catch (UsageException ex) { Err($"Error: {ex.Message}\n\n{Help}"); return UsageError; }
        catch (Exception ex) { Err($"Error: {ex.Message}"); return Failed; }
    }

    /// <summary>
    /// --exit: signals the named exit event that every client of this session waits on (see TrayApp), then polls
    /// for up to 15 seconds until no other MessageRouter process of this session is left.
    /// </summary>
    private static int ExitRunning()
    {
        var me = System.Diagnostics.Process.GetCurrentProcess();
        // other processes with our EXE name in our session (other users' sessions are not affected)
        bool Others(out int n)
        {
            n = System.Diagnostics.Process.GetProcessesByName(me.ProcessName)
                .Count(p => p.Id != me.Id && p.SessionId == me.SessionId);
            return n > 0;
        }
        if (!Others(out _)) { Out("No client running."); return Ok; }
        using var ev = new EventWaitHandle(false, EventResetMode.ManualReset, ExitEventName);
        ev.Set();
        try
        {
            var until = DateTime.UtcNow.AddSeconds(15);
            int n;
            while (Others(out n) && DateTime.UtcNow < until) Thread.Sleep(200);
            if (Others(out n)) { Err($"{n} client(s) still running."); return Failed; }
            Out("Client ended.");
            return Ok;
        }
        // manual-reset event: reset it, otherwise a client started later in this session would exit immediately
        finally { ev.Reset(); }
    }

    /// <summary>
    /// --configure: validates the given values and writes them into MessageRouter.json next to the EXE
    /// (<c>--scope machine</c>, default) or into the user's client.json (<c>--scope user</c>).
    /// </summary>
    /// <remarks>
    /// Only the keys given are changed; other settings in the file stay. A running client picks the change up
    /// only after a restart.
    /// </remarks>
    private static int Configure(string[] args)
    {
        var server = Arg(args, "--server");
        var port = Arg(args, "--port");
        var fp = Arg(args, "--fingerprint");
        var days = Arg(args, "--history-days");
        var allowExit = Arg(args, "--allow-exit");
        var scope = (Arg(args, "--scope") ?? "machine").ToLowerInvariant();
        if (scope is not ("machine" or "user")) throw new UsageException("--scope: machine or user");
        if (server is null && port is null && fp is null && days is null && allowExit is null)
            throw new UsageException("--configure: specify --server, --port, --fingerprint, --history-days or --allow-exit");

        var values = new Dictionary<string, JsonNode?>();
        if (server != null)
        {
            if (string.IsNullOrWhiteSpace(server)) throw new UsageException("--server: name missing");
            Net.SplitHostPort(server.Trim(), Protocol.DefaultPort);   // throws on nonsense
            values["server"] = server.Trim();
        }
        if (port != null)
        {
            if (!int.TryParse(port, out var p) || p is < 1 or > 65535) throw new UsageException("--port: 1–65535");
            values["port"] = p;
        }
        if (fp != null)
        {
            try { values["serverFingerprint"] = fp.Trim() is "" or "none" or "-" ? null : JsonConfig.CheckFingerprint(fp); }
            catch (FormatException ex) { throw new UsageException(ex.Message); }
        }

        if (days != null)
        {
            if (!int.TryParse(days, out var d) || d is < 0 or > 3650) throw new UsageException("--history-days: 0–3650 (0 = keep)");
            values["historyDays"] = d;
        }

        if (allowExit != null)
        {
            values["allowExit"] = allowExit.Trim().ToLowerInvariant() switch
            {
                "yes" or "true" or "on" or "1" => true,
                "no" or "false" or "off" or "0" => false,
                _ => throw new UsageException("--allow-exit: yes or no"),
            };
        }

        var dataDir = Path.GetFullPath(Arg(args, "--data") ?? ClientConfig.DefaultDataDir);
        var cfgArgs = new[] { "--data", dataDir };
        // effective server before the change, to decide below whether the pinned server key must go
        var before = ClientConfig.Load(cfgArgs).Endpoint;
        var file = scope == "machine"
            ? Path.Combine(AppContext.BaseDirectory, "MessageRouter.json")
            : Path.Combine(dataDir, "client.json");
        // machine scope: the pins of all users belong to the old server, but their data folders are out of reach
        // here - a new reset value makes every user's client forget its pin on the next start
        bool machineServerChange = false;
        if (scope == "machine" && (values.ContainsKey("server") || values.ContainsKey("port")))
        {
            var old = JsonConfig.Load(file) ?? new JsonObject();
            var changed = (JsonObject)old.DeepClone();
            foreach (var (k, v) in values) changed[k] = v?.DeepClone();
            machineServerChange = FileEndpoint(old) != FileEndpoint(changed);
        }
        if (machineServerChange) values["serverKeyReset"] = Protocol.NewId()[..12];
        try { JsonConfig.Update(file, values); }
        catch (UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"no write access to {file} – run as administrator or use --scope user.");
        }
        Out($"Configuration written: {file}");
        foreach (var (k, v) in values) Out($"  {k} = {(v is null ? "(removed)" : v.ToJsonString())}");

        // a remembered key of the old server would block the new one: forget it – but only when the server really
        // changes, so running the installer again keeps the key check (trust on first use happens only once)
        if (scope == "user" && ClientConfig.Load(cfgArgs).Endpoint != before)
        {
            var pin = Path.Combine(dataDir, "server.pin");
            if (File.Exists(pin)) { File.Delete(pin); Out("  remembered server key deleted (will be accepted again on the next start)"); }
        }
        if (machineServerChange) Out("  remembered server key of every user will be forgotten on their next client start");
        if (scope == "machine")
        {
            // a per-user file of the current user overrides the machine setting – say so
            var user = JsonConfig.Load(Path.Combine(dataDir, "client.json"));
            var overridden = values.Keys.Where(k => user?.ContainsKey(k) == true).ToList();
            if (overridden.Count > 0)
                Out($"  Note: {Path.Combine(dataDir, "client.json")} overrides for this user: {string.Join(", ", overridden)}");
        }
        if (IsRunning()) Out("The client is already running – the setting takes effect on the next start (menu \"Exit\", then start again).");
        return Ok;
    }

    /// <summary>Server endpoint (host lower case, port) that the settings of one config file name.</summary>
    private static (string Host, int Port) FileEndpoint(JsonObject o)
    {
        var server = o.Str("server", Protocol.DefaultServerName)!;
        var port = o.Int("port", Protocol.DefaultPort);
        try { var (h, p) = Net.SplitHostPort(server, port); return (h.ToLowerInvariant(), p); }
        catch (FormatException) { return (server.Trim().ToLowerInvariant(), port); }
    }

    /// <summary>--autostart on|off: writes or removes the Run entry for this EXE, per user (HKCU) or with --all-users per machine (HKLM).</summary>
    private static int Autostart(string[] args)
    {
        var mode = (Arg(args, "--autostart") ?? "").ToLowerInvariant();
        // "ein"/"aus": German spellings still accepted for old deployment scripts
        bool on = mode switch
        {
            "on" or "ein" or "1" or "true" => true,
            "off" or "aus" or "0" or "false" => false,
            _ => throw new UsageException("--autostart on|off"),
        };
        bool all = args.Contains("--all-users");
        if (all && !IsAdmin()) throw new InvalidOperationException("--all-users requires administrator rights.");
        var hive = all ? Registry.LocalMachine : Registry.CurrentUser;
        using var k = hive.CreateSubKey(RunKey);
        if (on)
        {
            k.SetValue(RunName, $"\"{Environment.ProcessPath}\"");
            Out($"Autostart enabled ({(all ? "all users" : Environment.UserName)}): \"{Environment.ProcessPath}\"");
        }
        else
        {
            k.DeleteValue(RunName, false);
            Out($"Autostart disabled ({(all ? "all users" : Environment.UserName)}).");
            if (!all && MachineAutostart() != null)
                Out("  Note: autostart is still configured for all users (to disable: --autostart off --all-users).");
        }
        return Ok;
    }

    /// <summary>Command of the per-machine autostart entry, if any.</summary>
    public static string? MachineAutostart()
    {
        using var k = Registry.LocalMachine.OpenSubKey(RunKey);
        return k?.GetValue(RunName) as string;
    }

    /// <summary>True when the current process runs elevated (member of the local Administrators role).</summary>
    private static bool IsAdmin() =>
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    /// <summary>True when another MessageRouter.exe runs in this session.</summary>
    private static bool IsRunning()
    {
        var me = Environment.ProcessId;
        return System.Diagnostics.Process.GetProcessesByName("MessageRouter").Any(p => p.Id != me && p.SessionId == System.Diagnostics.Process.GetCurrentProcess().SessionId);
    }

    /// <summary>
    /// Value after option <paramref name="name"/>, or null if the option is absent.
    /// </summary>
    /// <exception cref="UsageException">The option is present but has no value (end of line or next "--" option).</exception>
    private static string? Arg(string[] args, string name)
    {
        int i = Array.IndexOf(args, name);
        if (i < 0) return null;
        return i + 1 < args.Length && !args[i + 1].StartsWith("--") ? args[i + 1] : throw new UsageException($"{name}: value missing");
    }

    private static void Out(string s) => Console.WriteLine(s);
    private static void Err(string s) => Console.Error.WriteLine(s);

    /// <summary>Attaches to the parent's console (-1 = ATTACH_PARENT_PROCESS) so a GUI-subsystem EXE can print.</summary>
    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(int processId);

    /// <summary>Wrong command line; reported with exit code <see cref="UsageError"/> and the help text.</summary>
    private sealed class UsageException(string m) : Exception(m);
}
