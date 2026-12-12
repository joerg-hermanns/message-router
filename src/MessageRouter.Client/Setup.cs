using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Command line setup for software distribution – never shows a window, result via exit code and console output:
///   MessageRouter.exe --configure --server NAME [--port N] [--fingerprint FP] [--scope machine|user]
///   MessageRouter.exe --autostart on|off [--all-users]
/// Both can be combined in one call. Returns null when the arguments contain no setup command (normal start).
/// </summary>
internal static class Setup
{
    public const int Ok = 0, UsageError = 1, Failed = 2;
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunName = "MessageRouter";

    public const string Help = """
        MessageRouter.exe – Einrichtung per Kommandozeile (ohne Fenster, Ergebnis im Exit-Code: 0 ok, 1 Aufruf falsch, 2 Fehler)

          --configure --server NAME [--port N] [--fingerprint FP] [--scope machine|user]
              Server eintragen. --scope machine (Standard): MessageRouter.json neben der EXE – gilt für alle Benutzer,
              braucht Schreibrecht auf den Programmordner (Softwareverteilung / Administrator).
              --scope user: %LOCALAPPDATA%\MessageRouter\client.json des angemeldeten Benutzers.
              --fingerprint none entfernt einen eingetragenen Fingerprint.
          --autostart on|off [--all-users]
              Automatischer Start bei der Anmeldung für den angemeldeten Benutzer (HKCU\...\Run).
              --all-users: für alle Benutzer des Rechners (HKLM\...\Run, als Administrator).
          --help
        """;

    public static bool IsSetup(string[] args) =>
        args.Any(a => a is "--configure" or "--autostart" or "--help" or "-h" or "/?");

    public static int Run(string[] args)
    {
        AttachConsole(-1);   // WinExe: write into the calling console (cmd, PowerShell, deployment log)
        try
        {
            if (args.Any(a => a is "--help" or "-h" or "/?")) { Out(Help); return Ok; }
            int rc = Ok;
            if (args.Contains("--configure")) rc = Configure(args);
            if (rc == Ok && args.Contains("--autostart")) rc = Autostart(args);
            return rc;
        }
        catch (UsageException ex) { Err($"Fehler: {ex.Message}\n\n{Help}"); return UsageError; }
        catch (Exception ex) { Err($"Fehler: {ex.Message}"); return Failed; }
    }

    private static int Configure(string[] args)
    {
        var server = Arg(args, "--server");
        var port = Arg(args, "--port");
        var fp = Arg(args, "--fingerprint");
        var scope = (Arg(args, "--scope") ?? "machine").ToLowerInvariant();
        if (scope is not ("machine" or "user")) throw new UsageException("--scope: machine oder user");
        if (server is null && port is null && fp is null) throw new UsageException("--configure: --server, --port oder --fingerprint angeben");

        var values = new Dictionary<string, JsonNode?>();
        if (server != null)
        {
            if (string.IsNullOrWhiteSpace(server)) throw new UsageException("--server: Name fehlt");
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

        var dataDir = Path.GetFullPath(Arg(args, "--data") ?? ClientConfig.DefaultDataDir);
        var file = scope == "machine"
            ? Path.Combine(AppContext.BaseDirectory, "MessageRouter.json")
            : Path.Combine(dataDir, "client.json");
        try { JsonConfig.Update(file, values); }
        catch (UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"keine Schreibrechte auf {file} – als Administrator ausführen oder --scope user verwenden.");
        }
        Out($"Konfiguration geschrieben: {file}");
        foreach (var (k, v) in values) Out($"  {k} = {(v is null ? "(entfernt)" : v.ToJsonString())}");

        // a remembered key of the old server would block the new one: forget it (fingerprint set = pin not used anyway)
        if (scope == "user" && server != null)
        {
            var pin = Path.Combine(dataDir, "server.pin");
            if (File.Exists(pin)) { File.Delete(pin); Out("  gemerkter Server-Schlüssel gelöscht (wird beim nächsten Start neu übernommen)"); }
        }
        if (scope == "machine")
        {
            // a per-user file of the current user overrides the machine setting – say so
            var user = JsonConfig.Load(Path.Combine(dataDir, "client.json"));
            var overridden = values.Keys.Where(k => user?.ContainsKey(k) == true).ToList();
            if (overridden.Count > 0)
                Out($"  Hinweis: {Path.Combine(dataDir, "client.json")} überschreibt für diesen Benutzer: {string.Join(", ", overridden)}");
        }
        if (IsRunning()) Out("Der Client läuft bereits – die Einstellung gilt ab dem nächsten Start (Menü \"Beenden\", neu starten).");
        return Ok;
    }

    private static int Autostart(string[] args)
    {
        var mode = (Arg(args, "--autostart") ?? "").ToLowerInvariant();
        bool on = mode switch
        {
            "on" or "ein" or "1" or "true" => true,
            "off" or "aus" or "0" or "false" => false,
            _ => throw new UsageException("--autostart on|off"),
        };
        bool all = args.Contains("--all-users");
        if (all && !IsAdmin()) throw new InvalidOperationException("--all-users braucht Administratorrechte.");
        var hive = all ? Registry.LocalMachine : Registry.CurrentUser;
        using var k = hive.CreateSubKey(RunKey);
        if (on)
        {
            k.SetValue(RunName, $"\"{Environment.ProcessPath}\"");
            Out($"Autostart eingeschaltet ({(all ? "alle Benutzer" : Environment.UserName)}): \"{Environment.ProcessPath}\"");
        }
        else
        {
            k.DeleteValue(RunName, false);
            Out($"Autostart ausgeschaltet ({(all ? "alle Benutzer" : Environment.UserName)}).");
            if (!all && MachineAutostart() != null)
                Out("  Hinweis: für alle Benutzer ist der Autostart weiterhin eingetragen (abschalten: --autostart off --all-users).");
        }
        return Ok;
    }

    /// <summary>Command of the per-machine autostart entry, if any.</summary>
    public static string? MachineAutostart()
    {
        using var k = Registry.LocalMachine.OpenSubKey(RunKey);
        return k?.GetValue(RunName) as string;
    }

    private static bool IsAdmin() =>
        new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    private static bool IsRunning()
    {
        var me = Environment.ProcessId;
        return System.Diagnostics.Process.GetProcessesByName("MessageRouter").Any(p => p.Id != me && p.SessionId == System.Diagnostics.Process.GetCurrentProcess().SessionId);
    }

    private static string? Arg(string[] args, string name)
    {
        int i = Array.IndexOf(args, name);
        if (i < 0) return null;
        return i + 1 < args.Length && !args[i + 1].StartsWith("--") ? args[i + 1] : throw new UsageException($"{name}: Wert fehlt");
    }

    private static void Out(string s) => Console.WriteLine(s);
    private static void Err(string s) => Console.Error.WriteLine(s);

    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(int processId);

    private sealed class UsageException(string m) : Exception(m);
}
