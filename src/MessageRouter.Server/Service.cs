using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using MessageRouter.Shared;

namespace MessageRouter.Server;

internal sealed class RouterService : ServiceBase
{
    public const string Name = "MessageRouter";
    private readonly string dataDir;
    private CancellationTokenSource? _cts;

    public RouterService(string dataDir)
    {
        this.dataDir = dataDir;
        ServiceName = Name;
        CanStop = true;
        CanShutdown = true;
    }

    protected override void OnShutdown() => OnStop();
    private Task? _run;

    protected override void OnStart(string[] args)
    {
        _cts = new CancellationTokenSource();
        var host = ServerHost.Create(dataDir, console: false);
        _run = Task.Run(async () =>
        {
            try { await host.RunAsync(_cts.Token); }
            catch (Exception ex)
            {
                host.Log.Error($"Dienst beendet wegen Fehler: {ex}");
                Stop();
            }
            finally { host.Dispose(); }
        });
    }

    protected override void OnStop()
    {
        _cts?.Cancel();
        try { _run?.Wait(TimeSpan.FromSeconds(10)); } catch { }
    }
}

/// <summary>Installs / removes the Windows service and its firewall rule (sc.exe, netsh).</summary>
internal static class ServiceControl
{
    private const string Name = RouterService.Name;

    private static string FirewallRule(int port) => $"Message Router (UDP {port})";

    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static int Run(string action, string dataDir, string? user, string? password, bool firewall, bool start = true)
    {
        if (action != "status" && !IsAdmin())
        {
            Console.Error.WriteLine("Bitte als Administrator ausführen.");
            return 5;
        }
        var exe = Environment.ProcessPath!;
        switch (action)
        {
            case "install":
            {
                if (!exe.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase))
                    Console.WriteLine($"Hinweis: {exe} liegt nicht unter 'Program Files'. Der Dienst startet diese Datei mit seinen Rechten – " +
                                      "legen Sie sie in einen Ordner, den nur Administratoren ändern dürfen.");
                Admin.Init(dataDir, null);
                var cfg = ServerConfig.Load(dataDir);
                var bin = $"\"{exe}\" service-run --data \"{dataDir}\"";
                StopAndWait();
                var args = Exists()
                    ? new List<string> { "config", Name, "binPath=", bin, "start=", "auto" }
                    : new List<string> { "create", Name, "binPath=", bin, "start=", "auto", "DisplayName=", "Message Router" };
                if (user != null) { args.AddRange(["obj=", user]); if (password != null) args.AddRange(["password=", password]); }
                if (Sc([.. args]) != 0) return 1;
                Sc("description", Name, "Zentraler Dienst für Popup-Kurznachrichten (Message Router).");
                Sc("failure", Name, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/60000");
                if (user != null) GrantDataDir(dataDir, user);
                // rules of earlier installations (other port) belong to the same program – remove them first
                Netsh("advfirewall", "firewall", "delete", "rule", "name=all", $"program={exe}");
                if (firewall)
                    Netsh("advfirewall", "firewall", "add", "rule", $"name={FirewallRule(cfg.Port)}", "dir=in", "action=allow",
                          "protocol=UDP", $"localport={cfg.Port}", $"program={exe}", "enable=yes");
                if (!start)
                {
                    Console.WriteLine($"Dienst '{Name}' installiert (UDP {cfg.Port}), nicht gestartet.");
                    return 0;
                }
                if (Sc("start", Name) != 0) return 1;
                Console.WriteLine($"Dienst '{Name}' installiert und gestartet (UDP {cfg.Port}).");
                return 0;
            }
            case "remove":
            {
                if (!Exists()) { Console.WriteLine("Dienst ist nicht installiert."); return 0; }
                StopAndWait();
                Sc("delete", Name);
                Netsh("advfirewall", "firewall", "delete", "rule", "name=all", $"program={exe}");
                Console.WriteLine("Dienst entfernt. Der Datenordner bleibt erhalten: " + dataDir);
                return 0;
            }
            case "start": return Sc("start", Name);
            case "stop": return Sc("stop", Name);
            case "restart":
            {
                using var sc = new ServiceController(Name);
                if (sc.Status != ServiceControllerStatus.Stopped)
                {
                    sc.Stop();
                    sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                }
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
                Console.WriteLine("Dienst neu gestartet.");
                return 0;
            }
            case "status":
            {
                if (!Exists()) { Console.WriteLine("Dienst ist nicht installiert."); return 3; }
                using var sc = new ServiceController(Name);
                Console.WriteLine($"Dienst '{Name}': {sc.Status}");
                return sc.Status == ServiceControllerStatus.Running ? 0 : 3;
            }
            default:
                Console.Error.WriteLine("service install|remove|start|stop|restart|status");
                return 1;
        }
    }

    private static void StopAndWait()
    {
        if (!Exists()) return;
        using var sc = new ServiceController(Name);
        if (sc.Status == ServiceControllerStatus.Stopped) return;
        try
        {
            if (sc.Status != ServiceControllerStatus.StopPending) sc.Stop();
            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ServiceProcess.TimeoutException)
        {
            Console.Error.WriteLine($"Dienst ließ sich nicht anhalten: {ex.Message}");
        }
    }

    /// <summary>The service account (other than LocalSystem) needs full access to the data folder.</summary>
    private static void GrantDataDir(string dataDir, string user)
    {
        try
        {
            var di = new DirectoryInfo(dataDir);
            var sec = di.GetAccessControl();
            sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new NTAccount(user),
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
            di.SetAccessControl(sec);
            Console.WriteLine($"Dienstkonto {user}: Vollzugriff auf {dataDir} erteilt.");
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or UnauthorizedAccessException or IOException)
        {
            Console.Error.WriteLine($"Rechte für {user} auf {dataDir} nicht gesetzt ({ex.Message}) – bitte von Hand erteilen.");
        }
    }

    private static bool Exists() => ServiceController.GetServices().Any(s => s.ServiceName.Equals(Name, StringComparison.OrdinalIgnoreCase));

    private static int Sc(params string[] args) => RunProcess("sc.exe", args);
    private static int Netsh(params string[] args) => RunProcess("netsh.exe", args);

    private static int RunProcess(string file, string[] args)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0 && !(file == "netsh.exe" && args.Contains("delete")))
        {
            var shown = args.Select((a, i) => i > 0 && args[i - 1] == "password=" ? "***" : a);
            Console.Error.WriteLine($"{file} {string.Join(' ', shown)}: {output.Trim()}");
        }
        return p.ExitCode;
    }
}
