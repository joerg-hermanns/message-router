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
        _run = Task.Run(async () =>
        {
            try { await ServerHost.RunLoopAsync(dataDir, console: false, _cts.Token); }
            catch (Exception ex)
            {
                try { File.AppendAllText(Path.Combine(dataDir, "server.log"), $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} ERROR Service stopped because of an error: {ex}{Environment.NewLine}"); } catch { }
                try { EventLog.WriteEntry(Name, $"Message Router stopped because of an error: {ex.Message}", EventLogEntryType.Error); } catch { }
                Stop();
            }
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
            Console.Error.WriteLine("Please run as administrator.");
            return 5;
        }
        var exe = Environment.ProcessPath!;
        switch (action)
        {
            case "install":
            {
                if (!exe.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase))
                    Console.WriteLine($"Note: {exe} is not under 'Program Files'. The service runs this file with its rights – " +
                                      "put it in a folder that only administrators can change.");
                Admin.Init(dataDir, null);
                var cfg = ServerConfig.Load(dataDir);
                var bin = $"\"{exe}\" service-run --data \"{dataDir}\"";
                StopAndWait();
                var args = Exists()
                    ? new List<string> { "config", Name, "binPath=", bin, "start=", "auto" }
                    : new List<string> { "create", Name, "binPath=", bin, "start=", "auto", "DisplayName=", "Message Router" };
                if (user != null) { args.AddRange(["obj=", user]); if (password != null) args.AddRange(["password=", password]); }
                if (Sc([.. args]) != 0) return 1;
                Sc("description", Name, "Central service for short popup messages (Message Router).");
                Sc("failure", Name, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/60000");
                if (user != null) GrantDataDir(dataDir, user);
                // rules of earlier installations (other port) belong to the same program – remove them first
                Netsh("advfirewall", "firewall", "delete", "rule", "name=all", $"program={exe}");
                if (firewall)
                    Netsh("advfirewall", "firewall", "add", "rule", $"name={FirewallRule(cfg.Port)}", "dir=in", "action=allow",
                          "protocol=UDP", $"localport={cfg.Port}", $"program={exe}", "enable=yes");
                if (firewall && cfg.WebPort > 0)   // who may use the web admin: access.txt
                    Netsh("advfirewall", "firewall", "add", "rule", $"name=Message Router web admin (TCP {cfg.WebPort})", "dir=in", "action=allow",
                          "protocol=TCP", $"localport={cfg.WebPort}", $"program={exe}", "enable=yes");
                if (!start)
                {
                    Console.WriteLine($"Service '{Name}' installed (UDP {cfg.Port}), not started.");
                    return 0;
                }
                if (Sc("start", Name) != 0) return 1;
                Console.WriteLine($"Service '{Name}' installed and started (UDP {cfg.Port}).");
                return 0;
            }
            case "remove":
            {
                if (!Exists()) { Console.WriteLine("Service is not installed."); return 0; }
                StopAndWait();
                Sc("delete", Name);
                Netsh("advfirewall", "firewall", "delete", "rule", "name=all", $"program={exe}");
                Console.WriteLine("Service removed. The data folder is kept: " + dataDir);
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
                Console.WriteLine("Service restarted.");
                return 0;
            }
            case "status":
            {
                if (!Exists()) { Console.WriteLine("Service is not installed."); return 3; }
                using var sc = new ServiceController(Name);
                Console.WriteLine($"Service '{Name}': {sc.Status}");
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
            Console.Error.WriteLine($"Service could not be stopped: {ex.Message}");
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
            Console.WriteLine($"Service account {user}: full access to {dataDir} granted.");
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or UnauthorizedAccessException or IOException)
        {
            Console.Error.WriteLine($"Permissions for {user} on {dataDir} not set ({ex.Message}) – please grant them manually.");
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
