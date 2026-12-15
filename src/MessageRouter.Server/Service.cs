// Service.cs - the Windows service wrapper (RouterService) and the "service install/remove/start/stop/..."
// commands (ServiceControl), which drive sc.exe and the ServiceController API.

using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// The Windows service "MessageRouter": runs <see cref="ServerHost.RunLoopAsync"/> on a background task between
/// OnStart and OnStop.
/// </summary>
internal sealed class RouterService : ServiceBase
{
    /// <summary>Service name (sc.exe, ServiceController, event log source).</summary>
    public const string Name = "MessageRouter";
    private readonly string dataDir;
    private CancellationTokenSource? _cts;

    /// <param name="dataDir">Data folder passed on the service command line (--data).</param>
    public RouterService(string dataDir)
    {
        this.dataDir = dataDir;
        ServiceName = Name;
        CanStop = true;
        CanShutdown = true;
    }

    /// <summary>Windows shutdown: stop cleanly like a normal service stop.</summary>
    protected override void OnShutdown() => OnStop();
    /// <summary>The server task started in <see cref="OnStart"/>.</summary>
    private Task? _run;

    /// <summary>
    /// Starts the server in the background and returns at once (the service control manager expects OnStart to
    /// return quickly).
    /// </summary>
    /// <remarks>
    /// If the server fails (e.g. invalid server.json, port in use), the error is written to server.log and the
    /// event log and the service stops itself, so the failure is visible and the recovery actions
    /// (restart after 5/10/60 s, set by "service install") apply.
    /// </remarks>
    protected override void OnStart(string[] args)
    {
        _cts = new CancellationTokenSource();
        _run = Task.Run(async () =>
        {
            try { await ServerHost.RunLoopAsync(dataDir, console: false, _cts.Token); }
            catch (Exception ex)
            {
                // written directly: the FileLog may not exist (the error may have happened while creating it);
                // each write in its own try - reporting must never throw
                try { File.AppendAllText(Path.Combine(dataDir, "server.log"), Ascii.Clean($"{DateTime.Now:yyyy-MM-dd HH:mm:ss} ERROR Service stopped because of an error: {ex}{Environment.NewLine}"), System.Text.Encoding.ASCII); } catch { }
                try { EventLog.WriteEntry(Name, $"Message Router stopped because of an error: {ex.Message}", EventLogEntryType.Error); } catch { }
                Stop();
            }
        });
    }

    /// <summary>Cancels the server and waits up to 10 s for it to finish (closing the database cleanly).</summary>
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


    /// <summary>True when the process runs with administrator rights (elevated, or as LocalSystem).</summary>
    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Executes "service &lt;action&gt;".</summary>
    /// <param name="action">install, remove, start, stop, restart or status.</param>
    /// <param name="dataDir">Data folder; written into the service command line.</param>
    /// <param name="user">Service account (obj=); null = LocalSystem.</param>
    /// <param name="password">Password of <paramref name="user"/> (not needed for managed/virtual accounts).</param>
    /// <param name="firewall">False: write "firewall": false into server.json and leave the firewall alone.</param>
    /// <param name="start">Start the service after installing.</param>
    /// <returns>0 ok, 1 failed, 3 not installed / not running (status), 5 not administrator.</returns>
    /// <remarks>
    /// install is idempotent: it stops a running service, re-initialises the data folder (missing files only),
    /// creates or reconfigures the service and starts it again - so it is also the way to apply a new EXE or port.
    /// </remarks>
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
                // rules of earlier installations (other ports, other program folder) – Init creates the current ones
                Firewall.RemoveAll(dataDir, exe);
                Admin.Init(dataDir, null, manageFirewall: firewall ? null : false);
                var cfg = ServerConfig.Load(dataDir);
                var bin = $"\"{exe}\" service-run --data \"{dataDir}\"";
                // the EXE may be about to be replaced; and sc config does not affect a running service anyway
                StopAndWait();
                var args = Exists()
                    ? new List<string> { "config", Name, "binPath=", bin, "start=", "auto" }
                    : new List<string> { "create", Name, "binPath=", bin, "start=", "auto", "DisplayName=", "Message Router" };
                if (user != null) { args.AddRange(["obj=", user]); if (password != null) args.AddRange(["password=", password]); }
                if (Sc([.. args]) != 0) return 1;
                Sc("description", Name, "Central service for short popup messages (Message Router).");
                // recovery: restart after 5 s, 10 s, then 60 s; the failure counter resets after a day
                Sc("failure", Name, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/60000");
                if (user != null) GrantDataDir(dataDir, user);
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
                Firewall.RemoveAll(dataDir, exe);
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

    /// <summary>Stops the service if it is installed and running and waits up to 30 s; problems are only reported.</summary>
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

    /// <summary>True when the service is installed.</summary>
    private static bool Exists() => ServiceController.GetServices().Any(s => s.ServiceName.Equals(Name, StringComparison.OrdinalIgnoreCase));

    /// <summary>Runs sc.exe with the arguments (sc syntax: "key=" and value are separate arguments).</summary>
    private static int Sc(params string[] args) => RunProcess("sc.exe", args);

    /// <summary>
    /// Runs a tool, waits for it and prints its output on failure. The value after "password=" is masked in that
    /// output. A failing netsh "delete" is expected (rule did not exist) and stays quiet.
    /// </summary>
    /// <returns>The exit code.</returns>
    private static int RunProcess(string file, string[] args)
    {
        var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        // read before WaitForExit: a full output pipe would otherwise block the child forever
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
