// Firewall.cs - keeps the inbound Windows firewall rules for the server's ports in sync, using netsh.

using System.Diagnostics;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// Windows firewall rules of the server: UDP port (clients, senders) and TCP port (web admin). Kept in sync by
/// init, service install and every start of the server (when it has administrator rights, e.g. as LocalSystem) -
/// so a port changed in server.json or in the web admin opens the new port and closes the old one.
/// "firewall": false in server.json leaves the Windows firewall alone (e.g. rules per GPO).
/// The names of the rules created are remembered in firewall.txt in the data folder.
/// </summary>
/// <remarks>
/// The rules are bound to the server EXE (program=), so they open the port only for this program. The port is
/// part of the rule name, which is how a rule for an old port is recognised.
/// </remarks>
internal static class Firewall
{
    /// <summary>Name of the rule for the UDP port.</summary>
    public static string UdpRule(int port) => $"Message Router (UDP {port})";
    /// <summary>Name of the rule for the web admin's TCP port.</summary>
    public static string WebRule(int port) => $"Message Router web admin (TCP {port})";

    /// <summary>firewall.txt: one rule name per line, the rules this program created last time.</summary>
    private static string StateFile(string dataDir) => Path.Combine(dataDir, "firewall.txt");

    /// <summary>Creates missing rules and deletes rules of old ports. Returns false when nothing could be checked.</summary>
    /// <param name="cfg">Configuration (ports, ManageFirewall, data folder).</param>
    /// <param name="exe">Full path of the server EXE the rules are bound to.</param>
    /// <param name="report">Receives a line for every change or problem (console or log).</param>
    public static bool Sync(ServerConfig cfg, string exe, Action<string> report)
    {
        if (!cfg.ManageFirewall) return true;
        if (!ServiceControl.IsAdmin())
        {
            report("Firewall rules not checked (no administrator rights).");
            return false;
        }
        var desired = new List<(string Name, string Proto, int Port)> { (UdpRule(cfg.Port), "UDP", cfg.Port) };
        if (cfg.WebPort > 0) desired.Add((WebRule(cfg.WebPort), "TCP", cfg.WebPort));

        // rules recorded last time but no longer wanted (port changed, web admin switched off)
        var state = StateFile(cfg.DataDir);
        var old = File.Exists(state) ? File.ReadAllLines(state).Select(l => l.Trim()).Where(l => l.Length > 0).ToList() : [];
        foreach (var name in old.Where(o => desired.All(d => d.Name != o)))
        {
            if (Netsh("advfirewall", "firewall", "delete", "rule", $"name={name}", $"program={exe}") == 0)
                report($"Firewall rule removed: {name}");
        }
        foreach (var (name, proto, port) in desired)
        {
            if (Netsh("advfirewall", "firewall", "show", "rule", $"name={name}") == 0) continue;   // exists
            if (Netsh("advfirewall", "firewall", "add", "rule", $"name={name}", "dir=in", "action=allow", $"protocol={proto}",
                      $"localport={port}", $"program={exe}", "enable=yes") == 0)
                report($"Firewall rule added: {name}");
            else
                report($"Firewall rule could not be added: {name}");
        }
        try { File.WriteAllLines(state, desired.Select(d => d.Name)); } catch (IOException) { }
        return true;
    }

    /// <summary>Removes every rule of this program (also from earlier installations with other ports).</summary>
    /// <remarks>
    /// Two passes: all rules bound to <paramref name="exe"/>, then by name every rule in firewall.txt (these may be
    /// bound to an EXE in another folder from an earlier installation).
    /// </remarks>
    public static void RemoveAll(string dataDir, string exe)
    {
        Netsh("advfirewall", "firewall", "delete", "rule", "name=all", $"program={exe}");
        var state = StateFile(dataDir);
        if (!File.Exists(state)) return;
        foreach (var name in File.ReadAllLines(state).Where(l => l.Trim().Length > 0))
            Netsh("advfirewall", "firewall", "delete", "rule", $"name={name.Trim()}");
        try { File.Delete(state); } catch (IOException) { }
    }

    /// <summary>Runs netsh.exe silently (output discarded) and returns its exit code; 0 = success / rule exists.</summary>
    private static int Netsh(params string[] args)
    {
        var psi = new ProcessStartInfo("netsh.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        // drain the pipes so netsh cannot block on a full output buffer
        p.StandardOutput.ReadToEnd();
        p.StandardError.ReadToEnd();
        p.WaitForExit();
        return p.ExitCode;
    }
}
