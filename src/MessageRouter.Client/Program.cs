// Program.cs - entry point of the tray client MessageRouter.exe.
//
// Start-up order: setup commands (install, autostart, --exit ...) are handled by Setup and end the process;
// otherwise the configuration is loaded, the single-instance mutex is taken (waiting for the previous
// version after a self update), the log is opened and the WinForms message loop runs TrayApp until exit.

using System.Security.Cryptography;
using System.Text;
using MessageRouter.Client;
using MessageRouter.Shared;

/// <summary>Entry point of the tray client.</summary>
internal static class Program
{
    /// <summary>Starts the client, or runs a setup command line.</summary>
    /// <param name="args">Command line (see README "Setup from the command line" and <see cref="ClientConfig.Load"/>).</param>
    /// <returns>Process exit code: 0 ok (also: another instance already runs), 1 fatal error, 2 invalid configuration.</returns>
    [STAThread]
    private static int Main(string[] args)
    {
        // setup commands run without UI message loop and without the single-instance check
        if (Setup.IsSetup(args)) return Setup.Run(args);
        ApplicationConfiguration.Initialize();
        ClientConfig cfg;
        try { cfg = ClientConfig.Load(args); }
        catch (Exception ex)
        {
            MessageBox.Show($"Invalid configuration:\n{ex.Message}", "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 2;
        }

        // the administrator moved this computer to another server (--configure --scope machine): forget the old pin
        cfg.ApplyServerKeyReset();

        // after a legitimate server key change (e.g. server reinstalled): forget the pinned key (trust on first use again)
        if (args.Contains("--reset-server-key"))
        {
            if (File.Exists(cfg.PinFile)) File.Delete(cfg.PinFile);
            MessageBox.Show("The remembered server key has been deleted. The server's key will be accepted again on the next start.",
                            "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }

        // one client per user session and data folder – several users (sessions) on one computer each run their own
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(cfg.DataDir.ToLowerInvariant())))[..16];
        Updater.WaitForPrevious(args);       // started by a self update: the previous version is ending
        // "Local\" = per logon session. The mutex is held until the process ends; it is never released explicitly,
        // so a successor sees it as abandoned - which counts as acquired below.
        using var mutex = new Mutex(true, $"Local\\MessageRouterClient-{hash}", out bool first);
        if (!first && args.Contains("--wait-pid"))
        {
            // started by an update: the old process may still be shutting down - give it up to 30 s to free the mutex
            try { first = mutex.WaitOne(TimeSpan.FromSeconds(30)); }
            catch (AbandonedMutexException) { first = true; }
        }
        // another client already runs for this user and data folder - quietly do nothing
        if (!first) return 0;

        try { File.Delete(cfg.LogFile + ".2"); } catch (IOException) { }   // left over from versions that kept two old files
        var log = new FileLog(cfg.LogFile, cfg.LogLevel, cfg.LogMaxSizeMb * 1024L * 1024, 1);
        log.Info($"Start - Message Router client {AppInfo.Version} - {Identity.CurrentUpn()} on {Identity.Machine}, server {cfg.Server} (default port {cfg.Port})");
        Updater.AfterStart(args, log);
        Application.ThreadException += (_, e) => log.Error($"UI error: {e.Exception}");
        AppDomain.CurrentDomain.UnhandledException += (_, e) => log.Error($"Error: {e.ExceptionObject}");
        try
        {
            Application.Run(new TrayApp(cfg, log));
        }
        catch (Exception ex)
        {
            log.Error(ex.ToString());
            MessageBox.Show(ex.Message, "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        log.Info("Exit");
        return 0;
    }
}
