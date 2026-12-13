using System.Security.Cryptography;
using System.Text;
using MessageRouter.Client;
using MessageRouter.Shared;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (Setup.IsSetup(args)) return Setup.Run(args);
        ApplicationConfiguration.Initialize();
        ClientConfig cfg;
        try { cfg = ClientConfig.Load(args); }
        catch (Exception ex)
        {
            MessageBox.Show($"Invalid configuration:\n{ex.Message}", "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 2;
        }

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
        using var mutex = new Mutex(true, $"Local\\MessageRouterClient-{hash}", out bool first);
        if (!first && args.Contains("--wait-pid"))
        {
            try { first = mutex.WaitOne(TimeSpan.FromSeconds(30)); }
            catch (AbandonedMutexException) { first = true; }
        }
        if (!first) return 0;

        try { File.Delete(cfg.LogFile + ".2"); } catch (IOException) { }   // left over from versions that kept two old files
        var log = new FileLog(cfg.LogFile, cfg.LogLevel, cfg.LogMaxSizeMb * 1024L * 1024, 1);
        log.Info($"Start – Message Router client {AppInfo.Version} – {Identity.CurrentUpn()} on {Identity.Machine}, server {cfg.Server} (default port {cfg.Port})");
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
