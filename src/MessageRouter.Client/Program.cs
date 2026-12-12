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
            MessageBox.Show($"Konfiguration fehlerhaft:\n{ex.Message}", "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 2;
        }

        if (args.Contains("--reset-server-key"))
        {
            if (File.Exists(cfg.PinFile)) File.Delete(cfg.PinFile);
            MessageBox.Show("Der gemerkte Server-Schlüssel wurde gelöscht. Beim nächsten Start wird der Schlüssel des Servers neu übernommen.",
                            "Message Router", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }

        // one client per user session and data folder – several users (sessions) on one computer each run their own
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(cfg.DataDir.ToLowerInvariant())))[..16];
        using var mutex = new Mutex(true, $"Local\\MessageRouterClient-{hash}", out bool first);
        if (!first) return 0;

        var log = new FileLog(cfg.LogFile, cfg.LogLevel, 2 * 1024 * 1024, 2);
        log.Info($"Start – {Identity.CurrentUpn()} auf {Identity.Machine}, Server {cfg.Server} (Standardport {cfg.Port})");
        Application.ThreadException += (_, e) => log.Error($"UI-Fehler: {e.Exception}");
        AppDomain.CurrentDomain.UnhandledException += (_, e) => log.Error($"Fehler: {e.ExceptionObject}");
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
        log.Info("Ende");
        return 0;
    }
}
