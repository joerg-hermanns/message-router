using System.Security.Cryptography;
using System.Text;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// Mail account for "Send logfile to support" (web admin → Settings). Stored encrypted in the data folder
/// (support-mail.dat, DPAPI of the computer – like the server key), never in server.json.
/// </summary>
public sealed class SupportMailStore
{
    public const string FileName = "support-mail.dat";
    private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("MessageRouter support mail v1");
    private readonly string _path;
    private readonly object _lock = new();
    private SupportMailSettings? _current;
    private string? _hash;

    public SupportMailStore(string dataDir, ILog log)
    {
        _path = Path.Combine(dataDir, FileName);
        try
        {
            if (File.Exists(_path))
                Set(SupportMailSettings.FromJson(Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(_path), Entropy, DataProtectionScope.LocalMachine))));
        }
        catch (Exception ex) when (ex is CryptographicException or IOException)
        {
            log.Warn($"Support mail settings ({_path}) could not be read: {ex.Message} - set them again in the web admin");
        }
    }

    public string FilePath => _path;

    /// <summary>The settings (with password), or null when none are set.</summary>
    public SupportMailSettings? Current { get { lock (_lock) return _current; } }
    /// <summary>Hash for the status answer (clients fetch the settings when it changes), null: none set.</summary>
    public string? Hash { get { lock (_lock) return _hash; } }

    public void Save(SupportMailSettings s)
    {
        var data = ProtectedData.Protect(Encoding.UTF8.GetBytes(s.ToJson()), Entropy, DataProtectionScope.LocalMachine);
        var tmp = _path + ".tmp";
        File.WriteAllBytes(tmp, data);
        File.Move(tmp, _path, true);
        Set(s);
    }

    public void Clear()
    {
        if (File.Exists(_path)) File.Delete(_path);
        Set(null);
    }

    private void Set(SupportMailSettings? s)
    {
        lock (_lock) { _current = s; _hash = s?.Hash(); }
    }
}
