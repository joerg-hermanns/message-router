// SupportMailStore.cs - the mail account clients use for "Send logfile to support".
//
// The settings (including the SMTP password) are handed to approved clients on request (supportMailGet), so a
// client can mail its log file without its own configuration. Clients notice changes through the hash in the
// StatusMsg.

using System.Security.Cryptography;
using System.Text;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// Mail account for "Send logfile to support" (web admin -&gt; Settings). Stored encrypted in the data folder
/// (support-mail.dat, DPAPI of the computer - like the server key), never in server.json.
/// </summary>
/// <remarks>Held in memory after loading; thread-safe.</remarks>
public sealed class SupportMailStore
{
    /// <summary>File name in the data folder.</summary>
    public const string FileName = "support-mail.dat";
    /// <summary>Extra DPAPI entropy: other programs using machine-scope DPAPI cannot decrypt the file by accident.</summary>
    private static readonly byte[] Entropy = Encoding.ASCII.GetBytes("MessageRouter support mail v1");
    private readonly string _path;
    private readonly object _lock = new();
    private SupportMailSettings? _current;
    private string? _hash;

    /// <summary>Loads the stored settings, if any. An unreadable file (other computer, damaged) is logged and ignored.</summary>
    /// <param name="dataDir">Data folder.</param>
    /// <param name="log">Server log.</param>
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

    /// <summary>Full path of support-mail.dat.</summary>
    public string FilePath => _path;

    /// <summary>The settings (with password), or null when none are set.</summary>
    public SupportMailSettings? Current { get { lock (_lock) return _current; } }
    /// <summary>Hash for the status answer (clients fetch the settings when it changes), null: none set.</summary>
    public string? Hash { get { lock (_lock) return _hash; } }

    /// <summary>Encrypts and stores new settings (web admin) and makes them current.</summary>
    public void Save(SupportMailSettings s)
    {
        var data = ProtectedData.Protect(Encoding.UTF8.GetBytes(s.ToJson()), Entropy, DataProtectionScope.LocalMachine);
        // write to a temp file and rename, so a crash never leaves a half-written file
        var tmp = _path + ".tmp";
        File.WriteAllBytes(tmp, data);
        File.Move(tmp, _path, true);
        Set(s);
    }

    /// <summary>Deletes the settings; clients then report "no support mail set".</summary>
    public void Clear()
    {
        if (File.Exists(_path)) File.Delete(_path);
        Set(null);
    }

    /// <summary>Replaces the in-memory settings and their hash together.</summary>
    private void Set(SupportMailSettings? s)
    {
        lock (_lock) { _current = s; _hash = s?.Hash(); }
    }
}
