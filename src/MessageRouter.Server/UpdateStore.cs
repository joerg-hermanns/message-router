using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>
/// Client update: MessageRouter.exe in the update folder (default: data folder\update). Clients with an older version
/// download it and replace themselves. The file is only offered when it is a client EXE with a version, carries a valid
/// release signature (MessageRouter.exe.sig, see <see cref="UpdateSignature"/>) and has not changed for
/// <see cref="SettleTime"/> (not while it is being copied).
/// </summary>
public sealed class UpdateStore
{
    public const string FileName = "MessageRouter.exe";
    private static readonly TimeSpan SettleTime = TimeSpan.FromSeconds(10);
    private readonly string _dir;
    private readonly ILog _log;
    private readonly object _lock = new();
    private (DateTime Stamp, long Size, DateTime SigStamp) _seen = (DateTime.MinValue, -1, DateTime.MinValue);
    private long _checkedAt;
    private Offer? _offer;
    private string? _problem;

    public sealed record Offer(string Version, string Hash, byte[] Data, string Signature, string KeyId);

    public UpdateStore(string dir, ILog log) { _dir = dir; _log = log; }

    public string Dir => _dir;
    public string FilePath => Path.Combine(_dir, FileName);
    public string SignaturePath => FilePath + UpdateSignature.Extension;

    /// <summary>The offered update, or null (no file, not a client EXE, still being copied).</summary>
    public Offer? Current { get { Refresh(); lock (_lock) return _offer; } }

    /// <summary>Why a file in the folder is not offered (for the web admin), or null.</summary>
    public string? Problem { get { Refresh(); lock (_lock) return _problem; } }

    /// <summary>Version of a client EXE, or null if the file is no Message Router client.</summary>
    public static (string? Version, string? OriginalFilename) Check(string path)
    {
        var (version, original) = AppInfo.ReadExe(path);
        return string.Equals(original, Protocol.ClientOriginalFilename, StringComparison.OrdinalIgnoreCase) ? (version, original) : (null, original);
    }

    /// <summary>
    /// Puts a client EXE and its signature (source + ".sig") into the update folder (both checked; replaced in one step,
    /// so it is never offered half copied).
    /// </summary>
    public string Set(string source)
    {
        var (version, original) = Check(source);
        if (version is null) throw new ArgumentException($"{source} is not a Message Router client (OriginalFilename {original ?? "?"}).");
        var sigSource = source + UpdateSignature.Extension;
        if (!File.Exists(sigSource))
            throw new ArgumentException($"{Path.GetFileName(sigSource)} is missing next to {source} - clients only install a signed update.");
        var sig = File.ReadAllText(sigSource).Trim();
        if (!UpdateSignature.Verify(UpdateSignature.Hash(File.ReadAllBytes(source)), sig))
            throw new ArgumentException($"{Path.GetFileName(sigSource)} is not a valid release signature of {Path.GetFileName(source)} - clients would refuse it.");
        Directory.CreateDirectory(_dir);
        var old = DateTime.UtcNow - SettleTime - TimeSpan.FromSeconds(1);
        var tmp = FilePath + ".tmp";
        File.Copy(source, tmp, overwrite: true);
        File.SetLastWriteTimeUtc(tmp, old);
        var sigTmp = SignaturePath + ".tmp";
        File.WriteAllText(sigTmp, sig + "\n");
        File.SetLastWriteTimeUtc(sigTmp, old);
        File.Move(sigTmp, SignaturePath, overwrite: true);
        File.Move(tmp, FilePath, overwrite: true);
        lock (_lock) _checkedAt = 0;
        return version;
    }

    public void Clear()
    {
        if (File.Exists(FilePath)) File.Delete(FilePath);
        if (File.Exists(SignaturePath)) File.Delete(SignaturePath);
        lock (_lock) _checkedAt = 0;
    }

    private void Refresh()
    {
        lock (_lock)
        {
            // the folder is looked at no more than every 2 seconds (heartbeats of many clients)
            var now = Environment.TickCount64;
            if (now - _checkedAt < 2000) return;
            _checkedAt = now;

            var fi = new FileInfo(FilePath);
            if (!fi.Exists)
            {
                if (_offer != null) _log.Info("Client update removed - no update offered any more");
                _offer = null; _problem = null; _seen = (DateTime.MinValue, -1, DateTime.MinValue);
                return;
            }
            var sfi = new FileInfo(SignaturePath);
            var seen = (fi.LastWriteTimeUtc, fi.Length, sfi.Exists ? sfi.LastWriteTimeUtc : DateTime.MinValue);
            if (seen == _seen) return;
            if (DateTime.UtcNow - fi.LastWriteTimeUtc < SettleTime) return;          // still being copied - look again later
            if (sfi.Exists && DateTime.UtcNow - sfi.LastWriteTimeUtc < SettleTime) return;
            _seen = seen;
            _offer = null;
            try
            {
                if (fi.Length is 0 or > Protocol.MaxUpdateSize) { _problem = $"{FileName} is too large or empty"; return; }
                // read first: while it is still being copied it is locked (IOException → looked at again later)
                byte[] data;
                using (var f = new FileStream(fi.FullName, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    data = new byte[f.Length];
                    f.ReadExactly(data);
                }
                var (version, original) = Check(fi.FullName);
                if (version is null)
                {
                    _problem = $"{FileName} in {_dir} is not a Message Router client (or has no version) - not offered";
                    _log.Warn(_problem);
                    return;
                }
                var hash = UpdateSignature.Hash(data);
                var sig = sfi.Exists ? File.ReadAllText(sfi.FullName).Trim() : null;
                if (UpdateSignature.KeyFor(hash, sig) is not { } keyId)
                {
                    _problem = sig is null
                        ? $"{FileName} {version} in {_dir} has no release signature ({FileName}{UpdateSignature.Extension}) - not offered"
                        : $"{FileName}{UpdateSignature.Extension} in {_dir} is not a valid release signature of {FileName} {version} - not offered";
                    _log.Warn(_problem);
                    return;
                }
                _offer = new Offer(version, hash, data, sig!, keyId);
                _problem = null;
                _log.Info($"Client update offered: version {version} ({data.Length / 1024.0 / 1024:0.0} MB, SHA-256 {hash[..16]}..., signed with release key {keyId}) from {fi.FullName}");
            }
            catch (IOException ex) { _problem = $"{FileName} could not be read: {ex.Message}"; _seen = (DateTime.MinValue, -1, DateTime.MinValue); }
        }
    }
}
