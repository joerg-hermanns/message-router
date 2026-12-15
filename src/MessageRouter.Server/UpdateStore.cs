// UpdateStore.cs - the client self-update offered by the server.
//
// Flow: the admin puts MessageRouter.exe + MessageRouter.exe.sig into the update folder (CLI "client-update set",
// web admin, or by copying). Every StatusMsg to an approved client carries version, hash, size and signature of the
// offer; a client with an older version downloads it chunk by chunk (updateGet), checks hash and release signature
// and replaces itself.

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
    /// <summary>Name of the client EXE in the update folder.</summary>
    public const string FileName = "MessageRouter.exe";
    /// <summary>A file must be unchanged this long before it is offered (copy in progress otherwise).</summary>
    private static readonly TimeSpan SettleTime = TimeSpan.FromSeconds(10);
    private readonly string _dir;
    private readonly ILog _log;
    private readonly object _lock = new();
    /// <summary>Write time and size of the EXE and write time of the .sig that were last evaluated; unchanged = nothing to do.</summary>
    private (DateTime Stamp, long Size, DateTime SigStamp) _seen = (DateTime.MinValue, -1, DateTime.MinValue);
    /// <summary>Environment.TickCount64 of the last folder check (0 = check at the next access).</summary>
    private long _checkedAt;
    private Offer? _offer;
    private string? _problem;

    /// <summary>A client update ready to be offered.</summary>
    /// <param name="Version">File version of the EXE.</param>
    /// <param name="Hash">SHA-256 of the file (as computed by UpdateSignature.Hash); identifies the offer in updateGet.</param>
    /// <param name="Data">The whole file, kept in memory for the chunked download.</param>
    /// <param name="Signature">Content of the .sig file (release signature), passed to the clients.</param>
    /// <param name="KeyId">Id of the release key that signed it.</param>
    public sealed record Offer(string Version, string Hash, byte[] Data, string Signature, string KeyId);

    /// <param name="dir">Update folder.</param>
    /// <param name="log">Log for "offered" / "not offered" messages.</param>
    public UpdateStore(string dir, ILog log) { _dir = dir; _log = log; }

    /// <summary>The update folder.</summary>
    public string Dir => _dir;
    /// <summary>Full path of MessageRouter.exe in the update folder.</summary>
    public string FilePath => Path.Combine(_dir, FileName);
    /// <summary>Full path of the signature file next to it.</summary>
    public string SignaturePath => FilePath + UpdateSignature.Extension;

    /// <summary>The offered update, or null (no file, not a client EXE, still being copied).</summary>
    public Offer? Current { get { Refresh(); lock (_lock) return _offer; } }

    /// <summary>Why a file in the folder is not offered (for the web admin), or null.</summary>
    public string? Problem { get { Refresh(); lock (_lock) return _problem; } }

    /// <summary>Version of a client EXE, or null if the file is no Message Router client.</summary>
    /// <remarks>
    /// Recognised by the OriginalFilename in the version resource (<see cref="Protocol.ClientOriginalFilename"/>),
    /// so the server EXE or mrsend.exe renamed to MessageRouter.exe is not offered by mistake.
    /// </remarks>
    public static (string? Version, string? OriginalFilename) Check(string path)
    {
        var (version, original) = AppInfo.ReadExe(path);
        return string.Equals(original, Protocol.ClientOriginalFilename, StringComparison.OrdinalIgnoreCase) ? (version, original) : (null, original);
    }

    /// <summary>
    /// Puts a client EXE and its signature (source + ".sig") into the update folder (both checked; replaced in one step,
    /// so it is never offered half copied).
    /// </summary>
    /// <returns>The version of the new update.</returns>
    /// <exception cref="ArgumentException">Not a client EXE, signature missing or invalid.</exception>
    /// <remarks>
    /// The files are copied to .tmp names, back-dated past <see cref="SettleTime"/> and then renamed into place,
    /// so the new offer is picked up at once instead of after the settle time. The signature is moved first so
    /// the EXE never appears without its matching signature.
    /// </remarks>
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
        // force a re-check at the next access (skips the 2 s throttle)
        lock (_lock) _checkedAt = 0;
        return version;
    }

    /// <summary>Removes the update (EXE and signature); clients are no longer updated.</summary>
    public void Clear()
    {
        if (File.Exists(FilePath)) File.Delete(FilePath);
        if (File.Exists(SignaturePath)) File.Delete(SignaturePath);
        lock (_lock) _checkedAt = 0;
    }

    /// <summary>
    /// Re-evaluates the update folder when the EXE or the signature changed: reads the file, checks that it is
    /// a client EXE with a version and that the signature is a valid release signature, then offers it - or
    /// records the <see cref="Problem"/> and offers nothing.
    /// </summary>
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
            // from here on this state counts as evaluated - a bad file is reported once, not every 2 seconds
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
            // read error (locked, still copying): forget the evaluated state so it is tried again
            catch (IOException ex) { _problem = $"{FileName} could not be read: {ex.Message}"; _seen = (DateTime.MinValue, -1, DateTime.MinValue); }
        }
    }
}
