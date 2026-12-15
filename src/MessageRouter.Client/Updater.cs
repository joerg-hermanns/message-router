// Updater.cs - self update of the portable client EXE.
//
// ClientCore calls Offer() with every StatusMsg of an approved client. Offer decides whether a download is
// worth starting (newer version, trusted signature, EXE replaceable), DownloadAsync fetches and verifies the
// file in the background and raises Ready; TrayApp calls Apply() once no popup is open. Program.cs calls the
// static WaitForPrevious / AfterStart helpers at start-up so the new process takes over cleanly.
// See README.md, sections "Client update" and "Release signature".

using System.Diagnostics;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Self update: the server announces the newest client version (version, SHA-256, size) in its status answer, inside the
/// encrypted channel with the pinned server key, plus the release signature of the file. The signature must come from a
/// release key built into this client (<see cref="UpdateSignature"/>) – the server cannot make one, so neither a file put
/// into its update folder nor a server that was taken over can install a program. A client with an older version
/// downloads the file in chunks, checks size, SHA-256 (covered by the signature), program name and version, puts it next to the running EXE as MessageRouter.exe.new and reports
/// <see cref="Ready"/>. <see cref="Apply"/> (called by the tray when no message is open) swaps the files and starts
/// the new version, which waits until this process has ended.
/// </summary>
/// <remarks>
/// State per update (keyed by the file's SHA-256): <c>_busy</c> while downloading, <c>_ready</c> once verified,
/// <c>_failures</c> for the back-off after failed downloads, <c>_skip</c> for updates that will never be installed
/// (unsigned, wrong program, EXE not replaceable, failed swap) so they are not retried with every heartbeat.
/// All of it is guarded by <c>_lock</c> because Offer runs on the connection loop and the download on the thread pool.
/// </remarks>
public sealed class Updater
{
    /// <summary>
    /// Number of chunk requests in flight at once. Chunks are small (one UDP packet), so parallel requests are
    /// what makes a multi-MB download take seconds instead of minutes.
    /// </summary>
    private const int Parallel = 24;
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly SynchronizationContext _ui;
    private readonly object _lock = new();
    private string? _busy;                 // hash being downloaded
    private string? _ready;                // hash downloaded and checked
    /// <summary>Failed attempts per hash and the earliest time for the next one (see <see cref="RetryDelay"/>).</summary>
    private readonly Dictionary<string, (int Count, DateTime RetryAt)> _failures = [];
    /// <summary>Hashes that are never tried again in this process.</summary>
    private readonly HashSet<string> _skip = [];

    /// <summary>Full path of the running EXE (null if unknown).</summary>
    public static string? ExePath => Environment.ProcessPath;
    /// <summary>Where a downloaded update is staged: <c>MessageRouter.exe.new</c> next to the running EXE.</summary>
    public static string? NewPath => ExePath is { } e ? e + ".new" : null;
    /// <summary>Where the running EXE is moved during <see cref="Apply"/>: <c>MessageRouter.exe.old</c>; deleted by the new version.</summary>
    public static string? OldPath => ExePath is { } e ? e + ".old" : null;

    /// <summary>Version that is ready to be installed (null: none).</summary>
    public string? ReadyVersion { get; private set; }
    /// <summary>Raised on the UI thread when a new version has been downloaded and checked.</summary>
    public event Action? Ready;

    /// <summary>Creates the updater; nothing happens until <see cref="Offer"/> is called.</summary>
    /// <param name="cfg">Client configuration (<see cref="ClientConfig.AutoUpdate"/> switches updates off).</param>
    /// <param name="log">Client log.</param>
    /// <param name="ui">UI thread context for the <see cref="Ready"/> event.</param>
    public Updater(ClientConfig cfg, ILog log, SynchronizationContext ui) { _cfg = cfg; _log = log; _ui = ui; }

    /// <summary>Called with every status answer of the server (approved clients).</summary>
    /// <param name="st">The status answer with the announced update (version, hash, size, signature, spread window).</param>
    /// <param name="link">
    /// Returns the current server link. A delegate rather than a link instance because the download can take
    /// minutes and ClientCore may reconnect meanwhile; each chunk request uses whatever link is current.
    /// </param>
    /// <param name="ct">Cancelled when the client shuts down.</param>
    /// <remarks>
    /// Cheap and non-blocking: all checks are local, the download itself runs on the thread pool. The release
    /// signature is checked here, before a single byte is downloaded - an unsigned file is never fetched.
    /// </remarks>
    public void Offer(StatusMsg st, Func<ServerLink?> link, CancellationToken ct)
    {
        // Length 64 = hex SHA-256; the size bound protects the byte[] allocation in DownloadAsync
        if (!_cfg.AutoUpdate || st.UpdateHash is not { Length: 64 } hash || st.UpdateSize is <= 0 or > Protocol.MaxUpdateSize) return;
        // only ever upgrade - a server with an older client in its update folder must not downgrade us
        if (!AppInfo.IsNewer(st.UpdateVersion, AppInfo.Version)) return;
        int spread;
        lock (_lock)
        {
            if (hash == _busy || hash == _ready || _skip.Contains(hash)) return;
            if (_failures.TryGetValue(hash, out var f) && DateTime.UtcNow < f.RetryAt) return;   // waiting after a failed attempt
            // The signature covers the SHA-256; since the downloaded file is later checked against exactly this
            // hash, a valid signature here means the file will be the one the release key signed.
            if (UpdateSignature.KeyFor(hash, st.UpdateSignature) is null)
            {
                _skip.Add(hash);
                _log.Warn($"Version {st.UpdateVersion} on the server is not signed with a trusted release key - not installed (SHA-256 {hash[..16]}...)");
                return;
            }
            if (WhyNot() is { } why)
            {
                _skip.Add(hash);
                _log.Warn($"Version {st.UpdateVersion} is available on the server, but this client cannot update itself: {why}");
                return;
            }
            _busy = hash;
            // the first attempt is spread over the server's window; a retry starts right away (its wait was the back-off)
            spread = _failures.ContainsKey(hash) ? 0 : st.UpdateSpreadSeconds;
        }
        _ = Task.Run(() => DownloadAsync(st.UpdateVersion!, hash, st.UpdateSize, spread, link, ct), ct);
    }

    /// <summary>Reason why this client cannot replace its own EXE, or null.</summary>
    /// <remarks>
    /// Checked before downloading so a client that could never install the update does not waste bandwidth:
    /// started via <c>dotnet MessageRouter.dll</c> (development), run from a network share (one shared EXE for
    /// many users - the admin updates that file centrally), or a read-only program folder.
    /// </remarks>
    private static string? WhyNot()
    {
        var exe = ExePath;
        if (exe is null) return "program path unknown";
        // under "dotnet run" ProcessPath is dotnet.exe - never replace that
        if (!string.Equals(AppInfo.ReadExe(exe).OriginalFilename, Protocol.ClientOriginalFilename, StringComparison.OrdinalIgnoreCase))
            return $"{exe} is not the client program (development start?)";
        try
        {
            if (new Uri(exe).IsUnc || new DriveInfo(Path.GetPathRoot(exe)!).DriveType == DriveType.Network)
                return $"it runs from a network folder ({Path.GetDirectoryName(exe)}) - update the file there";
        }
        catch (ArgumentException) { }
        try
        {
            // ACLs are hard to evaluate correctly - simply try to create and delete a file in the folder
            var probe = Path.Combine(Path.GetDirectoryName(exe)!, $".mr-write-test-{Environment.ProcessId}");
            File.WriteAllBytes(probe, []);
            File.Delete(probe);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"the program folder {Path.GetDirectoryName(exe)} is not writable";
        }
        return null;
    }

    /// <summary>
    /// Downloads, verifies and stages one update. Runs on the thread pool; <c>_busy</c> is set by the caller and
    /// cleared here in any case.
    /// </summary>
    /// <param name="version">Announced version (must match the file's version resource).</param>
    /// <param name="hash">Expected SHA-256 (hex) - already covered by a trusted signature.</param>
    /// <param name="size">Expected size in bytes.</param>
    /// <param name="spreadSec">Upper bound of the random start delay (0: start now).</param>
    /// <param name="link">Returns the current server link (may change during the download).</param>
    /// <param name="ct">Cancelled on shutdown.</param>
    /// <remarks>
    /// Steps: random delay within the spread window (so a new release does not make every client download at the
    /// same second), <see cref="Parallel"/> workers that pull chunk indexes from a shared counter, per-chunk
    /// consistency checks, SHA-256 of the whole file, write as <see cref="NewPath"/>, then a check of the program
    /// name and version inside the file. Any failure schedules a retry with <see cref="RetryDelay"/>.
    /// </remarks>
    private async Task DownloadAsync(string version, string hash, int size, int spreadSec, Func<ServerLink?> link, CancellationToken ct)
    {
        try
        {
            // not all clients at the same moment
            int wait = spreadSec > 0 ? Random.Shared.Next(spreadSec + 1) : 0;
            if (wait > 0)
            {
                _log.Info($"Version {version} is available on the server - download in {wait / 60} min {wait % 60} s");
                await Task.Delay(TimeSpan.FromSeconds(wait), ct);
            }
            _log.Info($"Downloading version {version} ({size / 1024.0 / 1024:0.0} MB) ...");
            var sw = Stopwatch.StartNew();
            var data = new byte[size];
            int chunks = (size + Protocol.UpdateChunkSize - 1) / Protocol.UpdateChunkSize;
            // shared work counter: each worker claims the next chunk index until all are taken (no up-front partitioning,
            // so a slow worker does not hold up a fixed range)
            int next = -1;
            async Task Worker()
            {
                int i;
                while ((i = Interlocked.Increment(ref next)) < chunks)
                {
                    int off = i * Protocol.UpdateChunkSize;
                    // ask for the link per chunk: ClientCore may have reconnected since the last one
                    var l = link() ?? throw new IOException("not connected");
                    // the request names the hash, so the server answers with exactly this file even if a newer one appeared
                    var c = await l.RequestAsync<UpdateChunkMsg>(new UpdateGetMsg { Hash = hash, Offset = off }, attempts: 6, ct: ct);
                    int expect = Math.Min(Protocol.UpdateChunkSize, size - off);
                    // a chunk of a different file/offset/size would corrupt the buffer - abort (retry later) instead
                    if (c.Hash != hash || c.Offset != off || c.Total != size || c.Data.Length != expect)
                        throw new IOException("the update changed on the server during the download");
                    c.Data.CopyTo(data, off);
                }
            }
            await Task.WhenAll(Enumerable.Range(0, Parallel).Select(_ => Worker()));
            // the signature was checked for this hash before the download
            if (UpdateSignature.Hash(data) != hash) throw new IOException("checksum mismatch");

            var path = NewPath!;
            if (File.Exists(path)) File.Delete(path);
            await File.WriteAllBytesAsync(path, data, ct);
            // Defence in depth: the version resource must name the client program and the announced version, so a
            // validly signed but different file (e.g. an older release re-announced as newer) is not installed.
            var (fileVersion, original) = AppInfo.ReadExe(path);
            if (!string.Equals(original, Protocol.ClientOriginalFilename, StringComparison.OrdinalIgnoreCase) || fileVersion != AppInfo.Clean(version))
            {
                File.Delete(path);
                lock (_lock) _skip.Add(hash);
                _log.Warn($"Update not installed: the file from the server is version {fileVersion ?? "?"} of {original ?? "?"}, announced was {version} of {Protocol.ClientOriginalFilename}");
                return;
            }
            _log.Info($"Version {version} downloaded, signature and checksum checked in {sw.Elapsed.TotalSeconds:0} s - installed as soon as no message is open");
            lock (_lock) { _ready = hash; ReadyVersion = version; }
            _ui.Post(_ => Ready?.Invoke(), null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex)
        {
            // tried again until it works, each time a little later
            TimeSpan delay;
            lock (_lock)
            {
                int n = _failures.GetValueOrDefault(hash).Count + 1;
                delay = RetryDelay(n, Random.Shared.NextDouble());
                _failures[hash] = (n, DateTime.UtcNow + delay);
            }
            _log.Warn($"Download of version {version} failed ({ex.Message}) - next attempt in {Minutes(delay)}");
        }
        finally { lock (_lock) if (_busy == hash) _busy = null; }
    }

    /// <summary>
    /// Wait after the n-th failed download (n from 1): 1, 2, 4, 8, 15, 30, then 60 minutes, each up to 25 % longer
    /// at random (<paramref name="random"/> 0..1) so clients do not retry in step.
    /// </summary>
    internal static TimeSpan RetryDelay(int failures, double random)
    {
        int[] steps = [1, 2, 4, 8, 15, 30, 60];
        double min = steps[Math.Clamp(failures, 1, steps.Length) - 1];
        return TimeSpan.FromMinutes(min * (1 + 0.25 * Math.Clamp(random, 0, 1)));
    }

    /// <summary>Formats a delay for the log ("3 min 12 s" / "40 s").</summary>
    private static string Minutes(TimeSpan t) => t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes} min {t.Seconds} s" : $"{t.Seconds} s";

    /// <summary>Replaces the running EXE with the downloaded one and starts it. True: this process must end now.</summary>
    /// <remarks>
    /// The replace-and-restart dance:
    /// <list type="number">
    /// <item>rename the running <c>MessageRouter.exe</c> to <c>.old</c> - Windows allows renaming (not deleting or
    /// overwriting) an EXE that is in use;</item>
    /// <item>rename <c>.new</c> to <c>MessageRouter.exe</c>;</item>
    /// <item>start the new EXE with the same command line plus <c>--wait-pid</c> (our process id) and
    /// <c>--updated-from</c> (our version);</item>
    /// <item>the caller exits; the new process waits for that in <see cref="WaitForPrevious"/>, then deletes
    /// <c>.old</c> in <see cref="AfterStart"/>.</item>
    /// </list>
    /// Every step that fails rolls the renames back so the current version keeps a working EXE; the update is
    /// then put on the skip list so it is not retried in a loop.
    /// </remarks>
    public bool Apply()
    {
        var exe = ExePath!;
        var nw = NewPath!;
        var old = OldPath!;
        if (ReadyVersion is null || !File.Exists(nw)) return false;
        try
        {
            if (File.Exists(old)) File.Delete(old);
            File.Move(exe, old);                                 // a running EXE may be renamed
            try { File.Move(nw, exe); }
            catch { File.Move(old, exe); throw; }

            var psi = new ProcessStartInfo(exe) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exe)! };
            // pass on our own arguments, minus the update markers of an earlier update (they would pile up and
            // make the new process wait for a pid that is long gone)
            var args = Environment.GetCommandLineArgs().Skip(1).ToList();
            foreach (var opt in new[] { "--wait-pid", "--updated-from" })
                for (int i = args.IndexOf(opt); i >= 0; i = args.IndexOf(opt)) args.RemoveRange(i, Math.Min(2, args.Count - i));
            foreach (var a in args) psi.ArgumentList.Add(a);
            psi.ArgumentList.Add("--wait-pid"); psi.ArgumentList.Add(Environment.ProcessId.ToString());
            psi.ArgumentList.Add("--updated-from"); psi.ArgumentList.Add(AppInfo.Version);
            try { Process.Start(psi)?.Dispose(); }
            catch
            {
                // could not start the new version: put both files back where they were
                File.Move(exe, nw);
                File.Move(old, exe);
                throw;
            }
            _log.Info($"Update to version {ReadyVersion}: new version started, this one ends");
            return true;
        }
        catch (Exception ex)
        {
            _log.Error($"Update to version {ReadyVersion} failed: {ex.Message} - the current version keeps running");
            lock (_lock) { if (_ready != null) _skip.Add(_ready); _ready = null; ReadyVersion = null; }
            try { if (File.Exists(nw)) File.Delete(nw); } catch (IOException) { }
            return false;
        }
    }

    /// <summary>At start: wait for the previous version (after an update) and remove its file.</summary>
    /// <param name="args">Command line of this process.</param>
    /// <param name="log">Client log (records the "updated from" line).</param>
    /// <remarks>
    /// Also removes a stale <c>.new</c> left by a download that was never applied - it will be downloaded again if
    /// still current.
    /// </remarks>
    public static void AfterStart(string[] args, ILog log)
    {
        string? Arg(string name) { int i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
        if (Arg("--updated-from") is { } from) log.Info($"Updated from version {from} to {AppInfo.Version}");
        foreach (var f in new[] { OldPath, NewPath })
        {
            if (f is null || !File.Exists(f)) continue;
            // the old process may still be releasing its image file - retry for up to about 5 seconds
            for (int i = 0; i < 20; i++)
            {
                try { File.Delete(f); break; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Thread.Sleep(250); }
            }
        }
    }

    /// <summary>Started by an update: wait until the previous version has ended (it still holds the single-instance lock).</summary>
    /// <param name="args">Command line of this process; does nothing without <c>--wait-pid &lt;pid&gt;</c>.</param>
    /// <remarks>Waits at most 60 seconds, so a hanging old process cannot block the new one forever.</remarks>
    public static void WaitForPrevious(string[] args)
    {
        int i = Array.IndexOf(args, "--wait-pid");
        if (i < 0 || i + 1 >= args.Length || !int.TryParse(args[i + 1], out var pid)) return;
        try { using var p = Process.GetProcessById(pid); p.WaitForExit(60_000); }
        catch (ArgumentException) { }            // already ended
        catch (InvalidOperationException) { }
    }
}
