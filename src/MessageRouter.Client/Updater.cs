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
public sealed class Updater
{
    private const int Parallel = 24;
    private readonly ClientConfig _cfg;
    private readonly ILog _log;
    private readonly SynchronizationContext _ui;
    private readonly object _lock = new();
    private string? _busy;                 // hash being downloaded
    private string? _ready;                // hash downloaded and checked
    private readonly Dictionary<string, (int Count, DateTime RetryAt)> _failures = [];
    private readonly HashSet<string> _skip = [];

    public static string? ExePath => Environment.ProcessPath;
    public static string? NewPath => ExePath is { } e ? e + ".new" : null;
    public static string? OldPath => ExePath is { } e ? e + ".old" : null;

    /// <summary>Version that is ready to be installed (null: none).</summary>
    public string? ReadyVersion { get; private set; }
    /// <summary>Raised on the UI thread when a new version has been downloaded and checked.</summary>
    public event Action? Ready;

    public Updater(ClientConfig cfg, ILog log, SynchronizationContext ui) { _cfg = cfg; _log = log; _ui = ui; }

    /// <summary>Called with every status answer of the server (approved clients).</summary>
    public void Offer(StatusMsg st, Func<ServerLink?> link, CancellationToken ct)
    {
        if (!_cfg.AutoUpdate || st.UpdateHash is not { Length: 64 } hash || st.UpdateSize is <= 0 or > Protocol.MaxUpdateSize) return;
        if (!AppInfo.IsNewer(st.UpdateVersion, AppInfo.Version)) return;
        int spread;
        lock (_lock)
        {
            if (hash == _busy || hash == _ready || _skip.Contains(hash)) return;
            if (_failures.TryGetValue(hash, out var f) && DateTime.UtcNow < f.RetryAt) return;   // waiting after a failed attempt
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
    private static string? WhyNot()
    {
        var exe = ExePath;
        if (exe is null) return "program path unknown";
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
            int next = -1;
            async Task Worker()
            {
                int i;
                while ((i = Interlocked.Increment(ref next)) < chunks)
                {
                    int off = i * Protocol.UpdateChunkSize;
                    var l = link() ?? throw new IOException("not connected");
                    var c = await l.RequestAsync<UpdateChunkMsg>(new UpdateGetMsg { Hash = hash, Offset = off }, attempts: 6, ct: ct);
                    int expect = Math.Min(Protocol.UpdateChunkSize, size - off);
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

    private static string Minutes(TimeSpan t) => t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes} min {t.Seconds} s" : $"{t.Seconds} s";

    /// <summary>Replaces the running EXE with the downloaded one and starts it. True: this process must end now.</summary>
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
            var args = Environment.GetCommandLineArgs().Skip(1).ToList();
            foreach (var opt in new[] { "--wait-pid", "--updated-from" })
                for (int i = args.IndexOf(opt); i >= 0; i = args.IndexOf(opt)) args.RemoveRange(i, Math.Min(2, args.Count - i));
            foreach (var a in args) psi.ArgumentList.Add(a);
            psi.ArgumentList.Add("--wait-pid"); psi.ArgumentList.Add(Environment.ProcessId.ToString());
            psi.ArgumentList.Add("--updated-from"); psi.ArgumentList.Add(AppInfo.Version);
            try { Process.Start(psi)?.Dispose(); }
            catch
            {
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
    public static void AfterStart(string[] args, ILog log)
    {
        string? Arg(string name) { int i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
        if (Arg("--updated-from") is { } from) log.Info($"Updated from version {from} to {AppInfo.Version}");
        foreach (var f in new[] { OldPath, NewPath })
        {
            if (f is null || !File.Exists(f)) continue;
            for (int i = 0; i < 20; i++)
            {
                try { File.Delete(f); break; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Thread.Sleep(250); }
            }
        }
    }

    /// <summary>Started by an update: wait until the previous version has ended (it still holds the single-instance lock).</summary>
    public static void WaitForPrevious(string[] args)
    {
        int i = Array.IndexOf(args, "--wait-pid");
        if (i < 0 || i + 1 >= args.Length || !int.TryParse(args[i + 1], out var pid)) return;
        try { using var p = Process.GetProcessById(pid); p.WaitForExit(60_000); }
        catch (ArgumentException) { }            // already ended
        catch (InvalidOperationException) { }
    }
}
