// TrayPromoter.cs - created by TrayApp when "pinTrayIcon" is on (default). Messages must not go unnoticed,
// so the client's icon should not be hidden in the overflow area where the user cannot see the state dot.

using System.Runtime.InteropServices;
using Microsoft.Win32;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Windows 11: keeps the tray icon always visible in the taskbar instead of the overflow ("^") area.
/// Explorer keeps one key per icon under HKCU\Control Panel\NotifyIconSettings with the program path
/// (ExecutablePath, known folders as {GUID}\…) and the user's choice IsPromoted. Explorer creates the key a moment
/// after the icon first appears, so this runs a few times after start. Windows 10 has no such setting – no effect there.
/// </summary>
/// <remarks>
/// Note: this also overrides a user who deliberately moved the icon to the overflow area - at every client
/// start the entry is promoted again. Set <c>pinTrayIcon: false</c> to leave the choice to the user.
/// </remarks>
internal sealed class TrayPromoter : IDisposable
{
    private const string Root = @"Control Panel\NotifyIconSettings";
    private readonly ILog _log;
    /// <summary>UI timer (one-shot per step), so the registry work stays on the UI thread without blocking start-up.</summary>
    private readonly System.Windows.Forms.Timer _timer = new();
    /// <summary>Delays (ms) of the attempts after start; Explorer may need a while to create the entry.</summary>
    private readonly int[] _delays = [1500, 5000, 15000, 60000];
    private int _step;
    /// <summary>An entry was found (and promoted); later steps do nothing.</summary>
    private bool _done;

    /// <summary>Schedules the attempts; the first one runs 1.5 s after start.</summary>
    public TrayPromoter(ILog log)
    {
        _log = log;
        _timer.Tick += (_, _) => Tick();
        _timer.Interval = _delays[0];
        _timer.Start();
    }

    /// <summary>One attempt; re-arms the timer with the next delay until all steps are used.</summary>
    private void Tick()
    {
        _timer.Stop();
        try { if (!_done) _done = Promote(Environment.ProcessPath!, _log); }
        catch (Exception ex) { _log.Debug($"Taskbar: {ex.Message}"); }
        if (++_step < _delays.Length) { _timer.Interval = _delays[_step]; _timer.Start(); }
        else if (!_done) _log.Debug("Taskbar: no entry found under NotifyIconSettings (Windows 10?).");
    }

    /// <summary>Sets IsPromoted=1 for every icon entry of this program. True when an entry was found.</summary>
    /// <param name="exePath">Full path of the running EXE.</param>
    /// <param name="log">Log for the "pinned" note.</param>
    /// <remarks>Several entries can exist for one program (e.g. after Explorer restarts); all are promoted.</remarks>
    public static bool Promote(string exePath, ILog log)
    {
        using var root = Registry.CurrentUser.OpenSubKey(Root);
        if (root is null) return false;
        var me = Path.GetFullPath(exePath);
        bool found = false;
        foreach (var name in root.GetSubKeyNames())
        {
            using var k = root.OpenSubKey(name, writable: true);
            if (k?.GetValue("ExecutablePath") is not string p) continue;
            string full;
            try { full = Path.GetFullPath(ExpandKnownFolder(p)); } catch { continue; }
            if (!string.Equals(full, me, StringComparison.OrdinalIgnoreCase)) continue;
            found = true;
            // already promoted: do not write (and do not log) again
            if (k.GetValue("IsPromoted") is int v && v == 1) continue;
            k.SetValue("IsPromoted", 1, RegistryValueKind.DWord);
            log.Info("Tray icon pinned permanently to the taskbar.");
        }
        return found;
    }

    /// <summary>"{6D809377-…}\MessageRouter\MessageRouter.exe" → "C:\Program Files\MessageRouter\MessageRouter.exe".</summary>
    /// <remarks>Paths that do not start with a known-folder GUID, or whose GUID cannot be resolved, are returned unchanged.</remarks>
    internal static string ExpandKnownFolder(string path)
    {
        if (!path.StartsWith('{')) return path;
        int end = path.IndexOf('}');
        if (end < 0 || !Guid.TryParse(path[..(end + 1)], out var id)) return path;
        if (SHGetKnownFolderPath(id, 0, IntPtr.Zero, out var ptr) != 0) return path;
        try { return Marshal.PtrToStringUni(ptr) + path[(end + 1)..]; }
        finally { Marshal.FreeCoTaskMem(ptr); }
    }

    [DllImport("shell32.dll")]
    private static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);

    /// <summary>Stops pending attempts.</summary>
    public void Dispose() => _timer.Dispose();
}
