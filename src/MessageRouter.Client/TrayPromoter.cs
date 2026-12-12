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
internal sealed class TrayPromoter : IDisposable
{
    private const string Root = @"Control Panel\NotifyIconSettings";
    private readonly ILog _log;
    private readonly System.Windows.Forms.Timer _timer = new();
    private readonly int[] _delays = [1500, 5000, 15000, 60000];
    private int _step;
    private bool _done;

    public TrayPromoter(ILog log)
    {
        _log = log;
        _timer.Tick += (_, _) => Tick();
        _timer.Interval = _delays[0];
        _timer.Start();
    }

    private void Tick()
    {
        _timer.Stop();
        try { if (!_done) _done = Promote(Environment.ProcessPath!, _log); }
        catch (Exception ex) { _log.Debug($"Taskleiste: {ex.Message}"); }
        if (++_step < _delays.Length) { _timer.Interval = _delays[_step]; _timer.Start(); }
        else if (!_done) _log.Debug("Taskleiste: kein Eintrag unter NotifyIconSettings gefunden (Windows 10?).");
    }

    /// <summary>Sets IsPromoted=1 for every icon entry of this program. True when an entry was found.</summary>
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
            if (k.GetValue("IsPromoted") is int v && v == 1) continue;
            k.SetValue("IsPromoted", 1, RegistryValueKind.DWord);
            log.Info("Tray-Symbol in der Taskleiste dauerhaft sichtbar geschaltet.");
        }
        return found;
    }

    /// <summary>"{6D809377-…}\MessageRouter\MessageRouter.exe" → "C:\Program Files\MessageRouter\MessageRouter.exe".</summary>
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

    public void Dispose() => _timer.Dispose();
}
