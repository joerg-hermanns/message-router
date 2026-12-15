using System.Reflection;

// AppInfo.cs - program version helpers, used by all three programs (log headers, web admin, "about") and by the
// client update logic (comparing the offered update with the running version, checking a candidate EXE).

namespace MessageRouter.Shared;

/// <summary>Version of the running program, e.g. "1.2.0" (from Directory.Build.props, without the git hash).</summary>
public static class AppInfo
{
    /// <summary>Version of the entry assembly, "a.b.c" (computed once at start-up).</summary>
    public static string Version { get; } = Read();

    /// <summary>"1.2.3+abc" -&gt; "1.2.3": strips the SourceLink / git hash suffix the SDK appends to the informational version.</summary>
    public static string Clean(string? v)
    {
        v = (v ?? "").Trim();
        int plus = v.IndexOf('+');
        return plus > 0 ? v[..plus] : v;
    }

    /// <summary>True if <paramref name="candidate"/> is a higher version than <paramref name="current"/> (both "a.b.c").</summary>
    public static bool IsNewer(string? candidate, string? current) =>
        System.Version.TryParse(Clean(candidate), out var c) && System.Version.TryParse(Clean(current), out var o) && c > o;

    /// <summary>Version and OriginalFilename of an EXE file (null if it is no readable program file).</summary>
    /// <remarks>
    /// Used for the client update: the version decides whether the file is newer, OriginalFilename whether it is the
    /// client at all (<see cref="Protocol.ClientOriginalFilename"/>) - a renamed other program is not offered.
    /// </remarks>
    public static (string? Version, string? OriginalFilename) ReadExe(string path)
    {
        try
        {
            var fi = System.Diagnostics.FileVersionInfo.GetVersionInfo(path);
            var v = Clean(fi.ProductVersion);
            return (System.Version.TryParse(v, out _) ? v : null, fi.OriginalFilename);
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException) { return (null, null); }
    }

    /// <summary>Informational version of the entry assembly, falling back to the assembly version (or "?").</summary>
    private static string Read()
    {
        var asm = Assembly.GetEntryAssembly() ?? typeof(AppInfo).Assembly;
        var v = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? asm.GetName().Version?.ToString(3) ?? "?";
        return Clean(v);
    }
}
