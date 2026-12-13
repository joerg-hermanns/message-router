using System.Reflection;

namespace MessageRouter.Shared;

/// <summary>Version of the running program, e.g. "1.2.0" (from Directory.Build.props, without the git hash).</summary>
public static class AppInfo
{
    public static string Version { get; } = Read();

    /// <summary>"1.2.3+abc" → "1.2.3".</summary>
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

    private static string Read()
    {
        var asm = Assembly.GetEntryAssembly() ?? typeof(AppInfo).Assembly;
        var v = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? asm.GetName().Version?.ToString(3) ?? "?";
        return Clean(v);
    }
}
