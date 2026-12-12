using System.Reflection;

namespace MessageRouter.Shared;

/// <summary>Version of the running program, e.g. "1.2.0" (from Directory.Build.props, without the git hash).</summary>
public static class AppInfo
{
    public static string Version { get; } = Read();

    private static string Read()
    {
        var asm = Assembly.GetEntryAssembly() ?? typeof(AppInfo).Assembly;
        var v = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? asm.GetName().Version?.ToString(3) ?? "?";
        int plus = v.IndexOf('+');
        return plus > 0 ? v[..plus] : v;
    }
}
