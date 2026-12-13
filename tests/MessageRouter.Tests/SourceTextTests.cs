using System.Text;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>
/// Source files are UTF-8; a file saved once with the wrong encoding shows "â€“" instead of "–" in logs and the UI.
/// </summary>
public sealed class SourceTextTests
{
    private static readonly string[] Extensions = [".cs", ".js", ".css", ".html", ".ps1", ".cmd", ".json", ".md", ".props", ".csproj"];
    // UTF-8 read as Windows-1252 and saved again: – … “ ” ’ ä ö ü ß é and the BOM
    private static readonly string[] Garbled = ["â€", "Ã¤", "Ã¶", "Ã¼", "Ã„", "Ã–", "Ãœ", "ÃŸ", "Ã©", "ï»¿"];

    private static string RepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d != null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "MessageRouter.slnx"))) return d.FullName;
        throw new DirectoryNotFoundException("repository root (MessageRouter.slnx) not found");
    }

    [Fact]
    public void NoGarbledCharacters()
    {
        var root = RepoRoot();
        var skip = new[] { "bin", "obj", "dist", ".git", ".vs", "TestResults" };
        var bad = new List<string>();
        foreach (var f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(root, f);
            if (rel.Split(Path.DirectorySeparatorChar).Any(skip.Contains) || !Extensions.Contains(Path.GetExtension(f).ToLowerInvariant())) continue;
            if (Path.GetFileName(f) == "SourceTextTests.cs") continue;           // holds the patterns themselves
            var lines = File.ReadAllLines(f, new UTF8Encoding(false));
            for (int i = 0; i < lines.Length; i++)
                if (Garbled.Any(lines[i].Contains)) bad.Add($"{rel}:{i + 1}: {lines[i].Trim()}");
        }
        Assert.True(bad.Count == 0, "Garbled characters (file saved with the wrong encoding):\n" + string.Join("\n", bad));
    }

    /// <summary>Log texts are written in plain ASCII in the source too (the log writer would convert them anyway).</summary>
    [Fact]
    public void LogCallsAreAscii()
    {
        var root = RepoRoot();
        var call = new System.Text.RegularExpressions.Regex(@"\b(_?log|Log)\.(Info|Warn|Error|Debug|Write)\(|\bSetState\(");
        var bad = new List<string>();
        foreach (var f in Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(root, f);
            if (rel.Split(Path.DirectorySeparatorChar).Any(p => p is "bin" or "obj")) continue;
            var lines = File.ReadAllLines(f);
            for (int i = 0; i < lines.Length; i++)
                if (call.IsMatch(lines[i]) && lines[i].Any(c => c > 0x7E)) bad.Add($"{rel}:{i + 1}: {lines[i].Trim()}");
        }
        Assert.True(bad.Count == 0, "Log calls with non-ASCII characters:\n" + string.Join("\n", bad));
    }
}
