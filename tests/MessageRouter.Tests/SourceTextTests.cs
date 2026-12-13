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
}
