using System.Text.RegularExpressions;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>
/// The web admin explains every server.json parameter beside the editor (SERVER_JSON_HELP in Web/app.js). This test
/// keeps that list complete: every key ServerConfig.Load reads must be listed there, and nothing else.
/// </summary>
public sealed class ServerConfigHelpTests
{
    private static string RepoRoot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d != null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "MessageRouter.slnx"))) return d.FullName;
        throw new DirectoryNotFoundException("repository root (MessageRouter.slnx) not found");
    }

    [Fact]
    public void HelpListsEveryKeyTheServerReads()
    {
        var root = RepoRoot();
        var cs = File.ReadAllText(Path.Combine(root, "src", "MessageRouter.Server", "ServerConfig.cs"));
        var js = File.ReadAllText(Path.Combine(root, "src", "MessageRouter.Server", "Web", "app.js"));

        // o.Int("port"), log.Str("level"), web.StrList("names"), web.ContainsKey("admins") ...
        var read = Regex.Matches(cs, @"\b(o|log|web)\.(?:Str|Int|Bool|StrList|ContainsKey)\(""(\w+)""")
            .Select(m => m.Groups[1].Value switch { "log" => "logging.", "web" => "web.", _ => "" } + m.Groups[2].Value)
            .ToHashSet();
        var help = js[js.IndexOf("const SERVER_JSON_HELP", StringComparison.Ordinal)..];
        help = help[..help.IndexOf("\n];", StringComparison.Ordinal)];
        var listed = Regex.Matches(help, @"key: '([\w.]+)'").Select(m => m.Groups[1].Value).ToHashSet();

        Assert.True(read.Count >= 20, "keys read by ServerConfig.Load not found: " + string.Join(", ", read));
        Assert.Empty(read.Except(listed));      // read by the server, but not explained in the web admin
        Assert.Empty(listed.Except(read));      // explained, but not read by the server
    }
}
