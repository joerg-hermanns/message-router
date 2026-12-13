using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Log files contain plain 7-bit ASCII only.</summary>
public sealed class AsciiLogTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrlog");
    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    [Theory]
    [InlineData("plain text 123 !?", "plain text 123 !?")]
    [InlineData("Version 1.4.1 – download …", "Version 1.4.1 - download ...")]
    [InlineData("Jörg Müller, Straße, Ärger", "Joerg Mueller, Strasse, Aerger")]
    [InlineData("café à Genève, señor", "cafe a Geneve, senor")]
    [InlineData("„Hallo“ ‘x’", "\"Hallo\" 'x'")]
    [InlineData("a → b · c × 2", "a -> b - c x 2")]
    [InlineData("Alarm \U0001F525!", "Alarm ?!")]
    [InlineData("中文", "??")]
    [InlineData("line1\r\nline2\tend\u0007", "line1\r\nline2\tend?")]
    public void Clean(string input, string expected) => Assert.Equal(expected, Ascii.Clean(input));

    [Fact]
    public void LogFileIsAscii()
    {
        var path = Path.Combine(_dir.FullName, "test.log");
        var log = new FileLog(path);
        log.Info("Version 1.4.1 is available on the server – download in 3 min …");
        log.Warn("Nachricht von Jörg: „Server überlastet“ \U0001F525");
        var bytes = File.ReadAllBytes(path);
        Assert.All(bytes, b => Assert.True(b < 0x80, $"byte 0x{b:x2} is not ASCII"));
        var text = File.ReadAllText(path);
        Assert.Contains("available on the server - download in 3 min ...", text);
        Assert.Contains("Nachricht von Joerg: \"Server ueberlastet\" ?", text);
    }
}
