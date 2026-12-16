using MessageRouter.Client;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>"Silence for ..." in the client tray menu (Silence.cs).</summary>
public sealed class SilenceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "mr-silence-" + Guid.NewGuid().ToString("N"));
    private string File => Path.Combine(_dir, "silence.txt");
    private const long Now = 1_765_000_000_000;

    public SilenceTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    [Fact]
    public void SuppressesAllButCriticalUntilTheTimeIsOver()
    {
        var s = new Silence(File);
        Assert.False(s.Suppresses(Severity.Low, Now));
        s.Start(TimeSpan.FromMinutes(30), Now);
        Assert.True(s.Suppresses(Severity.Low, Now + 1));
        Assert.True(s.Suppresses(Severity.High, Now + 29 * 60_000));
        Assert.False(s.Suppresses(Severity.Critical, Now + 1));          // CRITICAL always comes through
        Assert.False(s.Suppresses(Severity.Medium, Now + 30 * 60_000));  // over
    }

    [Fact]
    public void SurvivesARestartAndCountsMissedMessages()
    {
        var s = new Silence(File);
        s.Start(TimeSpan.FromHours(2), Now);
        s.CountMissed();
        s.CountMissed();

        var again = new Silence(File);                                     // e.g. after the self update
        Assert.Equal(Now + 2 * 3_600_000, again.Until);
        Assert.Equal(2, again.Missed);

        again.Start(TimeSpan.FromHours(4), Now + 60_000);                  // extended: the count stays
        Assert.Equal(2, again.Missed);
        Assert.Equal(2, again.End());
        Assert.False(again.IsActive(Now + 60_000));
        Assert.False(System.IO.File.Exists(File));
        Assert.Equal(0, new Silence(File).Until);
    }

    [Fact]
    public void ANewSilenceAfterAnEndedOneStartsCountingAtZero()
    {
        var s = new Silence(File);
        s.Start(TimeSpan.FromMinutes(30), Now);
        s.CountMissed();
        s.Start(TimeSpan.FromHours(1), Now + 31 * 60_000);                 // the first one was already over
        Assert.Equal(0, s.Missed);
    }

    [Fact]
    public void ABrokenFileMeansNotSilenced()
    {
        System.IO.File.WriteAllText(File, "garbage");
        Assert.False(new Silence(File).IsActive(Now));
    }
}

/// <summary>A left click on the tray icon opens the menu through NotifyIcon's private ShowContextMenu (TrayApp.ShowTrayMenu).</summary>
public sealed class TrayMenuTests
{
    [Fact]
    public void NotifyIconStillHasShowContextMenu() =>
        Assert.NotNull(typeof(System.Windows.Forms.NotifyIcon).GetMethod("ShowContextMenu",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, Type.EmptyTypes));
}
