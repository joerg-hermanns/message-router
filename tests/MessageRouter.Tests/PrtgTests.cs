using MessageRouter.Send;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>"mrsend prtg": raw command lines as PRTG builds them from its placeholders.</summary>
public sealed class PrtgTests
{
    private const string Exe = @"""C:\Program Files (x86)\PRTG Network Monitor\Notifications\EXE\mrsend.exe"" prtg ";

    private static Prtg.Alarm Alarm(string args) => Prtg.Compose(Prtg.Parse(Exe + args));

    [Theory]
    [InlineData("""--message "disk "C:" is full" """, "disk \"C:\" is full")]            // quotes of the sensor message
    [InlineData("""--message "disk \"C:\" is full" """, "disk \"C:\" is full")]          // already escaped by the caller
    [InlineData("""--message "folder C:\new\temp\" """, @"folder C:\new\temp\")]           // no line break from \n, no escaped quote
    [InlineData("""--message "a --to b --unknown c" """, "a --to b --unknown c")]          // options inside the message
    [InlineData("""--message "" """, "")]
    [InlineData("--message no quotes", "no quotes")]
    public void MessageIsTakenLiterally(string args, string expected)
    {
        var v = Prtg.Parse(Exe + """--to @it --device "SRV "A"" """ + args);
        Assert.Equal(("@it", "SRV \"A\"", expected), (v["to"], v["device"], v["message"]));
    }

    [Fact]
    public void ATypoIsAnErrorAndNotPartOfAnotherValue()
    {
        Assert.Contains("--sensr", Assert.Throws<FormatException>(() => Prtg.Parse(Exe + """--to @it --sensr "x" --message "y" """)).Message);
        Assert.Throws<FormatException>(() => Prtg.Parse(Exe));
    }

    [Theory]
    [InlineData("Down", "DOWN", Severity.High, 0)]
    [InlineData("Down (Acknowledged)", "DOWN (ACKNOWLEDGED)", Severity.Low, 0)]
    [InlineData("Down ended (now: Up)", "DOWN ENDED (now: Up)", Severity.Low, 300)]
    [InlineData("Down ended (now: Warning)", "DOWN ENDED (now: Warning)", Severity.Medium, 0)]
    [InlineData("Warning ended (now: Up)", "WARNING ENDED (now: Up)", Severity.Low, 300)]
    [InlineData("Down ended now: Up", "DOWN ENDED (now: Up)", Severity.Low, 300)]
    [InlineData("Down ended", "DOWN ENDED", Severity.Low, 300)]
    [InlineData("Fehler beendet (jetzt: OK)", "FEHLER BEENDET (now: OK)", Severity.Low, 300)]
    [InlineData("Warning ended (now: Down)", "DOWN", Severity.High, 0)]                      // got worse: an alarm
    [InlineData("Up ended (now: Warning)", "WARNING", Severity.Medium, 0)]
    [InlineData("Down ended (now: Down (Acknowledged))", "DOWN (ACKNOWLEDGED)", Severity.Low, 0)]
    [InlineData("Up", "UP", Severity.Low, 300)]
    [InlineData("Warning", "WARNING", Severity.Medium, 0)]
    [InlineData("Unusual", "UNUSUAL", Severity.Medium, 0)]
    [InlineData("Fehler", "FEHLER", Severity.High, 0)]
    [InlineData("Warnung", "WARNUNG", Severity.Medium, 0)]
    [InlineData("OK", "OK", Severity.Low, 300)]
    [InlineData("Something new", "SOMETHING NEW", Severity.Medium, 0)]
    public void StatusGivesTitleSeverityAndDisplayTime(string status, string title, Severity sev, int timeout)
    {
        var a = Alarm($"""--to @it --status "{status}" --device "SRV1" --sensor "Ping" --message "x" """);
        Assert.Equal(($"{title}: SRV1 - Ping", sev, timeout), (a.Title, a.Severity, a.TimeoutSeconds));
    }

    [Fact]
    public void TheEndOfAProblemIsTheFirstLine()
    {
        var a = Alarm("""--to @it --severity CRITICAL --severity-ended LOW --status "Down ended (now: Warning)" --device "SRV1" --message "x" """);
        Assert.StartsWith("[green]**Down ended**[/green] - now: [orange]**Warning**[/orange]\n", a.Text);
        Assert.True(a.Ended);
        Assert.True(Alarm("--to @it --status Up").Ended);
        Assert.False(Alarm("--to @it --status Warning").Ended);
    }

    [Fact]
    public void TextShowsTheValuesLiterally()
    {
        var a = Alarm("""
            --to @it --status "Down" --device "SRV_1" --host "10.0.0.1" --sensor "Disk *C*" --group "" --value "0 %" --down "5 m" --since "%since" --link "https://prtg/sensor.htm?id=1_2_3" --message "[red]a_b_c \\srv\x  100 % **"
            """);
        Assert.Equal("""
            Down for 5 m
            Device: SRV_1 (10.0.0.1)
            Sensor: Disk *C*
            Value: 0 %

            [red]a_b_c \\srv\x  100 % **

            https://prtg/sensor.htm?id=1_2_3
            """.Replace("\r\n", "\n"), Markup.ToPlain(a.Text));
        Assert.StartsWith("[red]**Down**[/red]", a.Text);
    }

    /// <summary>The test button of PRTG sends the placeholders unresolved.</summary>
    [Fact]
    public void TestNotificationIsRecognized()
    {
        var a = Alarm("""--to @it --status "%status" --device "%device" --sensor "%shortname" --message "%message" """);
        Assert.Equal("PRTG test notification", a.Title);
        Assert.DoesNotContain("%", a.Text);
    }

    /// <summary>Many alarms at once: each mrsend process has its own FileLog on the same file.</summary>
    [Fact]
    public void ParallelWritersLoseNoLogLine()
    {
        var file = Path.Combine(Path.GetTempPath(), $"mrlog-{Guid.NewGuid():N}.log");
        try
        {
            Parallel.For(0, 8, i => { var log = new FileLog(file) { Shared = true }; for (int n = 0; n < 10; n++) log.Info($"{i}/{n}"); });
            Assert.Equal(80, File.ReadAllLines(file).Distinct().Count());
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void LongMessagesAreCutAndAnEmptyCallStillGivesAText()
    {
        Assert.InRange(Alarm("--to @it --message " + new string('x', 20000)).Text.Length, Prtg.MaxMessage, Prtg.MaxMessage + 10);
        Assert.Equal("PRTG alarm", Alarm("--to @it").Text);
    }
}
