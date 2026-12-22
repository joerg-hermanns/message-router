using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Daily report: reading server.log, numbers from the database, schedule and sending.</summary>
public sealed class ReportTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrreport");
    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    private static readonly DateTime Day = new(2026, 12, 15);

    private static readonly string[] Log =
    [
        "2026-12-14 06:00:00 WARN  too early: outside the period",
        "2026-12-15 07:00:01 INFO  Message Router Server 1.5.4 listening on UDP 0.0.0.0:47800 - key AB12",
        "2026-12-15 07:01:00 INFO  Client online: anna@x.de on PC-ANNA.x.de (version 1.5.3, port 50001, 10.0.0.5)",
        "2026-12-15 07:02:00 INFO  Client online: bob@x.de on PC-BOB.x.de (version 1.5.4, port 50002, 10.0.0.6)",
        "2026-12-15 07:03:00 INFO  Client back online: anna@x.de on PC-ANNA.x.de",
        "2026-12-15 07:04:00 INFO  2 client(s) without contact for 75 s -> offline",
        "2026-12-15 07:05:00 WARN  New Client waiting for approval: carl@x.de (PC-CARL.x.de, X\\carl, 10.0.0.7) - ID 4F2A",
        "2026-12-15 07:06:00 INFO  Client update 1.5.4: download by anna@x.de on PC-ANNA.x.de",
        "2026-12-15 07:07:00 WARN  Client send refused: bob@x.de on PC-BOB.x.de to @all - not allowed",
        "2026-12-15 07:08:00 INFO  Web admin INTRA\\admin (10.0.0.9): approved client carl@x.de",
        "2026-12-15 07:09:00 WARN  10.0.0.8:5000: clock differs by more than 600 s - packet dropped",
        "2026-12-15 07:10:00 WARN  10.0.0.9:5001: clock differs by more than 600 s - packet dropped",
        "2026-12-15 07:11:00 ERROR Packet from 10.0.0.9:5001: System.InvalidOperationException: boom",
        "   at Some.Stack.Trace()",
        "2026-12-15 07:12:00 INFO  Message Router Server stopped",
        "2026-12-16 08:00:00 ERROR after the period",
    ];

    [Fact]
    public void LogIsCountedAndProblemsAreGrouped()
    {
        var st = LogStats.Parse(Log, Day, Day.AddDays(1));
        Assert.Equal(13, st.LinesRead);
        Assert.Equal(1, st.ServerStarts);
        Assert.Equal(1, st.ServerStops);
        Assert.Equal(2, st.ClientLogons);
        Assert.Equal(2, st.Users.Count);
        Assert.Equal(1, st.Reconnects);
        Assert.Equal(2, st.LostContact);
        Assert.Equal(["client carl@x.de on PC-CARL.x.de"], st.NewRegistrations);
        Assert.Equal(1, st.UpdateDownloads["1.5.4"]);
        Assert.Single(st.SendsRefused);
        Assert.Equal("INTRA\\admin", Assert.Single(st.AdminActions).Admin);

        // the two clock warnings are one kind; the error comes first; nothing outside the period
        Assert.Equal("ERROR", st.Problems[0].Level);
        var clock = Assert.Single(st.Problems, p => p.Key.Contains("clock differs"));
        Assert.Equal(2, clock.Count);
        Assert.Equal(new DateTime(2026, 12, 15, 7, 10, 0), clock.Last);
        Assert.Equal(1, st.ErrorCount);
        Assert.Equal(5, st.ProblemCount);
    }

    [Theory]
    [InlineData("10.0.0.8:5000: clock differs by more than 600 s - packet dropped", "* clock differs by more than * s - packet dropped")]
    [InlineData("Client send refused: bob@x.de on PC-BOB.x.de to @all - not allowed", "Client send refused: * on * to * - not allowed")]
    [InlineData("Key 4F2A9C1D now registers as a@b.c (before: x@y.z)", "Key * now registers as * (before: *")]
    public void VariablePartsAreReplaced(string text, string key) => Assert.Equal(key, LogStats.Normalize(text));

    private (ReportService Service, Db Db, RouterServer Server) Setup()
    {
        var cfg = new ServerConfig { DataDir = _dir.FullName };
        var db = new Db(Path.Combine(_dir.FullName, "r.db"));
        var server = new RouterServer(cfg, KeyPair.Create(), db, NullLog.Instance);
        return (server.Report, db, server);
    }

    [Fact]
    public void ReportShowsMessagesDeliveryAndProblems()
    {
        var (svc, db, _) = Setup();
        File.WriteAllLines(Path.Combine(_dir.FullName, "server.log"), Log);
        long t = new DateTimeOffset(Day.AddHours(9)).ToUnixTimeMilliseconds();
        db.InsertMessage(new MessageRow("m1", t, "k", "web:INTRA\\admin", null, "@it", "Test", "text", "plain", Severity.Critical, 0, t + 86400_000), ["a@x.de", "b@x.de", "c@x.de"]);
        db.SetRecipientState("m1", "a@x.de", RecipientStates.Confirmed, t + 1000, t + 90_000);
        db.SetRecipientState("m1", "b@x.de", RecipientStates.Expired);
        db.InsertRegistration(new Registration("K1", "4F2A", [1], Kinds.Client, "carl@x.de", "PC-CARL", "X\\carl", RegStatus.Pending, t, null, null, null));

        var r = svc.Build(Day, Day.AddDays(1));
        var text = r.ToText();
        Assert.True(r.Attention);
        Assert.Contains("need a look", r.Subject);
        Assert.Contains("1 error(s) in server.log", text);
        Assert.Contains("1 registration(s) waiting for approval", text);
        Assert.Contains("1 of 3 recipient(s) did not get or did not confirm a message", text);
        Assert.Contains("CRITICAL 1", text);
        Assert.Contains("3: 1 confirmed, 0 shown (not confirmed yet), 1 still waiting, 0 timeout, 1 not delivered", text);
        Assert.Contains("median 1 min", text);
        Assert.Contains("web:INTRA\\admin", text);
        Assert.Contains("carl@x.de", text);
        Assert.Contains("approved client carl@x.de", text);

        var html = r.ToHtml();
        Assert.StartsWith("<!DOCTYPE html>", html);
        Assert.Contains("web:INTRA\\admin", html);
        Assert.DoesNotContain("<script", html);
    }

    [Fact]
    public void QuietPeriodSaysSo()
    {
        var (svc, _, _) = Setup();
        var r = svc.Build(Day, Day.AddDays(1));
        Assert.False(r.Attention);
        Assert.StartsWith("All quiet", r.Headline);
        Assert.Contains("OK, 0 message(s)", r.Subject);
    }

    [Fact]
    public async Task ScheduledOnceADayAndRetriedAfterAFailure()
    {
        // not the fixed day of the log lines: Configure drops a last report older than 7 days by the real clock
        var Day = DateTime.Today;
        var (svc, _, server) = Setup();
        Assert.False(svc.IsDue(Day.AddHours(8)));                     // off
        svc.Configure(true, "07:00", null);
        Assert.False(svc.IsDue(Day.AddHours(6.9)));
        Assert.True(svc.IsDue(Day.AddHours(7.1)));

        // no mail account: fails, waits 30 minutes
        await svc.TickAsync(Day.AddHours(7.1), CancellationToken.None);
        Assert.NotNull(svc.Settings.LastError);
        Assert.False(svc.IsDue(Day.AddHours(7.3)));
        Assert.True(svc.IsDue(Day.AddHours(7.7)));

        // with a mail account: sent as text and HTML, then not again today
        using var smtp = new SupportMailTests.FakeSmtp("none");
        server.SupportMail.Save(new SupportMailSettings { Host = "localhost", Port = smtp.Port, Security = "none", From = "mr@x.de", To = "support@x.de" });
        svc.Configure(true, "07:00", "report@x.de");
        await svc.TickAsync(Day.AddHours(7.7), CancellationToken.None);
        await smtp.Done;
        Assert.Null(svc.Settings.LastError);
        Assert.Equal(Day.AddHours(7.7), svc.Settings.LastSent);
        Assert.Contains("RCPT TO:<report@x.de>", smtp.Commands);
        Assert.Contains("multipart/alternative", smtp.Data);
        Assert.Contains("text/html", smtp.Data);
        Assert.False(svc.IsDue(Day.AddHours(23)));
        Assert.True(svc.IsDue(Day.AddDays(1).AddHours(7.1)));

        // moving the time to later the same day does not send a second report today
        svc.Configure(true, "20:00", "report@x.de");
        Assert.False(svc.IsDue(Day.AddHours(21)));
        Assert.True(svc.IsDue(Day.AddDays(1).AddHours(20.1)));
        svc.Configure(true, "07:00", "report@x.de");

        // the next report covers the time since the last one
        Assert.Equal((Day.AddHours(7.7), Day.AddDays(1).AddHours(7.1)), svc.NextPeriod(Day.AddDays(1).AddHours(7.1)));

        // settings survive a restart
        var again = new ReportService(new ServerConfig { DataDir = _dir.FullName }, new Db(Path.Combine(_dir.FullName, "r2.db")), server, NullLog.Instance);
        Assert.True(again.Settings.Enabled);
        Assert.Equal("report@x.de", again.Settings.To);
    }

    [Theory]
    [InlineData("07:00", true)]
    [InlineData("23:59", true)]
    [InlineData("24:00", false)]
    [InlineData("7", false)]
    public void TimeIsChecked(string time, bool ok) => Assert.Equal(ok, ReportSettings.CheckTime(time) is null);
}
