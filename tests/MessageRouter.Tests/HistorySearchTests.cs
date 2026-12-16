using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Search, filters and paging of the message history (Messages page of the web admin).</summary>
public sealed class HistorySearchTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrhs");

    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    private static void Msg(Db db, string id, long at, string sender, string title, string text, Severity sev, params string[] to) =>
        db.InsertMessage(new MessageRow(id, at, "KEY", sender, null, string.Join(", ", to), title, text, "plain", sev, 0, at + 86_400_000), to);

    [Fact]
    public void Filters_combine_and_pages_follow_the_total()
    {
        using var db = new Db(Path.Combine(_dir.FullName, "t.db"));
        long t = Protocol.Now - 3_600_000;
        Msg(db, "m1", t + 1, "monitor", "Disk full", "Server SRV01 50% left", Severity.High, "a@x.de", "b@x.de");
        Msg(db, "m2", t + 2, "monitor", "Backup ok", "all fine", Severity.Low, "a@x.de");
        Msg(db, "m3", t + 3, "web:X\\admin", "Meeting", "in 5 min", Severity.Medium, "b@x.de");
        Msg(db, "m4", t + 4, "monitor", "Disk_full again", "100%", Severity.Critical, "c@x.de");
        db.SetRecipientState("m1", "a@x.de", RecipientStates.Confirmed, t + 10, t + 20);
        db.SetRecipientState("m1", "b@x.de", RecipientStates.Timeout, t + 10);
        db.SetRecipientState("m2", "a@x.de", RecipientStates.Confirmed, t + 10, t + 20);

        List<string> Ids(HistoryFilter f, int offset = 0, int limit = 50) => db.SearchHistory(f, offset, limit, out _).Select(m => m.Id).ToList();

        Assert.Equal(["m4", "m3", "m2", "m1"], Ids(new HistoryFilter()));                       // newest first
        Assert.Equal(["m4", "m1"], Ids(new HistoryFilter(Text: "disk")));                       // case-insensitive, title
        Assert.Equal(["m1"], Ids(new HistoryFilter(Text: "50%")));                              // % is taken literally
        Assert.Equal(["m4"], Ids(new HistoryFilter(Text: "k_f")));                              // _ too
        Assert.Equal(["m4", "m2", "m1"], Ids(new HistoryFilter(Sender: "monitor")));
        Assert.Equal(["m2"], Ids(new HistoryFilter(Severity: Severity.Low)));
        Assert.Equal(["m3", "m1"], Ids(new HistoryFilter(Upn: "B@X.DE")));                      // recipient, any case
        Assert.Equal(["m2"], Ids(new HistoryFilter(State: "confirmed")));                       // all recipients confirmed
        Assert.Equal(["m1"], Ids(new HistoryFilter(State: "timeout")));
        Assert.Equal(["m4", "m3"], Ids(new HistoryFilter(State: "open")));
        Assert.Equal(["m1"], Ids(new HistoryFilter(Text: "disk", Upn: "a@x.de")));             // filters combine

        Assert.Equal(["m3", "m2"], Ids(new HistoryFilter(), offset: 1, limit: 2));
        db.SearchHistory(new HistoryFilter(Sender: "monitor"), 2, 2, out int total);
        Assert.Equal(3, total);                                                                  // total counts all pages

        Assert.Equal([("monitor", 3), ("web:X\\admin", 1)], db.Senders());
    }
}
