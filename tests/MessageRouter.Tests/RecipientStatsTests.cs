using System.Text.Json.Nodes;
using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Messages per user and group in 1 hour ... 365 days (page Statistics, PRTG &amp;user= / &amp;group=).</summary>
public sealed class RecipientStatsTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrrs");

    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    private static void Msg(Db db, string id, long at, string targets, params string[] users) =>
        db.InsertMessage(new MessageRow(id, at, "KEY", "monitor", null, targets, null, "text", "plain", Severity.Low, 0, at + 86_400_000), users);

    [Fact]
    public void Users_and_groups_are_counted_per_period()
    {
        using var db = new Db(Path.Combine(_dir.FullName, "t.db"));
        var file = Path.Combine(_dir.FullName, "groups.json");
        File.WriteAllText(file, """{ "it": ["anna@x.de", "bob@x.de"], "boss": ["chef@x.de"], "quiet": ["zoe@x.de"] }""");
        var groups = new Groups(file);
        long now = Protocol.Now, min = 60_000, hour = 60 * min, day = 24 * hour;

        Msg(db, "m1", now - 10 * min, "@it", "anna@x.de", "bob@x.de");                 // 1 hour
        Msg(db, "m2", now - 5 * hour, "@IT, @it, bob@x.de", "anna@x.de", "bob@x.de");   // 8 hours; @it once
        Msg(db, "m3", now - 3 * day, "@boss, anna@x.de", "chef@x.de", "anna@x.de");    // 7 days
        Msg(db, "m4", now - 100 * day, "@old", "Anna@X.de");                            // 365 days, group no longer configured
        Msg(db, "m5", now - 400 * day, "@it", "anna@x.de");                             // older than 365 days

        var (users, grp) = RecipientStats.Collect(db, groups, now);
        long[] U(string n) => users.Single(r => r.Name.Equals(n, StringComparison.OrdinalIgnoreCase)).Counts;
        long[] G(string n) => grp.Single(r => r.Name.Equals(n, StringComparison.OrdinalIgnoreCase)).Counts;

        //                   1h 8h 1d 7d 30d 365d
        Assert.Equal([1, 2, 2, 3, 3, 4], U("anna@x.de"));     // case of the UPN does not matter
        Assert.Equal([1, 2, 2, 2, 2, 2], U("bob@x.de"));
        Assert.Equal([0, 0, 0, 1, 1, 1], U("chef@x.de"));
        Assert.Equal([1, 2, 2, 2, 2, 2], G("it"));
        Assert.Equal([0, 0, 0, 1, 1, 1], G("boss"));
        Assert.Equal([0, 0, 0, 0, 0, 0], G("quiet"));          // configured: listed with zeros
        Assert.Equal([0, 0, 0, 0, 0, 1], G("old"));            // only in the history: listed too
        Assert.Equal(["anna@x.de", "bob@x.de", "chef@x.de"], users.Select(r => r.Name.ToLowerInvariant()).ToArray());

        // PRTG: a channel per period, the name as sensor message
        var json = JsonNode.Parse(RecipientStats.PrtgJson("@it", G("it")))!["prtg"]!;
        var ch = json["result"]!.AsArray();
        Assert.Equal(["Messages 1 hour", "Messages 8 hours", "Messages 1 day", "Messages 7 days", "Messages 30 days", "Messages 365 days"],
                     ch.Select(c => (string)c!["channel"]!).ToArray());
        Assert.Equal(2, (long)ch[1]!["value"]!);
        Assert.Equal("@it", (string)json["text"]!);
        var xml = System.Xml.Linq.XDocument.Parse(RecipientStats.PrtgXml("a&b", U("anna@x.de")));
        Assert.Equal("4", xml.Root!.Elements("result").Last().Element("Value")!.Value);
        Assert.Equal("a&b", xml.Root.Element("text")!.Value);
    }

    [Fact]
    public void Groups_are_read_from_the_stored_recipients()
    {
        Assert.Equal(["it", "Boss"], RecipientStats.GroupsIn("@it, anna@x.de, @Boss, @IT, *@x.de, @").ToArray());
        Assert.Empty(RecipientStats.GroupsIn(""));
    }
}
