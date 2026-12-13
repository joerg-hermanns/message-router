using MessageRouter.Server;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>"Clients online": one entry per client key – a new start replaces the entry of the earlier start.</summary>
public sealed class SessionTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrses");

    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    [Fact]
    public void RestartOfAClientReplacesItsEntry()
    {
        using var db = new Db(Path.Combine(_dir.FullName, "t.db"));
        bool Reg(string inst, string key, int port, out int replaced) =>
            db.UpsertSession(inst, key, "a@x.de", "PC1", port, ["10.0.0.1"], "10.0.0.1:" + port, "1.2.0", replaceOthers: true, out replaced);

        Assert.True(Reg("inst1", "KEY1", 50001, out var r));
        Assert.Equal(0, r);
        db.UpsertSession("other", "KEY2", "b@x.de", "PC2", 50003, [], "", "1.2.0", replaceOthers: true, out _);   // another client

        // client crashes (no bye) and starts again: new instance id, new port
        Assert.True(Reg("inst2", "KEY1", 50002, out r));
        Assert.Equal(1, r);
        var all = db.AllSessions();
        Assert.Equal(["inst2", "other"], all.Select(s => s.InstanceId).Order().ToList());
        Assert.Equal(50002, all.Single(s => s.InstanceId == "inst2").Port);

        // a heartbeat of a still running older instance (e.g. same user twice on a terminal server) does not remove others
        db.UpsertSession("inst1", "KEY1", "a@x.de", "PC1", 50001, [], "", "", replaceOthers: false, out r);
        Assert.Equal(0, r);
        Assert.Equal(3, db.AllSessions().Count);
    }
}
