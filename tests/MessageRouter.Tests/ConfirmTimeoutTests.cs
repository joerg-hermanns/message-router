using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Display time 0: not confirmed within confirmTimeoutHours → delivery state "timeout".</summary>
public sealed class ConfirmTimeoutTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrct");

    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    private (RouterServer Server, Db Db) Make(int confirmHours)
    {
        var cfg = new ServerConfig { DataDir = _dir.FullName, ConfirmTimeoutHours = confirmHours, OfflineQueueHours = 24 * 7 };
        var db = new Db(Path.Combine(_dir.FullName, $"t{confirmHours}.db"));
        return (new RouterServer(cfg, KeyPair.Create(), db, NullLog.Instance), db);
    }

    private static string Insert(Db db, long now, int timeoutSec)
    {
        var id = Protocol.NewId()[..16];
        db.InsertMessage(new MessageRow(id, now, "k", "s", null, "a@x.de", null, "text", "plain", Severity.Low, timeoutSec, now + 7 * 86400_000L), ["a@x.de"]);
        db.SetRecipientState(id, "a@x.de", RecipientStates.Received, receivedAt: now);
        return id;
    }

    [Fact]
    public void UnconfirmedAfterConfirmTimeoutHoursIsTimeout()
    {
        var (server, db) = Make(8);
        using (db) using (server)
        {
            var t0 = Protocol.Now;
            var id = Insert(db, t0, 0);
            server.Tick(t0 + 7 * 3600_000L);
            Assert.Equal(RecipientStates.Received, db.Recipients(id).Single().State);
            server.Tick(t0 + 8 * 3600_000L + 60_000);
            Assert.Equal(RecipientStates.Timeout, db.Recipients(id).Single().State);

            // a later confirmation still counts
            db.SetRecipientState(id, "a@x.de", RecipientStates.Confirmed, confirmedAt: t0 + 9 * 3600_000L);
            Assert.Equal(RecipientStates.Confirmed, db.Recipients(id).Single().State);
        }
    }

    [Fact]
    public void ZeroMeansWaitUntilExpiry()
    {
        var (server, db) = Make(0);
        using (db) using (server)
        {
            var t0 = Protocol.Now;
            var id = Insert(db, t0, 0);
            server.Tick(t0 + 48 * 3600_000L);
            Assert.Equal(RecipientStates.Received, db.Recipients(id).Single().State);
        }
    }
}
