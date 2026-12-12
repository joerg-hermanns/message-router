using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Clients without contact for inactiveClientDays are deleted; senders and active clients stay.</summary>
public sealed class InactiveClientTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mric");

    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    private static void Reg(Db db, string id, string kind, long? lastSeen, long created, string status = RegStatus.Approved) =>
        db.InsertRegistration(new Registration(id, id[..4], [1, 2, 3], kind, $"{id}@x.de", "PC", "X\\u", status, created, null, lastSeen, null));

    [Fact]
    public void DeletesOnlyClientsWithoutContactForTheConfiguredDays()
    {
        var db = new Db(Path.Combine(_dir.FullName, "t.db"));
        var server = new RouterServer(new ServerConfig { DataDir = _dir.FullName, InactiveClientDays = 90 }, KeyPair.Create(), db, NullLog.Instance);
        using (db) using (server)
        {
            var now = Protocol.Now;
            long Days(int d) => now - d * 86400_000L;
            Reg(db, "AAAA0001", Kinds.Client, Days(91), Days(200));                       // old → deleted
            Reg(db, "AAAA0002", Kinds.Client, Days(10), Days(200));                       // active
            Reg(db, "AAAA0003", Kinds.Client, null, Days(95), RegStatus.Pending);         // never seen, registered long ago → deleted
            Reg(db, "AAAA0004", Kinds.Sender, Days(400), Days(400));                      // senders are never deleted
            Assert.Equal(2, server.DeleteInactiveClients(now));
            Assert.Equal(["AAAA0002", "AAAA0004"], db.Registrations().Select(r => r.KeyId).Order().ToList());

            server.InactiveClientDays = 0;                                                 // 0 = never
            Reg(db, "AAAA0005", Kinds.Client, Days(1000), Days(1000));
            Assert.Equal(0, server.DeleteInactiveClients(now));
            server.InactiveClientDays = 5;                                                 // changed at runtime (web admin)
            Assert.Equal(2, server.DeleteInactiveClients(now));
        }
    }
}
