using System.Collections.Concurrent;
using System.Net;
using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Real UDP on the loopback interface: server, a popup client and a sender.</summary>
public sealed class EndToEndTests : IAsyncLifetime
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mre2e");
    private ServerConfig _cfg = null!;
    private Db _db = null!;
    private KeyPair _serverKey = null!;
    private RouterServer _server = null!;
    private readonly CancellationTokenSource _cts = new();
    private Task _run = Task.CompletedTask;

    public async Task InitializeAsync()
    {
        File.WriteAllText(Path.Combine(_dir.FullName, "groups.json"), """{ "it": ["anna@hego.intra", "bob@hego.intra"] }""");
        _cfg = new ServerConfig { DataDir = _dir.FullName, Port = 0, Listen = IPAddress.IPv6Any, OfflineAfterSeconds = 60 };
        _db = new Db(_cfg.DbFile);
        _serverKey = KeyPair.Create();
        _server = new RouterServer(_cfg, _serverKey, _db, new FileLog(_cfg.LogFile, LogLevel.Debug));
        _run = _server.RunAsync(_cts.Token);
        for (int i = 0; i < 50 && _server.Port == 0; i++) await Task.Delay(20);
    }

    public async Task DisposeAsync()
    {
        _cts.Cancel();
        try { await _run; } catch { }
        _server.Dispose();
        _db.Dispose();
    }

    private LinkOptions Opts() => new() { Server = $"127.0.0.1:{_server.Port}", PinFile = Path.Combine(_dir.FullName, Guid.NewGuid() + ".pin") };

    [Fact]
    public async Task Register_approve_send_receive_confirm()
    {
        // --- client registers and waits for approval
        using var clientKey = KeyPair.Create();
        using var client = new ServerLink(clientKey, Opts());
        var inbox = new BlockingCollection<ProtoMsg>();
        client.Unsolicited += inbox.Add;
        await client.ConnectAsync();
        Assert.Equal(Fingerprint.Of(_serverKey.PublicKey), client.ServerFingerprint);
        var instance = Protocol.NewId();
        RegisterMsg Reg() => new()
        {
            Kind = Kinds.Client, Identity = "Anna@hego.intra", Machine = "PC1", OsUser = @"HEGO\anna", InstanceId = instance,
            Port = client.LocalPort, Addresses = ["127.0.0.1"],
        };
        var st = await client.RequestAsync<StatusMsg>(Reg(), includeKey: true);
        Assert.Equal(RegStatus.Pending, st.Status);
        Assert.Empty(_db.OnlineSessions());

        _db.SetStatus(Convert.ToHexString(clientKey.KeyId), RegStatus.Approved);
        st = await client.RequestAsync<StatusMsg>(Reg(), includeKey: true);
        Assert.Equal(RegStatus.Approved, st.Status);
        var session = Assert.Single(_db.OnlineSessions());
        Assert.Equal("anna@hego.intra", session.Upn);

        // --- sender: not allowed before approval
        using var senderKey = KeyPair.Create();
        using var sender = new ServerLink(senderKey, Opts());
        await sender.ConnectAsync();
        var sst = await sender.RequestAsync<StatusMsg>(new RegisterMsg { Kind = Kinds.Sender, Identity = "executor@srv", Machine = "SRV" }, includeKey: true);
        Assert.Equal(RegStatus.Pending, sst.Status);
        var denied = await sender.RequestAsync<SendResultMsg>(new SendMsg { To = ["@it"], Text = "x" });
        Assert.False(denied.Ok);
        _db.SetStatus(Convert.ToHexString(senderKey.KeyId), RegStatus.Approved);

        // a client may not send
        var clientSend = await client.RequestAsync<SendResultMsg>(new SendMsg { To = ["@it"], Text = "x" });
        Assert.False(clientSend.Ok);

        // --- unknown group is refused
        var bad = await sender.RequestAsync<SendResultMsg>(new SendMsg { To = ["@nope"], Text = "x" });
        Assert.False(bad.Ok);
        Assert.Contains("@nope", bad.Error);

        // --- send to a group: multi-line text and title arrive unchanged
        var text = "Zeile 1\nZeile \"2\" – Grüße\n**fett**";
        var res = await sender.RequestAsync<SendResultMsg>(new SendMsg
        {
            To = ["@it"], Title = "Server \"X\" down", Text = text, Severity = Severity.High, TimeoutSeconds = 0, FromLabel = "MailRouter",
        });
        Assert.True(res.Ok, res.Error);
        Assert.Equal(["anna@hego.intra", "bob@hego.intra"], res.Recipients);
        Assert.Equal(1, res.OnlineClients);

        Assert.True(inbox.TryTake(out var m, TimeSpan.FromSeconds(5)), "no delivery");
        var d = Assert.IsType<DeliverMsg>(m);
        Assert.Equal(res.MsgId, d.MsgId);
        Assert.Equal(text, d.Text);
        Assert.Equal("Server \"X\" down", d.Title);
        Assert.Equal("MailRouter", d.From);
        Assert.Equal(Severity.High, d.Severity);

        await client.RequestAsync<AckMsg>(new ReceivedMsg { MsgId = d.MsgId, InstanceId = instance });
        var q = await sender.RequestAsync<QueryResultMsg>(new QueryMsg { MsgId = d.MsgId });
        Assert.Equal("received", q.Recipients.Single(r => r.Upn == "anna@hego.intra").State);
        Assert.Equal("pending", q.Recipients.Single(r => r.Upn == "bob@hego.intra").State);

        await client.RequestAsync<AckMsg>(new ClosedMsg { MsgId = d.MsgId, InstanceId = instance, Reason = CloseReason.Confirmed, At = Protocol.Now });
        q = await sender.RequestAsync<QueryResultMsg>(new QueryMsg { MsgId = d.MsgId });
        var anna = q.Recipients.Single(r => r.Upn == "anna@hego.intra");
        Assert.Equal("confirmed", anna.State);
        Assert.NotNull(anna.ConfirmedAt);
        var cl = Assert.Single(anna.Clients);
        Assert.Equal("PC1", cl.Machine);
        Assert.Equal(CloseReason.Confirmed, cl.CloseReason);

        // no further delivery after the acknowledgement
        Assert.False(inbox.TryTake(out _, TimeSpan.FromSeconds(3)));
    }

    [Fact]
    public async Task Unacknowledged_delivery_is_repeated_and_deleted_key_must_register_again()
    {
        using var key = KeyPair.Create();
        using var client = new ServerLink(key, Opts());
        var inbox = new BlockingCollection<ProtoMsg>();
        client.Unsolicited += inbox.Add;
        bool unknown = false;
        client.UnknownKey += () => unknown = true;
        await client.ConnectAsync();
        var inst = Protocol.NewId();
        await client.RequestAsync<StatusMsg>(new RegisterMsg { Identity = "c@hego.intra", InstanceId = inst, Port = client.LocalPort, Machine = "PC" }, includeKey: true);
        _db.SetStatus(Convert.ToHexString(key.KeyId), RegStatus.Approved);
        await client.RequestAsync<StatusMsg>(new HeartbeatMsg { InstanceId = inst, Port = client.LocalPort });
        Assert.Single(_db.OnlineSessions());   // heartbeat after approval creates the session

        using var sk = KeyPair.Create();
        using var sender = new ServerLink(sk, Opts());
        await sender.ConnectAsync();
        await sender.RequestAsync<StatusMsg>(new RegisterMsg { Kind = Kinds.Sender, Identity = "s" }, includeKey: true);
        _db.SetStatus(Convert.ToHexString(sk.KeyId), RegStatus.Approved);
        var res = await sender.RequestAsync<SendResultMsg>(new SendMsg { To = ["c@hego.intra"], Text = "hallo", TimeoutSeconds = 30 });
        Assert.True(res.Ok);

        Assert.True(inbox.TryTake(out var first, TimeSpan.FromSeconds(5)));
        Assert.True(inbox.TryTake(out var again, TimeSpan.FromSeconds(6)), "not repeated without acknowledgement");
        Assert.Equal(((DeliverMsg)first).MsgId, ((DeliverMsg)again).MsgId);

        _db.DeleteRegistration(Convert.ToHexString(key.KeyId));
        await Assert.ThrowsAsync<TimeoutException>(() => client.RequestAsync<StatusMsg>(new HeartbeatMsg { InstanceId = inst }, attempts: 2, firstTimeoutMs: 300));
        Assert.True(unknown);
    }
}
