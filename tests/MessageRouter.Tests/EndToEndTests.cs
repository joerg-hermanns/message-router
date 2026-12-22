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
        _cfg = new ServerConfig { DataDir = _dir.FullName, Port = 0, Listen = IPAddress.IPv6Any, OfflineAfterSeconds = 60, MaxTextLength = 30000 };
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

    /// <summary>The key entered on one computer is known on the user's other computer; messages are forwarded while both are off.</summary>
    [Fact]
    public async Task Pushover_settings_follow_the_user_and_messages_are_forwarded()
    {
        var fake = new PushoverTests.FakePushover();
        _server.Pushover.HandlerFactory = () => fake;
        var keys = new List<KeyPair>();
        async Task<(ServerLink Link, Func<Task<StatusMsg>> Status)> Client(string upn, string machine, bool approve = true)
        {
            var key = KeyPair.Create(); keys.Add(key);
            var link = new ServerLink(key, Opts());
            await link.ConnectAsync();
            var instance = Protocol.NewId();
            Task<StatusMsg> Reg() => link.RequestAsync<StatusMsg>(new RegisterMsg
            {
                Kind = Kinds.Client, Identity = upn, Machine = machine, OsUser = "x", InstanceId = instance, Port = link.LocalPort, Addresses = ["127.0.0.1"],
            }, includeKey: true);
            await Reg();
            if (approve) _db.SetStatus(Convert.ToHexString(key.KeyId), RegStatus.Approved);
            return (link, Reg);
        }
        var (pc1, status1) = await Client("Anna@hego.intra", "PC1");
        var (pc2, status2) = await Client("anna@hego.intra", "PC2");
        var (bob, statusBob) = await Client("bob@hego.intra", "PC3");
        var (stranger, statusStranger) = await Client("anna@hego.intra", "PC4", approve: false);
        try
        {
            Assert.Null((await status1()).Pushover);                                     // not set up on the server
            _server.Pushover.Save(new PushoverConfig { Enabled = true, Token = new string('t', 30) });
            var before = (await status2()).Pushover;
            Assert.NotNull(before);
            Assert.Null((await statusStranger()).Pushover);
            await Assert.ThrowsAsync<ServerErrorException>(() => stranger.RequestAsync<PushoverMsg>(new PushoverSetMsg { Key = new string('s', 30) }));

            var set = await pc1.RequestAsync<PushoverMsg>(new PushoverSetMsg { Key = new string('u', 26) + "Zz99", Forward = true }, attempts: 6);
            Assert.True(set.Ok, set.Error);
            Assert.NotEqual(before, (await status2()).Pushover);
            var got = await pc2.RequestAsync<PushoverMsg>(new PushoverGetMsg());
            Assert.Equal(("Zz99", true, set.Hash), (got.KeyHint, got.Forward, got.Hash));
            Assert.Null((await bob.RequestAsync<PushoverMsg>(new PushoverGetMsg())).KeyHint);

            foreach (var s in _db.OnlineSessions()) _db.SetSessionOffline(s.InstanceId);
            var res = _server.SendFromWeb("admin", new SendMsg { To = ["@it"], Title = "Server down", Text = "**now**", Severity = Severity.Critical });
            Assert.True(res.Ok, res.Error);
            for (int i = 0; i < 100 && fake.Messages.Count == 0; i++) await Task.Delay(50);
            var f = Assert.Single(fake.Messages);                                        // one push for two computers, none for bob
            Assert.Equal(("Server down", "1", new string('u', 26) + "Zz99"), (f["title"], f["priority"], f["user"]));

            // the last approved client is gone (user left): nothing goes to the phone any more
            foreach (var k in keys.Take(2)) _db.SetStatus(Convert.ToHexString(k.KeyId), RegStatus.Rejected);
            res = _server.SendFromWeb("admin", new SendMsg { To = ["anna@hego.intra"], Text = "x" });
            Assert.True(res.Ok, res.Error);
            Assert.Empty(_db.Pushes(res.MsgId!));
        }
        finally
        {
            foreach (var l in new[] { pc1, pc2, bob, stranger }) l.Dispose();
            foreach (var k in keys) k.Dispose();
        }
    }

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

        // --- a client in "Silence for ...": the message is not shown and counts like a timeout, with reason "silenced"
        var res2 = await sender.RequestAsync<SendResultMsg>(new SendMsg { To = ["anna@hego.intra"], Text = "quiet please" });
        Assert.True(res2.Ok, res2.Error);
        Assert.True(inbox.TryTake(out var m2, TimeSpan.FromSeconds(5)), "no delivery");
        var d2 = Assert.IsType<DeliverMsg>(m2);
        await client.RequestAsync<AckMsg>(new ReceivedMsg { MsgId = d2.MsgId, InstanceId = instance });
        await client.RequestAsync<AckMsg>(new ClosedMsg { MsgId = d2.MsgId, InstanceId = instance, Reason = CloseReason.Silenced, At = Protocol.Now });
        var anna2 = (await sender.RequestAsync<QueryResultMsg>(new QueryMsg { MsgId = d2.MsgId })).Recipients.Single();
        Assert.Equal("timeout", anna2.State);
        Assert.Null(anna2.ConfirmedAt);
        Assert.Equal(CloseReason.Silenced, Assert.Single(anna2.Clients).CloseReason);
    }

    [Fact]
    public async Task Monitoring_token_and_prtg_figures()
    {
        // one approved client online, silenced
        using var key = KeyPair.Create();
        using var client = new ServerLink(key, Opts());
        await client.ConnectAsync();
        var instance = Protocol.NewId();
        await client.RequestAsync<StatusMsg>(new RegisterMsg
        {
            Kind = Kinds.Client, Identity = "anna@hego.intra", Machine = "PC1", InstanceId = instance, Port = client.LocalPort, Addresses = ["127.0.0.1"],
        }, includeKey: true);
        _db.SetStatus(Convert.ToHexString(key.KeyId), RegStatus.Approved);
        await client.RequestAsync<StatusMsg>(new HeartbeatMsg
        {
            InstanceId = instance, Port = client.LocalPort, Addresses = ["127.0.0.1"], SilencedUntil = Protocol.Now + 3_600_000,
        });

        var host = new ServerHost { Config = _cfg, Log = new FileLog(_cfg.LogFile, LogLevel.Debug), Key = _serverKey, Db = _db, Server = _server, DataDir = _dir.FullName };
        var mon = new Monitoring(host);
        // off until a token is created
        Assert.Equal("", mon.Token);
        Assert.False(mon.Check(""));
        Assert.False(mon.Check("anything"));
        var token = mon.NewToken();
        Assert.Equal(32, token.Length);
        Assert.True(mon.Check(token));
        Assert.False(mon.Check(token + "x"));
        Assert.False(mon.Check(token.ToUpperInvariant() == token ? token.ToLowerInvariant() : token.ToUpperInvariant()));
        // stored encrypted, read again by a new instance (server restart)
        Assert.DoesNotContain(token, File.ReadAllText(Path.Combine(_dir.FullName, Monitoring.FileName)));
        Assert.True(new Monitoring(host).Check(token));

        var m = mon.Collect(useCache: false);
        Assert.Equal(1, m.ClientsOnline);
        Assert.Equal(1, m.UsersOnline);
        Assert.Equal(1, m.ClientsSilenced);
        Assert.Equal(1, m.ApprovedClients);
        Assert.Equal(1, m.Groups);
        Assert.Equal(100, m.DeliveryRate24h);
        Assert.Empty(m.Problems);
        Assert.NotEqual(Metrics.Error, m.Health);
        Assert.StartsWith(m.Health == Metrics.Ok ? "OK - 1 client(s) online" : "Warning: ", m.Text);
        Assert.True(m.Text.All(c => c < 128), "sensor message must be ASCII");

        // PRTG JSON: Health first with its limits, every channel with a value
        var json = System.Text.Json.Nodes.JsonNode.Parse(Monitoring.PrtgJson(m))!["prtg"]!;
        var result = json["result"]!.AsArray();
        Assert.Equal("Health", (string)result[0]!["channel"]!);
        Assert.Equal(1, (int)result[0]!["limitmaxerror"]!);
        Assert.Equal(1, (int)result.Single(c => (string)c!["channel"]! == "Clients silenced")!["value"]!);
        Assert.Equal(1, (int)result.Single(c => (string)c!["channel"]! == "Delivery rate 24h")!["float"]!);
        // the sensor message is only the status digit
        Assert.Equal(m.Health.ToString(), (string)json["text"]!);
        // the same as XML, well-formed
        var xml = System.Xml.Linq.XDocument.Parse(Monitoring.PrtgXml(m));
        Assert.Equal(result.Count, xml.Root!.Elements("result").Count());
        Assert.Equal("0=OK 1=Warn 2=Err", xml.Root.Elements("result").First().Element("CustomUnit")!.Value);
        Assert.Equal(m.Health.ToString(), xml.Root.Element("text")!.Value);
        Assert.Contains("\"error\":1", Monitoring.PrtgError("x"));

        mon.SwitchOff();
        Assert.False(mon.Check(token));
        Assert.False(File.Exists(Path.Combine(_dir.FullName, Monitoring.FileName)));
    }

    [Fact]
    public async Task Client_reports_silence_and_the_admin_can_end_it()
    {
        using var key = KeyPair.Create();
        using var client = new ServerLink(key, Opts());
        var inbox = new BlockingCollection<ProtoMsg>();
        client.Unsolicited += inbox.Add;
        await client.ConnectAsync();
        var instance = Protocol.NewId();
        await client.RequestAsync<StatusMsg>(new RegisterMsg
        {
            Kind = Kinds.Client, Identity = "anna@hego.intra", Machine = "PC1", InstanceId = instance, Port = client.LocalPort, Addresses = ["127.0.0.1"],
        }, includeKey: true);
        _db.SetStatus(Convert.ToHexString(key.KeyId), RegStatus.Approved);
        HeartbeatMsg Hb(long until) => new() { InstanceId = instance, Port = client.LocalPort, Addresses = ["127.0.0.1"], SilencedUntil = until };

        var st = await client.RequestAsync<StatusMsg>(Hb(0));
        Assert.Null(_server.SilenceOf(instance));
        Assert.False(_server.EndSilence(instance, "admin"));              // nothing to end

        // the user chose "Silence for 1 hour"
        var until = Protocol.Now + 3_600_000;
        st = await client.RequestAsync<StatusMsg>(Hb(until));
        Assert.False(st.EndSilence);
        Assert.Equal(until, _server.SilenceOf(instance)!.Value.Until);

        // the administrator ends it: at once (unsolicited) and in every heartbeat answer until the client reports the end
        Assert.True(_server.EndSilence(instance, @"HEGO\admin"));
        Assert.True(inbox.TryTake(out var push, TimeSpan.FromSeconds(5)), "no unsolicited status");
        Assert.True(Assert.IsType<StatusMsg>(push).EndSilence);
        Assert.True(_server.SilenceOf(instance)!.Value.EndRequested);
        st = await client.RequestAsync<StatusMsg>(Hb(until));
        Assert.True(st.EndSilence);

        st = await client.RequestAsync<StatusMsg>(Hb(0));
        Assert.False(st.EndSilence);
        Assert.Null(_server.SilenceOf(instance));

        // the log has the whole story (ASCII only)
        var log = File.ReadAllText(_cfg.LogFile);
        Assert.Contains("Client silenced: anna@hego.intra on PC1 until", log);
        Assert.Contains(@"Web admin HEGO\admin ends the silence of anna@hego.intra on PC1", log);
        Assert.Contains(@"Silence ended by web admin HEGO\admin: anna@hego.intra on PC1", log);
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

    [Fact]
    public async Task Too_large_messages_are_refused_with_a_clear_error()
    {
        using var key = KeyPair.Create();
        using var sender = new ServerLink(key, Opts());
        await sender.ConnectAsync();
        await sender.RequestAsync<StatusMsg>(new RegisterMsg { Kind = Kinds.Sender, Identity = "big@srv", Machine = "SRV" }, includeKey: true);
        _db.SetStatus(Convert.ToHexString(key.KeyId), RegStatus.Approved);

        // too large for the sender's own packet: a clear exception before anything is sent
        await Assert.ThrowsAsync<PacketTooLargeException>(() => sender.RequestAsync<SendResultMsg>(new SendMsg { To = ["@it"], Text = new string('\u00e4', 12000) }));

        // the request still fits, the popup for the recipient would not: refused by the server, nothing stored
        int n = 9000;
        while (new SendMsg { To = ["@it"], Text = new string('\u00e4', n + 1) }.ToBytes().Length + PacketCodec.SealedOverhead <= PacketCodec.MaxPacketSize) n++;
        var r = await sender.RequestAsync<SendResultMsg>(new SendMsg { To = ["@it"], Text = new string('\u00e4', n) });
        Assert.False(r.Ok);
        Assert.Contains("too large", r.Error);

        // long but fitting texts (ASCII takes one byte per character) still go through
        Assert.True((await sender.RequestAsync<SendResultMsg>(new SendMsg { To = ["@it"], Text = new string('a', 25000) })).Ok);
    }

    [Fact]
    public async Task Repeated_chunk_requests_are_answered_again()
    {
        using var key = KeyPair.Create();
        using var client = new ServerLink(key, Opts());
        await client.ConnectAsync();
        var inst = Protocol.NewId();
        await client.RequestAsync<StatusMsg>(new RegisterMsg { Identity = "anna@hego.intra", InstanceId = inst, Port = client.LocalPort, Machine = "PC" }, includeKey: true);
        _db.SetStatus(Convert.ToHexString(key.KeyId), RegStatus.Approved);

        // chunk requests bypass the replay table and the answer cache: the same request (same id) is simply
        // processed again - here "no update offered" both times, not a silent drop
        var get = new UpdateGetMsg { Hash = "00", Offset = 0 };
        await Assert.ThrowsAsync<ServerErrorException>(() => client.RequestAsync<UpdateChunkMsg>(get, attempts: 1));
        await Assert.ThrowsAsync<ServerErrorException>(() => client.RequestAsync<UpdateChunkMsg>(get, attempts: 1));

        // a chunk request with a timestamp outside the clock window is dropped
        var old = new UpdateGetMsg { Hash = "00", Offset = 0, Ts = Protocol.Now - (Protocol.MaxClockSkewSeconds + 60) * 1000L };
        await Assert.ThrowsAsync<TimeoutException>(() => client.RequestAsync<UpdateChunkMsg>(old, attempts: 1, firstTimeoutMs: 300));
    }

    [Fact]
    public async Task Send_rights_of_large_groups_come_in_pages_below_the_mtu()
    {
        // @alle with 400 members: in one answer that is ~10 KB - IP-fragmented, and dropped by many firewalls
        var many = Enumerable.Range(1, 400).Select(i => $"user{i:000}.with.a.long.name@hego.intra").ToList();
        File.WriteAllText(Path.Combine(_dir.FullName, "groups.json"), Groups.Format([
            ("alle", "Alle", many), ("gf", "", ["chef@hego.intra"]), ("leer", "", []), ("support", "Support", ["a@hego.intra", "b@hego.intra"]),
        ]));
        File.WriteAllText(_cfg.SendRightsFile, """{ "rules": [ { "who": ["anna@hego.intra"], "groups": ["gf", "support", "alle", "leer"] } ] }""");

        using var key = KeyPair.Create();
        using var link = new ServerLink(key, Opts());
        await link.ConnectAsync();
        var inst = Protocol.NewId();
        await link.RequestAsync<StatusMsg>(new RegisterMsg { Identity = "anna@hego.intra", InstanceId = inst, Port = link.LocalPort, Machine = "PC" }, includeKey: true);
        _db.SetStatus(Convert.ToHexString(key.KeyId), RegStatus.Approved);
        var st = await link.RequestAsync<StatusMsg>(new HeartbeatMsg { InstanceId = inst, Port = link.LocalPort });

        // every page stays small: JSON of the message well below a 1500-byte MTU (plus ~50 bytes header and tag)
        int offset = 0, pages = 0;
        do
        {
            var page = await link.RequestAsync<RightsMsg>(new RightsGetMsg { Offset = offset });
            Assert.True(page.ToBytes().Length < 1200, $"page {pages} has {page.ToBytes().Length} bytes");
            Assert.True(page.Next == 0 || page.Next > offset);
            offset = page.Next;
            pages++;
        } while (offset != 0);
        Assert.True(pages > 10, $"only {pages} page(s)");

        // the client joins the pages: the same as the single answer of older clients, hash included
        var joined = await MessageRouter.Client.ClientCore.FetchRights(link, CancellationToken.None);
        var single = await link.RequestAsync<RightsMsg>(new RightsGetMsg(), attempts: 1);   // loopback: no fragment loss
        Assert.NotNull(joined);
        Assert.True(joined.CanSend);
        Assert.Equal(st.SendRights, joined.Hash);
        Assert.Equal(["alle", "gf", "leer", "support"], joined.Groups.Select(g => g.Name).ToArray());
        Assert.Equal(single.Groups.Select(g => g.Name + ":" + string.Join(",", g.Members)), joined.Groups.Select(g => g.Name + ":" + string.Join(",", g.Members)));
        Assert.Equal(400, joined.Groups[0].Members.Count);
        Assert.Empty(joined.Groups[2].Members);
        Assert.True(single.ToBytes().Length > 10_000);
    }

    [Fact]
    public async Task Client_sends_only_to_allowed_groups_and_their_members()
    {
        File.WriteAllText(Path.Combine(_dir.FullName, "groups.json"),
            """{ "it": ["anna@hego.intra", "bob@hego.intra"], "boss": ["chef@hego.intra"] }""");
        File.WriteAllText(_cfg.SendRightsFile, """{ "rules": [ { "who": ["anna@hego.intra"], "groups": ["it"] } ] }""");

        async Task<(ServerLink Link, KeyPair Key, string Inst)> Client(string upn)
        {
            var key = KeyPair.Create();
            var link = new ServerLink(key, Opts());
            await link.ConnectAsync();
            var inst = Protocol.NewId();
            await link.RequestAsync<StatusMsg>(new RegisterMsg { Identity = upn, InstanceId = inst, Port = link.LocalPort, Machine = "PC" }, includeKey: true);
            _db.SetStatus(Convert.ToHexString(key.KeyId), RegStatus.Approved);
            return (link, key, inst);
        }

        var (anna, annaKey, annaInst) = await Client("anna@hego.intra");
        var (bob, bobKey, bobInst) = await Client("bob@hego.intra");
        try
        {
            // anna may send: the status carries a rights hash, rightsGet lists @it with its members
            var st = await anna.RequestAsync<StatusMsg>(new HeartbeatMsg { InstanceId = annaInst, Port = anna.LocalPort });
            Assert.NotNull(st.SendRights);
            var rights = await anna.RequestAsync<RightsMsg>(new RightsGetMsg());
            Assert.True(rights.CanSend);
            Assert.Equal("it", Assert.Single(rights.Groups).Name);
            Assert.Contains("bob@hego.intra", rights.Groups[0].Members);

            Assert.True((await anna.RequestAsync<SendResultMsg>(new SendMsg { To = ["@it"], Text = "to the group" })).Ok);
            Assert.True((await anna.RequestAsync<SendResultMsg>(new SendMsg { To = ["bob@hego.intra"], Text = "to a member" })).Ok);
            var r1 = await anna.RequestAsync<SendResultMsg>(new SendMsg { To = ["@boss"], Text = "other group" });
            Assert.False(r1.Ok);
            Assert.Contains("@boss", r1.Error);
            Assert.False((await anna.RequestAsync<SendResultMsg>(new SendMsg { To = ["chef@hego.intra"], Text = "not a member" })).Ok);
            Assert.False((await anna.RequestAsync<SendResultMsg>(new SendMsg { To = ["*@hego.intra"], Text = "pattern" })).Ok);

            // the sender shown to the recipients is anna's UPN, not a label she chose
            var sent = await anna.RequestAsync<SendResultMsg>(new SendMsg { To = ["@it"], Text = "label", FromLabel = "IT department" });
            Assert.Null(_db.GetMessage(sent.MsgId!)!.FromLabel);

            // bob has no rule: no hash, every send refused
            var stBob = await bob.RequestAsync<StatusMsg>(new HeartbeatMsg { InstanceId = bobInst, Port = bob.LocalPort });
            Assert.Null(stBob.SendRights);
            Assert.False((await bob.RequestAsync<SendResultMsg>(new SendMsg { To = ["@it"], Text = "no right" })).Ok);
        }
        finally
        {
            anna.Dispose(); bob.Dispose(); annaKey.Dispose(); bobKey.Dispose();
        }
    }
}
