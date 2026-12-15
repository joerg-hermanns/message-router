using System.Text.Json.Nodes;
using MessageRouter.Client;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Finding the server in DNS (SRV _mrouter._udp / TXT MESSAGEROUTER=) and the client's use of it.</summary>
public sealed class DnsDiscoveryTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrdns");
    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    private sealed class FakeDns : IDnsRecords
    {
        public Dictionary<string, List<SrvRecord>> SrvRecords { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<string>> TxtRecords { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int Queries;
        public IReadOnlyList<SrvRecord> Srv(string name) { Queries++; return SrvRecords.GetValueOrDefault(name) ?? []; }
        public IReadOnlyList<string> Txt(string name) { Queries++; return TxtRecords.GetValueOrDefault(name) ?? []; }
    }

    private static readonly string[] Domains = ["sub.example.com", "example.com"];

    [Fact]
    public void ParentDomainsNearestFirst() =>
        Assert.Equal(["pc.sub.example.com", "sub.example.com", "example.com", "other.org"],
                     DnsDiscovery.WithParents(["PC.Sub.Example.com.", null, "", "example.com", "other.org"]));

    [Fact]
    public void SrvRecordWithLowestPriorityWins()
    {
        var dns = new FakeDns();
        dns.SrvRecords["_mrouter._udp.example.com"] =
        [
            new("backup.example.com.", 47801, 20, 100),
            new("main.example.com.", 47802, 10, 10),
            new("main2.example.com.", 47803, 10, 50),
        ];
        dns.TxtRecords["sub.example.com"] = ["v=spf1 -all"];
        var found = DnsDiscovery.Find(dns, Domains)!;
        Assert.Equal(("main2.example.com", 47803), (found.Host, found.Port));
        Assert.Equal("SRV _mrouter._udp.example.com", found.Source);
    }

    [Fact]
    public void NearestDomainFirst_SrvBeforeTxt()
    {
        var dns = new FakeDns();
        dns.TxtRecords["sub.example.com"] = ["MESSAGEROUTER=near.example.com"];
        dns.SrvRecords["_mrouter._udp.example.com"] = [new("far.example.com", 47800, 0, 0)];
        Assert.Equal("near.example.com", DnsDiscovery.Find(dns, Domains)!.Host);

        dns.SrvRecords["_mrouter._udp.sub.example.com"] = [new("srv.example.com", 5000, 0, 0)];
        var f = DnsDiscovery.Find(dns, Domains)!;
        Assert.Equal(("srv.example.com", 5000), (f.Host, f.Port));
    }

    [Theory]
    [InlineData("MESSAGEROUTER=mr.example.com", "mr.example.com", null)]
    [InlineData(" messagerouter = MR.example.com:5000 ", "mr.example.com", 5000)]
    [InlineData("MESSAGEROUTER=10.1.2.3", "10.1.2.3", null)]
    [InlineData("MESSAGEROUTER=", null, null)]
    [InlineData("MESSAGEROUTER=a b", null, null)]
    [InlineData("OTHER=mr.example.com", null, null)]
    [InlineData("SRV=.", null, null)]
    public void TxtRecord(string text, string? host, int? port)
    {
        var dns = new FakeDns();
        dns.TxtRecords["example.com"] = [text];
        var f = DnsDiscovery.Find(dns, Domains);
        Assert.Equal(host, f?.Host);
        Assert.Equal(port, f?.Port);
    }

    [Fact]
    public void SrvTargetDotMeansNoService()
    {
        var dns = new FakeDns();
        dns.SrvRecords["_mrouter._udp.example.com"] = [new(".", 0, 0, 0)];
        Assert.Null(DnsDiscovery.Find(dns, Domains));
    }

    [Fact]
    public void UnusableRecordsAreReported()
    {
        var dns = new FakeDns();
        // as found in a real zone: the port typed into the weight field
        dns.SrvRecords["_mrouter._udp.sub.example.com"] = [new("messagerouter.example.com.", 0, 100, 47800)];
        dns.SrvRecords["_mrouter._udp.example.com"] = [new(".", 0, 0, 0)];
        dns.TxtRecords["example.com"] = ["MESSAGEROUTER=", "v=spf1 -all"];
        var problems = new List<string>();
        Assert.Null(DnsDiscovery.Find(dns, Domains, problems));
        Assert.Equal(3, problems.Count);
        Assert.Contains("SRV _mrouter._udp.sub.example.com -> messagerouter.example.com: port 0 is not valid (priority 100, weight 47800) - port and weight swapped?", problems[0]);
        Assert.Contains("not available", problems[1]);
        Assert.Contains("TXT example.com: \"MESSAGEROUTER=\" is not valid", problems[2]);
        Assert.All(problems, p => Assert.True(p.All(c => c < 0x7F), p));
    }

    [Fact]
    public void UsableRecordWinsOverABrokenOne_ButTheBrokenOneIsReported()
    {
        var dns = new FakeDns();
        dns.SrvRecords["_mrouter._udp.example.com"] = [new("bad.example.com", 0, 0, 0), new("good.example.com", 47800, 10, 0)];
        var problems = new List<string>();
        Assert.Equal("good.example.com", DnsDiscovery.Find(dns, Domains, problems)!.Host);
        Assert.Single(problems);
    }

    // ------------------------------------------------------------------------------------- client

    private sealed class ListLog : ILog
    {
        public List<(LogLevel Level, string Text)> Lines { get; } = [];
        public void Write(LogLevel level, string text) => Lines.Add((level, text));
    }

    [Fact]
    public void BrokenRecordIsLoggedOnceWithItsReason()
    {
        var dns = new FakeDns();
        dns.SrvRecords["_mrouter._udp.example.com"] = [new("messagerouter.example.com", 0, 100, 47800)];
        var log = new ListLog();
        var loc = new ServerLocator(Config(), log, dns, () => Domains);
        loc.Refresh(TimeSpan.Zero);
        loc.Refresh(TimeSpan.Zero);
        var warn = Assert.Single(log.Lines, l => l.Level == LogLevel.Warning);
        Assert.Contains("port 0 is not valid", warn.Text);
        Assert.Single(log.Lines, l => l.Text.StartsWith("No server in DNS"));
        Assert.Equal("configured.example.com", loc.Host);

        // record corrected: used, and said so
        dns.SrvRecords["_mrouter._udp.example.com"] = [new("messagerouter.example.com", 47800, 0, 0)];
        Assert.True(loc.Refresh(TimeSpan.Zero));
        Assert.Contains(log.Lines, l => l.Text == "Server from DNS (SRV _mrouter._udp.example.com): messagerouter.example.com");
    }

    // ------------------------------------------------------------------------------------- client (configuration)

    private ClientConfig Config(params string[] extra)
    {
        File.WriteAllText(Path.Combine(_dir.FullName, "client.json"), """{ "server": "configured.example.com", "port": 47800, "historyDays": 30 }""");
        return ClientConfig.Load(["--data", _dir.FullName, .. extra]);
    }

    private JsonObject SavedConfig() => JsonConfig.Load(Path.Combine(_dir.FullName, "client.json"))!;

    [Fact]
    public void FoundServerIsUsedAndSaved()
    {
        var dns = new FakeDns();
        dns.SrvRecords["_mrouter._udp.example.com"] = [new("new.example.com", 5000, 0, 0)];
        var loc = new ServerLocator(Config(), NullLog.Instance, dns, () => Domains);
        Assert.Equal("configured.example.com", loc.Host);

        Assert.True(loc.Refresh(TimeSpan.Zero));
        Assert.Equal(("new.example.com", 5000), (loc.Host, loc.Port));
        Assert.Equal("SRV _mrouter._udp.example.com", loc.Source);
        var saved = SavedConfig();
        Assert.Equal("new.example.com", saved.Str("server"));
        Assert.Equal(5000, saved.Int("port", 0));
        Assert.Equal(30, saved.Int("historyDays", 0));                 // other settings kept

        // record removed: the saved one (the configuration now) stays
        dns.SrvRecords.Clear();
        Assert.False(loc.Refresh(TimeSpan.Zero));
        Assert.Equal(("new.example.com", 5000), (loc.Host, loc.Port));
        Assert.Null(loc.Source);
    }

    [Fact]
    public void NoRecordFallsBackToConfiguration()
    {
        var loc = new ServerLocator(Config(), NullLog.Instance, new FakeDns(), () => Domains);
        Assert.False(loc.Refresh(TimeSpan.Zero));
        Assert.Equal(("configured.example.com", 47800), (loc.Host, loc.Port));
        Assert.Equal("configured.example.com", SavedConfig().Str("server"));
    }

    [Fact]
    public void TxtWithoutPortKeepsThePort()
    {
        var dns = new FakeDns();
        dns.TxtRecords["example.com"] = ["MESSAGEROUTER=moved.example.com"];
        File.WriteAllText(Path.Combine(_dir.FullName, "client.json"), """{ "server": "old.example.com:5001" }""");
        var loc = new ServerLocator(ClientConfig.Load(["--data", _dir.FullName]), NullLog.Instance, dns, () => Domains);
        Assert.True(loc.Refresh(TimeSpan.Zero));
        Assert.Equal(("moved.example.com", 5001), (loc.Host, loc.Port));
        Assert.Equal("moved.example.com:5001", loc.Display);
    }

    [Fact]
    public void LooksUpAtMostAsOftenAsAsked()
    {
        var dns = new FakeDns();
        var now = new DateTime(2026, 1, 1);
        var loc = new ServerLocator(Config(), NullLog.Instance, dns, () => Domains, () => now);
        loc.Refresh(TimeSpan.FromMinutes(1));
        int q = dns.Queries;
        loc.Refresh(TimeSpan.FromMinutes(1));
        Assert.Equal(q, dns.Queries);
        now = now.AddMinutes(2);
        loc.Refresh(TimeSpan.FromMinutes(1));
        Assert.True(dns.Queries > q);
        q = dns.Queries;
        loc.Invalidate();                                              // network changed
        loc.Refresh(TimeSpan.FromHours(1));
        Assert.True(dns.Queries > q);
    }

    [Fact]
    public void OffWithSettingOrServerOnTheCommandLine()
    {
        var dns = new FakeDns();
        dns.TxtRecords["example.com"] = ["MESSAGEROUTER=dns.example.com"];
        var loc = new ServerLocator(Config("--server", "cli.example.com"), NullLog.Instance, dns, () => Domains);
        Assert.False(loc.Refresh(TimeSpan.Zero));
        Assert.Equal("cli.example.com", loc.Host);
        Assert.Equal(0, dns.Queries);

        File.WriteAllText(Path.Combine(_dir.FullName, "client.json"), """{ "server": "configured.example.com", "serverFromDns": false }""");
        loc = new ServerLocator(ClientConfig.Load(["--data", _dir.FullName]), NullLog.Instance, dns, () => Domains);
        Assert.False(loc.Refresh(TimeSpan.Zero));
        Assert.Equal("configured.example.com", loc.Host);
        Assert.Equal(0, dns.Queries);
    }
}
