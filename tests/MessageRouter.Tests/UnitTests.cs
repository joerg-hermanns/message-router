using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

public class MarkupTests
{
    [Fact]
    public void Inline_styles_are_parsed()
    {
        var runs = Markup.ParseInline("a **fett** und *kursiv* und __unter__ `co*de` [red]rot[/red] 5 * 3");
        Assert.Contains(runs, r => r.Text == "fett" && r.Style == Markup.Style.Bold);
        Assert.Contains(runs, r => r.Text == "kursiv" && r.Style == Markup.Style.Italic);
        Assert.Contains(runs, r => r.Text == "unter" && r.Style == Markup.Style.Underline);
        Assert.Contains(runs, r => r.Text == "co*de" && r.Style == Markup.Style.Code);
        Assert.Contains(runs, r => r.Text == "rot" && r.Color == 1);
        Assert.EndsWith(" 5 * 3", string.Concat(runs.Select(r => r.Text)));
    }

    [Fact]
    public void Blocks_and_plain_text()
    {
        var plain = Markup.ToPlain("# Titel\nZeile **zwei**\n- Punkt\n\\*kein kursiv\\*");
        Assert.Equal("Titel\nZeile zwei\n• Punkt\n*kein kursiv*", plain);
    }

    [Fact]
    public void Rtf_escapes_braces_backslashes_and_umlauts()
    {
        var rtf = Markup.ToRtf("{x} \\ Grüße", "plain");
        Assert.Contains(@"\{x\} \\ Gr\u252?\u223?e", rtf);
        Assert.StartsWith(@"{\rtf1", rtf);
    }
}

public class PacketTests
{
    [Fact]
    public void Seal_and_open_roundtrip_and_tamper()
    {
        using var client = KeyPair.Create();
        using var server = KeyPair.Create();
        var k1 = PacketKeys.Derive(client, server.PublicKey, client.PublicKey, server.PublicKey);
        var k2 = PacketKeys.Derive(server, client.PublicKey, client.PublicKey, server.PublicKey);
        Assert.Equal(k1, k2);

        var msg = new SendMsg { To = ["a@b.de"], Text = "Zeile 1\nZeile 2", Title = "Betreff", Severity = Severity.Critical };
        var packet = PacketCodec.SealWithKey(Direction.ToServer, client.PublicKey, k1, msg.ToBytes());
        Assert.True(PacketCodec.TryParse(packet, packet.Length, out var p));
        Assert.Equal(client.KeyId, p.KeyId);
        var back = ProtoMsg.FromBytes(PacketCodec.Open(p, k2)!) as SendMsg;
        Assert.NotNull(back);
        Assert.Equal("Zeile 1\nZeile 2", back!.Text);
        Assert.Equal(Severity.Critical, back.Severity);

        packet[^20] ^= 1;   // modified ciphertext
        Assert.True(PacketCodec.TryParse(packet, packet.Length, out var p2));
        Assert.Null(PacketCodec.Open(p2, k2));

        // direction is authenticated: a packet to the server cannot be reflected to a client
        var sealedPacket = PacketCodec.Seal(Direction.ToServer, client.KeyId, k1, msg.ToBytes());
        sealedPacket[5] = (byte)Direction.ToClient;
        Assert.True(PacketCodec.TryParse(sealedPacket, sealedPacket.Length, out var p3));
        Assert.Null(PacketCodec.Open(p3, k1));
    }

    [Fact]
    public void Replay_guard()
    {
        var g = new ReplayGuard();
        var m = new HeartbeatMsg();
        Assert.Equal(ReplayResult.Ok, g.Check("k", m));
        Assert.Equal(ReplayResult.Replay, g.Check("k", m));
        Assert.Equal(ReplayResult.Ok, g.Check("other", m));
        var old = new HeartbeatMsg { Ts = Protocol.Now - 3600_000 };
        Assert.Equal(ReplayResult.ClockSkew, g.Check("k", old));
    }

    [Fact]
    public void Hello_must_be_padded()
    {
        var h = PacketCodec.Hello();
        Assert.True(PacketCodec.TryParse(h, h.Length, out _));
        Assert.False(PacketCodec.TryParse(h, 6, out _));
    }

    [Theory]
    [InlineData("messagerouter", "messagerouter", 47800)]
    [InlineData("messagerouter.example.domain:5000", "messagerouter.example.domain", 5000)]
    [InlineData("10.0.0.5", "10.0.0.5", 47800)]
    [InlineData("[fd00::5]:4711", "fd00::5", 4711)]
    [InlineData("fd00::5", "fd00::5", 47800)]
    public void Host_port(string input, string host, int port) =>
        Assert.Equal((host, port), Net.SplitHostPort(input, 47800));
}

public class GroupTests
{
    [Fact]
    public void Descriptions_are_read_and_written()
    {
        var dir = Directory.CreateTempSubdirectory("mrtest");
        var file = Path.Combine(dir.FullName, "groups.json");
        // both forms in one file: plain array (no description) and object with description
        File.WriteAllText(file, """
            {
              "it": { "description": "IT department,\n  on call \"24/7\"", "members": ["a@hego.de", "@ops"] },
              "ops": ["b@hego.de"],
              "empty": { "description": "   " },
            }
            """);
        var g = new Groups(file);
        Assert.Null(g.LoadError);
        Assert.Equal(["a@hego.de", "@ops"], g.All["it"]);
        Assert.Equal("IT department, on call \"24/7\"", g.DescriptionOf("@it"));
        Assert.Equal("", g.DescriptionOf("ops"));
        Assert.Empty(g.All["empty"]);
        Assert.False(g.Descriptions.ContainsKey("empty"));
        Assert.Equal(["a@hego.de", "b@hego.de"], g.Resolve(["@it"], []).Users.ToArray());

        // written back: same groups and descriptions, umlauts readable, a group without description stays an array
        var text = Groups.Format([("it", "Störungen – Bereitschaft", ["a@hego.de", "@ops"]), ("ops", "", ["b@hego.de"])]);
        Assert.Contains("\"Störungen – Bereitschaft\"", text);
        Assert.Contains("\"ops\": [\"b@hego.de\"]", text);
        File.WriteAllText(file, text);
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddMinutes(1));
        g = new Groups(file);
        Assert.Null(g.LoadError);
        Assert.Equal("Störungen – Bereitschaft", g.DescriptionOf("it"));
        Assert.Equal(["a@hego.de", "@ops"], g.All["it"]);
        Assert.Equal(["b@hego.de"], g.All["ops"]);
    }

    [Fact]
    public void Description_is_one_line_and_limited()
    {
        Assert.Equal("a b", Groups.CleanDescription(" a\r\n\t b "));
        Assert.Equal("", Groups.CleanDescription(null));
        Assert.Equal(Groups.MaxDescriptionLength, Groups.CleanDescription(new string('x', 500)).Length);
    }

    [Fact]
    public void Resolve_users_groups_patterns_and_cycles()
    {
        var dir = Directory.CreateTempSubdirectory("mrtest");
        var file = Path.Combine(dir.FullName, "groups.json");
        File.WriteAllText(file, """
            { // comment
              "it": ["a@hego.de", "B@hego.de"],
              "alle": ["*@hego.de"],
              "loop": ["@loop2", "c@hego.de"],
              "loop2": ["@loop"],
            }
            """);
        var g = new Groups(file);
        var known = new[] { "a@hego.de", "b@hego.de", "x@hego.de", "y@other.de" };
        var r = g.Resolve(["@it", "z@hego.de"], known);
        Assert.Equal(["a@hego.de", "b@hego.de", "z@hego.de"], r.Users.ToArray());
        Assert.Equal(3, g.Resolve(["@alle"], known).Users.Count);
        Assert.Equal(["c@hego.de"], g.Resolve(["@loop"], known).Users.ToArray());
        Assert.Equal(["@gibtsnicht"], g.Resolve(["@gibtsnicht"], known).UnknownGroups);
        Assert.Equal(["max"], g.Resolve(["max"], known).Invalid);
        Assert.Equal(2, g.Resolve(["a@hego.de; b@hego.de"], known).Users.Count);
    }
}

public class ConfigFileTests
{
    [Fact]
    public void UpdateKeepsOtherKeysAndRemovesNull()
    {
        var f = Path.Combine(Path.GetTempPath(), $"mr-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(f, "{ // comment\n \"fontSize\": 12, \"serverFingerprint\": \"x\" }");
            JsonConfig.Update(f, new Dictionary<string, System.Text.Json.Nodes.JsonNode?>
            {
                ["server"] = "messagerouter.example.domain", ["port"] = 47801, ["serverFingerprint"] = null,
            });
            var o = JsonConfig.Load(f)!;
            Assert.Equal(12, o.Int("fontSize", 0));
            Assert.Equal("messagerouter.example.domain", o.Str("server"));
            Assert.Equal(47801, o.Int("port", 0));
            Assert.False(o.ContainsKey("serverFingerprint"));
        }
        finally { File.Delete(f); }
    }

    [Fact]
    public void FingerprintCheck()
    {
        var fp = string.Join(" ", Enumerable.Repeat("AB12", 16));
        Assert.Equal(fp, JsonConfig.CheckFingerprint(" " + fp + " "));
        Assert.Equal(fp.Replace(' ', ':'), JsonConfig.CheckFingerprint(fp.Replace(' ', ':')));
        Assert.Throws<FormatException>(() => JsonConfig.CheckFingerprint("AB12"));
        Assert.Throws<FormatException>(() => JsonConfig.CheckFingerprint(fp.Replace("AB12 AB12", "AB12 XY12")));
    }
}

public class AccessListTests
{
    private sealed class NullLog : ILog
    {
        public void Write(LogLevel level, string text) { }
    }

    private static AccessList Make(string text, Dictionary<string, string[]>? dns = null)
    {
        var f = Path.Combine(Path.GetTempPath(), $"mr-access-{Guid.NewGuid():N}.txt");
        File.WriteAllText(f, text);
        return new AccessList(f, new NullLog(),
            resolve: n => dns != null && dns.TryGetValue(n, out var a) ? a.Select(System.Net.IPAddress.Parse).ToArray()
                        : throw new System.Net.Sockets.SocketException(11001),
            background: false);
    }

    [Fact]
    public void ParsesEntriesAndChecks()
    {
        using var a = Make("enabled: yes\n192.168.10.7/24 # office\n10.0.0.5\n::1\nadmin-pc.hego.intra\nkaputt/x\n",
                           new() { ["admin-pc.hego.intra"] = ["10.9.9.9"] });
        Assert.True(a.Active);
        Assert.Equal(4, a.Entries.Count);
        Assert.Single(a.Problems);
        Assert.True(a.Check(System.Net.IPAddress.Parse("192.168.10.200")));
        Assert.True(a.Check(System.Net.IPAddress.Parse("::ffff:10.0.0.5")));      // IPv4-mapped (dual-mode socket)
        Assert.True(a.Check(System.Net.IPAddress.IPv6Loopback));
        Assert.True(a.Check(System.Net.IPAddress.Parse("10.9.9.9")));             // DNS name
        Assert.False(a.Check(System.Net.IPAddress.Parse("192.168.11.1")));
        Assert.False(a.Check(System.Net.IPAddress.Loopback));
    }

    [Fact]
    public void DisabledOrEmptyAllowsAll()
    {
        using var off = Make("enabled: no\n10.0.0.5\n");
        Assert.True(off.Check(System.Net.IPAddress.Parse("1.2.3.4")));
        using var empty = Make("# nothing\n");
        Assert.True(empty.Check(System.Net.IPAddress.Parse("1.2.3.4")));
    }

    [Fact]
    public void LockOutGuardAndRender()
    {
        using var a = Make("enabled: yes\n127.0.0.1\n");
        var (e, _) = AccessList.ParseEntry("10.0.0.0/8", "lan");
        Assert.False(a.WouldAllow(true, [e!], System.Net.IPAddress.Loopback));
        Assert.True(a.WouldAllow(true, [e!], System.Net.IPAddress.Parse("10.1.2.3")));
        Assert.True(a.WouldAllow(false, [e!], System.Net.IPAddress.Loopback));
        var text = AccessList.RenderText(true, [e!]);
        var (en, list, problems) = AccessList.ParseText(text);
        Assert.True(en);
        Assert.Equal("10.0.0.0/8", Assert.Single(list).Value);
        Assert.Equal("lan", list[0].Note);
        Assert.Empty(problems);
    }
}

public class WebAdminTests
{
    [Theory]
    [InlineData("BUILTIN\\Administrators")]
    [InlineData("Administrators")]
    [InlineData("VORDEFINIERT\\Administratoren")]
    [InlineData("S-1-5-32-544")]
    public void BuiltinAdministratorsOnEveryLanguage(string name) =>
        Assert.Equal("S-1-5-32-544", WebAdmin.ResolveAdminEntry(name)?.Value);

    [Fact]
    public void UnknownEntryIsNull() => Assert.Null(WebAdmin.ResolveAdminEntry("NOSUCHDOMAIN\\nosuchgroup-4711"));
}

public class ConfigTextTests
{
    [Fact]
    public void SetWebAdminsKeepsComments()
    {
        var text = ServerConfig.DefaultConfigJson;
        var updated = ServerConfig.SetWebAdmins(text, ["BUILTIN\\Administrators", "HEGO\\MessageRouter-Admins"]);
        Assert.Contains("// web admin (HTTPS)", updated);
        Assert.Contains("\"admins\": [\"BUILTIN\\\\Administrators\", \"HEGO\\\\MessageRouter-Admins\"]", updated);
        var dir = Path.Combine(Path.GetTempPath(), $"mr-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "server.json"), updated);
            Assert.Equal(["BUILTIN\\Administrators", "HEGO\\MessageRouter-Admins"], ServerConfig.Load(dir).WebAdmins);
            File.WriteAllText(Path.Combine(dir, "server.json"), ServerConfig.SetWebAdmins("{ \"port\": 47800 }", ["S-1-5-32-544"]));
            Assert.Equal(["S-1-5-32-544"], ServerConfig.Load(dir).WebAdmins);
            File.WriteAllText(Path.Combine(dir, "server.json"), ServerConfig.SetTopLevel(updated, "firewall", "false"));
            Assert.False(ServerConfig.Load(dir).ManageFirewall);
            Assert.Contains("// web admin (HTTPS)", File.ReadAllText(Path.Combine(dir, "server.json")));
        }
        finally { Directory.Delete(dir, true); }
    }
}

public class FileLogTests
{
    [Fact]
    public void RotatesAtLimitAndKeepsOneOldFile()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"mr-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "client.log");
            var log = new FileLog(path, LogLevel.Info, 10_000, 1);
            var line = new string('x', 200);
            for (int i = 0; i < 500; i++) log.Info(line);   // ~110 KB in total
            Assert.True(new FileInfo(path).Length <= 10_000 + 300);
            Assert.True(File.Exists(path + ".1"));
            Assert.False(File.Exists(path + ".2"));
        }
        finally { Directory.Delete(dir, true); }
    }
}

public class SendRightsTests
{
    [Fact]
    public void ValidateFindsUnknownGroupsAndBadEntries()
    {
        var groups = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["it"] = ["a@x.de"] };
        Assert.Empty(SendRights.Validate([new SendRights.Rule(["@it", "*@x.de", "b@x.de"], ["it"])], groups));
        var errors = SendRights.Validate([new SendRights.Rule(["@nope", "justaname"], ["missing"]), new SendRights.Rule([], [])], groups);
        Assert.Contains(errors, e => e.Contains("@nope"));
        Assert.Contains(errors, e => e.Contains("justaname"));
        Assert.Contains(errors, e => e.Contains("@missing"));
        Assert.Contains(errors, e => e.Contains("nobody"));
    }

    [Fact]
    public void DefaultFileHasNoRules()
    {
        var path = Path.Combine(Path.GetTempPath(), $"mr-{Guid.NewGuid():N}.json");
        File.WriteAllText(path, SendRights.DefaultJson);
        try { Assert.Empty(SendRights.Parse(MessageRouter.Shared.JsonConfig.Load(path))); }
        finally { File.Delete(path); }
    }
}
