using System.Net;
using System.Text;
using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Forwarding to Pushover against a fake pushover.net (no network).</summary>
public sealed class PushoverTests : IDisposable
{
    private const string Token = "tokentokentokentokentokentoken", Key = "userkeyuserkeyuserkeyuserkA1b2", Key2 = "userkeyuserkeyuserkeyuserkC3d4";
    private const string Anna = "anna@x.de";
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrpush");
    private readonly Db _db;
    private readonly PushoverService _svc;
    private readonly FakePushover _fake = new();

    public PushoverTests()
    {
        _db = new Db(Path.Combine(_dir.FullName, "t.db"));
        _svc = New();
        _svc.Save(new PushoverConfig { Enabled = true, Token = Token });
    }

    public void Dispose() { _db.Dispose(); try { _dir.Delete(true); } catch (IOException) { } }

    private PushoverService New() => new(_dir.FullName, _db, NullLog.Instance) { HandlerFactory = () => _fake };

    /// <summary>Records the requests; <see cref="Answer"/> decides the answer (default: ok).</summary>
    internal sealed class FakePushover : HttpMessageHandler
    {
        public readonly List<(string Path, Dictionary<string, string> Form)> Calls = [];
        public Func<string, Dictionary<string, string>, (int Status, string Body)>? Answer;
        public List<Dictionary<string, string>> Messages { get { lock (Calls) return Calls.Where(c => c.Path == "/1/messages.json").Select(c => c.Form).ToList(); } }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            Assert.Equal("https://api.pushover.net", r.RequestUri!.GetLeftPart(UriPartial.Authority));
            var form = r.Content is null ? [] : (await r.Content.ReadAsStringAsync(ct)).Split('&').Select(p => p.Split('='))
                .ToDictionary(p => WebUtility.UrlDecode(p[0]), p => WebUtility.UrlDecode(p[1]));
            lock (Calls) Calls.Add((r.RequestUri.AbsolutePath, form));
            var (status, body) = Answer?.Invoke(r.RequestUri.AbsolutePath, form) ?? (200, """{"status":1}""");
            if (status == 0) throw new HttpRequestException("no route to host");
            return new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }
    }

    private const string BadUser = """{"user":"invalid","errors":["user identifier is invalid"],"status":0}""";
    private const string BadToken = """{"token":"invalid","errors":["application token is invalid"],"status":0}""";

    private MessageRow Message(string id, long at, string text = "hello", string format = "markup", string? title = "Title", Severity sev = Severity.High, long keepMs = 86400_000)
    {
        var m = new MessageRow(id, at, "k", "sender@x.de", null, Anna, title, text, format, sev, 0, at + keepMs);
        _db.InsertMessage(m, [Anna]);
        return m;
    }

    private Task<PushoverMsg> Set(PushoverSetMsg m) => _svc.SetAsync(Anna, "PC1", m, CancellationToken.None);
    private Task<bool> Process(long now) => _svc.ProcessAsync(now, CancellationToken.None);
    private PushRow Push(string id) => Assert.Single(_db.Pushes(id));

    [Fact]
    public async Task KeyIsCheckedStoredEncryptedAndNeverShown()
    {
        Assert.Null(_svc.StateOf(Anna).KeyHint);
        Assert.False((await Set(new() { Forward = true })).Ok);             // no key yet
        Assert.False((await Set(new() { Key = "too short" })).Ok);
        Assert.Empty(_fake.Calls);                                          // refused without asking Pushover

        _fake.Answer = (_, _) => (400, BadUser);
        var bad = await Set(new() { Key = Key });
        Assert.False(bad.Ok);
        Assert.Contains("does not know this key", bad.Error);
        Assert.Null(bad.KeyHint);

        _fake.Answer = null;
        var none = _svc.HashFor(Anna);
        var ok = await Set(new() { Key = " " + Key + " ", Forward = true });
        Assert.True(ok.Ok, ok.Error);
        Assert.Equal("A1b2", ok.KeyHint);
        Assert.True(ok.Forward);
        Assert.NotEqual(none, ok.Hash);
        Assert.Equal(ok.Hash, _svc.HashFor("ANNA@x.de"));

        var file = Encoding.Latin1.GetString(File.ReadAllBytes(Path.Combine(_dir.FullName, PushoverService.FileName)));
        Assert.DoesNotContain(Key, file);
        Assert.DoesNotContain(Token, file);

        // a server restart keeps everything; the switch alone needs no new check
        var again = New();
        Assert.Equal(ok.Hash, again.HashFor(Anna));
        int calls = _fake.Calls.Count;
        var off = await Set(new() { Forward = false });
        Assert.True(off is { Ok: true, Forward: false, KeyHint: "A1b2" });
        Assert.Equal(calls, _fake.Calls.Count);

        var del = await Set(new() { Key = "" });
        Assert.True(del is { Ok: true, KeyHint: null, Forward: false });
        Assert.Empty(New().Users);
    }

    [Fact]
    public async Task UnreachableOrSwitchedOffRefusesTheKeyAndTriesAreLimited()
    {
        _fake.Answer = (_, _) => (0, "");
        Assert.Contains("not reachable", (await Set(new() { Key = Key })).Error);
        for (int i = 0; i < 9; i++) await Set(new() { Key = Key });
        int calls = _fake.Calls.Count;
        Assert.Contains("Too many", (await Set(new() { Key = Key })).Error);
        Assert.Equal(calls, _fake.Calls.Count);

        _svc.Save(_svc.Config with { Enabled = false });
        Assert.Null(_svc.HashFor(Anna));                                    // clients hide the menu item
        Assert.False((await Set(new() { Key = Key2 })).Ok);
    }

    [Fact]
    public async Task ForwardsOnlyWhenWantedAndOnlyOnce()
    {
        long now = Protocol.Now;
        Message("m0", now);
        Assert.Equal(0, _svc.Enqueue("m0", Severity.High, [Anna]));                        // no key
        await Set(new() { Key = Key, Forward = false });
        Assert.Equal(0, _svc.Enqueue("m0", Severity.High, [Anna]));                        // not switched on
        await Set(new() { Forward = true });
        Message("m1", now);
        Assert.Equal(1, _svc.Enqueue("m1", Severity.High, ["Anna@x.de", "bob@x.de"]));
        await Process(now);
        await Process(now);
        var f = Assert.Single(_fake.Messages);
        Assert.Equal((Token, Key, "Title"), (f["token"], f["user"], f["title"]));
        Assert.Equal(PushStates.Sent, Push("m1").State);

        // switched off between sending and forwarding
        Message("m2", now);
        _svc.Enqueue("m2", Severity.High, [Anna]);
        await Set(new() { Forward = false });
        await Process(now);
        Assert.Equal(PushStates.Skipped, Push("m2").State);
        Assert.Single(_fake.Messages);
    }

    [Theory]
    [InlineData(0, "")]
    [InlineData(500, "oops")]
    [InlineData(429, """{"errors":["over quota"],"status":0}""")]
    [InlineData(400, BadToken)]
    public async Task InterruptionPausesTheQueueAndNothingIsLost(int status, string body)
    {
        await Set(new() { Key = Key });
        long now = Protocol.Now;
        foreach (var id in new[] { "a", "b" }) { Message(id, now); _svc.Enqueue(id, Severity.High, [Anna]); }
        _fake.Answer = (_, _) => (status, body);
        await Process(now);
        await Process(now + 1000);                                          // paused: no second request
        Assert.Single(_fake.Messages);
        Assert.NotNull(_svc.Problem);
        _fake.Answer = null;
        await Process(now + 16 * 60_000);
        Assert.Equal(3, _fake.Messages.Count);
        Assert.Equal(PushStates.Sent, Push("a").State);
        Assert.Equal(PushStates.Sent, Push("b").State);
        Assert.Null(_svc.Problem);
    }

    [Fact]
    public async Task LateMessagesAreSkippedWhenConfirmedOrExpired()
    {
        await Set(new() { Key = Key });
        long now = Protocol.Now;
        Message("confirmed", now); _svc.Enqueue("confirmed", Severity.High, [Anna]);
        _db.SetRecipientState("confirmed", Anna, RecipientStates.Confirmed, now, now);
        await Process(now + 120_000);
        Assert.Equal(PushStates.Skipped, Push("confirmed").State);
        Message("old", now, keepMs: 1000); _svc.Enqueue("old", Severity.High, [Anna]);
        await Process(now + 3601_000);
        Assert.Equal(PushStates.Failed, Push("old").State);
        Assert.Empty(_fake.Messages);
    }

    [Fact]
    public async Task RefusedKeyIsNotUsedAgainUntilTheUserSavesItAgain()
    {
        await Set(new() { Key = Key });
        long now = Protocol.Now;
        Message("m1", now); _svc.Enqueue("m1", Severity.High, [Anna]);
        _fake.Answer = (_, _) => (400, BadUser);
        await Process(now);
        Assert.Equal(PushStates.Failed, Push("m1").State);
        Assert.NotNull(_svc.StateOf(Anna).KeyProblem);
        Message("m2", now);
        Assert.Equal(0, _svc.Enqueue("m2", Severity.High, [Anna]));
        Assert.Null(_svc.Problem);                                          // concerns the user, not the server
        _fake.Answer = null;
        Assert.Null((await Set(new() { Key = Key })).KeyProblem);
        Assert.Equal(1, _svc.Enqueue("m2", Severity.High, [Anna]));
    }

    [Fact]
    public async Task OnlyFromTheChosenSeverity()
    {
        Assert.Equal(Severity.Low, (await Set(new() { Key = Key })).MinSeverity);        // default: all
        var before = _svc.HashFor(Anna);
        int calls = _fake.Calls.Count;
        var set = await Set(new() { MinSeverity = Severity.High });
        Assert.True(set is { Ok: true, Forward: true, MinSeverity: Severity.High });
        Assert.NotEqual(before, set.Hash);                                                // the other computers notice it
        Assert.Equal(calls, _fake.Calls.Count);
        foreach (var (sev, n) in new[] { (Severity.Low, 0), (Severity.Medium, 0), (Severity.High, 1), (Severity.Critical, 1) })
        {
            Message("m" + sev, Protocol.Now, sev: sev);
            Assert.Equal(n, _svc.Enqueue("m" + sev, sev, [Anna]));
        }
        // kept by other changes and a server restart
        await Set(new() { Forward = false });
        Assert.Equal(Severity.High, New().StateOf(Anna).MinSeverity);
        Assert.Equal(Severity.High, (await Set(new() { Key = Key2, Forward = true })).MinSeverity);
        Assert.Equal(Severity.High, (await Set(new() { MinSeverity = (Severity)99 })).MinSeverity);
    }

    [Fact]
    public void SwitchingOffDropsTheQueue()
    {
        Message("m1", Protocol.Now);
        _db.InsertPushes("m1", [Anna]);
        _svc.Save(_svc.Config with { Enabled = false });
        Assert.Equal(PushStates.Skipped, Push("m1").State);
    }

    [Fact]
    public void ComposesTitleTextAndPriority()
    {
        MessageRow M(string text, string format = "markup", string? title = "T", Severity sev = Severity.Medium) =>
            new("i", 5000, "k", "sender@x.de", "Monitoring", "x", title, text, format, sev, 0, 0);

        var f = PushoverService.Compose(M("# Head\n- **a** < [red]b[/red]"), true);
        Assert.Equal("<b>Head</b>\n• <b>a</b> &lt; <font color=\"#c00000\">b</font>\n\nFrom Monitoring (MEDIUM)", f["message"]);
        Assert.Equal(("1", "0", "5"), (f["html"], f["priority"], f["timestamp"]));

        f = PushoverService.Compose(M("**a** <b>", "plain", null, Severity.Critical), true);
        Assert.Equal("**a** <b>\n\nFrom Monitoring (CRITICAL)", f["message"]);
        Assert.Equal(("Message Router", "1"), (f["title"], f["priority"]));
        Assert.False(f.ContainsKey("html"));

        // too long: shortened without formatting, the sender stays; a surrogate pair is not split
        f = PushoverService.Compose(M("**x**" + string.Concat(Enumerable.Repeat("\U0001F525", 2000)), title: new string('t', 300)), true);
        Assert.False(f.ContainsKey("html"));
        Assert.InRange(f["message"].Length, 1000, PushoverService.MaxMessage);
        Assert.EndsWith("[shortened]\n\nFrom Monitoring (MEDIUM)", f["message"]);
        Assert.Equal(f["message"], Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(f["message"])));
        Assert.Equal(PushoverService.MaxTitle, f["title"].Length);

        f = PushoverService.Compose(M("secret"), false);
        Assert.DoesNotContain("secret", string.Join("|", f.Values));
        Assert.Equal("T", f["title"]);
    }

    [Theory]
    [InlineData(true, null, null, false)]
    [InlineData(false, null, null, true)]
    [InlineData(true, "short", null, false)]
    [InlineData(true, Token, "proxy:8080", false)]
    [InlineData(true, Token, "http://proxy:8080", true)]
    public void SettingsAreChecked(bool on, string? token, string? proxy, bool ok) =>
        Assert.Equal(ok, PushoverService.Validate(new() { Enabled = on, Token = token, Proxy = proxy }) is null);
}
