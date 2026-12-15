using System.Security.Cryptography;
using MessageRouter.Client;
using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Client update: version comparison, release signature, the server's check of the update folder, the client's refusal.</summary>
public sealed class UpdateTests : IDisposable
{
    // a test release key, trusted in addition to the real one (the real private key is not available here)
    private static readonly ECDsa TestKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private static readonly string TestKeyPub = Convert.ToBase64String(TestKey.ExportSubjectPublicKeyInfo());
    private static readonly object KeyLock = new();

    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrupd");

    public UpdateTests()
    {
        lock (KeyLock)
            if (!UpdateSignature.TrustedKeys.Contains(TestKeyPub))
                UpdateSignature.TrustedKeys = [.. UpdateSignature.TrustedKeys, TestKeyPub];
    }

    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    /// <summary>The real client (MessageRouter.dll, OriginalFilename as in the EXE), copied as MessageRouter.exe into a source folder.</summary>
    private string ClientFile()
    {
        var src = Directory.CreateDirectory(Path.Combine(_dir.FullName, "src"));
        var path = Path.Combine(src.FullName, "MessageRouter.exe");
        File.Copy(typeof(Updater).Assembly.Location, path, overwrite: true);
        return path;
    }

    private static string HashOf(string path) => UpdateSignature.Hash(File.ReadAllBytes(path));

    [Theory]
    [InlineData("1.2.4", "1.2.3", true)]
    [InlineData("1.10.0", "1.9.9", true)]
    [InlineData("2.0.0+abc", "1.2.3", true)]
    [InlineData("1.2.3", "1.2.3", false)]
    [InlineData("1.2.2", "1.2.3", false)]        // never a downgrade
    [InlineData("garbage", "1.2.3", false)]
    [InlineData(null, "1.2.3", false)]
    public void OnlyHigherVersionsAreNewer(string? candidate, string current, bool newer) =>
        Assert.Equal(newer, AppInfo.IsNewer(candidate, current));

    [Fact]
    public void SignatureCoversExactlyThisHash()
    {
        var hash = UpdateSignature.Hash("client"u8);
        var sig = UpdateSignature.Sign(hash, TestKey);
        Assert.Equal(UpdateSignature.KeyId(TestKeyPub), UpdateSignature.KeyFor(hash, sig));
        Assert.True(UpdateSignature.Verify(hash.ToUpperInvariant(), sig));

        Assert.False(UpdateSignature.Verify(UpdateSignature.Hash("other"u8), sig));      // other file
        var bad = Convert.FromBase64String(sig); bad[5] ^= 1;
        Assert.False(UpdateSignature.Verify(hash, Convert.ToBase64String(bad)));         // changed signature
        Assert.False(UpdateSignature.Verify(hash, "not base64 !"));
        Assert.False(UpdateSignature.Verify(hash, null));
        Assert.False(UpdateSignature.Verify(null, sig));
    }

    [Fact]
    public void UnknownKeyIsNotTrusted()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var hash = UpdateSignature.Hash("client"u8);
        Assert.False(UpdateSignature.Verify(hash, UpdateSignature.Sign(hash, other)));
    }

    [Fact]
    public void ReleaseKeyIsBuiltIn()
    {
        var real = UpdateSignature.Keys.Where(k => k != TestKeyPub).ToList();
        Assert.NotEmpty(real);
        foreach (var k in real)
        {
            using var ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(Convert.FromBase64String(k), out _);
            Assert.Equal(256, ec.KeySize);
        }
    }

    [Fact]
    public void SetNeedsAValidSignature()
    {
        var store = new UpdateStore(Path.Combine(_dir.FullName, "update"), NullLog.Instance);
        var exe = ClientFile();
        Assert.Contains("missing", Assert.Throws<ArgumentException>(() => store.Set(exe)).Message);

        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        File.WriteAllText(exe + ".sig", UpdateSignature.Sign(HashOf(exe), other));
        Assert.Contains("not a valid", Assert.Throws<ArgumentException>(() => store.Set(exe)).Message);
        Assert.False(File.Exists(store.FilePath));

        File.WriteAllText(exe + ".sig", UpdateSignature.Sign(HashOf(exe), TestKey));
        Assert.Equal(AppInfo.ReadExe(exe).Version, store.Set(exe));
        var offer = store.Current;
        Assert.NotNull(offer);
        Assert.Equal(HashOf(exe), offer.Hash);
        Assert.True(UpdateSignature.Verify(offer.Hash, offer.Signature));
        Assert.Equal(UpdateSignature.KeyId(TestKeyPub), offer.KeyId);
    }

    [Fact]
    public void CopiedFileWithoutValidSignatureIsNotOffered()
    {
        var store = new UpdateStore(Path.Combine(_dir.FullName, "update"), NullLog.Instance);
        Directory.CreateDirectory(store.Dir);
        File.Copy(ClientFile(), store.FilePath);
        File.SetLastWriteTimeUtc(store.FilePath, DateTime.UtcNow.AddMinutes(-1));
        Assert.Null(store.Current);
        Assert.Contains("no release signature", store.Problem);

        // a signature of another file (e.g. the previous version) does not fit
        File.WriteAllText(store.SignaturePath, UpdateSignature.Sign(UpdateSignature.Hash("previous"u8), TestKey));
        File.SetLastWriteTimeUtc(store.SignaturePath, DateTime.UtcNow.AddMinutes(-1));
        Thread.Sleep(2100);                                       // the folder is looked at every 2 s
        Assert.Null(store.Current);
        Assert.Contains("not a valid release signature", store.Problem);
    }

    [Fact]
    public void OtherProgramsAreNotOffered()
    {
        var store = new UpdateStore(_dir.FullName, NullLog.Instance);
        var notClient = typeof(UpdateTests).Assembly.Location;        // MessageRouter.Tests.dll
        Assert.Throws<ArgumentException>(() => store.Set(notClient));

        File.Copy(notClient, store.FilePath);
        File.SetLastWriteTimeUtc(store.FilePath, DateTime.UtcNow.AddMinutes(-1));
        Assert.Null(store.Current);
        Assert.Contains("not a Message Router client", store.Problem);
    }

    [Fact]
    public void NoFileNoOffer()
    {
        var store = new UpdateStore(_dir.FullName, NullLog.Instance);
        Assert.Null(store.Current);
        Assert.Null(store.Problem);
    }

    [Theory]
    [InlineData(false, "not signed with a trusted release key")]
    [InlineData(true, "cannot update itself")]               // signed: refused only because the test host is no client EXE
    public void ClientRefusesUnsignedUpdate(bool signed, string expected)
    {
        var log = new ListLog();
        var updater = new Updater(ClientConfig.Load(["--data", Path.Combine(_dir.FullName, "client")]), log, new SynchronizationContext());
        var hash = UpdateSignature.Hash("new client"u8);
        var st = new StatusMsg
        {
            UpdateVersion = "99.0.0", UpdateHash = hash, UpdateSize = 10,
            UpdateSignature = signed ? UpdateSignature.Sign(hash, TestKey) : UpdateSignature.Sign(hash, ECDsa.Create(ECCurve.NamedCurves.nistP256)),
        };
        updater.Offer(st, () => throw new InvalidOperationException("must not download"), CancellationToken.None);
        Assert.Contains(log.Lines, l => l.Contains(expected));
        Assert.Null(updater.ReadyVersion);
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(2, 2)]
    [InlineData(3, 4)]
    [InlineData(4, 8)]
    [InlineData(5, 15)]
    [InlineData(6, 30)]
    [InlineData(7, 60)]
    [InlineData(50, 60)]          // never longer than an hour, never giving up
    public void FailedDownloadIsRetriedLaterAndLater(int failures, int minutes)
    {
        Assert.Equal(TimeSpan.FromMinutes(minutes), Updater.RetryDelay(failures, 0));
        Assert.Equal(TimeSpan.FromMinutes(minutes * 1.25), Updater.RetryDelay(failures, 1));
    }

    [Fact]
    public void NewServersSpreadTheFirstDownloadOverOneMinute()
    {
        Assert.Equal(1, new MessageRouter.Server.ServerConfig().ClientUpdateSpreadMinutes);
        Assert.Contains("\"clientUpdateSpreadMinutes\": 1,", MessageRouter.Server.ServerConfig.DefaultConfigJson);
    }

    private sealed class ListLog : ILog
    {
        public List<string> Lines { get; } = [];
        public void Write(LogLevel level, string text) { lock (Lines) Lines.Add(text); }
    }
}
