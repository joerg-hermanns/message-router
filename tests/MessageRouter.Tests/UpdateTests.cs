using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>Client update: version comparison and the server's check of the file in the update folder.</summary>
public sealed class UpdateTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrupd");

    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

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
}
