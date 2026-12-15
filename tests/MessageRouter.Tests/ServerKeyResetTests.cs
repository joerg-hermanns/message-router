using MessageRouter.Client;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>"--configure --scope machine" with a new server makes every user's client forget its pinned server key once.</summary>
public sealed class ServerKeyResetTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrpin");

    public void Dispose() { try { _dir.Delete(true); } catch { } }

    private ClientConfig Load(string? reset)
    {
        File.WriteAllText(Path.Combine(_dir.FullName, "client.json"), reset is null ? "{}" : $$"""{ "serverKeyReset": "{{reset}}" }""");
        return ClientConfig.Load(["--data", _dir.FullName]);
    }

    [Fact]
    public void PinIsForgottenOncePerResetValue()
    {
        var pin = Path.Combine(_dir.FullName, "server.pin");
        File.WriteAllText(pin, "old");

        Assert.False(Load(null).ApplyServerKeyReset());           // no reset configured: pin stays
        Assert.True(File.Exists(pin));

        Assert.True(Load("a1").ApplyServerKeyReset());            // new value: pin deleted
        Assert.False(File.Exists(pin));

        File.WriteAllText(pin, "new server");                      // pinned again on the next contact
        Assert.False(Load("a1").ApplyServerKeyReset());           // same value: the new pin stays
        Assert.True(File.Exists(pin));

        Assert.True(Load("b2").ApplyServerKeyReset());            // the next server change
        Assert.False(File.Exists(pin));
    }
}
