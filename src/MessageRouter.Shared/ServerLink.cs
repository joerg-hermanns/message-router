using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace MessageRouter.Shared;

public sealed class LinkOptions
{
    /// <summary>DNS name (A record or CNAME), IP address, optionally with ":port".</summary>
    public string Server { get; set; } = Protocol.DefaultServerName;
    public int Port { get; set; } = Protocol.DefaultPort;
    /// <summary>Expected server key fingerprint. Empty: trust on first use and remember it in <see cref="PinFile"/>.</summary>
    public string? ServerFingerprint { get; set; }
    public string? PinFile { get; set; }
}

public sealed class ServerKeyMismatchException(string expected, string actual)
    : Exception($"Der Schlüssel des Servers hat sich geändert (erwartet {expected}, erhalten {actual}).")
{
    public string Expected { get; } = expected;
    public string Actual { get; } = actual;
}

/// <summary>
/// Client side of the UDP protocol, used by the popup client and the send tool: finds the server (DNS / config),
/// checks its key, encrypts every message with the pairwise key and matches answers to requests.
/// Packets the server sends on its own (deliver, dismiss) are raised as <see cref="Unsolicited"/>.
/// </summary>
public sealed class ServerLink : IDisposable
{
    private readonly KeyPair _key;
    private readonly LinkOptions _opt;
    private readonly ILog _log;
    private readonly Socket _socket;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<string, TaskCompletionSource<ProtoMsg>> _pending = new();
    private readonly ReplayGuard _replay = new();
    private TaskCompletionSource<(byte[] Spki, IPEndPoint From)>? _hello;
    private byte[]? _packetKey;
    private byte[]? _serverSpki;
    private volatile IPEndPoint? _server;
    private readonly Task _receiveLoop;

    public event Action<ProtoMsg>? Unsolicited;
    public event Action? UnknownKey;

    public int LocalPort => ((IPEndPoint)_socket.LocalEndPoint!).Port;
    public IPEndPoint? ServerEndPoint => _server;
    public string? ServerFingerprint => _serverSpki is null ? null : Fingerprint.Of(_serverSpki);
    public bool Connected => _packetKey != null && _server != null;
    public KeyPair Key => _key;

    public ServerLink(KeyPair key, LinkOptions opt, ILog? log = null, int localPort = 0)
    {
        _key = key;
        _opt = opt;
        _log = log ?? NullLog.Instance;
        _socket = Net.CreateUdpSocket(localPort);
        _receiveLoop = Task.Run(ReceiveLoop);
    }

    /// <summary>Resolves the server, asks for its key (HELLO), checks the pin and derives the packet key.</summary>
    public async Task ConnectAsync(CancellationToken ct = default)
    {
        var endpoints = await Net.ResolveAsync(_opt.Server, _opt.Port, ct).ConfigureAwait(false);
        if (endpoints.Count == 0) throw new IOException($"'{_opt.Server}' hat keine Adresse.");

        (byte[] Spki, IPEndPoint From) reply = ([], new IPEndPoint(IPAddress.Any, 0));
        bool ok = false;
        for (int attempt = 0; attempt < 4 && !ok; attempt++)
        {
            _hello = new TaskCompletionSource<(byte[], IPEndPoint)>(TaskCreationOptions.RunContinuationsAsynchronously);
            var hello = PacketCodec.Hello();
            foreach (var ep in endpoints) TrySend(hello, ep);
            var done = await Task.WhenAny(_hello.Task, Task.Delay(700 * (attempt + 1), ct)).ConfigureAwait(false);
            if (done == _hello.Task) { reply = _hello.Task.Result; ok = true; }
        }
        if (!ok) throw new TimeoutException($"Server {_opt.Server} ({string.Join(", ", endpoints)}) antwortet nicht.");

        var fp = Fingerprint.Normalize(Fingerprint.Of(reply.Spki));
        var expected = !string.IsNullOrWhiteSpace(_opt.ServerFingerprint) ? Fingerprint.Normalize(_opt.ServerFingerprint)
                     : _opt.PinFile != null && File.Exists(_opt.PinFile) ? Fingerprint.Normalize(File.ReadAllText(_opt.PinFile))
                     : null;
        if (expected != null && expected.Length > 0 && expected != fp)
            throw new ServerKeyMismatchException(expected, fp);
        if (expected is null or "" && _opt.PinFile != null)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_opt.PinFile))!);
            File.WriteAllText(_opt.PinFile, Fingerprint.Of(reply.Spki) + Environment.NewLine);
            _log.Info($"Server-Schlüssel gemerkt: {Fingerprint.Of(reply.Spki)}");
        }
        _serverSpki = reply.Spki;
        _packetKey = PacketKeys.Derive(_key, reply.Spki, _key.PublicKey, reply.Spki);
        _server = Net.Normalize(reply.From);
        _log.Debug($"verbunden mit {_server}");
    }

    /// <summary>
    /// Sends a request and waits for the answer (a message whose Re is the request's id). Retries send the same
    /// packet again; the server answers a repeated packet with its cached answer, so nothing is done twice.
    /// </summary>
    public async Task<T> RequestAsync<T>(ProtoMsg request, int attempts = 4, int firstTimeoutMs = 800,
                                         bool includeKey = false, CancellationToken ct = default) where T : ProtoMsg
    {
        if (_packetKey is null || _server is null) throw new InvalidOperationException("nicht verbunden");
        var tcs = new TaskCompletionSource<ProtoMsg>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[request.Id] = tcs;
        try
        {
            var packet = includeKey
                ? PacketCodec.SealWithKey(Direction.ToServer, _key.PublicKey, _packetKey, request.ToBytes())
                : PacketCodec.Seal(Direction.ToServer, _key.KeyId, _packetKey, request.ToBytes());
            int timeout = firstTimeoutMs;
            for (int i = 0; i < attempts; i++)
            {
                TrySend(packet, _server);
                var done = await Task.WhenAny(tcs.Task, Task.Delay(timeout, ct)).ConfigureAwait(false);
                if (done == tcs.Task)
                {
                    var answer = tcs.Task.Result;
                    if (answer is T t) return t;
                    if (answer is AckMsg { Ok: false } nack) throw new ServerErrorException(nack.Error ?? "Fehler");
                    throw new IOException($"unerwartete Antwort {answer.GetType().Name}");
                }
                timeout = Math.Min(timeout * 2, 5000);
            }
            throw new TimeoutException("keine Antwort vom Server");
        }
        finally { _pending.TryRemove(request.Id, out _); }
    }

    /// <summary>Sends a message without waiting for an answer.</summary>
    public void Post(ProtoMsg msg)
    {
        if (_packetKey is null || _server is null) return;
        TrySend(PacketCodec.Seal(Direction.ToServer, _key.KeyId, _packetKey, msg.ToBytes()), _server);
    }

    private void TrySend(byte[] packet, IPEndPoint ep)
    {
        try { _socket.SendTo(packet, ep); }
        catch (SocketException ex) { _log.Debug($"senden an {ep}: {ex.SocketErrorCode}"); }
        catch (ObjectDisposedException) { }
    }

    private async Task ReceiveLoop()
    {
        var buf = new byte[65536];
        EndPoint any = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!_cts.IsCancellationRequested)
        {
            SocketReceiveFromResult r;
            try { r = await _socket.ReceiveFromAsync(buf, SocketFlags.None, any, _cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException ex) { _log.Debug($"empfangen: {ex.SocketErrorCode}"); continue; }
            try { Handle(buf, r.ReceivedBytes, (IPEndPoint)r.RemoteEndPoint); }
            catch (Exception ex) { _log.Warn($"Paket von {r.RemoteEndPoint} nicht verarbeitet: {ex.Message}"); }
        }
    }

    private void Handle(byte[] buf, int len, IPEndPoint from)
    {
        if (!PacketCodec.TryParse(buf, len, out var p) || p.Direction != Direction.ToClient) return;
        switch (p.Kind)
        {
            case PacketKind.HelloReply:
                _hello?.TrySetResult((p.PublicKey!, from));
                return;
            case PacketKind.UnknownKey:
                if (p.KeyId!.AsSpan().SequenceEqual(_key.KeyId)) UnknownKey?.Invoke();
                return;
            case PacketKind.Sealed:
                if (_packetKey is null || !p.KeyId!.AsSpan().SequenceEqual(_key.KeyId)) return;
                var plain = PacketCodec.Open(p, _packetKey);
                if (plain is null) return;                                  // not from our server
                var msg = ProtoMsg.FromBytes(plain);
                if (msg is null) return;
                if (_replay.Check("srv", msg) != ReplayResult.Ok) { _log.Debug("Paket verworfen (Wiederholung / Uhrzeit)"); return; }
                if (msg.Re != null && _pending.TryGetValue(msg.Re, out var tcs)) { tcs.TrySetResult(msg); return; }
                if (msg.Re == null) Unsolicited?.Invoke(msg);
                return;
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _socket.Dispose();
        try { _receiveLoop.Wait(1000); } catch { }
        _cts.Dispose();
    }
}

public sealed class ServerErrorException(string message) : Exception(message);
