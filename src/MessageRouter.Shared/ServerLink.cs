using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

// ServerLink.cs - the client side of the UDP transport, shared by the tray client (MessageRouter.exe) and the
// send tool (mrsend.exe). The server has its own receive loop (RouterServer) and does not use this class.
// Flow: ConnectAsync (HELLO -> server key -> fingerprint pin -> pairwise key), then RequestAsync / Post for
// requests, and the Unsolicited event for packets the server pushes (deliver, dismiss).

namespace MessageRouter.Shared;

/// <summary>Where the server is and which key it must have (from the client / sender configuration).</summary>
public sealed class LinkOptions
{
    /// <summary>DNS name (A record or CNAME), IP address, optionally with ":port".</summary>
    public string Server { get; set; } = Protocol.DefaultServerName;
    /// <summary>Port used when <see cref="Server"/> has none.</summary>
    public int Port { get; set; } = Protocol.DefaultPort;
    /// <summary>Expected server key fingerprint. Empty: trust on first use and remember it in <see cref="PinFile"/>.</summary>
    public string? ServerFingerprint { get; set; }
    /// <summary>
    /// File that stores the server fingerprint seen on first contact (trust on first use). Later connections must
    /// see the same key. Null: no pinning at all unless <see cref="ServerFingerprint"/> is set.
    /// </summary>
    public string? PinFile { get; set; }
}

/// <summary>
/// The server presented a key whose fingerprint differs from the configured / pinned one - either the server was
/// reinstalled with a new key or someone impersonates it. The connection is refused; an admin has to decide.
/// </summary>
public sealed class ServerKeyMismatchException(string expected, string actual)
    : Exception($"The server key has changed (expected {expected}, received {actual}).")
{
    /// <summary>Normalized fingerprint that was expected.</summary>
    public string Expected { get; } = expected;
    /// <summary>Normalized fingerprint the server presented.</summary>
    public string Actual { get; } = actual;
}

/// <summary>
/// Client side of the UDP protocol, used by the popup client and the send tool: finds the server (DNS / config),
/// checks its key, encrypts every message with the pairwise key and matches answers to requests.
/// Packets the server sends on its own (deliver, dismiss) are raised as <see cref="Unsolicited"/>.
/// </summary>
/// <remarks>
/// One UDP socket is used for sending and receiving, so the server's answers and pushes come back through the
/// same local port / NAT mapping (no inbound firewall rule needed on the client). Events are raised on the
/// receive loop's thread pool thread.
/// </remarks>
public sealed class ServerLink : IDisposable
{
    private readonly KeyPair _key;
    private readonly LinkOptions _opt;
    private readonly ILog _log;
    private readonly Socket _socket;
    private readonly CancellationTokenSource _cts = new();
    // open requests by request id; the receive loop completes them when an answer with a matching Re arrives
    private readonly ConcurrentDictionary<string, TaskCompletionSource<ProtoMsg>> _pending = new();
    // replay / clock check for packets from the server (one fixed peer, so a constant key name "srv" is used)
    private readonly ReplayGuard _replay = new();
    // set while ConnectAsync waits for a HelloReply
    private TaskCompletionSource<(byte[] Spki, IPEndPoint From)>? _hello;
    private byte[]? _packetKey;
    private byte[]? _serverSpki;
    // endpoint that answered HELLO; all requests go there (volatile: read by other threads)
    private volatile IPEndPoint? _server;
    private readonly Task _receiveLoop;

    /// <summary>A verified message from the server that is not an answer to a request (deliver, dismiss).</summary>
    public event Action<ProtoMsg>? Unsolicited;
    /// <summary>
    /// The server reported that it does not know our key (registration deleted, server database reset). The owner
    /// should register again with a SealedWithKey packet. Note: this packet is unauthenticated.
    /// </summary>
    public event Action? UnknownKey;

    /// <summary>Local UDP port of the socket - announced to the server so it can push deliver packets to it.</summary>
    public int LocalPort => ((IPEndPoint)_socket.LocalEndPoint!).Port;
    /// <summary>Server endpoint in use, null before <see cref="ConnectAsync"/> succeeded.</summary>
    public IPEndPoint? ServerEndPoint => _server;
    /// <summary>Fingerprint of the connected server's key (grouped hex), null before connecting.</summary>
    public string? ServerFingerprint => _serverSpki is null ? null : Fingerprint.Of(_serverSpki);
    /// <summary>True after a successful <see cref="ConnectAsync"/>.</summary>
    public bool Connected => _packetKey != null && _server != null;
    /// <summary>Our own key pair.</summary>
    public KeyPair Key => _key;

    /// <summary>Creates the socket and starts the receive loop. Call <see cref="ConnectAsync"/> before sending.</summary>
    /// <param name="key">Our long-term key (client or sender key).</param>
    /// <param name="opt">Server address and key pinning.</param>
    /// <param name="log">Optional log; protocol details go to Debug.</param>
    /// <param name="localPort">Local UDP port, 0 = a free dynamic port.</param>
    public ServerLink(KeyPair key, LinkOptions opt, ILog? log = null, int localPort = 0)
    {
        _key = key;
        _opt = opt;
        _log = log ?? NullLog.Instance;
        _socket = Net.CreateUdpSocket(localPort);
        _receiveLoop = Task.Run(ReceiveLoop);
    }

    /// <summary>Resolves the server, asks for its key (HELLO), checks the pin and derives the packet key.</summary>
    /// <remarks>
    /// The HelloReply itself is not authenticated; security rests on the fingerprint check. Without a configured
    /// fingerprint and without an existing pin file the first key seen is trusted and pinned (TOFU), so the very
    /// first contact should happen on a trusted network or with <see cref="LinkOptions.ServerFingerprint"/> set.
    /// </remarks>
    /// <exception cref="IOException">The server name has no address.</exception>
    /// <exception cref="TimeoutException">No HelloReply after 4 attempts (about 7 seconds in total).</exception>
    /// <exception cref="ServerKeyMismatchException">The server key does not match the configured / pinned fingerprint.</exception>
    public async Task ConnectAsync(CancellationToken ct = default)
    {
        var endpoints = await Net.ResolveAsync(_opt.Server, _opt.Port, ct).ConfigureAwait(false);
        if (endpoints.Count == 0) throw new IOException($"'{_opt.Server}' has no address.");

        (byte[] Spki, IPEndPoint From) reply = ([], new IPEndPoint(IPAddress.Any, 0));
        bool ok = false;
        // HELLO goes to all resolved addresses at once (IPv4 and IPv6); the first one that answers wins and is used
        // from then on. Waits grow linearly: 0.7, 1.4, 2.1, 2.8 s (UDP loss, server busy starting up).
        for (int attempt = 0; attempt < 4 && !ok; attempt++)
        {
            _hello = new TaskCompletionSource<(byte[], IPEndPoint)>(TaskCreationOptions.RunContinuationsAsynchronously);
            var hello = PacketCodec.Hello();
            foreach (var ep in endpoints) TrySend(hello, ep);
            var done = await Task.WhenAny(_hello.Task, Task.Delay(700 * (attempt + 1), ct)).ConfigureAwait(false);
            if (done == _hello.Task) { reply = _hello.Task.Result; ok = true; }
        }
        if (!ok) throw new TimeoutException($"Server {_opt.Server} ({string.Join(", ", endpoints)}) is not responding.");

        // Pin check: a configured fingerprint takes precedence over the pin file; both are compared normalized
        // (hex digits only), so any grouping / separators in the config are fine.
        var fp = Fingerprint.Normalize(Fingerprint.Of(reply.Spki));
        var expected = !string.IsNullOrWhiteSpace(_opt.ServerFingerprint) ? Fingerprint.Normalize(_opt.ServerFingerprint)
                     : _opt.PinFile != null && File.Exists(_opt.PinFile) ? Fingerprint.Normalize(File.ReadAllText(_opt.PinFile))
                     : null;
        if (expected != null && expected.Length > 0 && expected != fp)
            throw new ServerKeyMismatchException(expected, fp);
        // first contact (or an empty pin file): remember this key
        if (expected is null or "" && _opt.PinFile != null)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_opt.PinFile))!);
            File.WriteAllText(_opt.PinFile, Fingerprint.Of(reply.Spki) + Environment.NewLine);
            _log.Info($"Server key remembered: {Fingerprint.Of(reply.Spki)}");
        }
        _serverSpki = reply.Spki;
        // we are the client side of the pair: own = our key, peer = server, salt order (client, server)
        _packetKey = PacketKeys.Derive(_key, reply.Spki, _key.PublicKey, reply.Spki);
        // the address that actually answered, IPv4-mapped IPv6 turned back into IPv4
        _server = Net.Normalize(reply.From);
        _log.Debug($"connected to {_server}");
    }

    /// <summary>
    /// Sends a request and waits for the answer (a message whose Re is the request's id). Retries send the same
    /// packet again; the server answers a repeated packet with its cached answer, so nothing is done twice.
    /// </summary>
    /// <remarks>
    /// The packet is sealed once and re-sent byte for byte: same message id and Ts, so the server's replay guard
    /// recognizes the retry and replays its cached answer (the original answer may just have been lost). The wait
    /// doubles per attempt, capped at 5 s: with the defaults 0.8 + 1.6 + 3.2 + 5 = about 10.6 s in total.
    /// </remarks>
    /// <typeparam name="T">Expected answer type.</typeparam>
    /// <param name="request">The request; its <see cref="ProtoMsg.Id"/> is the correlation key.</param>
    /// <param name="attempts">How often the packet is sent at most.</param>
    /// <param name="firstTimeoutMs">Wait after the first send in milliseconds.</param>
    /// <param name="includeKey">True: send as SealedWithKey (registration, the server does not know our key yet).</param>
    /// <param name="ct">Cancels the wait.</param>
    /// <returns>The answer of type <typeparamref name="T"/>.</returns>
    /// <exception cref="InvalidOperationException">Not connected.</exception>
    /// <exception cref="ServerErrorException">The server answered with an <see cref="AckMsg"/> with Ok=false.</exception>
    /// <exception cref="IOException">The server answered with another unexpected type.</exception>
    /// <exception cref="TimeoutException">No answer after all attempts.</exception>
    public async Task<T> RequestAsync<T>(ProtoMsg request, int attempts = 4, int firstTimeoutMs = 800,
                                         bool includeKey = false, CancellationToken ct = default) where T : ProtoMsg
    {
        if (_packetKey is null || _server is null) throw new InvalidOperationException("not connected");
        var tcs = new TaskCompletionSource<ProtoMsg>(TaskCreationOptions.RunContinuationsAsynchronously);
        // register before sending, so a very fast answer cannot arrive before anyone waits for it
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
                    if (answer is AckMsg { Ok: false } nack) throw new ServerErrorException(nack.Error ?? "error");
                    throw new IOException($"unexpected answer {answer.GetType().Name}");
                }
                timeout = Math.Min(timeout * 2, 5000);
            }
            throw new TimeoutException("no answer from the server");
        }
        finally { _pending.TryRemove(request.Id, out _); }
    }

    /// <summary>Sends a message without waiting for an answer.</summary>
    /// <remarks>Silently does nothing when not connected; no retry - only for messages whose loss does not matter.</remarks>
    public void Post(ProtoMsg msg)
    {
        if (_packetKey is null || _server is null) return;
        TrySend(PacketCodec.Seal(Direction.ToServer, _key.KeyId, _packetKey, msg.ToBytes()), _server);
    }

    /// <summary>Sends one datagram; send errors (network down, unreachable) are only logged, the retry logic handles them.</summary>
    private void TrySend(byte[] packet, IPEndPoint ep)
    {
        try { _socket.SendTo(packet, ep); }
        catch (SocketException ex) { _log.Debug($"send to {ep}: {ex.SocketErrorCode}"); }
        catch (ObjectDisposedException) { }
    }

    /// <summary>
    /// Receives datagrams until disposed. A single buffer is reused: <see cref="Handle"/> processes each packet
    /// completely (synchronously) before the next receive. Errors of single packets never end the loop.
    /// </summary>
    private async Task ReceiveLoop()
    {
        // large enough for any UDP datagram; oversized packets are rejected by PacketCodec.TryParse
        var buf = new byte[65536];
        EndPoint any = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!_cts.IsCancellationRequested)
        {
            SocketReceiveFromResult r;
            try { r = await _socket.ReceiveFromAsync(buf, SocketFlags.None, any, _cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException ex) { _log.Debug($"receive: {ex.SocketErrorCode}"); continue; }
            try { Handle(buf, r.ReceivedBytes, (IPEndPoint)r.RemoteEndPoint); }
            catch (Exception ex) { _log.Warn($"Packet from {r.RemoteEndPoint} not processed: {ex.Message}"); }
        }
    }

    /// <summary>
    /// Processes one received datagram: HelloReply completes a pending connect, UnknownKey raises
    /// <see cref="UnknownKey"/>, Sealed packets are decrypted, replay-checked and either matched to a pending
    /// request (by Re) or raised as <see cref="Unsolicited"/>. Everything else is dropped silently.
    /// </summary>
    private void Handle(byte[] buf, int len, IPEndPoint from)
    {
        if (!PacketCodec.TryParse(buf, len, out var p) || p.Direction != Direction.ToClient) return;
        switch (p.Kind)
        {
            case PacketKind.HelloReply:
                // accepted from any source address: the key is verified by fingerprint in ConnectAsync
                _hello?.TrySetResult((p.PublicKey!, from));
                return;
            case PacketKind.UnknownKey:
                // only react to our own key id (unauthenticated packet - the worst case is a needless re-register)
                if (p.KeyId!.AsSpan().SequenceEqual(_key.KeyId)) UnknownKey?.Invoke();
                return;
            case PacketKind.Sealed:
                // the server seals with the client's key id, so a packet for another key is not for us
                if (_packetKey is null || !p.KeyId!.AsSpan().SequenceEqual(_key.KeyId)) return;
                var plain = PacketCodec.Open(p, _packetKey);
                if (plain is null) return;                                  // not from our server
                var msg = ProtoMsg.FromBytes(plain);
                if (msg is null) return;
                // A valid tag proves the packet came from the server, but it could be a recorded copy. The replay
                // guard drops duplicates and packets outside the clock window. The server's deliver retries are
                // new packets with new ids, so they pass; the client dedups them by MsgId itself.
                if (_replay.Check("srv", msg) != ReplayResult.Ok) { _log.Debug("Packet dropped (replay / clock)"); return; }
                if (msg.Re != null && _pending.TryGetValue(msg.Re, out var tcs)) { tcs.TrySetResult(msg); return; }
                // an answer nobody waits for any more (late, after a timeout) is dropped
                if (msg.Re == null) Unsolicited?.Invoke(msg);
                return;
        }
    }

    /// <summary>Stops the receive loop and closes the socket (waits up to 1 s for the loop to end).</summary>
    public void Dispose()
    {
        _cts.Cancel();
        _socket.Dispose();
        try { _receiveLoop.Wait(1000); } catch { }
        _cts.Dispose();
    }
}

/// <summary>The server refused a request (<see cref="AckMsg"/> with Ok=false); the message is the server's reason.</summary>
public sealed class ServerErrorException(string message) : Exception(message);
