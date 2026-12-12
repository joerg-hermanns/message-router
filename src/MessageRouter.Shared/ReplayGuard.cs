namespace MessageRouter.Shared;

/// <summary>
/// Accepts every (key, message id) once and only within ±<see cref="Protocol.MaxClockSkewSeconds"/> of the local clock.
/// Together with AES-GCM this stops a captured packet from being played back.
/// </summary>
public sealed class ReplayGuard
{
    private readonly Dictionary<string, long> _seen = new(StringComparer.Ordinal);
    private readonly long _windowMs;
    private long _lastPrune;
    private readonly int _maxEntries;

    public ReplayGuard(int windowSeconds = Protocol.MaxClockSkewSeconds, int maxEntries = 500_000)
    {
        _windowMs = windowSeconds * 1000L;
        _maxEntries = maxEntries;
    }

    public ReplayResult Check(string keyIdHex, ProtoMsg msg, long? now = null)
    {
        long t = now ?? Protocol.Now;
        if (Math.Abs(t - msg.Ts) > _windowMs) return ReplayResult.ClockSkew;
        if (string.IsNullOrEmpty(msg.Id) || msg.Id.Length > 64) return ReplayResult.Replay;
        lock (_seen)
        {
            if (t - _lastPrune > 30_000 || _seen.Count > _maxEntries)
            {
                foreach (var kv in _seen.Where(kv => kv.Value < t).ToList()) _seen.Remove(kv.Key);
                _lastPrune = t;
            }
            var k = keyIdHex + "/" + msg.Id;
            if (_seen.ContainsKey(k)) return ReplayResult.Replay;
            _seen[k] = t + 2 * _windowMs;
            return ReplayResult.Ok;
        }
    }
}

public enum ReplayResult { Ok, Replay, ClockSkew }
