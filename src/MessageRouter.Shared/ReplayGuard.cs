// ReplayGuard.cs - replay protection for decrypted protocol messages. Used by the server (one guard for all
// client / sender keys) and by ServerLink on clients and senders (for packets from the server).

namespace MessageRouter.Shared;

/// <summary>
/// Accepts every (key, message id) once and only within ±<see cref="Protocol.MaxClockSkewSeconds"/> of the local clock.
/// Together with AES-GCM this stops a captured packet from being played back.
/// </summary>
/// <remarks>
/// AES-GCM proves who sent a packet but not that it is fresh. The timestamp check bounds how long a recorded
/// packet stays usable, so ids only need to be remembered for a limited time instead of forever. Thread-safe.
/// </remarks>
public sealed class ReplayGuard
{
    // "keyIdHex/messageId" -> time (Unix ms) after which the entry may be forgotten
    private readonly Dictionary<string, long> _seen = new(StringComparer.Ordinal);
    private readonly long _windowMs;
    private long _lastPrune;
    private readonly int _maxEntries;

    /// <param name="windowSeconds">Allowed clock difference in seconds (default <see cref="Protocol.MaxClockSkewSeconds"/>).</param>
    /// <param name="maxEntries">Entry count that triggers an extra prune; bounds memory under a flood of valid packets.</param>
    public ReplayGuard(int windowSeconds = Protocol.MaxClockSkewSeconds, int maxEntries = 500_000)
    {
        _windowMs = windowSeconds * 1000L;
        _maxEntries = maxEntries;
    }

    /// <summary>Checks a decrypted message and remembers its id if it is accepted.</summary>
    /// <param name="keyIdHex">Name of the sending key (the same message id from different keys is no replay).</param>
    /// <param name="msg">The decrypted message (its Id and Ts are used).</param>
    /// <param name="now">Current time in Unix ms; only for tests.</param>
    /// <returns>
    /// <see cref="ReplayResult.Ok"/> for a new message, <see cref="ReplayResult.Replay"/> for an id seen before
    /// (or an invalid id), <see cref="ReplayResult.ClockSkew"/> when Ts is outside the window.
    /// </returns>
    public ReplayResult Check(string keyIdHex, ProtoMsg msg, long? now = null)
    {
        long t = now ?? Protocol.Now;
        // checked first: a too old / too new packet is rejected without touching the table
        if (Math.Abs(t - msg.Ts) > _windowMs) return ReplayResult.ClockSkew;
        // ids are 24 hex digits; empty or huge ids are rejected (no memory abuse through long keys)
        if (string.IsNullOrEmpty(msg.Id) || msg.Id.Length > 64) return ReplayResult.Replay;
        lock (_seen)
        {
            // prune every 30 s, or every second while the table is full - never a full scan per packet, which
            // would be far too expensive when the entries cannot be removed yet (all younger than two windows)
            if (t - _lastPrune > 30_000 || (_seen.Count > _maxEntries && t - _lastPrune > 1_000))
            {
                foreach (var kv in _seen.Where(kv => kv.Value < t).ToList()) _seen.Remove(kv.Key);
                _lastPrune = t;
            }
            var k = keyIdHex + "/" + msg.Id;
            if (_seen.ContainsKey(k)) return ReplayResult.Replay;
            // Keep the id for 2 windows from now: a packet with Ts up to one window in the future would still be
            // accepted by the clock check until (Ts + window) <= (now + 2 windows), so it must not be forgotten earlier.
            _seen[k] = t + 2 * _windowMs;
            return ReplayResult.Ok;
        }
    }
}

/// <summary>
/// Result of <see cref="ReplayGuard.Check"/>: Ok = new message, process it; Replay = seen before (or invalid id),
/// drop it (the server re-sends its cached answer for repeated requests); ClockSkew = timestamp too far from the
/// local clock, drop it and log a clock problem.
/// </summary>
public enum ReplayResult { Ok, Replay, ClockSkew }
