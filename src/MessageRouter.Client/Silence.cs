// Silence.cs - "Silence for ..." in the tray menu: for a chosen time the client shows no pop-ups (except
// CRITICAL ones). Messages that arrive meanwhile go to the history and are reported to the server as "silenced".
// The state is kept in a small file, so a restart (e.g. the self update) does not end the silence early.

using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>Silence period of the client: until when, and how many messages arrived during it.</summary>
/// <remarks>Times are Unix ms (UTC). Not thread-safe: used on the UI thread only.</remarks>
internal sealed class Silence
{
    /// <summary>The choices in the tray menu.</summary>
    public static readonly (string Label, TimeSpan Duration)[] Choices =
    [
        ("30 minutes", TimeSpan.FromMinutes(30)), ("1 hour", TimeSpan.FromHours(1)), ("2 hours", TimeSpan.FromHours(2)),
        ("4 hours", TimeSpan.FromHours(4)), ("8 hours", TimeSpan.FromHours(8)),
    ];

    private readonly string _file;

    /// <summary>End of the silence (Unix ms); 0 = not silenced.</summary>
    public long Until { get; private set; }
    /// <summary>Messages that arrived and were not shown during the current silence.</summary>
    public int Missed { get; private set; }

    /// <summary>Loads the state from <paramref name="file"/> ("until missed"); a missing or broken file means not silenced.</summary>
    public Silence(string file)
    {
        _file = file;
        try
        {
            var parts = File.ReadAllText(file).Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 1 && long.TryParse(parts[0], out var u)) Until = u;
            if (parts.Length >= 2 && int.TryParse(parts[1], out var m)) Missed = m;
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    /// <summary>True while the silence lasts.</summary>
    public bool IsActive(long now) => Until > now;

    /// <summary>
    /// Starts (or replaces) a silence of <paramref name="duration"/> from now. The count of missed messages is
    /// kept when a running silence is extended.
    /// </summary>
    public void Start(TimeSpan duration, long now)
    {
        if (!IsActive(now)) Missed = 0;
        Until = now + (long)duration.TotalMilliseconds;
        Save();
    }

    /// <summary>A message was not shown because of the silence.</summary>
    public void CountMissed() { Missed++; Save(); }

    /// <summary>Ends the silence (menu "End silence" or time over).</summary>
    /// <returns>The number of messages that arrived during it.</returns>
    public int End()
    {
        int missed = Missed;
        Until = 0;
        Missed = 0;
        try { File.Delete(_file); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        return missed;
    }

    /// <summary>Whether a message must not be shown now: silenced, and not CRITICAL (those always come through).</summary>
    public bool Suppresses(Severity severity, long now) => IsActive(now) && severity != Severity.Critical;

    private void Save()
    {
        try { File.WriteAllText(_file, $"{Until} {Missed}"); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
