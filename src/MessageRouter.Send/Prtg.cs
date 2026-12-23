// Prtg.cs - "mrsend prtg": an alarm of PRTG Network Monitor (notification "Execute Program") as a message.
// docs/PRTG.md is the guide for administrators.
//
// PRTG puts the values of its placeholders into the command line. A sensor message can contain quotes, backslashes
// or anything else, which breaks the normal splitting into arguments - so this command reads the raw command line:
// a value ends where the next known option starts, and --message, the last one, takes everything that follows.

using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using MessageRouter.Shared;

namespace MessageRouter.Send;

/// <summary>Parses the call and builds title, text and severity.</summary>
internal static partial class Prtg
{
    /// <summary>Everything a call can contain; --message is last and handled separately.</summary>
    private static readonly string[] Options =
        ["to", "severity", "severity-ended", "timeout", "from", "status", "device", "sensor", "host", "group", "value", "down", "since", "link",
         "server", "port", "fingerprint", "name", "data", "log"];

    /// <summary>Longest sensor message passed on (characters); far below the limit of the server.</summary>
    internal const int MaxMessage = 3000;

    [GeneratedRegex(@"\sprtg(?=\s+--)")]
    private static partial Regex CommandWord();
    [GeneratedRegex(@"(?<=\s)--message(?=\s|$)")]
    private static partial Regex MessageOption();
    [GeneratedRegex(@"(?<=\s)--([a-z]+(?:-[a-z]+)*)(?=\s|$)")]
    private static partial Regex AnyOption();
    /// <summary>"Down ended (now: Up)" of %status: group 1 what ended, group 2 the status now.</summary>
    [GeneratedRegex(@"^(.+?)[\s(]+(?:now|jetzt)\s*:\s*(.+?)\)?$", RegexOptions.IgnoreCase)]
    private static partial Regex EndedPart();
    [GeneratedRegex(@"\b(?:ended|beendet|endete)\b", RegexOptions.IgnoreCase)]
    private static partial Regex EndedWord();

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCommandLineW();

    /// <summary>The command line of this process exactly as the caller passed it.</summary>
    public static string RawCommandLine() => Marshal.PtrToStringUni(GetCommandLineW()) ?? "";

    /// <summary>Splits the raw command line into option -&gt; value.</summary>
    /// <exception cref="FormatException">Unknown option (before --message) or no options at all.</exception>
    public static Dictionary<string, string> Parse(string commandLine)
    {
        var start = CommandWord().Match(commandLine);
        if (!start.Success) throw new FormatException("options missing");
        var s = commandLine[(start.Index + start.Length)..];
        var values = new Dictionary<string, string>();
        var msg = MessageOption().Match(s);
        if (msg.Success)
        {
            values["message"] = Unquote(s[(msg.Index + msg.Length)..]);
            s = s[..msg.Index];
        }
        var found = AnyOption().Matches(s);
        for (int i = 0; i < found.Count; i++)
        {
            var name = found[i].Groups[1].Value;
            // a typo must not silently become part of the value before it
            if (!Options.Contains(name)) throw new FormatException($"unknown option --{name}");
            int from = found[i].Index + found[i].Length, to = i + 1 < found.Count ? found[i + 1].Index : s.Length;
            values[name] = Unquote(s[from..to]);
        }
        return values;
    }

    /// <summary>Removes the quotes around a value (not those inside) and the backslash of an escaped quote.</summary>
    private static string Unquote(string v)
    {
        v = v.Trim();
        if (v.StartsWith('"'))
        {
            v = v[1..];
            if (v.EndsWith('"')) v = v[..^1];
        }
        return v.Replace("\\\"", "\"").Trim();
    }

    /// <summary>The finished message.</summary>
    /// <param name="TimeoutSeconds">Display time unless --timeout is given.</param>
    /// <param name="Ended">All-clear: a problem ended ("Down ended"), or the sensor is up.</param>
    public sealed record Alarm(string Title, string Text, Severity Severity, int TimeoutSeconds, bool Ended = false);

    /// <summary>Builds the message from the values of <see cref="Parse"/>.</summary>
    public static Alarm Compose(IReadOnlyDictionary<string, string> v)
    {
        // "Send test notification" of PRTG passes the placeholders themselves ("%device") instead of values
        if (v.GetValueOrDefault("status") is ['%', ..] or null && v.GetValueOrDefault("device") is ['%', ..])
            return new("PRTG test notification", "The connection from PRTG to the Message Router works.\n" +
                       "A real alarm shows device, sensor and message here.", Severity.Low, 0);

        string Get(string name) => v.GetValueOrDefault(name) is { Length: > 0 } s && s[0] != '%' ? s : "";
        var status = Get("status");
        // "Down ended (now: Warning)": the end of a problem must be visible, not only the new status. It is an all-clear
        // only when a problem ended and the sensor is not down now ("Up ended (now: Warning)" is an alarm).
        string? ended = null;
        if (EndedPart().Match(status) is { Success: true } m)
        {
            var before = m.Groups[1].Value.Trim();
            status = m.Groups[2].Value.Trim();
            if (IsProblem(before) && !IsDown(status)) ended = EndedWord().IsMatch(before) ? before : $"{before} ended";
        }
        else if (EndedWord().IsMatch(status) && IsProblem(status)) (ended, status) = (status, "");
        // "ended" without a new status counts like "Up"
        var (severity, color, timeout) = Rate(ended != null && status.Length == 0 ? "Up" : status);

        var name = string.Join(" - ", new[] { Get("device"), Get("sensor") }.Where(x => x.Length > 0));
        if (name.Length == 0) name = "PRTG alarm";
        var title = ended != null ? $"{ended.ToUpperInvariant()}{(status.Length > 0 ? $" (now: {status})" : "")}: {name}"
                  : status.Length > 0 ? $"{status.ToUpperInvariant()}: {name}" : name;

        var text = new StringBuilder();
        if (ended != null)
            text.Append($"[green]**{Escape(ended)}**[/green]")
                .Append(status.Length > 0 ? $" - now: [{color}]**{Escape(status)}**[/{color}]" : "").Append('\n');
        else if (status.Length > 0)
            text.Append($"[{color}]**{Escape(status)}**[/{color}]")
                .Append(Get("down") is { Length: > 0 } d && color == "red" ? $" for {Escape(d)}" : "").Append('\n');
        void Line(string label, string value) { if (value.Length > 0) text.Append(label).Append(": ").Append(value).Append('\n'); }
        var host = Get("host");
        Line("Device", Escape(Get("device")) + (host.Length > 0 && host != Get("device") ? $" ({Escape(host)})" : ""));
        Line("Sensor", Escape(Get("sensor")));
        Line("Group", Escape(Get("group")));
        Line("Value", Escape(Get("value")));
        Line("Since", Escape(Get("since")));
        // a sensor message may really start with a percent sign, so no Get() here
        var message = v.GetValueOrDefault("message", "");
        if (message == "%message") message = "";
        if (message.Length > MaxMessage) message = message[..MaxMessage] + " ...";
        if (message.Length > 0) text.Append('\n').Append(Escape(message)).Append('\n');
        if (Get("link") is { Length: > 0 } link) text.Append('\n').Append(link);
        return new(title, text.ToString().Trim() is { Length: > 0 } t ? t : name, severity, timeout, ended != null || color == "green");
    }

    private static bool StartsWith(string status, params string[] words) =>
        words.Any(w => status.StartsWith(w, StringComparison.OrdinalIgnoreCase));
    /// <summary>Down, including "Down (Acknowledged)".</summary>
    private static bool IsDown(string status) => StartsWith(status, "down", "fehler");
    private static bool IsProblem(string status) => IsDown(status) || StartsWith(status, "warn", "unusual", "ungew");

    /// <summary>
    /// Severity, color and display time for a sensor status, in English or German (PRTG translates the value).
    /// Unknown words count as a warning.
    /// </summary>
    private static (Severity Severity, string Color, int Timeout) Rate(string status)
    {
        bool Has(params string[] words) => words.Any(w => status.Contains(w, StringComparison.OrdinalIgnoreCase));
        if (Has("acknowledged", "best\u00e4tigt")) return (Severity.Low, "orange", 0);
        if (IsDown(status)) return (Severity.High, "red", 0);
        if (StartsWith(status, "up", "ok")) return (Severity.Low, "green", 300);
        if (StartsWith(status, "paused", "pausiert")) return (Severity.Low, "gray", 300);
        return (Severity.Medium, "orange", 0);
    }

    /// <summary>Shows a value literally: formatting characters of the message format get a backslash.</summary>
    private static string Escape(string s)
    {
        var sb = new StringBuilder(s.Length + 8);
        bool lineStart = true;
        foreach (var c in s)
        {
            if (c is '\\' or '*' or '_' or '~' or '`' or '[' or ']' || (lineStart && c is '#' or '-')) sb.Append('\\');
            sb.Append(c);
            lineStart = c == '\n' || (lineStart && char.IsWhiteSpace(c));
        }
        return sb.ToString();
    }
}
