using System.Text;

namespace MessageRouter.Shared;

/// <summary>
/// The small formatting language of message texts ("markup", the default format):
/// <code>
/// # Überschrift            ## kleinere Überschrift
/// - Aufzählung  (oder * )  ---  (Trennlinie)
/// **fett**  *kursiv*  __unterstrichen__  ~~durchgestrichen~~  `Code`
/// [red]rot[/red]  – Farben: red, green, blue, orange, gray, purple
/// \*  – Zeichen ohne Formatierung
/// </code>
/// Line breaks are kept. Unclosed formatting ends at the end of the line.
/// </summary>
public static class Markup
{
    public static readonly string[] ColorNames = ["red", "green", "blue", "orange", "gray", "purple"];
    // RTF color table entries (index 1..n)
    private static readonly (int R, int G, int B)[] Colors =
        [(0xC0, 0x00, 0x00), (0x00, 0x80, 0x00), (0x00, 0x50, 0xC8), (0xE0, 0x70, 0x00), (0x70, 0x70, 0x70), (0x80, 0x00, 0x80)];

    [Flags]
    public enum Style { None = 0, Bold = 1, Italic = 2, Underline = 4, Strike = 8, Code = 16 }

    public enum LineKind { Normal, Heading1, Heading2, Bullet, Rule }

    public readonly record struct Run(string Text, Style Style, int Color);

    public sealed record Line(LineKind Kind, List<Run> Runs);

    public static List<Line> Parse(string text)
    {
        var lines = new List<Line>();
        foreach (var raw in Normalize(text).Split('\n'))
        {
            var line = raw.TrimEnd();
            var trimmed = line.TrimStart();
            if (trimmed is "---" or "***" or "___")
                lines.Add(new Line(LineKind.Rule, []));
            else if (trimmed.StartsWith("## "))
                lines.Add(new Line(LineKind.Heading2, ParseInline(trimmed[3..])));
            else if (trimmed.StartsWith("# "))
                lines.Add(new Line(LineKind.Heading1, ParseInline(trimmed[2..])));
            else if (trimmed.StartsWith("- ") || trimmed.StartsWith("* ") || trimmed.StartsWith("• "))
                lines.Add(new Line(LineKind.Bullet, ParseInline(trimmed[2..])));
            else
                lines.Add(new Line(LineKind.Normal, ParseInline(line)));
        }
        while (lines.Count > 0 && lines[^1].Kind == LineKind.Normal && lines[^1].Runs.Count == 0) lines.RemoveAt(lines.Count - 1);
        return lines;
    }

    private static string Normalize(string text) => text.Replace("\r\n", "\n").Replace('\r', '\n');

    internal static List<Run> ParseInline(string s)
    {
        var runs = new List<Run>();
        var sb = new StringBuilder();
        var style = Style.None;
        var colors = new Stack<int>();
        int Color() => colors.Count > 0 ? colors.Peek() : 0;
        void Flush()
        {
            if (sb.Length == 0) return;
            runs.Add(new Run(sb.ToString(), style, Color()));
            sb.Clear();
        }
        bool CanOpen(int after) => after < s.Length && !char.IsWhiteSpace(s[after]);
        bool CanClose(int before) => before >= 0 && !char.IsWhiteSpace(s[before]);

        int i = 0;
        while (i < s.Length)
        {
            char c = s[i];
            // escapes
            if (c == '\\' && i + 1 < s.Length && "\\*_~`[]#-".Contains(s[i + 1]))
            {
                sb.Append(s[i + 1]); i += 2; continue;
            }
            // inside code: everything literal until the closing backtick
            if ((style & Style.Code) != 0)
            {
                if (c == '`') { Flush(); style &= ~Style.Code; i++; }
                else { sb.Append(c); i++; }
                continue;
            }
            if (c == '`' && s.IndexOf('`', i + 1) > i)
            {
                Flush(); style |= Style.Code; i++; continue;
            }
            if (TryToggle("**", Style.Bold) || TryToggle("__", Style.Underline) || TryToggle("~~", Style.Strike)
                || TryToggle("*", Style.Italic))
                continue;
            if (c == '[')
            {
                int close = s.IndexOf(']', i);
                if (close > i)
                {
                    var tag = s[(i + 1)..close].ToLowerInvariant();
                    int idx = Array.IndexOf(ColorNames, tag);
                    if (idx >= 0) { Flush(); colors.Push(idx + 1); i = close + 1; continue; }
                    if (tag.StartsWith('/') && (tag == "/" || Array.IndexOf(ColorNames, tag[1..]) >= 0) && colors.Count > 0)
                    {
                        Flush(); colors.Pop(); i = close + 1; continue;
                    }
                }
            }
            sb.Append(c); i++;
            continue;

            bool TryToggle(string marker, Style flag)
            {
                if (string.CompareOrdinal(s, i, marker, 0, marker.Length) != 0) return false;
                bool on = (style & flag) != 0;
                if (!on && CanOpen(i + marker.Length) && s.IndexOf(marker, i + marker.Length, StringComparison.Ordinal) > 0)
                {
                    Flush(); style |= flag; i += marker.Length; return true;
                }
                if (on && CanClose(i - 1))
                {
                    Flush(); style &= ~flag; i += marker.Length; return true;
                }
                return false;
            }
        }
        Flush();
        return runs;
    }

    /// <summary>Text without formatting characters, e.g. for tray balloons and lists.</summary>
    public static string ToPlain(string text, string format = "markup")
    {
        if (format == "plain") return Normalize(text);
        var sb = new StringBuilder();
        foreach (var line in Parse(text))
        {
            if (sb.Length > 0) sb.Append('\n');
            if (line.Kind == LineKind.Rule) { sb.Append("────────"); continue; }
            if (line.Kind == LineKind.Bullet) sb.Append("• ");
            foreach (var r in line.Runs) sb.Append(r.Text);
        }
        return sb.ToString();
    }

    /// <summary>RTF document for a RichTextBox.</summary>
    public static string ToRtf(string text, string format = "markup", float fontSize = 10f)
    {
        int fs = (int)Math.Round(fontSize * 2);
        var rtf = new StringBuilder();
        rtf.Append(@"{\rtf1\ansi\ansicpg1252\deff0{\fonttbl{\f0\fswiss\fcharset0 Segoe UI;}{\f1\fmodern\fcharset0 Consolas;}}");
        rtf.Append(@"{\colortbl ;");
        foreach (var (r, g, b) in Colors) rtf.Append($@"\red{r}\green{g}\blue{b};");
        rtf.Append('}');
        rtf.Append(@"\viewkind4\uc1");

        var lines = format == "plain"
            ? Normalize(text).Split('\n').Select(l => new Line(LineKind.Normal, [new Run(l, Style.None, 0)])).ToList()
            : Parse(text);

        foreach (var line in lines)
        {
            rtf.Append(@"\pard\plain\f0");
            switch (line.Kind)
            {
                case LineKind.Heading1: rtf.Append($@"\fs{fs + 12}\b\sb60\sa60 "); break;
                case LineKind.Heading2: rtf.Append($@"\fs{fs + 4}\b\sb40\sa20 "); break;
                case LineKind.Bullet: rtf.Append($@"\fs{fs}\fi-240\li360 \bullet\tab "); break;
                case LineKind.Rule: rtf.Append($@"\fs{fs}\cf5 ").Append(new string('_', 40)).Append(@"\cf0\par").Append('\n'); continue;
                default: rtf.Append($@"\fs{fs} "); break;
            }
            foreach (var run in line.Runs)
            {
                rtf.Append('{');
                int before = rtf.Length;
                if ((run.Style & Style.Bold) != 0) rtf.Append(@"\b");
                if ((run.Style & Style.Italic) != 0) rtf.Append(@"\i");
                if ((run.Style & Style.Underline) != 0) rtf.Append(@"\ul");
                if ((run.Style & Style.Strike) != 0) rtf.Append(@"\strike");
                if ((run.Style & Style.Code) != 0) rtf.Append(@"\f1");
                if (run.Color > 0) rtf.Append($@"\cf{run.Color}");
                if (rtf.Length > before) rtf.Append(' ');   // ends the control words – would be a visible space otherwise
                Escape(rtf, run.Text);
                rtf.Append('}');
            }
            rtf.Append(@"\par").Append('\n');
        }
        rtf.Append('}');
        return rtf.ToString();
    }

    private static void Escape(StringBuilder rtf, string s)
    {
        foreach (char c in s)
        {
            switch (c)
            {
                case '\\': rtf.Append(@"\\"); break;
                case '{': rtf.Append(@"\{"); break;
                case '}': rtf.Append(@"\}"); break;
                case '\t': rtf.Append(@"\tab "); break;
                default:
                    if (c < 0x20) break;                       // other control characters are dropped
                    if (c < 0x80) rtf.Append(c);
                    else rtf.Append(@"\u").Append((short)c).Append('?');
                    break;
            }
        }
    }
}
