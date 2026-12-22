using System.Text;

// Markup.cs - parser and renderers for the message text format "markup". The client renders popups with ToRtf
// (RichTextBox) and tray balloons / history lists with ToPlain; the server uses it for its web admin and
// command line output. app.js of the web admin has a JavaScript port of Parse / ParseInline - keep both in step.
// The parser never fails: anything it does not understand is shown as literal text.

namespace MessageRouter.Shared;

/// <summary>
/// The small formatting language of message texts ("markup", the default format):
/// <code>
/// # Heading                ## smaller heading
/// - bullet  (or * )  ---  (horizontal rule)
/// **bold**  *italic*  __underlined__  ~~strikethrough~~  `code`
/// [red]red[/red]  – colors: red, green, blue, orange, gray, purple
/// \*  – character without formatting
/// </code>
/// Line breaks are kept. Unclosed formatting ends at the end of the line.
/// </summary>
public static class Markup
{
    /// <summary>Color tag names, in the order of <see cref="Colors"/>; <see cref="Run.Color"/> is index + 1.</summary>
    public static readonly string[] ColorNames = ["red", "green", "blue", "orange", "gray", "purple"];
    // RTF color table entries (index 1..n)
    private static readonly (int R, int G, int B)[] Colors =
        [(0xC0, 0x00, 0x00), (0x00, 0x80, 0x00), (0x00, 0x50, 0xC8), (0xE0, 0x70, 0x00), (0x70, 0x70, 0x70), (0x80, 0x00, 0x80)];

    /// <summary>"#rrggbb" of a <see cref="Run.Color"/> (1..n).</summary>
    public static string ColorHex(int color) => $"#{Colors[color - 1].R:x2}{Colors[color - 1].G:x2}{Colors[color - 1].B:x2}";

    /// <summary>Inline styles of a <see cref="Run"/>; can be combined.</summary>
    [Flags]
    public enum Style { None = 0, Bold = 1, Italic = 2, Underline = 4, Strike = 8, Code = 16 }

    /// <summary>Block type of a line.</summary>
    public enum LineKind { Normal, Heading1, Heading2, Bullet, Rule }

    /// <summary>A piece of text with one style and color (0 = default color, 1..n = <see cref="ColorNames"/>[n - 1]).</summary>
    public readonly record struct Run(string Text, Style Style, int Color);

    /// <summary>One parsed line: its block type and its inline runs (empty for a rule or an empty line).</summary>
    public sealed record Line(LineKind Kind, List<Run> Runs);

    /// <summary>Parses markup text into lines and runs. Trailing empty lines are removed.</summary>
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

    /// <summary>Unifies line breaks (CRLF, CR) to LF.</summary>
    private static string Normalize(string text) => text.Replace("\r\n", "\n").Replace('\r', '\n');

    /// <summary>
    /// Parses the inline formatting of one line into runs. Styles are toggles; colors nest (a stack, so
    /// "[red]a [blue]b[/blue] c[/red]" works, and "[/]" closes the innermost color).
    /// </summary>
    /// <remarks>
    /// Like Markdown, a marker only opens when it is followed by a non-space and a closing marker exists later in
    /// the line, and only closes after a non-space - so "5 * 3" or a lone "**" stays literal text. Styles still
    /// open at the end of the line simply end there.
    /// </remarks>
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
            // a backtick opens code only if a closing one follows; otherwise it is a literal character
            if (c == '`' && s.IndexOf('`', i + 1) > i)
            {
                Flush(); style |= Style.Code; i++; continue;
            }
            // "**" must be tried before "*", otherwise bold would be read as two italic markers
            if (TryToggle("**", Style.Bold) || TryToggle("__", Style.Underline) || TryToggle("~~", Style.Strike)
                || TryToggle("*", Style.Italic))
                continue;
            // [color] opens a color, [/color] or [/] closes the innermost one; unknown [tags] stay literal text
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

            // Opens or closes the style for marker at position i; true if the marker was consumed.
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
    /// <param name="text">The message text.</param>
    /// <param name="format">"markup" or "plain" (plain text is returned with normalized line breaks only).</param>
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
    /// <remarks>
    /// Generated RTF (instead of setting styles through the RichTextBox API) is fast and keeps the text untrusted-safe:
    /// every run goes through <see cref="Escape"/>, so message text cannot inject RTF control words. Font 0 is
    /// Segoe UI, font 1 Consolas (code); color 1..n are <see cref="ColorNames"/>.
    /// </remarks>
    /// <param name="text">The message text.</param>
    /// <param name="format">"markup" or "plain".</param>
    /// <param name="fontSize">Base font size in points; headings are larger.</param>
    public static string ToRtf(string text, string format = "markup", float fontSize = 10f)
    {
        // RTF font sizes are in half points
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

    /// <summary>
    /// Appends text to RTF: escapes \ { }, turns tabs into \tab, drops control characters and writes every non-ASCII
    /// UTF-16 unit as \uN? (signed 16-bit as RTF requires; "?" is the fallback for readers without Unicode, \uc1).
    /// Surrogate pairs become two \u escapes, which RichTextBox combines again.
    /// </summary>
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
