using System.Globalization;
using System.Text;

// Ascii.cs - transliteration to 7-bit ASCII. Used by FileLog (every log line of server, client and sender goes
// through it) so log files read correctly in any editor, regardless of the code page it assumes.

namespace MessageRouter.Shared;

/// <summary>
/// Makes text plain 7-bit ASCII for the log files: typographic characters get their ASCII form ("–" → "-",
/// "…" → "...", "→" → "->"), German umlauts are spelled out ("ä" → "ae", "ß" → "ss"), other accents are dropped
/// ("é" → "e"), anything else becomes "?". Tab, CR and LF stay; other control characters become "?".
/// </summary>
public static class Ascii
{
    // Explicit replacements for characters that the generic "strip the accent" rule below cannot handle
    // (punctuation, symbols, special spaces) or would handle wrongly for German ("ae" instead of "a").
    private static readonly Dictionary<char, string> Map = new()
    {
        ['–'] = "-", ['—'] = "-", ['−'] = "-", ['‐'] = "-", ['‑'] = "-",
        ['…'] = "...",
        ['„'] = "\"", ['“'] = "\"", ['”'] = "\"", ['«'] = "\"", ['»'] = "\"",
        ['‚'] = "'", ['‘'] = "'", ['’'] = "'", ['‹'] = "'", ['›'] = "'", ['´'] = "'", ['`'] = "`",
        ['→'] = "->", ['←'] = "<-", ['↔'] = "<->", ['⇒'] = "=>",
        ['·'] = "-", ['•'] = "*", ['×'] = "x", ['∞'] = "inf", ['─'] = "-", ['°'] = " deg",
        [' '] = " ", [' '] = " ", [' '] = " ",
        ['ä'] = "ae", ['ö'] = "oe", ['ü'] = "ue", ['Ä'] = "Ae", ['Ö'] = "Oe", ['Ü'] = "Ue", ['ß'] = "ss",
        ['€'] = "EUR", ['§'] = "S.", ['©'] = "(c)", ['®'] = "(R)",
    };

    /// <summary>Returns <paramref name="text"/> as printable 7-bit ASCII (see the class description); null gives "".</summary>
    public static string Clean(string? text)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
        // fast path: most log lines are plain ASCII already - return the same string without allocating
        bool plain = true;
        foreach (var c in text)
            if (c > 0x7E || (c < 0x20 && c is not ('\t' or '\r' or '\n'))) { plain = false; break; }
        if (plain) return text;

        var sb = new StringBuilder(text.Length + 16);
        foreach (var c in text)
        {
            if (c is '\t' or '\r' or '\n' || (c >= 0x20 && c <= 0x7E)) { sb.Append(c); continue; }
            if (Map.TryGetValue(c, out var s)) { sb.Append(s); continue; }
            if (char.IsHighSurrogate(c)) { sb.Append('?'); continue; }      // one "?" per emoji etc.
            if (char.IsLowSurrogate(c)) continue;
            // é → e, ñ → n …: the base letter, if it is ASCII
            var d = c.ToString().Normalize(NormalizationForm.FormD);
            var b = d.Where(x => CharUnicodeInfo.GetUnicodeCategory(x) != UnicodeCategory.NonSpacingMark).ToArray();
            sb.Append(b.Length > 0 && b.All(x => x is >= ' ' and <= '~') ? new string(b) : "?");
        }
        return sb.ToString();
    }
}
