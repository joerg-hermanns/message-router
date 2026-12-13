using System.Globalization;
using System.Text;

namespace MessageRouter.Shared;

/// <summary>
/// Makes text plain 7-bit ASCII for the log files: typographic characters get their ASCII form ("–" → "-",
/// "…" → "...", "→" → "->"), German umlauts are spelled out ("ä" → "ae", "ß" → "ss"), other accents are dropped
/// ("é" → "e"), anything else becomes "?". Tab, CR and LF stay; other control characters become "?".
/// </summary>
public static class Ascii
{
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

    public static string Clean(string? text)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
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
