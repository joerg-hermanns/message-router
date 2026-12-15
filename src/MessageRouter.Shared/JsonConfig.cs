using System.Text.Json;
using System.Text.Json.Nodes;

// JsonConfig.cs - tolerant reading, layering and updating of the JSON settings files of all three programs
// (server.json, MessageRouter.json / client.json, mrsend.json). Values are read with lenient typed getters so a
// hand-edited file with "5" instead of 5 or "yes" instead of true still works.

namespace MessageRouter.Shared;

/// <summary>
/// Reads JSON configuration files (comments and trailing commas allowed) and merges several of them:
/// later files override single keys of earlier ones.
/// </summary>
public static class JsonConfig
{
    /// <summary>Parser options for configuration files: // and /* */ comments and trailing commas are allowed.</summary>
    public static readonly JsonDocumentOptions DocOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    /// <summary>Reads a configuration file.</summary>
    /// <returns>The root object, or null if the file does not exist.</returns>
    /// <exception cref="JsonException">The file is not valid JSON.</exception>
    /// <exception cref="InvalidDataException">The root is not a JSON object.</exception>
    public static JsonObject? Load(string path)
    {
        if (!File.Exists(path)) return null;
        var node = JsonNode.Parse(File.ReadAllText(path), documentOptions: DocOptions);
        return node as JsonObject ?? throw new InvalidDataException($"{path}: expected a JSON object {{ … }}");
    }

    /// <summary>
    /// Merges configuration layers (e.g. defaults next to the EXE, then the user's file): a key of a later layer
    /// replaces the same key of earlier ones. Shallow - a nested object is replaced as a whole, not merged.
    /// Null layers (missing files) are skipped.
    /// </summary>
    public static JsonObject Merge(params JsonObject?[] layers)
    {
        var result = new JsonObject();
        foreach (var layer in layers)
        {
            if (layer is null) continue;
            // DeepClone: a JsonNode can only have one parent, so it cannot be put into a second object directly
            foreach (var (k, v) in layer) result[k] = v?.DeepClone();
        }
        return result;
    }

    /// <summary>String value of <paramref name="key"/>, or <paramref name="def"/> if missing or not a string.</summary>
    public static string? Str(this JsonObject o, string key, string? def = null) =>
        o.TryGetPropertyValue(key, out var v) && v is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : def;

    /// <summary>Integer value of <paramref name="key"/>; also accepts a decimal (truncated) or a numeric string. Else <paramref name="def"/>.</summary>
    public static int Int(this JsonObject o, string key, int def)
    {
        if (!o.TryGetPropertyValue(key, out var v) || v is not JsonValue jv) return def;
        if (jv.TryGetValue<int>(out var i)) return i;
        if (jv.TryGetValue<double>(out var d)) return (int)d;
        if (jv.TryGetValue<string>(out var s) && int.TryParse(s, out var p)) return p;
        return def;
    }

    /// <summary>
    /// Boolean value of <paramref name="key"/>; also accepts the strings "true", "yes", "1" and German "ja"
    /// (any other string is false). Missing or another type: <paramref name="def"/>.
    /// </summary>
    public static bool Bool(this JsonObject o, string key, bool def)
    {
        if (!o.TryGetPropertyValue(key, out var v) || v is not JsonValue jv) return def;
        if (jv.TryGetValue<bool>(out var b)) return b;
        if (jv.TryGetValue<string>(out var s)) return s.Trim().ToLowerInvariant() is "true" or "yes" or "1" or "ja";
        return def;
    }

    /// <summary>String list of <paramref name="key"/>: an array (empty entries dropped) or a single value as one-element list; missing: empty.</summary>
    public static List<string> StrList(this JsonObject o, string key)
    {
        if (!o.TryGetPropertyValue(key, out var v) || v is null) return [];
        if (v is JsonArray arr) return arr.Select(x => x?.ToString() ?? "").Where(x => x.Length > 0).ToList();
        return [v.ToString()];
    }

    /// <summary>
    /// Sets single keys in a JSON configuration file and keeps all other keys (comments are not kept).
    /// A null value removes the key. Creates the file and its folder if needed.
    /// </summary>
    public static void Update(string path, IReadOnlyDictionary<string, JsonNode?> values)
    {
        var o = Load(path) ?? new JsonObject();
        foreach (var (k, v) in values)
        {
            if (v is null) o.Remove(k);
            else o[k] = v.DeepClone();
        }
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        // write to a temporary file and move it over the original: a crash never leaves a truncated config.
        // UnsafeRelaxedJsonEscaping keeps umlauts and characters like + or < readable in the file instead of \uXXXX.
        var tmp = path + ".tmp";
        using (var fs = File.Create(tmp))
        using (var w = new Utf8JsonWriter(fs, new JsonWriterOptions { Indented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            o.WriteTo(w);
        File.Move(tmp, path, true);
    }

    /// <summary>Checks a server fingerprint given on the command line: 64 hex digits, separators allowed.</summary>
    /// <returns>The trimmed input (as typed, not normalized).</returns>
    /// <exception cref="FormatException">Not 64 hex digits, or characters other than hex digits, space, ":" and "-".</exception>
    public static string CheckFingerprint(string fp)
    {
        var n = Fingerprint.Normalize(fp);
        if (n.Length != 64 || fp.Any(c => !Uri.IsHexDigit(c) && c is not (' ' or ':' or '-')))
            throw new FormatException($"Invalid fingerprint: '{fp}' – expected 64 hex digits (MessageRouterServer fingerprint).");
        return fp.Trim();
    }
}
