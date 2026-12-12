using System.Text.Json;
using System.Text.Json.Nodes;

namespace MessageRouter.Shared;

/// <summary>
/// Reads JSON configuration files (comments and trailing commas allowed) and merges several of them:
/// later files override single keys of earlier ones.
/// </summary>
public static class JsonConfig
{
    public static readonly JsonDocumentOptions DocOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    public static JsonObject? Load(string path)
    {
        if (!File.Exists(path)) return null;
        var node = JsonNode.Parse(File.ReadAllText(path), documentOptions: DocOptions);
        return node as JsonObject ?? throw new InvalidDataException($"{path}: ein JSON-Objekt {{ … }} erwartet");
    }

    public static JsonObject Merge(params JsonObject?[] layers)
    {
        var result = new JsonObject();
        foreach (var layer in layers)
        {
            if (layer is null) continue;
            foreach (var (k, v) in layer) result[k] = v?.DeepClone();
        }
        return result;
    }

    public static string? Str(this JsonObject o, string key, string? def = null) =>
        o.TryGetPropertyValue(key, out var v) && v is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : def;

    public static int Int(this JsonObject o, string key, int def)
    {
        if (!o.TryGetPropertyValue(key, out var v) || v is not JsonValue jv) return def;
        if (jv.TryGetValue<int>(out var i)) return i;
        if (jv.TryGetValue<double>(out var d)) return (int)d;
        if (jv.TryGetValue<string>(out var s) && int.TryParse(s, out var p)) return p;
        return def;
    }

    public static bool Bool(this JsonObject o, string key, bool def)
    {
        if (!o.TryGetPropertyValue(key, out var v) || v is not JsonValue jv) return def;
        if (jv.TryGetValue<bool>(out var b)) return b;
        if (jv.TryGetValue<string>(out var s)) return s.Trim().ToLowerInvariant() is "true" or "yes" or "1" or "ja";
        return def;
    }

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
        var tmp = path + ".tmp";
        using (var fs = File.Create(tmp))
        using (var w = new Utf8JsonWriter(fs, new JsonWriterOptions { Indented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            o.WriteTo(w);
        File.Move(tmp, path, true);
    }

    /// <summary>Checks a server fingerprint given on the command line: 64 hex digits, separators allowed.</summary>
    public static string CheckFingerprint(string fp)
    {
        var n = Fingerprint.Normalize(fp);
        if (n.Length != 64 || fp.Any(c => !Uri.IsHexDigit(c) && c is not (' ' or ':' or '-')))
            throw new FormatException($"Fingerprint ungültig: '{fp}' – erwartet werden 64 Hex-Ziffern (MessageRouterServer fingerprint).");
        return fp.Trim();
    }
}
