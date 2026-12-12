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
}
