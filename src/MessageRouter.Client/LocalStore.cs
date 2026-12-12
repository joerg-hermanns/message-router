using System.Text.Json;
using System.Text.Json.Serialization;
using MessageRouter.Shared;

namespace MessageRouter.Client;

public sealed class HistoryEntry
{
    public string MsgId { get; set; } = "";
    public long ReceivedAt { get; set; }
    public long SentAt { get; set; }
    public string From { get; set; } = "";
    public string? Title { get; set; }
    public string Text { get; set; } = "";
    public string Format { get; set; } = "markup";
    public Severity Severity { get; set; }
    public int TimeoutSeconds { get; set; }
    /// <summary>open, confirmed, timeout, dismissed</summary>
    public string State { get; set; } = "open";
    public long? ClosedAt { get; set; }
}

public sealed class OutboxEntry
{
    public string MsgId { get; set; } = "";
    public string Reason { get; set; } = "";
    public long At { get; set; }
}

/// <summary>Received messages and not yet acknowledged confirmations, as JSON files in the user's data folder.</summary>
public sealed class LocalStore
{
    private readonly ClientConfig _cfg;
    private readonly object _lock = new();
    private readonly List<HistoryEntry> _history;
    private readonly List<OutboxEntry> _outbox;

    public LocalStore(ClientConfig cfg)
    {
        _cfg = cfg;
        _history = Read(cfg.HistoryFile, StoreJson.Default.ListHistoryEntry) ?? [];
        _outbox = Read(cfg.OutboxFile, StoreJson.Default.ListOutboxEntry) ?? [];
        Prune();
    }

    /// <summary>
    /// Deletes messages older than historyDays (by arrival). Messages still open on screen are kept.
    /// Returns the number of deleted messages.
    /// </summary>
    public int Prune()
    {
        if (_cfg.HistoryDays <= 0) return 0;
        long cutoff = Protocol.Now - _cfg.HistoryDays * 86_400_000L;
        int n;
        lock (_lock)
        {
            n = _history.RemoveAll(h => h.State != "open" && h.ReceivedAt < cutoff);
            if (n > 0) SaveHistory();
        }
        if (n > 0) Changed?.Invoke();
        return n;
    }

    public event Action? Changed;

    public List<HistoryEntry> History { get { lock (_lock) return [.. _history]; } }

    public HistoryEntry? Get(string msgId) { lock (_lock) return _history.FirstOrDefault(h => h.MsgId == msgId); }

    public void Add(HistoryEntry e)
    {
        lock (_lock)
        {
            _history.RemoveAll(h => h.MsgId == e.MsgId);
            _history.Insert(0, e);
            if (_history.Count > _cfg.HistoryKeep) _history.RemoveRange(_cfg.HistoryKeep, _history.Count - _cfg.HistoryKeep);
            SaveHistory();
        }
        Changed?.Invoke();
    }

    public void Close(string msgId, string reason, long at)
    {
        lock (_lock)
        {
            var e = _history.FirstOrDefault(h => h.MsgId == msgId);
            if (e != null && e.State == "open") { e.State = reason; e.ClosedAt = at; SaveHistory(); }
            _outbox.RemoveAll(o => o.MsgId == msgId);
            _outbox.Add(new OutboxEntry { MsgId = msgId, Reason = reason, At = at });
            SaveOutbox();
        }
        Changed?.Invoke();
    }

    public List<OutboxEntry> Outbox { get { lock (_lock) return [.. _outbox]; } }

    public void OutboxDone(string msgId)
    {
        lock (_lock) { if (_outbox.RemoveAll(o => o.MsgId == msgId) > 0) SaveOutbox(); }
    }

    private void SaveHistory() => Write(_cfg.HistoryFile, _history, StoreJson.Default.ListHistoryEntry);
    private void SaveOutbox() => Write(_cfg.OutboxFile, _outbox, StoreJson.Default.ListOutboxEntry);

    private static T? Read<T>(string path, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> ti)
    {
        try { return File.Exists(path) ? JsonSerializer.Deserialize(File.ReadAllBytes(path), ti) : default; }
        catch (Exception ex) when (ex is JsonException or IOException) { return default; }
    }

    private static void Write<T>(string path, T value, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> ti)
    {
        try
        {
            var tmp = path + ".tmp";
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(value, ti));
            File.Move(tmp, path, overwrite: true);
        }
        catch (IOException) { }
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(List<HistoryEntry>))]
[JsonSerializable(typeof(List<OutboxEntry>))]
internal partial class StoreJson : JsonSerializerContext;
