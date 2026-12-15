// LocalStore.cs - the client's persistent state on disk: the message history (history.json) and the outbox
// of popup closes the server has not acknowledged yet (outbox.json), both in the user's data folder.
// The history lets the user look up old messages and lets the client re-show popups that were still open
// when it ended; the outbox makes close reports survive network outages and restarts.

using System.Text.Json;
using System.Text.Json.Serialization;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>One received message as kept in the local history (a copy of the <see cref="DeliverMsg"/> plus local state).</summary>
public sealed class HistoryEntry
{
    /// <summary>Server-assigned message id; unique key in the history.</summary>
    public string MsgId { get; set; } = "";
    /// <summary>Local arrival time (Unix ms); used for pruning by age.</summary>
    public long ReceivedAt { get; set; }
    /// <summary>Time the sender sent it (Unix ms, server clock); 0 if unknown.</summary>
    public long SentAt { get; set; }
    public string From { get; set; } = "";
    public string? Title { get; set; }
    public string Text { get; set; } = "";
    /// <summary>How <see cref="Text"/> is to be rendered (e.g. "markup" or plain text), see <c>Markup</c>.</summary>
    public string Format { get; set; } = "markup";
    public Severity Severity { get; set; }
    /// <summary>Display time in seconds; 0 = stays until confirmed.</summary>
    public int TimeoutSeconds { get; set; }
    /// <summary>open, confirmed, timeout, dismissed</summary>
    public string State { get; set; } = "open";
    /// <summary>When the popup was closed (Unix ms); null while open.</summary>
    public long? ClosedAt { get; set; }
}

/// <summary>A popup close waiting to be reported to the server as <see cref="ClosedMsg"/>.</summary>
public sealed class OutboxEntry
{
    public string MsgId { get; set; } = "";
    /// <summary>A <see cref="CloseReason"/> value.</summary>
    public string Reason { get; set; } = "";
    /// <summary>Time of the close (Unix ms) - reported as it happened, not when it finally reached the server.</summary>
    public long At { get; set; }
}

/// <summary>Received messages and not yet acknowledged confirmations, as JSON files in the user's data folder.</summary>
/// <remarks>
/// Thread-safe: called from the network receive thread (new messages), the connection loop (outbox) and the UI.
/// The lists are kept in memory and written completely on every change. Getters return copies, so callers can
/// enumerate them without holding the lock.
/// </remarks>
public sealed class LocalStore
{
    private readonly ClientConfig _cfg;
    private readonly object _lock = new();
    /// <summary>Newest first (new entries are inserted at index 0).</summary>
    private readonly List<HistoryEntry> _history;
    private readonly List<OutboxEntry> _outbox;

    /// <summary>Loads both files (a missing or damaged file starts empty) and prunes old messages.</summary>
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

    /// <summary>
    /// Raised after the history or outbox changed. Note: raised on whatever thread made the change (often not
    /// the UI thread) - subscribers that touch controls must marshal themselves.
    /// </summary>
    public event Action? Changed;

    /// <summary>Snapshot of the history, newest first.</summary>
    public List<HistoryEntry> History { get { lock (_lock) return [.. _history]; } }

    /// <summary>The history entry for a message id, or null. Returns the live object, not a copy.</summary>
    public HistoryEntry? Get(string msgId) { lock (_lock) return _history.FirstOrDefault(h => h.MsgId == msgId); }

    /// <summary>Adds (or replaces) a message at the top of the history and trims it to <see cref="ClientConfig.HistoryKeep"/> entries.</summary>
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

    /// <summary>Marks a message as closed and queues the close report in the outbox.</summary>
    /// <param name="msgId">Message id.</param>
    /// <param name="reason">A <see cref="CloseReason"/> value.</param>
    /// <param name="at">Time of the close (Unix ms).</param>
    /// <remarks>
    /// The history state is only changed from "open" (the first close wins), but the outbox entry is always
    /// (re)written - ClientCore uses this to report a close again when the server re-delivers a message it
    /// has not seen closed.
    /// </remarks>
    public void Close(string msgId, string reason, long at)
    {
        lock (_lock)
        {
            var e = _history.FirstOrDefault(h => h.MsgId == msgId);
            if (e != null && e.State == "open") { e.State = reason; e.ClosedAt = at; SaveHistory(); }
            // at most one pending report per message
            _outbox.RemoveAll(o => o.MsgId == msgId);
            _outbox.Add(new OutboxEntry { MsgId = msgId, Reason = reason, At = at });
            SaveOutbox();
        }
        Changed?.Invoke();
    }

    /// <summary>Snapshot of the pending close reports, oldest first.</summary>
    public List<OutboxEntry> Outbox { get { lock (_lock) return [.. _outbox]; } }

    /// <summary>Removes a close report after the server acknowledged it.</summary>
    public void OutboxDone(string msgId)
    {
        lock (_lock) { if (_outbox.RemoveAll(o => o.MsgId == msgId) > 0) SaveOutbox(); }
    }

    private void SaveHistory() => Write(_cfg.HistoryFile, _history, StoreJson.Default.ListHistoryEntry);
    private void SaveOutbox() => Write(_cfg.OutboxFile, _outbox, StoreJson.Default.ListOutboxEntry);

    /// <summary>Reads a JSON file; a missing, locked or damaged file yields <c>default</c> (the client then starts with an empty list).</summary>
    private static T? Read<T>(string path, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> ti)
    {
        try { return File.Exists(path) ? JsonSerializer.Deserialize(File.ReadAllBytes(path), ti) : default; }
        catch (Exception ex) when (ex is JsonException or IOException) { return default; }
    }

    /// <summary>
    /// Writes a JSON file atomically: to <c>.tmp</c> first, then renamed over the target, so a crash or power
    /// loss mid-write never leaves a truncated file. I/O errors are ignored (the data stays in memory and is
    /// written with the next change).
    /// </summary>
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

/// <summary>Source-generated JSON metadata for the store files (trim/AOT friendly, no reflection).</summary>
[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(List<HistoryEntry>))]
[JsonSerializable(typeof(List<OutboxEntry>))]
internal partial class StoreJson : JsonSerializerContext;
