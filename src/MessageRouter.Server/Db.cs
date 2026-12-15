using System.Text.Json;
using Microsoft.Data.Sqlite;
using MessageRouter.Shared;

namespace MessageRouter.Server;

public sealed record Registration(string KeyId, string ShortId, byte[] PublicKey, string Kind, string Identity, string Machine,
                                  string OsUser, string Status, long CreatedAt, long? DecidedAt, long? LastSeen, string? LastAddress);

public sealed record SessionRow(string InstanceId, string KeyId, string Upn, string Machine, int Port, List<string> Addresses,
                                string? Observed, string Version, long StartedAt, long LastSeen, bool Online);

public sealed record MessageRow(string Id, long CreatedAt, string SenderKey, string Sender, string? FromLabel, string Targets,
                                string? Title, string Text, string Format, Severity Severity, int TimeoutSec, long ExpiresAt);

public sealed record RecipientRow(string MessageId, string Upn, string State, long? ReceivedAt, long? ConfirmedAt);

public sealed record DeliveryRow(string MessageId, string Upn, string InstanceId, string Machine, long? SentAt, int Attempts,
                                 long? LastAttempt, long? ReceivedAt, long? ClosedAt, string? CloseReason);

public static class RecipientStates
{
    public const string Pending = "pending";       // not yet arrived on any client
    public const string Received = "received";     // shown on at least one client
    public const string Confirmed = "confirmed";   // confirmed by the user
    public const string Timeout = "timeout";       // display time over, not confirmed
    public const string Expired = "expired";       // user was not online within offlineQueueHours
    public static bool IsFinal(string s) => s is Confirmed or Timeout or Expired;
}

/// <summary>SQLite store: registrations, client sessions, message history and per-client delivery state.</summary>
public sealed class Db : IDisposable
{
    private readonly SqliteConnection _c;
    private readonly object _lock = new();

    public Db(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        _c.Open();
        Exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;");
        Exec("""
            CREATE TABLE IF NOT EXISTS registrations (
              key_id TEXT PRIMARY KEY, short_id TEXT NOT NULL, public_key BLOB NOT NULL, kind TEXT NOT NULL,
              identity TEXT NOT NULL, machine TEXT NOT NULL, os_user TEXT NOT NULL, status TEXT NOT NULL,
              created_at INTEGER NOT NULL, decided_at INTEGER, last_seen INTEGER, last_address TEXT);
            CREATE TABLE IF NOT EXISTS sessions (
              instance_id TEXT PRIMARY KEY, key_id TEXT NOT NULL, upn TEXT NOT NULL, machine TEXT NOT NULL,
              port INTEGER NOT NULL, addresses TEXT NOT NULL, observed TEXT, version TEXT NOT NULL,
              started_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, online INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_sessions_upn ON sessions(upn, online);
            CREATE TABLE IF NOT EXISTS messages (
              id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, sender_key TEXT NOT NULL, sender TEXT NOT NULL,
              from_label TEXT, targets TEXT NOT NULL, title TEXT, text TEXT NOT NULL, format TEXT NOT NULL,
              severity TEXT NOT NULL, timeout_sec INTEGER NOT NULL, expires_at INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS ix_messages_created ON messages(created_at);
            CREATE TABLE IF NOT EXISTS recipients (
              message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE, upn TEXT NOT NULL, state TEXT NOT NULL,
              received_at INTEGER, confirmed_at INTEGER, PRIMARY KEY (message_id, upn));
            CREATE INDEX IF NOT EXISTS ix_recipients_state ON recipients(state);
            CREATE TABLE IF NOT EXISTS deliveries (
              message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE, upn TEXT NOT NULL, instance_id TEXT NOT NULL,
              machine TEXT NOT NULL, sent_at INTEGER, attempts INTEGER NOT NULL DEFAULT 0, last_attempt INTEGER,
              received_at INTEGER, closed_at INTEGER, close_reason TEXT, PRIMARY KEY (message_id, instance_id));
            """);
    }

    public void Dispose() { lock (_lock) _c.Dispose(); }

    // ------------------------------------------------------------------------------------------ helpers
    private SqliteTransaction? _tx;

    private int Exec(string sql, params (string, object?)[] p)
    {
        lock (_lock)
        {
            using var cmd = _c.CreateCommand();
            cmd.Transaction = _tx;
            cmd.CommandText = sql;
            foreach (var (n, v) in p) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
            return cmd.ExecuteNonQuery();
        }
    }

    private List<T> Query<T>(string sql, Func<SqliteDataReader, T> map, params (string, object?)[] p)
    {
        lock (_lock)
        {
            using var cmd = _c.CreateCommand();
            cmd.Transaction = _tx;
            cmd.CommandText = sql;
            foreach (var (n, v) in p) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
            using var r = cmd.ExecuteReader();
            var list = new List<T>();
            while (r.Read()) list.Add(map(r));
            return list;
        }
    }

    public void InTransaction(Action a)
    {
        lock (_lock)
        {
            if (_tx != null) { a(); return; }               // nested: part of the outer transaction
            using var tx = _c.BeginTransaction();
            _tx = tx;
            try
            {
                a();
                tx.Commit();
            }
            finally { _tx = null; }
        }
    }

    private static long? NL(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetInt64(i);
    private static string? NS(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    // ------------------------------------------------------------------------------------------ registrations
    private const string RegCols = "key_id, short_id, public_key, kind, identity, machine, os_user, status, created_at, decided_at, last_seen, last_address";

    private static Registration MapReg(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), (byte[])r[2], r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6),
        r.GetString(7), r.GetInt64(8), NL(r, 9), NL(r, 10), NS(r, 11));

    public Registration? GetRegistration(string keyId) =>
        Query($"SELECT {RegCols} FROM registrations WHERE key_id = $k", MapReg, ("$k", keyId)).FirstOrDefault();

    public List<Registration> Registrations(string? status = null) =>
        status is null
            ? Query($"SELECT {RegCols} FROM registrations ORDER BY status, identity", MapReg)
            : Query($"SELECT {RegCols} FROM registrations WHERE status = $s ORDER BY identity", MapReg, ("$s", status));

    /// <summary>Finds registrations by short id prefix, full key id or identity (UPN / sender name).</summary>
    public List<Registration> FindRegistrations(string query)
    {
        var q = query.Trim();
        var compact = q.Replace(" ", "").Replace("-", "");
        bool isHex = compact.Length >= 4 && compact.All(Uri.IsHexDigit);
        return Query($"SELECT {RegCols} FROM registrations WHERE ($h <> '' AND key_id LIKE $h || '%') OR lower(identity) = lower($q) ORDER BY identity",
                     MapReg, ("$h", isHex ? compact.ToUpperInvariant() : ""), ("$q", q));
    }

    public void InsertRegistration(Registration r) => Exec($"""
        INSERT INTO registrations ({RegCols}) VALUES ($k, $s, $p, $kind, $id, $m, $u, $st, $c, $d, $ls, $la)
        """, ("$k", r.KeyId), ("$s", r.ShortId), ("$p", r.PublicKey), ("$kind", r.Kind), ("$id", r.Identity), ("$m", r.Machine),
        ("$u", r.OsUser), ("$st", r.Status), ("$c", r.CreatedAt), ("$d", r.DecidedAt), ("$ls", r.LastSeen), ("$la", r.LastAddress));

    public void UpdateRegistrationInfo(string keyId, string identity, string machine, string osUser, string status) =>
        Exec("UPDATE registrations SET identity=$i, machine=$m, os_user=$u, status=$s WHERE key_id=$k",
             ("$i", identity), ("$m", machine), ("$u", osUser), ("$s", status), ("$k", keyId));

    public void TouchRegistration(string keyId, string address) =>
        Exec("UPDATE registrations SET last_seen=$t, last_address=$a WHERE key_id=$k", ("$t", Protocol.Now), ("$a", address), ("$k", keyId));

    public void SetStatus(string keyId, string status) =>
        Exec("UPDATE registrations SET status=$s, decided_at=$t WHERE key_id=$k", ("$s", status), ("$t", Protocol.Now), ("$k", keyId));

    public void DeleteRegistration(string keyId)
    {
        InTransaction(() =>
        {
            Exec("DELETE FROM sessions WHERE key_id=$k", ("$k", keyId));
            Exec("DELETE FROM registrations WHERE key_id=$k", ("$k", keyId));
        });
    }

    /// <summary>Clients (any status) without contact since <paramref name="cutoff"/> – candidates for deletion.</summary>
    public List<Registration> InactiveClients(long cutoff) =>
        Query($"SELECT {RegCols} FROM registrations WHERE kind='client' AND COALESCE(last_seen, created_at) < $c ORDER BY identity",
              MapReg, ("$c", cutoff));

    public List<string> KnownUpns() =>
        Query("SELECT DISTINCT lower(identity) FROM registrations WHERE kind='client' AND status='approved'", r => r.GetString(0));

    // ------------------------------------------------------------------------------------------ sessions
    private const string SesCols = "instance_id, key_id, upn, machine, port, addresses, observed, version, started_at, last_seen, online";

    private static SessionRow MapSes(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt32(4),
        JsonSerializer.Deserialize(r.GetString(5), DbJson.Default.ListString) ?? [], NS(r, 6), r.GetString(7),
        r.GetInt64(8), r.GetInt64(9), r.GetInt64(10) != 0);

    /// <summary>Creates or refreshes a session. Returns true if it is new or was offline (= just came online).
    /// <paramref name="replaced"/>: sessions of the same client key from an earlier start that were removed
    /// (only with <paramref name="replaceOthers"/> – a client registers once per start).</summary>
    public bool UpsertSession(string instanceId, string keyId, string upn, string machine, int port, List<string> addresses,
                              string observed, string version, bool replaceOthers, out int replaced)
    {
        bool cameOnline = false;
        int removed = 0;
        var now = Protocol.Now;
        var addrJson = JsonSerializer.Serialize(addresses, DbJson.Default.ListString);
        InTransaction(() =>
        {
            // one entry per client (key): a new start of the client replaces the entries of its earlier starts
            if (replaceOthers)
                removed = Exec("DELETE FROM sessions WHERE key_id=$k AND instance_id<>$i", ("$k", keyId), ("$i", instanceId));
            var existing = Query($"SELECT {SesCols} FROM sessions WHERE instance_id=$i", MapSes, ("$i", instanceId)).FirstOrDefault();
            if (existing is null)
            {
                Exec($"INSERT INTO sessions ({SesCols}) VALUES ($i,$k,$u,$m,$p,$a,$o,$v,$t,$t,1)",
                     ("$i", instanceId), ("$k", keyId), ("$u", upn.ToLowerInvariant()), ("$m", machine), ("$p", port), ("$a", addrJson),
                     ("$o", observed), ("$v", version), ("$t", now));
                cameOnline = true;
            }
            else if (existing.KeyId != keyId)
            {
                // instance ids are random per client start – another key with the same id is ignored
            }
            else
            {
                cameOnline = !existing.Online;
                Exec("""
                    UPDATE sessions SET port=$p, addresses=$a, observed=$o, last_seen=$t, online=1,
                      started_at = CASE WHEN online=0 THEN $t ELSE started_at END WHERE instance_id=$i
                    """, ("$p", port), ("$a", addrJson), ("$o", observed), ("$t", now), ("$i", instanceId));
            }
        });
        replaced = removed;
        return cameOnline;
    }

    public void SetSessionOffline(string instanceId) => Exec("UPDATE sessions SET online=0 WHERE instance_id=$i", ("$i", instanceId));

    public int MarkStaleSessionsOffline(long cutoff) => Exec("UPDATE sessions SET online=0 WHERE online=1 AND last_seen < $c", ("$c", cutoff));

    public int DeleteOldSessions(long cutoff) => Exec("DELETE FROM sessions WHERE online=0 AND last_seen < $c", ("$c", cutoff));

    public List<SessionRow> OnlineSessions(string? upn = null) =>
        upn is null
            ? Query($"SELECT {SesCols} FROM sessions s WHERE online=1 AND EXISTS (SELECT 1 FROM registrations r WHERE r.key_id=s.key_id AND r.status='approved') ORDER BY upn, machine", MapSes)
            : Query($"SELECT {SesCols} FROM sessions s WHERE online=1 AND upn=$u AND EXISTS (SELECT 1 FROM registrations r WHERE r.key_id=s.key_id AND r.status='approved')", MapSes, ("$u", upn.ToLowerInvariant()));

    public List<SessionRow> AllSessions() => Query($"SELECT {SesCols} FROM sessions ORDER BY online DESC, upn, machine", MapSes);

    public SessionRow? GetSession(string instanceId) =>
        Query($"SELECT {SesCols} FROM sessions WHERE instance_id=$i", MapSes, ("$i", instanceId)).FirstOrDefault();

    // ------------------------------------------------------------------------------------------ messages
    private const string MsgCols = "id, created_at, sender_key, sender, from_label, targets, title, text, format, severity, timeout_sec, expires_at";

    private static MessageRow MapMsg(SqliteDataReader r) => new(
        r.GetString(0), r.GetInt64(1), r.GetString(2), r.GetString(3), NS(r, 4), r.GetString(5), NS(r, 6), r.GetString(7),
        r.GetString(8), Enum.Parse<Severity>(r.GetString(9)), r.GetInt32(10), r.GetInt64(11));

    public void InsertMessage(MessageRow m, IEnumerable<string> recipients)
    {
        InTransaction(() =>
        {
            Exec($"INSERT INTO messages ({MsgCols}) VALUES ($id,$c,$sk,$s,$fl,$t,$ti,$tx,$f,$sev,$to,$e)",
                 ("$id", m.Id), ("$c", m.CreatedAt), ("$sk", m.SenderKey), ("$s", m.Sender), ("$fl", m.FromLabel), ("$t", m.Targets),
                 ("$ti", m.Title), ("$tx", m.Text), ("$f", m.Format), ("$sev", m.Severity.ToString()), ("$to", m.TimeoutSec), ("$e", m.ExpiresAt));
            foreach (var u in recipients)
                Exec("INSERT INTO recipients (message_id, upn, state) VALUES ($m, $u, 'pending')", ("$m", m.Id), ("$u", u.ToLowerInvariant()));
        });
    }

    public MessageRow? GetMessage(string id) =>
        Query($"SELECT {MsgCols} FROM messages WHERE id=$i", MapMsg, ("$i", id)).FirstOrDefault();

    public List<MessageRow> FindMessages(string idPrefix) =>
        Query($"SELECT {MsgCols} FROM messages WHERE id LIKE $p || '%' ORDER BY created_at DESC LIMIT 5", MapMsg, ("$p", idPrefix.ToLowerInvariant()));

    public List<MessageRow> History(int limit, string? upn = null)
    {
        if (upn is null)
            return Query($"SELECT {MsgCols} FROM messages ORDER BY created_at DESC LIMIT $l", MapMsg, ("$l", limit));
        return Query($"SELECT {MsgCols} FROM messages m WHERE EXISTS (SELECT 1 FROM recipients r WHERE r.message_id=m.id AND r.upn=$u) ORDER BY created_at DESC LIMIT $l",
                     MapMsg, ("$u", upn.ToLowerInvariant()), ("$l", limit));
    }

    // ------------------------------------------------------------------------------------------ recipients / deliveries
    private static RecipientRow MapRec(SqliteDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), NL(r, 3), NL(r, 4));

    public List<RecipientRow> Recipients(string messageId) =>
        Query("SELECT message_id, upn, state, received_at, confirmed_at FROM recipients WHERE message_id=$m ORDER BY upn", MapRec, ("$m", messageId));

    /// <summary>Recipients still to be served: not final, message not expired.</summary>
    public List<(RecipientRow Rec, MessageRow Msg)> OpenRecipients(long now) =>
        Query($"""
            SELECT r.message_id, r.upn, r.state, r.received_at, r.confirmed_at, {string.Join(", ", MsgCols.Split(", ").Select(c => "m." + c))}
            FROM recipients r JOIN messages m ON m.id = r.message_id
            WHERE r.state IN ('pending','received') AND m.expires_at > $n
            """, r => (MapRec(r), new MessageRow(
                r.GetString(5), r.GetInt64(6), r.GetString(7), r.GetString(8), NS(r, 9), r.GetString(10), NS(r, 11), r.GetString(12),
                r.GetString(13), Enum.Parse<Severity>(r.GetString(14)), r.GetInt32(15), r.GetInt64(16))), ("$n", now));

    public int ExpireRecipients(long now) => Exec("""
        UPDATE recipients SET state = CASE WHEN state='pending' THEN 'expired' ELSE 'timeout' END
        WHERE state IN ('pending','received') AND message_id IN (SELECT id FROM messages WHERE expires_at <= $n)
        """, ("$n", now));

    public void SetRecipientState(string messageId, string upn, string state, long? receivedAt = null, long? confirmedAt = null) => Exec("""
        UPDATE recipients SET state=$s, received_at=COALESCE(received_at, $r), confirmed_at=COALESCE(confirmed_at, $c)
        WHERE message_id=$m AND upn=$u
        """, ("$s", state), ("$r", receivedAt), ("$c", confirmedAt), ("$m", messageId), ("$u", upn.ToLowerInvariant()));

    private static DeliveryRow MapDel(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), NL(r, 4), r.GetInt32(5), NL(r, 6), NL(r, 7), NL(r, 8), NS(r, 9));

    private const string DelCols = "message_id, upn, instance_id, machine, sent_at, attempts, last_attempt, received_at, closed_at, close_reason";

    public List<DeliveryRow> Deliveries(string messageId) =>
        Query($"SELECT {DelCols} FROM deliveries WHERE message_id=$m ORDER BY upn, machine", MapDel, ("$m", messageId));

    public DeliveryRow? GetDelivery(string messageId, string instanceId) =>
        Query($"SELECT {DelCols} FROM deliveries WHERE message_id=$m AND instance_id=$i", MapDel, ("$m", messageId), ("$i", instanceId)).FirstOrDefault();

    public void RecordAttempt(string messageId, string upn, string instanceId, string machine, long now) => Exec($"""
        INSERT INTO deliveries (message_id, upn, instance_id, machine, sent_at, attempts, last_attempt)
        VALUES ($m, $u, $i, $mc, $n, 1, $n)
        ON CONFLICT(message_id, instance_id) DO UPDATE SET attempts = attempts + 1, last_attempt = $n
        """, ("$m", messageId), ("$u", upn.ToLowerInvariant()), ("$i", instanceId), ("$mc", machine), ("$n", now));

    /// <summary>Marks a delivery as arrived. Returns the recipient UPN, or null if unknown.</summary>
    public string? MarkReceived(string messageId, string instanceId, long now)
    {
        var d = GetDelivery(messageId, instanceId);
        if (d is null) return null;
        Exec("UPDATE deliveries SET received_at=COALESCE(received_at,$n) WHERE message_id=$m AND instance_id=$i",
             ("$n", now), ("$m", messageId), ("$i", instanceId));
        return d.Upn;
    }

    public string? MarkClosed(string messageId, string instanceId, string reason, long at)
    {
        var d = GetDelivery(messageId, instanceId);
        if (d is null) return null;
        Exec("""
            UPDATE deliveries SET received_at=COALESCE(received_at,$n), closed_at=COALESCE(closed_at,$n), close_reason=COALESCE(close_reason,$r)
            WHERE message_id=$m AND instance_id=$i
            """, ("$n", at), ("$r", reason), ("$m", messageId), ("$i", instanceId));
        return d.Upn;
    }

    // ------------------------------------------------------------------------------------------ statistics (daily report)
    /// <summary>Messages created in [from, to): one row per severity and sender with the count.</summary>
    public List<(string Severity, string Sender, int Count)> MessageCounts(long from, long to) =>
        Query("SELECT severity, sender, COUNT(*) FROM messages WHERE created_at >= $f AND created_at < $t GROUP BY severity, sender",
            r => (r.GetString(0), r.GetString(1), r.GetInt32(2)), ("$f", from), ("$t", to));

    /// <summary>Recipients of the messages created in [from, to), by state.</summary>
    public Dictionary<string, int> RecipientStateCounts(long from, long to) =>
        Query("SELECT r.state, COUNT(*) FROM recipients r JOIN messages m ON m.id = r.message_id WHERE m.created_at >= $f AND m.created_at < $t GROUP BY r.state",
            r => (r.GetString(0), r.GetInt32(1)), ("$f", from), ("$t", to)).ToDictionary(x => x.Item1, x => x.Item2);

    /// <summary>Milliseconds from sending to the user's confirmation, for the messages created in [from, to).</summary>
    public List<long> ConfirmDelays(long from, long to) =>
        Query("SELECT r.confirmed_at - m.created_at FROM recipients r JOIN messages m ON m.id = r.message_id " +
              "WHERE m.created_at >= $f AND m.created_at < $t AND r.confirmed_at IS NOT NULL",
            r => r.GetInt64(0), ("$f", from), ("$t", to));

    /// <summary>Users who did not get (expired) or did not confirm (timeout) a message created in [from, to).</summary>
    public List<(string Upn, string State, int Count)> MissedByUser(long from, long to) =>
        Query("SELECT r.upn, r.state, COUNT(*) FROM recipients r JOIN messages m ON m.id = r.message_id " +
              "WHERE m.created_at >= $f AND m.created_at < $t AND r.state IN ('expired', 'timeout') GROUP BY r.upn, r.state ORDER BY COUNT(*) DESC",
            r => (r.GetString(0), r.GetString(1), r.GetInt32(2)), ("$f", from), ("$t", to));

    /// <summary>Sessions that were active in [from, to) (online at some time in it).</summary>
    public List<SessionRow> SessionsActiveIn(long from, long to) =>
        Query($"SELECT {SesCols} FROM sessions WHERE last_seen >= $f AND started_at < $t", MapSes, ("$f", from), ("$t", to));

    public int Cleanup(long olderThan) => Exec("DELETE FROM messages WHERE created_at < $c", ("$c", olderThan));
}

[System.Text.Json.Serialization.JsonSerializable(typeof(List<string>))]
internal partial class DbJson : System.Text.Json.Serialization.JsonSerializerContext;
