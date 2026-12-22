// Db.cs - persistence of the server: one SQLite file (messagerouter.db in the data folder).
//
// The database is the single source of truth for registrations (who may talk to the server), sessions (which
// client instances are online and where), the message history and the delivery state per recipient and per
// client. RouterServer, the CLI (Admin) and the web admin all go through this class; the CLI may run while the
// service is running (WAL mode + busy timeout make that safe).
//
// Conventions: all times are Unix milliseconds UTC (Protocol.Now); UPNs are stored lower-case; key ids are the
// 16-byte key id of the peer's public key as upper-case hex.

using System.Text.Json;
using Microsoft.Data.Sqlite;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>A row of the <c>registrations</c> table: one public key of a client or sender and its approval.</summary>
/// <param name="KeyId">Key id of the peer's public key, upper-case hex (primary key; also the id in Sealed packets).</param>
/// <param name="ShortId">First 8 bytes of the key id as hex - the ID shown to and typed by the admin.</param>
/// <param name="PublicKey">The peer's public key (SubjectPublicKeyInfo), needed to derive the packet key.</param>
/// <param name="Kind"><see cref="Kinds.Client"/> or <see cref="Kinds.Sender"/>.</param>
/// <param name="Identity">Clients: the user's UPN (lower-case). Senders: the sender name as given.</param>
/// <param name="Machine">Computer name reported at registration.</param>
/// <param name="OsUser">Windows account (DOMAIN\user) reported at registration.</param>
/// <param name="Status"><see cref="RegStatus"/>: pending, approved or rejected.</param>
/// <param name="CreatedAt">First registration, Unix ms UTC.</param>
/// <param name="DecidedAt">When the admin approved/rejected (or the time of auto-approval), Unix ms UTC; null while pending.</param>
/// <param name="LastSeen">Last packet from this key, Unix ms UTC (throttled, see RouterServer.Touch).</param>
/// <param name="LastAddress">Endpoint ("ip:port") of the last packet.</param>
public sealed record Registration(string KeyId, string ShortId, byte[] PublicKey, string Kind, string Identity, string Machine,
                                  string OsUser, string Status, long CreatedAt, long? DecidedAt, long? LastSeen, string? LastAddress);

/// <summary>Filters of <see cref="Db.SearchHistory"/>; null / empty = no filter.</summary>
/// <param name="Text">Searched in title, text, recipients, sender, sender label and id.</param>
/// <param name="Severity">Only messages of this severity.</param>
/// <param name="Sender">Only messages of this sender (exact).</param>
/// <param name="Upn">Only messages addressed to this user.</param>
/// <param name="State">open (a recipient has not confirmed yet), confirmed (all confirmed), timeout (a recipient did
/// not confirm within the display time), expired (a recipient was not reached).</param>
public sealed record HistoryFilter(string? Text = null, Severity? Severity = null, string? Sender = null, string? Upn = null, string? State = null);

/// <summary>A row of the <c>sessions</c> table: one running instance (program start) of an approved client.</summary>
/// <param name="InstanceId">Random id the client creates at every start (primary key).</param>
/// <param name="KeyId">Registration (key) the instance belongs to.</param>
/// <param name="Upn">User of the client (lower-case); messages to this UPN go to all its online sessions.</param>
/// <param name="Machine">Computer name.</param>
/// <param name="Port">UDP port the client listens on for deliveries.</param>
/// <param name="Addresses">Local IP addresses the client reported (stored as a JSON array).</param>
/// <param name="Observed">Source endpoint ("ip:port") of the client's last register/heartbeat as seen by the server.</param>
/// <param name="Version">Client program version (from the register message; may be empty if the session was created by a heartbeat).</param>
/// <param name="StartedAt">When this session (last) came online, Unix ms UTC.</param>
/// <param name="LastSeen">Last register/heartbeat, Unix ms UTC; drives the offline detection.</param>
/// <param name="Online">False after a bye, after offlineAfterSeconds without heartbeat, or when it was replaced.</param>
public sealed record SessionRow(string InstanceId, string KeyId, string Upn, string Machine, int Port, List<string> Addresses,
                                string? Observed, string Version, long StartedAt, long LastSeen, bool Online);

/// <summary>A row of the <c>messages</c> table: one sent message (history and offline queue).</summary>
/// <param name="Id">Message id (16 hex characters).</param>
/// <param name="CreatedAt">When it was accepted, Unix ms UTC.</param>
/// <param name="SenderKey">Key id of the sender's registration, or "web" for the web admin; used to restrict queries to the own messages.</param>
/// <param name="Sender">Sender name (sender identity, client UPN or "web:account").</param>
/// <param name="FromLabel">Optional display name of the sender chosen by mrsend; shown instead of <paramref name="Sender"/>.</param>
/// <param name="Targets">Recipients as given by the sender (UPNs and @groups, comma separated) - for display only.</param>
/// <param name="Title">Optional title.</param>
/// <param name="Text">Message text, "\n" line ends.</param>
/// <param name="Format">"markup" or "plain".</param>
/// <param name="Severity">Severity (stored as its name, e.g. "Critical").</param>
/// <param name="TimeoutSec">Display time of the popup in seconds; 0 = until confirmed.</param>
/// <param name="ExpiresAt">End of the offline queue, Unix ms UTC: recipients not reached by then become expired.</param>
public sealed record MessageRow(string Id, long CreatedAt, string SenderKey, string Sender, string? FromLabel, string Targets,
                                string? Title, string Text, string Format, Severity Severity, int TimeoutSec, long ExpiresAt);

/// <summary>A row of the <c>recipients</c> table: the delivery state of a message for one user (over all his clients).</summary>
/// <param name="MessageId">The message.</param>
/// <param name="Upn">The user (lower-case), resolved from the targets at send time.</param>
/// <param name="State">One of <see cref="RecipientStates"/>.</param>
/// <param name="ReceivedAt">First arrival on any of the user's clients, Unix ms UTC.</param>
/// <param name="ConfirmedAt">When the user confirmed the popup, Unix ms UTC.</param>
public sealed record RecipientRow(string MessageId, string Upn, string State, long? ReceivedAt, long? ConfirmedAt);

/// <summary>A row of the <c>deliveries</c> table: the delivery of a message to one client instance (computer).</summary>
/// <param name="MessageId">The message.</param>
/// <param name="Upn">The recipient this delivery belongs to.</param>
/// <param name="InstanceId">Client instance (session) it was sent to.</param>
/// <param name="Machine">Computer name of that client (kept for the report even after the session is gone).</param>
/// <param name="SentAt">First send attempt, Unix ms UTC.</param>
/// <param name="Attempts">Number of send attempts so far (retries stop at 40).</param>
/// <param name="LastAttempt">Last send attempt, Unix ms UTC; base for the back-off.</param>
/// <param name="ReceivedAt">When the client acknowledged arrival, Unix ms UTC; stops the retries.</param>
/// <param name="ClosedAt">When the popup was closed on this client, Unix ms UTC.</param>
/// <param name="CloseReason">Why it was closed: <see cref="CloseReason"/> confirmed, timeout or dismissed.</param>
public sealed record DeliveryRow(string MessageId, string Upn, string InstanceId, string Machine, long? SentAt, int Attempts,
                                 long? LastAttempt, long? ReceivedAt, long? ClosedAt, string? CloseReason);

/// <summary>
/// Values of <c>recipients.state</c>. Life cycle: pending -&gt; received -&gt; confirmed or timeout; pending -&gt;
/// expired when the user was not online in time. A timeout can still turn into confirmed (late confirmation).
/// </summary>
public static class RecipientStates
{
    public const string Pending = "pending";       // not yet arrived on any client
    public const string Received = "received";     // shown on at least one client
    public const string Confirmed = "confirmed";   // confirmed by the user
    public const string Timeout = "timeout";       // display time over, not confirmed
    public const string Expired = "expired";       // user was not online within offlineQueueHours
    /// <summary>True for states the delivery engine no longer works on (confirmed, timeout, expired).</summary>
    public static bool IsFinal(string s) => s is Confirmed or Timeout or Expired;
}

/// <summary>SQLite store: registrations, client sessions, message history and per-client delivery state.</summary>
/// <remarks>
/// <para>One connection, serialised with a lock, so the class is safe to use from the packet loop, the delivery
/// engine and web requests at the same time.</para>
/// <para>Tables (created on first open; times are Unix ms UTC):</para>
/// <list type="bullet">
/// <item><c>registrations</c> - one row per public key of a client or sender: identity, computer, approval status,
/// first and last contact. See <see cref="Registration"/>.</item>
/// <item><c>sessions</c> - one row per running client instance (program start): listening port, addresses,
/// online flag, last heartbeat. See <see cref="SessionRow"/>.</item>
/// <item><c>messages</c> - every accepted message with its content and expiry; history and offline queue in one.
/// See <see cref="MessageRow"/>.</item>
/// <item><c>recipients</c> - per message and user: pending/received/confirmed/timeout/expired. See <see cref="RecipientRow"/>.</item>
/// <item><c>deliveries</c> - per message and client instance: send attempts, arrival, closing. See <see cref="DeliveryRow"/>.</item>
/// </list>
/// <para>recipients and deliveries are deleted together with their message (ON DELETE CASCADE); sessions have no
/// foreign key and are deleted explicitly with their registration.</para>
/// </remarks>
public sealed class Db : IDisposable
{
    private readonly SqliteConnection _c;
    /// <summary>Serialises all use of the single connection <see cref="_c"/> (and of <see cref="_tx"/>).</summary>
    private readonly object _lock = new();

    /// <summary>Opens (and creates if needed) the database and its schema.</summary>
    /// <param name="path">Path of the database file; its folder is created if missing.</param>
    public Db(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        // no pooling: the file must really be closed on Dispose (service restart, CLI commands)
        _c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        _c.Open();
        // WAL: readers (CLI, web admin) do not block the writer; busy_timeout: wait instead of failing when the
        // CLI and the service write at the same moment; foreign_keys: needed for the ON DELETE CASCADE below
        Exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;");
        // Schema - see the record types above for the meaning of each column. CREATE ... IF NOT EXISTS only:
        // there are no migrations, so new columns would need an ALTER TABLE here.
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
            CREATE TABLE IF NOT EXISTS pushes (
              message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE, upn TEXT NOT NULL, state TEXT NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0, done_at INTEGER, error TEXT, PRIMARY KEY (message_id, upn));
            CREATE INDEX IF NOT EXISTS ix_pushes_state ON pushes(state);
            """);
    }

    /// <summary>Closes the connection.</summary>
    public void Dispose() { lock (_lock) _c.Dispose(); }

    // ------------------------------------------------------------------------------------------ Pushover
    /// <summary>Queues a message for forwarding to these users (lower-case UPNs).</summary>
    public void InsertPushes(string messageId, IEnumerable<string> upns) => InTransaction(() =>
    {
        foreach (var u in upns) Exec("INSERT OR IGNORE INTO pushes (message_id, upn, state) VALUES ($m, $u, 'pending')", ("$m", messageId), ("$u", u));
    });

    /// <summary>The oldest pushes that are not done yet (rowid = order of queuing).</summary>
    public List<PushRow> PendingPushes(int limit) =>
        Query($"SELECT {PushCols} FROM pushes WHERE state='pending' ORDER BY rowid LIMIT $n", MapPush, ("$n", limit));

    /// <summary>All pushes of a message.</summary>
    public List<PushRow> Pushes(string messageId) =>
        Query($"SELECT {PushCols} FROM pushes WHERE message_id=$m ORDER BY upn", MapPush, ("$m", messageId));

    /// <summary>Counts a failed attempt; returns the number of attempts so far.</summary>
    public int CountPushAttempt(string messageId, string upn) =>
        Query("UPDATE pushes SET attempts=attempts+1 WHERE message_id=$m AND upn=$u RETURNING attempts", r => r.GetInt32(0), ("$m", messageId), ("$u", upn)).FirstOrDefault();

    /// <summary>Records the result of a push (one of <see cref="PushStates"/>).</summary>
    public void FinishPush(string messageId, string upn, string state, string? error, long now) =>
        Exec("UPDATE pushes SET state=$s, error=$e, done_at=$n WHERE message_id=$m AND upn=$u",
             ("$s", state), ("$e", error), ("$n", now), ("$m", messageId), ("$u", upn));

    /// <summary>Drops everything that is still queued.</summary>
    public void CancelPushes(string reason, long now) =>
        Exec("UPDATE pushes SET state='skipped', error=$e, done_at=$n WHERE state='pending'", ("$e", reason), ("$n", now));

    private const string PushCols = "message_id, upn, state, done_at, error";
    private static PushRow MapPush(SqliteDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetInt64(3), r.IsDBNull(4) ? null : r.GetString(4));

    // ------------------------------------------------------------------------------------------ helpers
    /// <summary>The open transaction of <see cref="InTransaction"/>; every command is attached to it while set.</summary>
    private SqliteTransaction? _tx;

    /// <summary>Runs a statement without result rows.</summary>
    /// <param name="sql">SQL text with $name parameters.</param>
    /// <param name="p">Parameter values by name; null is stored as NULL.</param>
    /// <returns>Number of rows changed.</returns>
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

    /// <summary>Runs a query and maps every row with <paramref name="map"/>.</summary>
    /// <param name="sql">SQL text with $name parameters.</param>
    /// <param name="map">Turns the current reader row into a result item.</param>
    /// <param name="p">Parameter values by name; null is stored as NULL.</param>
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

    /// <summary>
    /// Runs <paramref name="a"/> in one transaction: committed when it returns, rolled back (by disposing the
    /// transaction) when it throws. The lock is held throughout, so no other thread's commands slip into it.
    /// Nested calls simply join the outer transaction.
    /// </summary>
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

    /// <summary>Nullable long column.</summary>
    private static long? NL(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetInt64(i);
    /// <summary>Nullable text column.</summary>
    private static string? NS(SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);

    // ------------------------------------------------------------------------------------------ registrations
    /// <summary>Column list of <c>registrations</c> in the order <see cref="MapReg"/> expects.</summary>
    private const string RegCols = "key_id, short_id, public_key, kind, identity, machine, os_user, status, created_at, decided_at, last_seen, last_address";

    private static Registration MapReg(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), (byte[])r[2], r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6),
        r.GetString(7), r.GetInt64(8), NL(r, 9), NL(r, 10), NS(r, 11));

    /// <summary>The registration of a key (hex key id), or null if the key is unknown. Called for every packet.</summary>
    public Registration? GetRegistration(string keyId) =>
        Query($"SELECT {RegCols} FROM registrations WHERE key_id = $k", MapReg, ("$k", keyId)).FirstOrDefault();

    /// <summary>All registrations (sorted by status, identity), or only those with <paramref name="status"/>.</summary>
    public List<Registration> Registrations(string? status = null) =>
        status is null
            ? Query($"SELECT {RegCols} FROM registrations ORDER BY status, identity", MapReg)
            : Query($"SELECT {RegCols} FROM registrations WHERE status = $s ORDER BY identity", MapReg, ("$s", status));

    /// <summary>Finds registrations by short id prefix, full key id or identity (UPN / sender name).</summary>
    /// <remarks>
    /// The short id is the start of the key id, so a prefix match on key_id finds it; spaces and dashes (as in a
    /// displayed fingerprint) are ignored and at least 4 hex digits are required to avoid matching everything.
    /// A query can match by id and by identity at the same time; the caller decides what to do with several hits.
    /// </remarks>
    public List<Registration> FindRegistrations(string query)
    {
        var q = query.Trim();
        var compact = q.Replace(" ", "").Replace("-", "");
        bool isHex = compact.Length >= 4 && compact.All(Uri.IsHexDigit);
        return Query($"SELECT {RegCols} FROM registrations WHERE ($h <> '' AND key_id LIKE $h || '%') OR lower(identity) = lower($q) ORDER BY identity",
                     MapReg, ("$h", isHex ? compact.ToUpperInvariant() : ""), ("$q", q));
    }

    /// <summary>Stores a new registration (first contact of a key).</summary>
    public void InsertRegistration(Registration r) => Exec($"""
        INSERT INTO registrations ({RegCols}) VALUES ($k, $s, $p, $kind, $id, $m, $u, $st, $c, $d, $ls, $la)
        """, ("$k", r.KeyId), ("$s", r.ShortId), ("$p", r.PublicKey), ("$kind", r.Kind), ("$id", r.Identity), ("$m", r.Machine),
        ("$u", r.OsUser), ("$st", r.Status), ("$c", r.CreatedAt), ("$d", r.DecidedAt), ("$ls", r.LastSeen), ("$la", r.LastAddress));

    /// <summary>
    /// Updates what a known key reports about itself (identity, computer, Windows account) and its status - the
    /// caller sets the status back to pending when the identity changed. decided_at is left as it was.
    /// </summary>
    public void UpdateRegistrationInfo(string keyId, string identity, string machine, string osUser, string status) =>
        Exec("UPDATE registrations SET identity=$i, machine=$m, os_user=$u, status=$s WHERE key_id=$k",
             ("$i", identity), ("$m", machine), ("$u", osUser), ("$s", status), ("$k", keyId));

    /// <summary>Records the last contact (now) and the address it came from.</summary>
    public void TouchRegistration(string keyId, string address) =>
        Exec("UPDATE registrations SET last_seen=$t, last_address=$a WHERE key_id=$k", ("$t", Protocol.Now), ("$a", address), ("$k", keyId));

    /// <summary>Admin decision: sets the status (approved/rejected/pending) and decided_at = now.</summary>
    public void SetStatus(string keyId, string status) =>
        Exec("UPDATE registrations SET status=$s, decided_at=$t WHERE key_id=$k", ("$s", status), ("$t", Protocol.Now), ("$k", keyId));

    /// <summary>
    /// Deletes a registration and its sessions. Its messages and deliveries stay in the history. If the key
    /// contacts the server again it gets UnknownKey and registers anew (and needs a new approval).
    /// </summary>
    public void DeleteRegistration(string keyId)
    {
        InTransaction(() =>
        {
            Exec("DELETE FROM sessions WHERE key_id=$k", ("$k", keyId));
            Exec("DELETE FROM registrations WHERE key_id=$k", ("$k", keyId));
        });
    }

    /// <summary>Clients (any status) without contact since <paramref name="cutoff"/> - candidates for deletion.</summary>
    /// <remarks>A client that never sent anything after registering counts from its created_at.</remarks>
    public List<Registration> InactiveClients(long cutoff) =>
        Query($"SELECT {RegCols} FROM registrations WHERE kind='client' AND COALESCE(last_seen, created_at) < $c ORDER BY identity",
              MapReg, ("$c", cutoff));

    /// <summary>
    /// UPNs (lower-case, distinct) of all approved clients, online or not. Used to expand * patterns in groups and
    /// to tell the sender which recipients are not known as clients at all.
    /// </summary>
    public List<string> KnownUpns() =>
        Query("SELECT DISTINCT lower(identity) FROM registrations WHERE kind='client' AND status='approved'", r => r.GetString(0));

    // ------------------------------------------------------------------------------------------ sessions
    /// <summary>Column list of <c>sessions</c> in the order <see cref="MapSes"/> expects.</summary>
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
                // (a key must not take over or refresh another key's session)
                // instance ids are random per client start – another key with the same id is ignored
            }
            else
            {
                // refresh; a session that was offline counts as a new online period (started_at reset)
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

    /// <summary>Marks one session offline (client said bye).</summary>
    public void SetSessionOffline(string instanceId) => Exec("UPDATE sessions SET online=0 WHERE instance_id=$i", ("$i", instanceId));

    /// <summary>Marks online sessions without a heartbeat since <paramref name="cutoff"/> offline.</summary>
    /// <returns>Number of sessions that went offline.</returns>
    public int MarkStaleSessionsOffline(long cutoff) => Exec("UPDATE sessions SET online=0 WHERE online=1 AND last_seen < $c", ("$c", cutoff));

    /// <summary>Deletes offline sessions last seen before <paramref name="cutoff"/> (housekeeping; deliveries keep the machine name).</summary>
    public int DeleteOldSessions(long cutoff) => Exec("DELETE FROM sessions WHERE online=0 AND last_seen < $c", ("$c", cutoff));

    /// <summary>
    /// Online sessions whose registration is (still) approved - all of them, or those of one user.
    /// </summary>
    /// <remarks>
    /// The join on the registration status matters: when the admin rejects or deletes a client, its session
    /// row may still say online, but it must not receive messages any more.
    /// </remarks>
    public List<SessionRow> OnlineSessions(string? upn = null) =>
        upn is null
            ? Query($"SELECT {SesCols} FROM sessions s WHERE online=1 AND EXISTS (SELECT 1 FROM registrations r WHERE r.key_id=s.key_id AND r.status='approved') ORDER BY upn, machine", MapSes)
            : Query($"SELECT {SesCols} FROM sessions s WHERE online=1 AND upn=$u AND EXISTS (SELECT 1 FROM registrations r WHERE r.key_id=s.key_id AND r.status='approved')", MapSes, ("$u", upn.ToLowerInvariant()));

    /// <summary>All sessions, online first (CLI "online --all", web admin).</summary>
    public List<SessionRow> AllSessions() => Query($"SELECT {SesCols} FROM sessions ORDER BY online DESC, upn, machine", MapSes);

    /// <summary>One session by instance id, or null.</summary>
    public SessionRow? GetSession(string instanceId) =>
        Query($"SELECT {SesCols} FROM sessions WHERE instance_id=$i", MapSes, ("$i", instanceId)).FirstOrDefault();

    // ------------------------------------------------------------------------------------------ messages
    /// <summary>Column list of <c>messages</c> in the order <see cref="MapMsg"/> expects (also used by <see cref="OpenRecipients"/>).</summary>
    private const string MsgCols = "id, created_at, sender_key, sender, from_label, targets, title, text, format, severity, timeout_sec, expires_at";

    private static MessageRow MapMsg(SqliteDataReader r) => new(
        r.GetString(0), r.GetInt64(1), r.GetString(2), r.GetString(3), NS(r, 4), r.GetString(5), NS(r, 6), r.GetString(7),
        r.GetString(8), Enum.Parse<Severity>(r.GetString(9)), r.GetInt32(10), r.GetInt64(11));

    /// <summary>
    /// Stores a new message and one <c>recipients</c> row (state pending) per resolved user, in one transaction -
    /// the delivery engine never sees a message without its recipients.
    /// </summary>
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

    /// <summary>One message by its exact id, or null.</summary>
    public MessageRow? GetMessage(string id) =>
        Query($"SELECT {MsgCols} FROM messages WHERE id=$i", MapMsg, ("$i", id)).FirstOrDefault();

    /// <summary>Up to 5 messages whose id starts with <paramref name="idPrefix"/>, newest first (CLI "show" with a shortened id).</summary>
    public List<MessageRow> FindMessages(string idPrefix) =>
        Query($"SELECT {MsgCols} FROM messages WHERE id LIKE $p || '%' ORDER BY created_at DESC LIMIT 5", MapMsg, ("$p", idPrefix.ToLowerInvariant()));

    /// <summary>The newest <paramref name="limit"/> messages, optionally only those addressed to <paramref name="upn"/>.</summary>
    public List<MessageRow> History(int limit, string? upn = null)
    {
        if (upn is null)
            return Query($"SELECT {MsgCols} FROM messages ORDER BY created_at DESC LIMIT $l", MapMsg, ("$l", limit));
        return Query($"SELECT {MsgCols} FROM messages m WHERE EXISTS (SELECT 1 FROM recipients r WHERE r.message_id=m.id AND r.upn=$u) ORDER BY created_at DESC LIMIT $l",
                     MapMsg, ("$u", upn.ToLowerInvariant()), ("$l", limit));
    }

    /// <summary>
    /// One page of the message history for the web admin, newest first, with filters; all filters are optional.
    /// </summary>
    /// <param name="f">Filters: text search, severity, sender, recipient, state.</param>
    /// <param name="offset">Messages to skip (paging).</param>
    /// <param name="limit">Page size.</param>
    /// <param name="total">Number of messages that match the filters (all pages).</param>
    public List<MessageRow> SearchHistory(HistoryFilter f, int offset, int limit, out int total)
    {
        var where = new List<string>();
        var args = new List<(string, object?)>();
        if (!string.IsNullOrWhiteSpace(f.Text))
        {
            // LIKE is case-insensitive for ASCII in SQLite; % and _ in the search text are taken literally
            where.Add("(m.title LIKE $q ESCAPE '\\' OR m.text LIKE $q ESCAPE '\\' OR m.targets LIKE $q ESCAPE '\\' " +
                      "OR m.sender LIKE $q ESCAPE '\\' OR m.from_label LIKE $q ESCAPE '\\' OR m.id LIKE $q ESCAPE '\\')");
            var t = f.Text.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
            args.Add(("$q", "%" + t + "%"));
        }
        if (f.Severity is { } sev) { where.Add("m.severity = $sev"); args.Add(("$sev", sev.ToString())); }
        if (!string.IsNullOrWhiteSpace(f.Sender)) { where.Add("m.sender = $snd"); args.Add(("$snd", f.Sender)); }
        if (!string.IsNullOrWhiteSpace(f.Upn))
        {
            where.Add("EXISTS (SELECT 1 FROM recipients r WHERE r.message_id = m.id AND r.upn = $u)");
            args.Add(("$u", f.Upn.Trim().ToLowerInvariant()));
        }
        switch (f.State)
        {
            case "open":        where.Add("EXISTS (SELECT 1 FROM recipients r WHERE r.message_id = m.id AND r.state IN ('pending', 'received'))"); break;
            case "confirmed":   where.Add("NOT EXISTS (SELECT 1 FROM recipients r WHERE r.message_id = m.id AND r.state <> 'confirmed')"); break;
            case "timeout":     where.Add("EXISTS (SELECT 1 FROM recipients r WHERE r.message_id = m.id AND r.state = 'timeout')"); break;
            case "expired":     where.Add("EXISTS (SELECT 1 FROM recipients r WHERE r.message_id = m.id AND r.state = 'expired')"); break;
        }
        var w = where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "";
        total = Query("SELECT COUNT(*) FROM messages m" + w, r => r.GetInt32(0), [.. args]).First();
        return Query($"SELECT {MsgCols} FROM messages m{w} ORDER BY m.created_at DESC LIMIT $l OFFSET $o", MapMsg,
                     [.. args, ("$l", limit), ("$o", offset)]);
    }

    /// <summary>Senders of the stored messages, most frequent first (choices for the sender filter).</summary>
    public List<(string Sender, int Count)> Senders(int limit = 200) =>
        Query("SELECT sender, COUNT(*) FROM messages GROUP BY sender ORDER BY COUNT(*) DESC, sender LIMIT $l",
              r => (r.GetString(0), r.GetInt32(1)), ("$l", limit));

    /// <summary>Creation time and severity of every message created since <paramref name="from"/> (dashboard chart).</summary>
    public List<(long CreatedAt, string Severity)> MessageTimes(long from) =>
        Query("SELECT created_at, severity FROM messages WHERE created_at >= $f", r => (r.GetInt64(0), r.GetString(1)), ("$f", from));

    /// <summary>
    /// Per user: how many messages created since each of the given times were addressed to them (one SUM per time,
    /// all in one pass over the messages since the earliest time). Users without such messages are not listed.
    /// </summary>
    /// <param name="since">Start times (Unix ms); the counts come in the same order.</param>
    public List<(string Upn, long[] Counts)> RecipientCountsSince(long[] since)
    {
        var sums = string.Join(", ", since.Select((_, i) => $"SUM(CASE WHEN m.created_at >= $s{i} THEN 1 ELSE 0 END)"));
        var p = since.Select((t, i) => ($"$s{i}", (object?)t)).Append(("$min", since.Min())).ToArray();
        return Query($"SELECT r.upn, {sums} FROM recipients r JOIN messages m ON m.id = r.message_id " +
                     "WHERE m.created_at >= $min GROUP BY r.upn COLLATE NOCASE",
            r => (r.GetString(0), since.Select((_, i) => r.GetInt64(i + 1)).ToArray()), p);
    }

    /// <summary>Creation time and recipients as the sender gave them (targets) of every message created since <paramref name="from"/>.</summary>
    public List<(long CreatedAt, string Targets)> TargetsSince(long from) =>
        Query("SELECT created_at, targets FROM messages WHERE created_at >= $f", r => (r.GetInt64(0), r.GetString(1)), ("$f", from));

    // ------------------------------------------------------------------------------------------ recipients / deliveries
    private static RecipientRow MapRec(SqliteDataReader r) => new(r.GetString(0), r.GetString(1), r.GetString(2), NL(r, 3), NL(r, 4));

    /// <summary>All recipients of a message, sorted by UPN.</summary>
    public List<RecipientRow> Recipients(string messageId) =>
        Query("SELECT message_id, upn, state, received_at, confirmed_at FROM recipients WHERE message_id=$m ORDER BY upn", MapRec, ("$m", messageId));

    /// <summary>Recipients still to be served: not final, message not expired.</summary>
    /// <remarks>
    /// The work list of every delivery tick: each recipient row together with its message (one join instead of a
    /// query per message). Columns 0-4 are the recipient, 5-16 the message in <see cref="MsgCols"/> order.
    /// Uses the index on recipients(state).
    /// </remarks>
    public List<(RecipientRow Rec, MessageRow Msg)> OpenRecipients(long now) =>
        Query($"""
            SELECT r.message_id, r.upn, r.state, r.received_at, r.confirmed_at, {string.Join(", ", MsgCols.Split(", ").Select(c => "m." + c))}
            FROM recipients r JOIN messages m ON m.id = r.message_id
            WHERE r.state IN ('pending','received') AND m.expires_at > $n
            """, r => (MapRec(r), new MessageRow(
                r.GetString(5), r.GetInt64(6), r.GetString(7), r.GetString(8), NS(r, 9), r.GetString(10), NS(r, 11), r.GetString(12),
                r.GetString(13), Enum.Parse<Severity>(r.GetString(14)), r.GetInt32(15), r.GetInt64(16))), ("$n", now));

    /// <summary>
    /// Ends the offline queue of expired messages: recipients never reached become expired, recipients that saw
    /// the popup but never confirmed it become timeout.
    /// </summary>
    /// <returns>Number of recipients changed.</returns>
    public int ExpireRecipients(long now) => Exec("""
        UPDATE recipients SET state = CASE WHEN state='pending' THEN 'expired' ELSE 'timeout' END
        WHERE state IN ('pending','received') AND message_id IN (SELECT id FROM messages WHERE expires_at <= $n)
        """, ("$n", now));

    /// <summary>
    /// Sets the state of a recipient. The times are only filled in when still empty (COALESCE): the first arrival
    /// and the first confirmation win, later reports never overwrite them.
    /// </summary>
    public void SetRecipientState(string messageId, string upn, string state, long? receivedAt = null, long? confirmedAt = null) => Exec("""
        UPDATE recipients SET state=$s, received_at=COALESCE(received_at, $r), confirmed_at=COALESCE(confirmed_at, $c)
        WHERE message_id=$m AND upn=$u
        """, ("$s", state), ("$r", receivedAt), ("$c", confirmedAt), ("$m", messageId), ("$u", upn.ToLowerInvariant()));

    private static DeliveryRow MapDel(SqliteDataReader r) => new(
        r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), NL(r, 4), r.GetInt32(5), NL(r, 6), NL(r, 7), NL(r, 8), NS(r, 9));

    /// <summary>Column list of <c>deliveries</c> in the order <see cref="MapDel"/> expects.</summary>
    private const string DelCols = "message_id, upn, instance_id, machine, sent_at, attempts, last_attempt, received_at, closed_at, close_reason";

    /// <summary>All deliveries (per client) of a message.</summary>
    public List<DeliveryRow> Deliveries(string messageId) =>
        Query($"SELECT {DelCols} FROM deliveries WHERE message_id=$m ORDER BY upn, machine", MapDel, ("$m", messageId));

    /// <summary>The delivery of a message to one client instance, or null if it was never sent there.</summary>
    public DeliveryRow? GetDelivery(string messageId, string instanceId) =>
        Query($"SELECT {DelCols} FROM deliveries WHERE message_id=$m AND instance_id=$i", MapDel, ("$m", messageId), ("$i", instanceId)).FirstOrDefault();

    /// <summary>
    /// Records a send attempt: the first one creates the delivery row (sent_at = now, attempts = 1), later ones
    /// count up attempts and move last_attempt (upsert).
    /// </summary>
    public void RecordAttempt(string messageId, string upn, string instanceId, string machine, long now) => Exec($"""
        INSERT INTO deliveries (message_id, upn, instance_id, machine, sent_at, attempts, last_attempt)
        VALUES ($m, $u, $i, $mc, $n, 1, $n)
        ON CONFLICT(message_id, instance_id) DO UPDATE SET attempts = attempts + 1, last_attempt = $n
        """, ("$m", messageId), ("$u", upn.ToLowerInvariant()), ("$i", instanceId), ("$mc", machine), ("$n", now));

    /// <summary>Marks a delivery as arrived. Returns the recipient UPN, or null if unknown.</summary>
    /// <remarks>Only the first arrival time is kept; repeated acknowledgements change nothing.</remarks>
    public string? MarkReceived(string messageId, string instanceId, long now)
    {
        var d = GetDelivery(messageId, instanceId);
        if (d is null) return null;
        Exec("UPDATE deliveries SET received_at=COALESCE(received_at,$n) WHERE message_id=$m AND instance_id=$i",
             ("$n", now), ("$m", messageId), ("$i", instanceId));
        return d.Upn;
    }

    /// <summary>
    /// Marks a delivery as closed (and as arrived, if the "received" report was lost). Only the first close
    /// time and reason are kept.
    /// </summary>
    /// <returns>The recipient UPN, or null if there is no such delivery.</returns>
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

    /// <summary>
    /// Deletes messages created before <paramref name="olderThan"/> (historyDays); their recipients and deliveries
    /// go with them (ON DELETE CASCADE).
    /// </summary>
    /// <returns>Number of messages deleted.</returns>
    public int Cleanup(long olderThan) => Exec("DELETE FROM messages WHERE created_at < $c", ("$c", olderThan));
}

/// <summary>Source-generated JSON for the <c>sessions.addresses</c> column (a JSON array of strings).</summary>
[System.Text.Json.Serialization.JsonSerializable(typeof(List<string>))]
internal partial class DbJson : System.Text.Json.Serialization.JsonSerializerContext;

/// <summary>A message forwarded to a user's phone (table pushes).</summary>
/// <param name="State">One of <see cref="PushStates"/>.</param>
/// <param name="DoneAt">When it was sent or given up (Unix ms).</param>
/// <param name="Error">Why it was not sent.</param>
public sealed record PushRow(string MessageId, string Upn, string State, long? DoneAt, string? Error);

/// <summary>Values of pushes.state.</summary>
public static class PushStates
{
    public const string Pending = "pending", Sent = "sent", Failed = "failed", Skipped = "skipped";
}
