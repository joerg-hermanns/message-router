// Admin.cs - the admin commands of the command line (init, set-port, clients, approve/reject, delete, online,
// groups, history, show) and the console table formatting they share.
//
// They work directly on the files and the database in the data folder, so they also work while the service
// runs: the service reads the registration status from the database for every packet and re-reads
// groups.json / client-send.json when they change.

using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>Administrative commands. They work on the data folder directly; the running service sees the changes at once.</summary>
internal static class Admin
{
    /// <summary>
    /// Creates or completes a data folder: restricted permissions, server.json, groups.json, client-send.json,
    /// access.txt, server key, database, sound and update folders, firewall rules. Existing files are kept, so
    /// it is safe to run again (service install does).
    /// </summary>
    /// <param name="dataDir">Data folder.</param>
    /// <param name="port">UDP port for a new server.json, or to change in an existing one; null = keep.</param>
    /// <param name="manageFirewall">false: write "firewall": false into server.json (install --no-firewall)</param>
    public static void Init(string dataDir, int? port, bool? manageFirewall = null)
    {
        Directory.CreateDirectory(dataDir);
        SecureDataDir(dataDir);
        var cfgPath = Path.Combine(dataDir, "server.json");
        if (!File.Exists(cfgPath))
        {
            var json = ServerConfig.DefaultConfigJson;
            if (port is int p) json = json.Replace("\"port\": 47800", $"\"port\": {p}");
            File.WriteAllText(cfgPath, json);
            Console.WriteLine($"created: {cfgPath}");
        }
        else if (port is int p2)
        {
            SetPort(dataDir, p2);
        }
        var groups = Path.Combine(dataDir, "groups.json");
        if (!File.Exists(groups))
        {
            File.WriteAllText(groups, ServerConfig.DefaultGroupsJson);
            Console.WriteLine($"created: {groups}");
        }
        var rights = Path.Combine(dataDir, "client-send.json");
        if (!File.Exists(rights))
        {
            File.WriteAllText(rights, SendRights.DefaultJson);
            Console.WriteLine($"created: {rights} (who may send from the client – nobody yet)");
        }
        if (manageFirewall is bool mf)
            File.WriteAllText(cfgPath, ServerConfig.SetTopLevel(File.ReadAllText(cfgPath), "firewall", mf ? "true" : "false"));
        var access = Path.Combine(dataDir, "access.txt");
        if (!File.Exists(access))
        {
            File.WriteAllText(access, AccessList.DefaultText);
            Console.WriteLine($"created: {access} (web admin only from this server – add your admin PCs)");
        }
        var cfg = ServerConfig.Load(dataDir);
        // machine-scope DPAPI: the key can be read by the service account and admins on this computer only
        using var key = KeyPair.LoadOrCreate(cfg.KeyFile, DataProtectionScope.LocalMachine, out bool created);
        if (created) Console.WriteLine($"Server key created: {cfg.KeyFile}");
        // opening the database creates the file and its tables
        using (new Db(cfg.DbFile)) { }
        Directory.CreateDirectory(cfg.SoundDir);
        Directory.CreateDirectory(cfg.UpdateDir);
        if (ServiceControl.IsAdmin()) Firewall.Sync(cfg, Environment.ProcessPath!, Console.WriteLine);
        else if (cfg.ManageFirewall) Console.WriteLine("Note: not started as administrator – firewall rules not created (service install does it).");
        Console.WriteLine();
        Console.WriteLine($"Data folder : {dataDir}");
        Console.WriteLine($"UDP-Port    : {cfg.Port}");
        Console.WriteLine($"Web admin   : {(cfg.WebPort > 0 ? $"https://{Identity.Machine}:{cfg.WebPort}/" : "off")}");
        Console.WriteLine($"Fingerprint : {key.Fingerprint}");
    }

    /// <summary>Data folder: Administrators and SYSTEM full control, nothing for other users (it holds the server key).</summary>
    public static void SecureDataDir(string dir)
    {
        if (!ServiceControl.IsAdmin())
        {
            // without admin rights the restricted ACL would lock out the current user himself
            Console.Error.WriteLine("Note: not started as administrator – the permissions of the data folder stay unchanged (suitable for tests only).");
            return;
        }
        try
        {
            var di = new DirectoryInfo(dir);
            var sec = new DirectorySecurity();
            // break inheritance from %ProgramData% (where Users may read) and drop the inherited entries
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            di.SetAccessControl(sec);
        }
        catch (UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Note: permissions of the data folder not set (run as administrator).");
        }
    }

    /// <summary>
    /// Changes "port" in server.json as a text edit (keeps the comments). Replaces the first "port" in the file -
    /// the top-level one in the default layout, since it comes before "web".
    /// </summary>
    public static void SetPort(string dataDir, int port)
    {
        var path = Path.Combine(dataDir, "server.json");
        var text = File.ReadAllText(path);
        var rx = new System.Text.RegularExpressions.Regex("\"port\"\\s*:\\s*\\d+");
        text = rx.IsMatch(text) ? rx.Replace(text, $"\"port\": {port}", 1) : text.Replace("{", $"{{\n  \"port\": {port},", StringComparison.Ordinal);
        File.WriteAllText(path, text);
        Console.WriteLine($"Port in server.json set to {port}.");
    }

    // ------------------------------------------------------------------------------------------ listings
    /// <summary>"clients": table of registrations, optionally only pending/approved/rejected.</summary>
    public static void Clients(Db db, string? filter)
    {
        var list = filter switch
        {
            "pending" => db.Registrations(RegStatus.Pending),
            "approved" => db.Registrations(RegStatus.Approved),
            "rejected" => db.Registrations(RegStatus.Rejected),
            _ => db.Registrations(),
        };
        if (list.Count == 0) { Console.WriteLine("no entries"); return; }
        Table(["ID", "Kind", "Status", "Identity (UPN)", "Computer", "Windows account", "registered", "last seen", "Address"],
              list.Select(r => new[]
              {
                  r.ShortId, r.Kind == Kinds.Sender ? "Sender" : "Client", StatusDe(r.Status), r.Identity, r.Machine, r.OsUser,
                  Time(r.CreatedAt), Time(r.LastSeen), r.LastAddress ?? "",
              }));
        int pending = list.Count(r => r.Status == RegStatus.Pending);
        if (pending > 0) Console.WriteLine($"\n{pending} waiting for approval: MessageRouterServer approve <ID>   /   reject <ID>");
    }

    /// <summary>"online": clients online now, or with <paramref name="all"/> every stored session.</summary>
    public static void Online(Db db, bool all)
    {
        var list = all ? db.AllSessions() : db.OnlineSessions();
        if (list.Count == 0) { Console.WriteLine(all ? "no sessions" : "no client online"); return; }
        Table(["UPN", "Computer", "online", "since", "last contact", "Port", "Addresses"],
              list.Select(s => new[]
              {
                  s.Upn, s.Machine, s.Online ? "yes" : "no", Time(s.StartedAt), Ago(s.LastSeen), s.Port.ToString(),
                  // observed is "ip:port" or "[ipv6]:port": parse it, do not split at ':'
                  string.Join(", ", s.Addresses.Prepend(IPEndPoint.TryParse(s.Observed ?? "", out var ep) ? ep.Address.ToString() : "")
                                               .Where(a => a.Length > 0).Distinct()),
              }));
        if (!all) Console.WriteLine($"\n{list.Count} Client(s) online, {list.Select(s => s.Upn).Distinct().Count()} user(s)");
    }

    /// <summary>"approve" / "reject": sets the status of one registration or of all pending ones.</summary>
    /// <param name="db">Database.</param>
    /// <param name="query">Short id (prefix), UPN / sender name, or "--all-pending".</param>
    /// <param name="status">The new <see cref="RegStatus"/>.</param>
    /// <returns>0 done, 2 not found or ambiguous.</returns>
    /// <remarks>
    /// The key fingerprint is printed after a decision so the admin can verify which key was decided on.
    /// The client learns the decision with its next heartbeat.
    /// </remarks>
    public static int Decide(Db db, string query, string status)
    {
        if (query == "--all-pending")
        {
            var pend = db.Registrations(RegStatus.Pending);
            foreach (var r in pend) { db.SetStatus(r.KeyId, status); Console.WriteLine($"{StatusDe(status)}: {r.ShortId} {r.Identity} ({r.Machine})"); }
            if (pend.Count == 0) Console.WriteLine("nothing open");
            return 0;
        }
        var found = db.FindRegistrations(query);
        if (found.Count == 0) { Console.Error.WriteLine($"'{query}' not found (give an ID from 'clients' or a UPN)"); return 2; }
        // a UPN may have several keys (several computers): unambiguous if exactly one of them is waiting
        var target = found.Count == 1 ? found[0]
                   : found.Where(r => r.Status == RegStatus.Pending).ToList() is [var only] ? only : null;
        if (target is null)
        {
            Console.Error.WriteLine($"'{query}' is ambiguous – please give the ID:");
            foreach (var r in found) Console.Error.WriteLine($"  {r.ShortId}  {StatusDe(r.Status),-11} {r.Identity} ({r.Machine})");
            return 2;
        }
        db.SetStatus(target.KeyId, status);
        Console.WriteLine($"{StatusDe(status)}: {target.ShortId} {target.Identity} ({target.Machine})");
        Console.WriteLine($"Key fingerprint: {Fingerprint.Of(target.PublicKey)}");
        return 0;
    }

    /// <summary>"delete": removes exactly one registration (and its sessions); 2 if not found or ambiguous.</summary>
    public static int Delete(Db db, string query)
    {
        var found = db.FindRegistrations(query);
        if (found.Count != 1) { Console.Error.WriteLine(found.Count == 0 ? "not found" : "ambiguous – give the ID"); return 2; }
        db.DeleteRegistration(found[0].KeyId);
        Console.WriteLine($"deleted: {found[0].ShortId} {found[0].Identity} – if this client registers again, it must be approved again");
        return 0;
    }

    /// <summary>"history": the newest messages with a short preview and recipient counts.</summary>
    /// <remarks>
    /// In the counts, timeout is shown as "received" (the popup was shown, just not confirmed) and expired
    /// recipients are listed separately.
    /// </remarks>
    public static void History(Db db, int limit, string? upn)
    {
        var list = db.History(limit, upn);
        if (list.Count == 0) { Console.WriteLine("no messages"); return; }
        Table(["ID", "sent", "Severity", "from", "to", "Display", "Title / text", "Recipients: confirmed / received / open"],
              list.Select(m =>
              {
                  var recs = db.Recipients(m.Id);
                  int conf = recs.Count(r => r.State == RecipientStates.Confirmed);
                  int recv = recs.Count(r => r.State is RecipientStates.Received or RecipientStates.Timeout);
                  int open = recs.Count(r => r.State == RecipientStates.Pending);
                  int exp = recs.Count(r => r.State == RecipientStates.Expired);
                  var preview = (m.Title is { Length: > 0 } ? m.Title + ": " : "") + Markup.ToPlain(m.Text, m.Format).Replace('\n', ' ');
                  return new[]
                  {
                      m.Id, Time(m.CreatedAt), m.Severity.Upper(), m.FromLabel ?? m.Sender, Shorten(m.Targets, 30),
                      m.TimeoutSec == 0 ? "∞" : m.TimeoutSec + "s", Shorten(preview, 45),
                      $"{conf} / {recv} / {open}" + (exp > 0 ? $" (+{exp} expired)" : ""),
                  };
              }));
    }

    /// <summary>"show": one message with its text and the delivery state per recipient and per client.</summary>
    /// <param name="db">Database.</param>
    /// <param name="id">Full message id or an unambiguous prefix.</param>
    /// <returns>0 shown, 2 not found.</returns>
    public static int Show(Db db, string id)
    {
        // exact id first; a prefix only counts when it matches exactly one message
        var msg = db.GetMessage(id) ?? db.FindMessages(id) switch { [var one] => one, _ => null };
        if (msg is null) { Console.Error.WriteLine("Message not found"); return 2; }
        Console.WriteLine($"Message     {msg.Id}");
        Console.WriteLine($"Sent        {Time(msg.CreatedAt)} by {msg.Sender}{(msg.FromLabel != null ? $" (as \"{msg.FromLabel}\")" : "")}");
        Console.WriteLine($"To          {msg.Targets}");
        Console.WriteLine($"Severity    {msg.Severity.Upper()}   Display: {(msg.TimeoutSec == 0 ? "until confirmed" : msg.TimeoutSec + " s")}   " +
                          $"deliverable until {Time(msg.ExpiresAt)}");
        if (msg.Title != null) Console.WriteLine($"Title       {msg.Title}");
        Console.WriteLine("Text:");
        foreach (var line in Markup.ToPlain(msg.Text, msg.Format).Split('\n')) Console.WriteLine("  " + line);
        Console.WriteLine();
        var q = RouterServer.BuildQueryResult(db, msg);
        var rows = new List<string[]>();
        // one row per recipient, followed by one indented row per client it was sent to
        foreach (var r in q.Recipients)
        {
            rows.Add([r.Upn, StateDe(r.State), Time(r.ReceivedAt), Time(r.ConfirmedAt), "", "", "", ""]);
            foreach (var cl in r.Clients)
                rows.Add(["", "", "", "", cl.Machine, Time(cl.SentAt), Time(cl.ReceivedAt),
                          cl.ClosedAt is null ? "" : $"{Time(cl.ClosedAt)} {ReasonDe(cl.CloseReason)}"]);
        }
        Table(["Recipient", "Status", "received", "confirmed", "Client (computer)", "sent", "received", "closed"], rows);
        return 0;
    }

    /// <summary>"groups": every group with its members as written and as resolved against the known UPNs.</summary>
    public static void ShowGroups(Groups groups, Db db)
    {
        groups.Refresh();
        if (groups.LoadError != null) Console.Error.WriteLine(groups.LoadError);
        var known = db.KnownUpns();
        if (groups.All.Count == 0) { Console.WriteLine("no groups defined (groups.json)"); return; }
        foreach (var (name, members) in groups.All.OrderBy(g => g.Key))
        {
            var res = groups.Resolve(["@" + name], known);
            Console.WriteLine($"@{name}  ({string.Join(", ", members)})");
            if (groups.DescriptionOf(name) is { Length: > 0 } d) Console.WriteLine($"   {d}");
            Console.WriteLine($"   → {res.Users.Count} user(s): {string.Join(", ", res.Users)}");
            if (res.UnknownGroups.Count > 0) Console.WriteLine($"   ! unknown groups: {string.Join(", ", res.UnknownGroups)}");
        }
    }

    // ------------------------------------------------------------------------------------------ formatting
    /// <summary>Unix ms UTC as local time "dd.MM.yyyy HH:mm:ss"; "" for null.</summary>
    public static string Time(long? ms) => ms is long v ? Protocol.FromUnixMs(v).ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss") : "";

    /// <summary>Relative time ("12 s ago", "5 min ago"), or the full time when older than an hour.</summary>
    private static string Ago(long ms)
    {
        var s = (Protocol.Now - ms) / 1000;
        return s < 60 ? $"{s} s ago" : s < 3600 ? $"{s / 60} min ago" : Time(ms);
    }

    /// <summary>Cuts <paramref name="s"/> to <paramref name="n"/> characters, marking the cut with an ellipsis.</summary>
    private static string Shorten(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    // The *De helpers turn the stored English state codes into display texts (the names are left over from
    // a German UI; the texts are English now).
    /// <summary>Display text of a registration status.</summary>
    public static string StatusDe(string s) => s switch
    {
        RegStatus.Pending => "waiting",
        RegStatus.Approved => "approved",
        RegStatus.Rejected => "rejected",
        _ => s,
    };

    /// <summary>Display text of a recipient state.</summary>
    private static string StateDe(string s) => s switch
    {
        RecipientStates.Pending => "open",
        RecipientStates.Received => "received",
        RecipientStates.Confirmed => "confirmed",
        RecipientStates.Timeout => "timeout",
        RecipientStates.Expired => "not delivered",
        _ => s,
    };

    /// <summary>Display text of a close reason.</summary>
    private static string ReasonDe(string? s) => s switch
    {
        CloseReason.Confirmed => "(confirmed)",
        CloseReason.Timeout => "(timeout)",
        CloseReason.Dismissed => "(confirmed elsewhere)",
        CloseReason.Silenced => "(not shown, silenced)",
        _ => s ?? "",
    };

    /// <summary>Prints a plain text table: columns padded to their widest cell, a dash line under the header.</summary>
    /// <param name="head">Column titles.</param>
    /// <param name="rows">Cells; every row must have as many cells as <paramref name="head"/>.</param>
    public static void Table(string[] head, IEnumerable<string[]> rows)
    {
        var all = rows.ToList();
        var w = head.Select((h, i) => Math.Max(h.Length, all.Count == 0 ? 0 : all.Max(r => r[i].Length))).ToArray();
        Console.WriteLine(string.Join("  ", head.Select((h, i) => h.PadRight(w[i]))).TrimEnd());
        Console.WriteLine(string.Join("  ", w.Select(x => new string('-', x))));
        foreach (var r in all) Console.WriteLine(string.Join("  ", r.Select((c, i) => c.PadRight(w[i]))).TrimEnd());
    }
}
