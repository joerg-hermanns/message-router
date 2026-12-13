using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>Administrative commands. They work on the data folder directly; the running service sees the changes at once.</summary>
internal static class Admin
{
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
        using var key = KeyPair.LoadOrCreate(cfg.KeyFile, DataProtectionScope.LocalMachine, out bool created);
        if (created) Console.WriteLine($"Server key created: {cfg.KeyFile}");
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

    public static void Online(Db db, bool all)
    {
        var list = all ? db.AllSessions() : db.OnlineSessions();
        if (list.Count == 0) { Console.WriteLine(all ? "no sessions" : "no client online"); return; }
        Table(["UPN", "Computer", "online", "since", "last contact", "Port", "Addresses"],
              list.Select(s => new[]
              {
                  s.Upn, s.Machine, s.Online ? "yes" : "no", Time(s.StartedAt), Ago(s.LastSeen), s.Port.ToString(),
                  string.Join(", ", s.Addresses.Prepend(s.Observed?.Split(':')[0] ?? "").Where(a => a.Length > 0).Distinct()),
              }));
        if (!all) Console.WriteLine($"\n{list.Count} Client(s) online, {list.Select(s => s.Upn).Distinct().Count()} user(s)");
    }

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

    public static int Delete(Db db, string query)
    {
        var found = db.FindRegistrations(query);
        if (found.Count != 1) { Console.Error.WriteLine(found.Count == 0 ? "not found" : "ambiguous – give the ID"); return 2; }
        db.DeleteRegistration(found[0].KeyId);
        Console.WriteLine($"deleted: {found[0].ShortId} {found[0].Identity} – if this client registers again, it must be approved again");
        return 0;
    }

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

    public static int Show(Db db, string id)
    {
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
            Console.WriteLine($"   → {res.Users.Count} user(s): {string.Join(", ", res.Users)}");
            if (res.UnknownGroups.Count > 0) Console.WriteLine($"   ! unknown groups: {string.Join(", ", res.UnknownGroups)}");
        }
    }

    // ------------------------------------------------------------------------------------------ formatting
    public static string Time(long? ms) => ms is long v ? Protocol.FromUnixMs(v).ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss") : "";

    private static string Ago(long ms)
    {
        var s = (Protocol.Now - ms) / 1000;
        return s < 60 ? $"{s} s ago" : s < 3600 ? $"{s / 60} min ago" : Time(ms);
    }

    private static string Shorten(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    public static string StatusDe(string s) => s switch
    {
        RegStatus.Pending => "waiting",
        RegStatus.Approved => "approved",
        RegStatus.Rejected => "rejected",
        _ => s,
    };

    private static string StateDe(string s) => s switch
    {
        RecipientStates.Pending => "open",
        RecipientStates.Received => "received",
        RecipientStates.Confirmed => "confirmed",
        RecipientStates.Timeout => "timeout",
        RecipientStates.Expired => "not delivered",
        _ => s,
    };

    private static string ReasonDe(string? s) => s switch
    {
        CloseReason.Confirmed => "(confirmed)",
        CloseReason.Timeout => "(timeout)",
        CloseReason.Dismissed => "(confirmed elsewhere)",
        _ => s ?? "",
    };

    public static void Table(string[] head, IEnumerable<string[]> rows)
    {
        var all = rows.ToList();
        var w = head.Select((h, i) => Math.Max(h.Length, all.Count == 0 ? 0 : all.Max(r => r[i].Length))).ToArray();
        Console.WriteLine(string.Join("  ", head.Select((h, i) => h.PadRight(w[i]))).TrimEnd());
        Console.WriteLine(string.Join("  ", w.Select(x => new string('-', x))));
        foreach (var r in all) Console.WriteLine(string.Join("  ", r.Select((c, i) => c.PadRight(w[i]))).TrimEnd());
    }
}
