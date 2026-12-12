using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>Administrative commands. They work on the data folder directly; the running service sees the changes at once.</summary>
internal static class Admin
{
    public static void Init(string dataDir, int? port)
    {
        Directory.CreateDirectory(dataDir);
        SecureDataDir(dataDir);
        var cfgPath = Path.Combine(dataDir, "server.json");
        if (!File.Exists(cfgPath))
        {
            var json = ServerConfig.DefaultConfigJson;
            if (port is int p) json = json.Replace("\"port\": 47800", $"\"port\": {p}");
            File.WriteAllText(cfgPath, json);
            Console.WriteLine($"angelegt: {cfgPath}");
        }
        else if (port is int p2)
        {
            SetPort(dataDir, p2);
        }
        var groups = Path.Combine(dataDir, "groups.json");
        if (!File.Exists(groups))
        {
            File.WriteAllText(groups, ServerConfig.DefaultGroupsJson);
            Console.WriteLine($"angelegt: {groups}");
        }
        var cfg = ServerConfig.Load(dataDir);
        using var key = KeyPair.LoadOrCreate(cfg.KeyFile, DataProtectionScope.LocalMachine, out bool created);
        if (created) Console.WriteLine($"Server-Schlüssel erzeugt: {cfg.KeyFile}");
        using (new Db(cfg.DbFile)) { }
        Directory.CreateDirectory(cfg.SoundDir);
        Console.WriteLine();
        Console.WriteLine($"Datenordner : {dataDir}");
        Console.WriteLine($"UDP-Port    : {cfg.Port}");
        Console.WriteLine($"Fingerprint : {key.Fingerprint}");
    }

    /// <summary>Data folder: Administrators and SYSTEM full control, nothing for other users (it holds the server key).</summary>
    public static void SecureDataDir(string dir)
    {
        if (!ServiceControl.IsAdmin())
        {
            // without admin rights the restricted ACL would lock out the current user himself
            Console.Error.WriteLine("Hinweis: nicht als Administrator gestartet – die Rechte des Datenordners bleiben unverändert (nur für Tests geeignet).");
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
            Console.Error.WriteLine("Hinweis: Rechte des Datenordners nicht gesetzt (als Administrator ausführen).");
        }
    }

    public static void SetPort(string dataDir, int port)
    {
        var path = Path.Combine(dataDir, "server.json");
        var text = File.ReadAllText(path);
        var rx = new System.Text.RegularExpressions.Regex("\"port\"\\s*:\\s*\\d+");
        text = rx.IsMatch(text) ? rx.Replace(text, $"\"port\": {port}", 1) : text.Replace("{", $"{{\n  \"port\": {port},", StringComparison.Ordinal);
        File.WriteAllText(path, text);
        Console.WriteLine($"Port in server.json auf {port} gesetzt.");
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
        if (list.Count == 0) { Console.WriteLine("keine Einträge"); return; }
        Table(["ID", "Art", "Status", "Identität (UPN)", "Rechner", "Windows-Konto", "registriert", "zuletzt gesehen", "Adresse"],
              list.Select(r => new[]
              {
                  r.ShortId, r.Kind == Kinds.Sender ? "Sender" : "Client", StatusDe(r.Status), r.Identity, r.Machine, r.OsUser,
                  Time(r.CreatedAt), Time(r.LastSeen), r.LastAddress ?? "",
              }));
        int pending = list.Count(r => r.Status == RegStatus.Pending);
        if (pending > 0) Console.WriteLine($"\n{pending} warten auf Bestätigung: MessageRouterServer approve <ID>   /   reject <ID>");
    }

    public static void Online(Db db, bool all)
    {
        var list = all ? db.AllSessions() : db.OnlineSessions();
        if (list.Count == 0) { Console.WriteLine(all ? "keine Sitzungen" : "kein Client online"); return; }
        Table(["UPN", "Rechner", "online", "seit", "letzte Meldung", "Port", "Adressen"],
              list.Select(s => new[]
              {
                  s.Upn, s.Machine, s.Online ? "ja" : "nein", Time(s.StartedAt), Ago(s.LastSeen), s.Port.ToString(),
                  string.Join(", ", s.Addresses.Prepend(s.Observed?.Split(':')[0] ?? "").Where(a => a.Length > 0).Distinct()),
              }));
        if (!all) Console.WriteLine($"\n{list.Count} Client(s) online, {list.Select(s => s.Upn).Distinct().Count()} Benutzer");
    }

    public static int Decide(Db db, string query, string status)
    {
        if (query == "--all-pending")
        {
            var pend = db.Registrations(RegStatus.Pending);
            foreach (var r in pend) { db.SetStatus(r.KeyId, status); Console.WriteLine($"{StatusDe(status)}: {r.ShortId} {r.Identity} ({r.Machine})"); }
            if (pend.Count == 0) Console.WriteLine("nichts offen");
            return 0;
        }
        var found = db.FindRegistrations(query);
        if (found.Count == 0) { Console.Error.WriteLine($"'{query}' nicht gefunden (ID aus 'clients' oder UPN angeben)"); return 2; }
        // a UPN may have several keys (several computers): unambiguous if exactly one of them is waiting
        var target = found.Count == 1 ? found[0]
                   : found.Where(r => r.Status == RegStatus.Pending).ToList() is [var only] ? only : null;
        if (target is null)
        {
            Console.Error.WriteLine($"'{query}' ist nicht eindeutig – bitte die ID angeben:");
            foreach (var r in found) Console.Error.WriteLine($"  {r.ShortId}  {StatusDe(r.Status),-11} {r.Identity} ({r.Machine})");
            return 2;
        }
        db.SetStatus(target.KeyId, status);
        Console.WriteLine($"{StatusDe(status)}: {target.ShortId} {target.Identity} ({target.Machine})");
        Console.WriteLine($"Fingerprint des Schlüssels: {Fingerprint.Of(target.PublicKey)}");
        return 0;
    }

    public static int Delete(Db db, string query)
    {
        var found = db.FindRegistrations(query);
        if (found.Count != 1) { Console.Error.WriteLine(found.Count == 0 ? "nicht gefunden" : "nicht eindeutig – ID angeben"); return 2; }
        db.DeleteRegistration(found[0].KeyId);
        Console.WriteLine($"gelöscht: {found[0].ShortId} {found[0].Identity} – meldet sich dieser Client wieder, muss er neu bestätigt werden");
        return 0;
    }

    public static void History(Db db, int limit, string? upn)
    {
        var list = db.History(limit, upn);
        if (list.Count == 0) { Console.WriteLine("keine Nachrichten"); return; }
        Table(["ID", "gesendet", "Schwere", "von", "an", "Anz.", "Titel / Text", "Empfänger: bestätigt / angekommen / offen"],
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
                      $"{conf} / {recv} / {open}" + (exp > 0 ? $" (+{exp} abgelaufen)" : ""),
                  };
              }));
    }

    public static int Show(Db db, string id)
    {
        var msg = db.GetMessage(id) ?? db.FindMessages(id) switch { [var one] => one, _ => null };
        if (msg is null) { Console.Error.WriteLine("Nachricht nicht gefunden"); return 2; }
        Console.WriteLine($"Nachricht   {msg.Id}");
        Console.WriteLine($"gesendet    {Time(msg.CreatedAt)} von {msg.Sender}{(msg.FromLabel != null ? $" (als \"{msg.FromLabel}\")" : "")}");
        Console.WriteLine($"an          {msg.Targets}");
        Console.WriteLine($"Schweregrad {msg.Severity.Upper()}   Anzeige: {(msg.TimeoutSec == 0 ? "bis zur Bestätigung" : msg.TimeoutSec + " s")}   " +
                          $"zustellbar bis {Time(msg.ExpiresAt)}");
        if (msg.Title != null) Console.WriteLine($"Titel       {msg.Title}");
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
        Table(["Empfänger", "Status", "angekommen", "bestätigt", "Client (Rechner)", "gesendet", "angekommen", "geschlossen"], rows);
        return 0;
    }

    public static void ShowGroups(Groups groups, Db db)
    {
        groups.Refresh();
        if (groups.LoadError != null) Console.Error.WriteLine(groups.LoadError);
        var known = db.KnownUpns();
        if (groups.All.Count == 0) { Console.WriteLine("keine Gruppen definiert (groups.json)"); return; }
        foreach (var (name, members) in groups.All.OrderBy(g => g.Key))
        {
            var res = groups.Resolve(["@" + name], known);
            Console.WriteLine($"@{name}  ({string.Join(", ", members)})");
            Console.WriteLine($"   → {res.Users.Count} Benutzer: {string.Join(", ", res.Users)}");
            if (res.UnknownGroups.Count > 0) Console.WriteLine($"   ! unbekannte Gruppen: {string.Join(", ", res.UnknownGroups)}");
        }
    }

    // ------------------------------------------------------------------------------------------ formatting
    public static string Time(long? ms) => ms is long v ? Protocol.FromUnixMs(v).ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss") : "";

    private static string Ago(long ms)
    {
        var s = (Protocol.Now - ms) / 1000;
        return s < 60 ? $"vor {s} s" : s < 3600 ? $"vor {s / 60} min" : Time(ms);
    }

    private static string Shorten(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    public static string StatusDe(string s) => s switch
    {
        RegStatus.Pending => "wartet",
        RegStatus.Approved => "bestätigt",
        RegStatus.Rejected => "abgelehnt",
        _ => s,
    };

    private static string StateDe(string s) => s switch
    {
        RecipientStates.Pending => "offen",
        RecipientStates.Received => "angekommen",
        RecipientStates.Confirmed => "bestätigt",
        RecipientStates.Timeout => "Zeit abgelaufen",
        RecipientStates.Expired => "nicht zugestellt",
        _ => s,
    };

    private static string ReasonDe(string? s) => s switch
    {
        CloseReason.Confirmed => "(bestätigt)",
        CloseReason.Timeout => "(Zeit abgelaufen)",
        CloseReason.Dismissed => "(anderswo bestätigt)",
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
