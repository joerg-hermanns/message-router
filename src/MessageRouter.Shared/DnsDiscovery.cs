using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace MessageRouter.Shared;

/// <summary>Asks DNS for SRV and TXT records (abstract, so the search can be tested without a DNS server).</summary>
public interface IDnsRecords
{
    IReadOnlyList<SrvRecord> Srv(string name);
    IReadOnlyList<string> Txt(string name);
}

public sealed record SrvRecord(string Target, int Port, int Priority, int Weight);

/// <summary>Server found in DNS: host, port (null: the configured one) and which record said so.</summary>
public sealed record DnsServer(string Host, int? Port, string Source)
{
    public override string ToString() => Port is { } p ? $"{Host}:{p}" : Host;
}

/// <summary>
/// Finds the server in the DNS namespace of the computer: for each search domain (the computer's DNS domain, the
/// user's, the suffixes of the network connections – each with its parent domains, nearest first) first an
/// <b>SRV record</b> <c>_mrouter._udp.&lt;domain&gt;</c> (target and port), then a <b>TXT record</b>
/// <c>MESSAGEROUTER=&lt;server&gt;[:port]</c> on the domain itself (as for the client installer).
/// </summary>
public static class DnsDiscovery
{
    public const string SrvPrefix = "_mrouter._udp.";
    public const string TxtKey = "MESSAGEROUTER";

    /// <param name="problems">Gets a reason for every record that names the server but cannot be used (wrong port,
    /// empty target …) and for DNS queries that failed – for the log, so a wrong record is not silently skipped.</param>
    public static DnsServer? Find(IDnsRecords dns, IEnumerable<string> domains, ICollection<string>? problems = null)
    {
        void QueryFailed() { if (dns is WindowsDns { LastError: { } e }) problems?.Add(e); }

        foreach (var d in domains)
        {
            var name = SrvPrefix + d;
            var all = dns.Srv(name);
            QueryFailed();
            var usable = new List<SrvRecord>();
            foreach (var r in all)
            {
                var target = (r.Target ?? "").Trim();
                if (target == ".") problems?.Add($"SRV {name}: target \".\" - the service is marked as not available there");
                else if (target.Length == 0) problems?.Add($"SRV {name}: no target host");
                else if (r.Port is <= 0 or > 65535)
                    problems?.Add($"SRV {name} -> {target.TrimEnd('.')}: port {r.Port} is not valid (priority {r.Priority}, weight {r.Weight})"
                                  + (r.Port == 0 && r.Weight is > 0 and <= 65535 ? $" - port and weight swapped? The port belongs into the port field, e.g. {Protocol.DefaultPort}" : ""));
                else usable.Add(r);
            }
            var srv = usable.OrderBy(r => r.Priority).ThenByDescending(r => r.Weight).ThenBy(r => r.Target, StringComparer.OrdinalIgnoreCase).FirstOrDefault();
            if (srv != null) return new DnsServer(srv.Target.Trim().TrimEnd('.').ToLowerInvariant(), srv.Port, $"SRV {name}");

            var txt = dns.Txt(d);
            QueryFailed();
            foreach (var t in txt)
            {
                var eq = t.IndexOf('=');
                if (eq <= 0 || !t[..eq].Trim().Equals(TxtKey, StringComparison.OrdinalIgnoreCase)) continue;
                var value = t[(eq + 1)..].Trim();
                var (host, port) = value.Length == 0 || value.Any(char.IsWhiteSpace) ? ("", -1) : Net.SplitHostPort(value, -1);
                if (host.Length == 0 || port is 0 or > 65535)
                {
                    problems?.Add($"TXT {d}: \"{t.Trim()}\" is not valid - expected {TxtKey}=<server> or {TxtKey}=<server>:<port>");
                    continue;
                }
                return new DnsServer(host.TrimEnd('.').ToLowerInvariant(), port > 0 ? port : null, $"TXT {d}");
            }
        }
        return null;
    }

    /// <summary>DNS domains to search, nearest first: pc.sub.example.com → sub.example.com, example.com.</summary>
    public static IReadOnlyList<string> SearchDomains()
    {
        var names = new List<string?>();
        try { names.Add(IPGlobalProperties.GetIPGlobalProperties().DomainName); } catch (NetworkInformationException) { }
        names.Add(Environment.GetEnvironmentVariable("USERDNSDOMAIN"));
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                try { names.Add(nic.GetIPProperties().DnsSuffix); } catch (NetworkInformationException) { }
            }
        }
        catch (NetworkInformationException) { }
        return WithParents(names);
    }

    public static IReadOnlyList<string> WithParents(IEnumerable<string?> names)
    {
        var list = new List<string>();
        foreach (var n in names)
        {
            if (string.IsNullOrWhiteSpace(n)) continue;
            var labels = n.Trim().TrimEnd('.').ToLowerInvariant().Split('.');
            for (int i = 0; i <= labels.Length - 2; i++)        // not the top level domain alone
            {
                var d = string.Join('.', labels[i..]);
                if (!list.Contains(d)) list.Add(d);
            }
        }
        return list;
    }
}

/// <summary>SRV and TXT queries through the Windows DNS client (DnsQuery_W, uses the configured DNS servers).</summary>
public sealed class WindowsDns : IDnsRecords
{
    private const ushort TypeTxt = 16, TypeSrv = 33;
    private const int NameError = 9003, NoRecords = 9501;
    private const uint DnsQueryStandard = 0;

    [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DnsQuery(string name, ushort type, uint options, IntPtr extra, out IntPtr results, IntPtr reserved);

    [DllImport("dnsapi.dll", ExactSpelling = true)]
    private static extern void DnsRecordListFree(IntPtr list, int freeType);

    /// <summary>Error of the last query other than "no such name / no records" (DNS not reachable …), for the log.</summary>
    public string? LastError { get; private set; }

    public IReadOnlyList<SrvRecord> Srv(string name)
    {
        var list = new List<SrvRecord>();
        Query(name, TypeSrv, rec => list.Add(new SrvRecord(
            Marshal.PtrToStringUni(Marshal.ReadIntPtr(rec, DataOffset)) ?? "",
            (ushort)Marshal.ReadInt16(rec, DataOffset + IntPtr.Size + 4),
            (ushort)Marshal.ReadInt16(rec, DataOffset + IntPtr.Size),
            (ushort)Marshal.ReadInt16(rec, DataOffset + IntPtr.Size + 2))));
        return list;
    }

    public IReadOnlyList<string> Txt(string name)
    {
        var list = new List<string>();
        Query(name, TypeTxt, rec =>
        {
            // DNS_TXT_DATAW: DWORD count, then (aligned) PWSTR[count]; the strings of one record belong together
            int count = Marshal.ReadInt32(rec, DataOffset);
            var parts = new List<string>();
            for (int i = 0; i < count; i++)
                parts.Add(Marshal.PtrToStringUni(Marshal.ReadIntPtr(rec, DataOffset + IntPtr.Size + i * IntPtr.Size)) ?? "");
            list.Add(string.Concat(parts));
        });
        return list;
    }

    // DNS_RECORDW: pNext, pName, WORD wType, WORD wDataLength, DWORD Flags, DWORD dwTtl, DWORD dwReserved, Data
    private static int DataOffset => 2 * IntPtr.Size + 16;

    private void Query(string name, ushort type, Action<IntPtr> read)
    {
        LastError = null;
        int rc = DnsQuery(name, type, DnsQueryStandard, IntPtr.Zero, out var results, IntPtr.Zero);
        if (rc != 0)
        {
            if (rc is not (NameError or NoRecords)) LastError = $"DNS query {name} failed (error {rc})";
            return;
        }
        try
        {
            for (var p = results; p != IntPtr.Zero; p = Marshal.ReadIntPtr(p))
            {
                if ((ushort)Marshal.ReadInt16(p, 2 * IntPtr.Size) != type) continue;   // CNAME, additional A records …
                if ((Marshal.ReadInt32(p, 2 * IntPtr.Size + 4) & 0x3) != 1) continue;  // answer section only
                read(p);
            }
        }
        finally { DnsRecordListFree(results, 1); }
    }
}
