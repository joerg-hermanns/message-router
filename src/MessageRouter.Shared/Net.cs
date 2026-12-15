using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

// Net.cs - small networking helpers shared by server, client and sender: UDP socket creation, local address list
// (announced by clients so the server can reach them), name resolution and host:port parsing.

namespace MessageRouter.Shared;

/// <summary>UDP socket, address and endpoint helpers.</summary>
public static class Net
{
    // WSAIOCTL SIO_UDP_CONNRESET (0x9800000C as signed int). Without switching it off, Windows reports an ICMP
    // "port unreachable" for an earlier send as WSAECONNRESET on the next receive.
    private const int SIO_UDP_CONNRESET = -1744830452;

    /// <summary>
    /// UDP socket for IPv4 and IPv6 (dual mode). Port 0 = a free dynamic port. ICMP "port unreachable" must not
    /// end the receive loop on Windows, so SIO_UDP_CONNRESET is switched off.
    /// </summary>
    /// <param name="port">Local port to bind, 0 = dynamic.</param>
    /// <param name="bind">Local address to bind (server setting); null or IPv6Any = all addresses, dual mode.</param>
    public static Socket CreateUdpSocket(int port = 0, IPAddress? bind = null)
    {
        Socket s;
        if (bind is null || bind.Equals(IPAddress.IPv6Any))
        {
            try
            {
                s = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp) { DualMode = true };
                s.Bind(new IPEndPoint(IPAddress.IPv6Any, port));
            }
            // IPv6 disabled / not installed: fall back to a plain IPv4 socket (not when IPv6Any was asked for explicitly with a fixed port)
            catch (SocketException) when (port == 0 || bind is null)
            {
                s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                s.Bind(new IPEndPoint(IPAddress.Any, port));
            }
        }
        else
        {
            s = new Socket(bind.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            if (bind.AddressFamily == AddressFamily.InterNetworkV6) s.DualMode = false;
            s.Bind(new IPEndPoint(bind, port));
        }
        if (OperatingSystem.IsWindows())
        {
            try { s.IOControl(SIO_UDP_CONNRESET, [0, 0, 0, 0], null); } catch { /* not supported */ }
        }
        // at least 1 MB receive buffer: bursts (many clients answering at once, chunk downloads) are not dropped by the OS
        s.ReceiveBufferSize = Math.Max(s.ReceiveBufferSize, 1 << 20);
        return s;
    }

    /// <summary>All usable unicast addresses of this computer (no loopback, no link-local IPv6, interfaces up).</summary>
    /// <remarks>
    /// Clients announce these in register / heartbeat; the server sends deliver packets to them in addition to the
    /// observed source address (helps when the reply path differs, e.g. multi-homed or VPN clients). IPv4
    /// link-local (169.254.x.x, APIPA) is skipped as well. Returns an empty list if the interfaces cannot be read.
    /// </remarks>
    public static List<string> LocalAddresses()
    {
        var list = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    var a = ua.Address;
                    if (IPAddress.IsLoopback(a)) continue;
                    if (a.AddressFamily == AddressFamily.InterNetworkV6 && (a.IsIPv6LinkLocal || a.IsIPv6Multicast)) continue;
                    if (a.AddressFamily == AddressFamily.InterNetwork && a.GetAddressBytes() is [169, 254, ..]) continue;
                    if (a.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) continue;
                    var str = a.ToString();
                    if (!list.Contains(str)) list.Add(str);
                }
            }
        }
        catch (NetworkInformationException) { }
        return list;
    }

    /// <summary>"host", "host:port", "10.0.0.5", "[fd00::5]:47800" → endpoints (DNS A / AAAA, CNAMEs are followed).</summary>
    public static async Task<List<IPEndPoint>> ResolveAsync(string server, int defaultPort, CancellationToken ct = default)
    {
        var (host, port) = SplitHostPort(server, defaultPort);
        if (IPAddress.TryParse(host, out var ip)) return [new IPEndPoint(ip, port)];
        var addrs = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        // IPv4 first: in most internal networks this is the reliable path
        return addrs.Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    .OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
                    .Select(a => new IPEndPoint(a, port)).ToList();
    }

    /// <summary>
    /// Splits "host", "host:port", "[v6]" or "[v6]:port". A bare IPv6 address without brackets (several colons) is
    /// returned as host unchanged, since its last group cannot be told apart from a port.
    /// </summary>
    /// <param name="s">The text to split.</param>
    /// <param name="defaultPort">Port returned when none is given (DnsDiscovery passes -1 to detect "no port").</param>
    public static (string Host, int Port) SplitHostPort(string s, int defaultPort)
    {
        s = s.Trim();
        if (s.StartsWith('['))
        {
            int end = s.IndexOf(']');
            if (end > 0)
            {
                var h = s[1..end];
                if (end + 1 < s.Length && s[end + 1] == ':' && int.TryParse(s[(end + 2)..], out var p6)) return (h, p6);
                return (h, defaultPort);
            }
        }
        // exactly one colon: host:port (more than one means an unbracketed IPv6 address)
        int colon = s.LastIndexOf(':');
        if (colon > 0 && s.IndexOf(':') == colon && int.TryParse(s[(colon + 1)..], out var p)) return (s[..colon], p);
        return (s, defaultPort);
    }

    /// <summary>
    /// Turns an IPv4-mapped IPv6 endpoint (::ffff:10.0.0.5, as reported by a dual-mode socket) into a plain IPv4
    /// endpoint, so the same peer always has the same textual address (logs, session table, comparisons).
    /// </summary>
    public static IPEndPoint Normalize(IPEndPoint ep) =>
        ep.Address.IsIPv4MappedToIPv6 ? new IPEndPoint(ep.Address.MapToIPv4(), ep.Port) : ep;
}
