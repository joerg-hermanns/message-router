using System.Runtime.InteropServices;
using System.Text;

// Identity.cs - who and where we are: the user's UPN (the address users are reached by), the Windows account and
// the computer name. Used by the client and the sender when they register with the server.

namespace MessageRouter.Shared;

/// <summary>Identity of the logged-on user and of this computer, as reported in <see cref="RegisterMsg"/>.</summary>
public static class Identity
{
    // EXTENDED_NAME_FORMAT.NameUserPrincipal for GetUserNameExW
    private const int NameUserPrincipal = 8;

    [DllImport("secur32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetUserNameExW(int nameFormat, StringBuilder? nameBuffer, ref uint size);

    /// <summary>
    /// UPN of the logged-on user (domain accounts: user@domain). Fallbacks for accounts without UPN
    /// (local or Entra-only accounts): USERNAME@USERDNSDOMAIN, then USERNAME@COMPUTERNAME.
    /// </summary>
    /// <remarks>
    /// Always lower case, because the server compares UPNs (groups, recipients) case-insensitively by storing them
    /// lower case. GetUserNameExW fails without a domain controller in reach or for accounts without UPN.
    /// </remarks>
    public static string CurrentUpn()
    {
        try
        {
            // 256 characters is more than any UPN; on a too small buffer the call fails and the fallback is used
            uint size = 256;
            var sb = new StringBuilder((int)size);
            if (GetUserNameExW(NameUserPrincipal, sb, ref size) && sb.Length > 0) return sb.ToString().ToLowerInvariant();
        }
        catch (DllNotFoundException) { }
        catch (EntryPointNotFoundException) { }
        var user = Environment.UserName;
        var dnsDomain = Environment.GetEnvironmentVariable("USERDNSDOMAIN");
        if (!string.IsNullOrEmpty(dnsDomain)) return $"{user}@{dnsDomain}".ToLowerInvariant();
        return $"{user}@{Environment.MachineName}".ToLowerInvariant();
    }

    /// <summary>Windows account running the process as DOMAIN\user (informational, shown to the administrator).</summary>
    public static string OsUser => $"{Environment.UserDomainName}\\{Environment.UserName}";

    /// <summary>Fully qualified computer name (host.domain) if the computer is in a domain, else the host name.</summary>
    public static string Machine
    {
        get
        {
            try
            {
                var host = System.Net.Dns.GetHostName();
                var props = System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties();
                return string.IsNullOrEmpty(props.DomainName) ? host : $"{host}.{props.DomainName}";
            }
            catch { return Environment.MachineName; }
        }
    }
}
