using System.Runtime.InteropServices;
using System.Text;

namespace MessageRouter.Shared;

public static class Identity
{
    private const int NameUserPrincipal = 8;

    [DllImport("secur32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetUserNameExW(int nameFormat, StringBuilder? nameBuffer, ref uint size);

    /// <summary>
    /// UPN of the logged-on user (domain accounts: user@domain). Fallbacks for accounts without UPN
    /// (local or Entra-only accounts): USERNAME@USERDNSDOMAIN, then USERNAME@COMPUTERNAME.
    /// </summary>
    public static string CurrentUpn()
    {
        try
        {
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

    public static string OsUser => $"{Environment.UserDomainName}\\{Environment.UserName}";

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
