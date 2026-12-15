using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MessageRouter.Shared;

/// <summary>
/// Mail account for "Send logfile to support": set on the server (web admin, stored encrypted there), handed to the
/// approved clients inside the encrypted channel and kept encrypted (DPAPI, per user) in their client.json.
/// </summary>
public sealed class SupportMailSettings
{
    public const string SecurityNone = "none", SecurityStartTls = "starttls", SecuritySsl = "ssl";

    public string Host { get; set; } = "";
    public int Port { get; set; } = 587;
    /// <summary>"none", "starttls" (e.g. port 587) or "ssl" (TLS from the start, e.g. port 465).</summary>
    public string Security { get; set; } = SecurityStartTls;
    public string? User { get; set; }
    public string? Password { get; set; }
    public string From { get; set; } = "";
    /// <summary>Recipients, separated by "," or ";".</summary>
    public string To { get; set; } = "";

    [JsonIgnore] public IReadOnlyList<string> Recipients => SplitAddresses(To);

    public static IReadOnlyList<string> SplitAddresses(string? s) =>
        (s ?? "").Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>Error text for the web admin, or null when the settings can be used.</summary>
    public string? Validate()
    {
        if (string.IsNullOrWhiteSpace(Host) || Host.Any(char.IsWhiteSpace)) return "SMTP server: a host name or IP address.";
        if (Port is < 1 or > 65535) return "Port: 1-65535.";
        if (Security is not (SecurityNone or SecurityStartTls or SecuritySsl)) return "Security: none, starttls or ssl.";
        if (!IsAddress(From)) return "Sender: one mail address (name@domain).";
        var to = Recipients;
        if (to.Count == 0 || to.Any(a => !IsAddress(a))) return "Recipient: one or more mail addresses (name@domain), separated by commas.";
        if (string.IsNullOrEmpty(User) != string.IsNullOrEmpty(Password)) return "User name and password: both or none.";
        return null;
    }

    private static bool IsAddress(string? a) =>
        a is { Length: > 2 } && a.IndexOf('@') is int i && i > 0 && i < a.Length - 1 && a.LastIndexOf('@') == i
        && !a.Any(c => char.IsWhiteSpace(c) || c is '<' or '>' or ',' or ';' or '"');

    public string ToJson() => JsonSerializer.Serialize(this, SupportMailJson.Default.SupportMailSettings);
    public static SupportMailSettings? FromJson(string json)
    {
        try { return JsonSerializer.Deserialize(json, SupportMailJson.Default.SupportMailSettings); }
        catch (JsonException) { return null; }
    }

    /// <summary>Changes whenever any value changes (also the password) – clients compare it to fetch new settings.</summary>
    public string Hash() => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(ToJson())))[..32].ToLowerInvariant();
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(SupportMailSettings))]
internal partial class SupportMailJson : JsonSerializerContext;

public sealed record MailAttachment(string FileName, byte[] Data, string ContentType = "application/zip");

/// <summary>SMTP error with the server's answer (for the log / the web admin test).</summary>
public sealed class SmtpFailedException(string message) : IOException(message);

/// <summary>
/// Small SMTP client: plain, STARTTLS or TLS from the start (port 465 – System.Net.Mail cannot do that), AUTH PLAIN or
/// LOGIN, one message with attachments. The server certificate is checked as usual (Windows trust store, host name).
/// </summary>
public static class SmtpSender
{
    public static async Task SendAsync(SupportMailSettings s, string subject, string body, IReadOnlyList<MailAttachment> attachments,
                                       CancellationToken ct, RemoteCertificateValidationCallback? certCheck = null, TimeSpan? timeout = null,
                                       string? html = null)
    {
        if (s.Validate() is { } invalid) throw new SmtpFailedException(invalid);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(60));
        var t = cts.Token;
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(s.Host, s.Port, t);
            Stream stream = tcp.GetStream();
            if (s.Security == SupportMailSettings.SecuritySsl) stream = await Tls(stream, s.Host, certCheck, t);
            var c = new Conn(stream);
            await c.Expect(220, t);
            var helo = HeloName();
            var caps = await c.Command($"EHLO {helo}", 250, t);
            if (s.Security == SupportMailSettings.SecurityStartTls)
            {
                if (!caps.Any(l => l.StartsWith("STARTTLS", StringComparison.OrdinalIgnoreCase)))
                    throw new SmtpFailedException($"{s.Host}:{s.Port} does not offer STARTTLS (security \"ssl\" for port 465, or \"none\")");
                await c.Command("STARTTLS", 220, t);
                c = new Conn(await Tls(stream, s.Host, certCheck, t));
                caps = await c.Command($"EHLO {helo}", 250, t);
            }
            if (!string.IsNullOrEmpty(s.User))
            {
                var auth = caps.FirstOrDefault(l => l.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase))?.ToUpperInvariant() ?? "";
                if (auth.Contains("PLAIN"))
                    await c.Command("AUTH PLAIN " + B64($"\0{s.User}\0{s.Password}"), 235, t, secret: true);
                else if (auth.Contains("LOGIN"))
                {
                    await c.Command("AUTH LOGIN", 334, t);
                    await c.Command(B64(s.User!), 334, t, secret: true);
                    await c.Command(B64(s.Password ?? ""), 235, t, secret: true);
                }
                else throw new SmtpFailedException($"{s.Host} offers no login (AUTH PLAIN/LOGIN)" + (s.Security == SupportMailSettings.SecurityNone ? " without encryption – use starttls or ssl" : ""));
            }
            await c.Command($"MAIL FROM:<{s.From}>", 250, t);
            foreach (var r in s.Recipients) await c.Command($"RCPT TO:<{r}>", 250, t, alsoOk: 251);
            await c.Command("DATA", 354, t);
            await c.WriteRaw(DotStuff(Message(s, subject, body, attachments, html)) + "\r\n.\r\n", t);
            await c.Expect(250, t);
            try { await c.Command("QUIT", 221, t); } catch (Exception) { /* sent already */ }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new SmtpFailedException($"{s.Host}:{s.Port}: no answer in time"); }
        catch (SocketException ex) { throw new SmtpFailedException($"{s.Host}:{s.Port}: {ex.Message}"); }
        catch (System.Security.Authentication.AuthenticationException ex) { throw new SmtpFailedException($"{s.Host}: TLS failed ({ex.Message})"); }
    }

    private static async Task<Stream> Tls(Stream inner, string host, RemoteCertificateValidationCallback? check, CancellationToken t)
    {
        var ssl = new SslStream(inner, leaveInnerStreamOpen: false, check);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, t);
        return ssl;
    }

    private static string HeloName()
    {
        try { return System.Net.Dns.GetHostEntry("").HostName is { Length: > 0 } n && n.All(c => c < 0x7F) ? n : "localhost"; }
        catch (SocketException) { return "localhost"; }
    }

    private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s));

    /// <summary>"=?utf-8?B?…?=" for headers that are not plain ASCII.</summary>
    private static string Header(string s) => s.All(c => c is >= ' ' and < (char)0x7F) ? s : $"=?utf-8?B?{B64(s)}?=";

    /// <summary>MIME message: the text (and, with <paramref name="html"/>, an HTML version of it) plus the attachments.</summary>
    internal static string Message(SupportMailSettings s, string subject, string body, IReadOnlyList<MailAttachment> attachments, string? html = null)
    {
        var boundary = "mr-" + Guid.NewGuid().ToString("N");
        var host = s.From[(s.From.IndexOf('@') + 1)..];
        var sb = new StringBuilder();
        sb.Append($"From: {s.From}\r\n");
        sb.Append($"To: {string.Join(", ", s.Recipients)}\r\n");
        sb.Append($"Subject: {Header(subject)}\r\n");
        sb.Append($"Date: {Rfc5322(DateTimeOffset.Now)}\r\n");
        sb.Append($"Message-ID: <{Guid.NewGuid():N}@{host}>\r\n");
        sb.Append("MIME-Version: 1.0\r\n");
        sb.Append($"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n");
        static string Part(string type, string text) =>
            $"Content-Type: {type}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
            Wrap(Convert.ToBase64String(Encoding.UTF8.GetBytes(text.ReplaceLineEndings("\r\n"))));
        if (html is null) sb.Append($"--{boundary}\r\n").Append(Part("text/plain", body));
        else
        {
            var alt = "mr-alt-" + Guid.NewGuid().ToString("N");
            sb.Append($"--{boundary}\r\nContent-Type: multipart/alternative; boundary=\"{alt}\"\r\n\r\n");
            sb.Append($"--{alt}\r\n").Append(Part("text/plain", body));
            sb.Append($"--{alt}\r\n").Append(Part("text/html", html));
            sb.Append($"--{alt}--\r\n");
        }
        foreach (var a in attachments)
        {
            sb.Append($"--{boundary}\r\nContent-Type: {a.ContentType}; name=\"{a.FileName}\"\r\nContent-Transfer-Encoding: base64\r\n");
            sb.Append($"Content-Disposition: attachment; filename=\"{a.FileName}\"\r\n\r\n");
            sb.Append(Wrap(Convert.ToBase64String(a.Data)));
        }
        sb.Append($"--{boundary}--\r\n");
        return sb.ToString();
    }

    internal static string Rfc5322(DateTimeOffset d)
    {
        var o = d.Offset;
        return d.ToString("ddd, dd MMM yyyy HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)
               + $" {(o < TimeSpan.Zero ? '-' : '+')}{Math.Abs(o.Hours):00}{Math.Abs(o.Minutes):00}";
    }

    private static string Wrap(string b64)
    {
        var sb = new StringBuilder(b64.Length + b64.Length / 76 * 2 + 2);
        for (int i = 0; i < b64.Length; i += 76) sb.Append(b64, i, Math.Min(76, b64.Length - i)).Append("\r\n");
        return sb.ToString();
    }

    private static string DotStuff(string msg) => (msg.StartsWith('.') ? "." : "") + msg.Replace("\r\n.", "\r\n..");

    /// <summary>Reads SMTP replies (also multi-line "250-…") and writes commands.</summary>
    private sealed class Conn(Stream s)
    {
        private readonly byte[] _buf = new byte[4096];
        private int _pos, _len;

        public async Task<List<string>> Command(string cmd, int expect, CancellationToken t, bool secret = false, int alsoOk = 0)
        {
            await WriteRaw(cmd + "\r\n", t);
            return await Expect(expect, t, secret ? cmd.Split(' ')[0] + " ***" : cmd, alsoOk);
        }

        public async Task WriteRaw(string text, CancellationToken t)
        {
            await s.WriteAsync(Encoding.UTF8.GetBytes(text), t);
            await s.FlushAsync(t);
        }

        /// <summary>The lines of the reply without the code; throws when the code is not the expected one.</summary>
        public async Task<List<string>> Expect(int code, CancellationToken t, string? after = null, int alsoOk = 0)
        {
            var lines = new List<string>();
            int got;
            while (true)
            {
                var line = await ReadLine(t);
                if (line.Length < 3 || !int.TryParse(line.AsSpan(0, 3), out got)) throw new SmtpFailedException($"unexpected answer: {line}");
                lines.Add(line.Length > 4 ? line[4..] : "");
                if (line.Length == 3 || line[3] != '-') break;
            }
            if (got != code && got != alsoOk)
                throw new SmtpFailedException($"{(after is null ? "server" : after)}: {got} {string.Join(" ", lines)}".Trim());
            return lines;
        }

        private async Task<string> ReadLine(CancellationToken t)
        {
            var sb = new StringBuilder();
            while (true)
            {
                if (_pos == _len)
                {
                    _len = await s.ReadAsync(_buf, t);
                    _pos = 0;
                    if (_len == 0) throw new SmtpFailedException("the server closed the connection");
                }
                var b = _buf[_pos++];
                if (b == '\n') return sb.ToString().TrimEnd('\r');
                sb.Append((char)b);
                if (sb.Length > 4096) throw new SmtpFailedException("answer too long");
            }
        }
    }
}
