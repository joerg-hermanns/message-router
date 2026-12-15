using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using MessageRouter.Client;
using MessageRouter.Server;
using MessageRouter.Shared;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>"Send logfile to support": SMTP (plain, STARTTLS, SSL), encrypted storage on server and client, the zip.</summary>
public sealed class SupportMailTests : IDisposable
{
    private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("mrmail");
    public void Dispose() { try { _dir.Delete(true); } catch (IOException) { } }

    /// <summary>Minimal SMTP server for one connection; records what it gets.</summary>
    internal sealed class FakeSmtp : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2? _cert;
        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public List<string> Commands { get; } = [];
        public string Data { get; private set; } = "";
        public bool RejectLogin { get; set; }
        public bool OfferStartTls { get; set; } = true;
        public string Auth { get; set; } = "PLAIN LOGIN";
        public Task Done { get; }

        public FakeSmtp(string mode)
        {
            if (mode != "none")
            {
                using var rsa = RSA.Create(2048);
                var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using var c = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(1));
                _cert = X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null);
            }
            _listener.Start();
            Done = Task.Run(() => Serve(mode));
        }

        private async Task Serve(string mode)
        {
            using var tcp = await _listener.AcceptTcpClientAsync();
            Stream s = tcp.GetStream();
            if (mode == "ssl") { var ssl = new SslStream(s); await ssl.AuthenticateAsServerAsync(_cert!); s = ssl; }
            var r = new StreamReader(s, Encoding.ASCII, false, 1, leaveOpen: true);
            async Task W(string line) { var b = Encoding.ASCII.GetBytes(line + "\r\n"); await s.WriteAsync(b); await s.FlushAsync(); }
            await W("220 fake ESMTP");
            bool tls = mode == "ssl";
            while (await r.ReadLineAsync() is { } line)
            {
                Commands.Add(line);
                var cmd = line.Split(' ')[0].ToUpperInvariant();
                switch (cmd)
                {
                    case "EHLO":
                        await W("250-fake");
                        if (mode == "starttls" && !tls && OfferStartTls) await W("250-STARTTLS");
                        await W($"250 AUTH {Auth}");
                        break;
                    case "STARTTLS":
                        await W("220 go ahead");
                        var ssl = new SslStream(s); await ssl.AuthenticateAsServerAsync(_cert!); s = ssl; tls = true;
                        r = new StreamReader(s, Encoding.ASCII, false, 1, leaveOpen: true);
                        break;
                    case "AUTH" when line.StartsWith("AUTH LOGIN"):
                        await W("334 VXNlcm5hbWU6");
                        Commands.Add(await r.ReadLineAsync() ?? "");
                        await W("334 UGFzc3dvcmQ6");
                        Commands.Add(await r.ReadLineAsync() ?? "");
                        await W(RejectLogin ? "535 5.7.8 Authentication credentials invalid" : "235 ok");
                        break;
                    case "AUTH":
                        await W(RejectLogin ? "535 5.7.8 Authentication credentials invalid" : "235 ok");
                        break;
                    case "MAIL": case "RCPT": await W("250 ok"); break;
                    case "DATA":
                        await W("354 go");
                        var sb = new StringBuilder();
                        while (await r.ReadLineAsync() is { } d && d != ".") sb.Append(d).Append("\r\n");
                        Data = sb.ToString();
                        await W("250 queued");
                        break;
                    case "QUIT": await W("221 bye"); return;
                    default: await W("500 what"); break;
                }
            }
        }

        public void Dispose() => _listener.Stop();
    }

    private static SupportMailSettings Settings(int port, string security, string? user = "mr@example.com", string? pw = "s3cret!") => new()
    {
        Host = "localhost", Port = port, Security = security, User = user, Password = pw,
        From = "mr@example.com", To = "support@example.com; second@example.com",
    };

    private static readonly RemoteCertificateValidationCallback AcceptTestCert = (_, _, _, _) => true;

    private static byte[] AttachmentOf(string data)
    {
        // the zip part: after its headers until the next boundary
        int i = data.IndexOf("Content-Disposition: attachment", StringComparison.Ordinal);
        int start = data.IndexOf("\r\n\r\n", i, StringComparison.Ordinal) + 4;
        int end = data.IndexOf("\r\n--", start, StringComparison.Ordinal);
        return Convert.FromBase64String(data[start..end].Replace("\r\n", ""));
    }

    [Theory]
    [InlineData("none", "PLAIN LOGIN")]
    [InlineData("none", "LOGIN")]
    [InlineData("starttls", "PLAIN")]
    [InlineData("ssl", "PLAIN")]
    public async Task SendsMailWithAttachment(string mode, string auth)
    {
        using var smtp = new FakeSmtp(mode) { Auth = auth };
        var zip = new MemoryStream();
        using (var z = new ZipArchive(zip, ZipArchiveMode.Create, true))
        using (var w = new StreamWriter(z.CreateEntry("client.log").Open())) w.Write("line one\r\n.line with a dot\r\n");
        await SmtpSender.SendAsync(Settings(smtp.Port, mode), "Message Router log: Jörg", "body text\n.\nend",
            [new MailAttachment("log.zip", zip.ToArray())], CancellationToken.None, AcceptTestCert, TimeSpan.FromSeconds(20));
        await smtp.Done;

        if (mode == "starttls") Assert.Contains("STARTTLS", smtp.Commands);
        Assert.Contains(smtp.Commands, c => c == "RCPT TO:<support@example.com>");
        Assert.Contains(smtp.Commands, c => c == "RCPT TO:<second@example.com>");
        Assert.Contains(auth.StartsWith("PLAIN") ? "AUTH PLAIN " + Convert.ToBase64String(Encoding.UTF8.GetBytes("\0mr@example.com\0s3cret!")) : "AUTH LOGIN", smtp.Commands);
        Assert.Contains("Subject: =?utf-8?B?", smtp.Data);
        using var got = new ZipArchive(new MemoryStream(AttachmentOf(smtp.Data)));
        using var rd = new StreamReader(got.GetEntry("client.log")!.Open());
        Assert.Equal("line one\r\n.line with a dot\r\n", rd.ReadToEnd());
    }

    [Fact]
    public async Task RefusedLoginGivesTheServersAnswer()
    {
        using var smtp = new FakeSmtp("none") { RejectLogin = true };
        var ex = await Assert.ThrowsAsync<SmtpFailedException>(() => SmtpSender.SendAsync(Settings(smtp.Port, "none"), "s", "b", [], CancellationToken.None, timeout: TimeSpan.FromSeconds(10)));
        Assert.Contains("535", ex.Message);
        Assert.DoesNotContain("s3cret", ex.Message);
    }

    [Fact]
    public async Task StartTlsMissingIsAnError()
    {
        using var smtp = new FakeSmtp("starttls") { OfferStartTls = false };
        var ex = await Assert.ThrowsAsync<SmtpFailedException>(() => SmtpSender.SendAsync(Settings(smtp.Port, "starttls"), "s", "b", [], CancellationToken.None, AcceptTestCert, TimeSpan.FromSeconds(10)));
        Assert.Contains("does not offer STARTTLS", ex.Message);
    }

    [Fact]
    public async Task UntrustedCertificateIsRefused()
    {
        using var smtp = new FakeSmtp("ssl");
        var ex = await Assert.ThrowsAsync<SmtpFailedException>(() => SmtpSender.SendAsync(Settings(smtp.Port, "ssl"), "s", "b", [], CancellationToken.None, timeout: TimeSpan.FromSeconds(10)));
        Assert.Contains("TLS failed", ex.Message);
    }

    [Theory]
    [InlineData("", 587, "starttls", "a@b.c", "d@e.f", "SMTP server")]
    [InlineData("smtp", 0, "starttls", "a@b.c", "d@e.f", "Port")]
    [InlineData("smtp", 587, "tls", "a@b.c", "d@e.f", "Security")]
    [InlineData("smtp", 587, "ssl", "nobody", "d@e.f", "Sender")]
    [InlineData("smtp", 587, "ssl", "a@b.c", "d@e.f, x", "Recipient")]
    [InlineData("smtp", 465, "ssl", "a@b.c", "d@e.f, g@h.i", null)]
    public void Validation(string host, int port, string sec, string from, string to, string? error)
    {
        var s = new SupportMailSettings { Host = host, Port = port, Security = sec, From = from, To = to };
        if (error is null) Assert.Null(s.Validate()); else Assert.StartsWith(error, s.Validate());
    }

    [Fact]
    public void ClientKeepsTheSettingsEncrypted()
    {
        var cfg = ClientConfig.Load(["--data", _dir.FullName]);
        File.WriteAllText(Path.Combine(_dir.FullName, "client.json"), """{ "server": "mr.example.com" }""");
        var c = new SupportMailClient(cfg, NullLog.Instance);
        Assert.False(c.Available);
        var s = Settings(587, "starttls");
        Assert.True(c.Set(s, s.Hash()));
        Assert.False(c.Set(s, s.Hash()));                          // same hash: nothing to do

        var json = File.ReadAllText(Path.Combine(_dir.FullName, "client.json"));
        Assert.Contains("\"supportMail\"", json);
        Assert.Contains("mr.example.com", json);                     // other settings kept
        Assert.DoesNotContain("s3cret", json);
        Assert.DoesNotContain("support@example.com", json);

        var again = new SupportMailClient(cfg, NullLog.Instance);     // next start
        Assert.True(again.Available);
        Assert.Equal(s.Hash(), again.Hash);

        Assert.True(again.Set(null, null));                          // removed on the server
        Assert.False(again.Available);
        Assert.DoesNotContain("supportMail", File.ReadAllText(Path.Combine(_dir.FullName, "client.json")));
    }

    [Fact]
    public void ZipHoldsBothLogFiles()
    {
        var cfg = ClientConfig.Load(["--data", _dir.FullName]);
        File.WriteAllText(cfg.LogFile + ".1", "older\r\n");
        File.WriteAllText(cfg.LogFile, "newer\r\n");
        using var open = new FileStream(cfg.LogFile, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);   // logger writing
        var zip = new SupportMailClient(cfg, NullLog.Instance).ZipLogs(DateTime.Now);
        using var z = new ZipArchive(new MemoryStream(zip));
        Assert.Equal(["client.log.1", "client.log"], z.Entries.Select(e => e.Name));
    }

    [Fact]
    public async Task ClientSendFailsQuietly()
    {
        var cfg = ClientConfig.Load(["--data", _dir.FullName]);
        var c = new SupportMailClient(cfg, NullLog.Instance);
        Assert.False(await c.SendAsync("u@x", "PC", "about", CancellationToken.None));     // no settings
        var port = new TcpListener(IPAddress.Loopback, 0); port.Start(); int p = ((IPEndPoint)port.LocalEndpoint).Port; port.Stop();
        var s = Settings(p, "none");
        c.Set(s, s.Hash());
        Assert.False(await c.SendAsync("u@x", "PC", "about", CancellationToken.None));     // nobody listening
    }

    [Fact]
    public void ServerStoresEncrypted()
    {
        var store = new SupportMailStore(_dir.FullName, NullLog.Instance);
        Assert.Null(store.Current);
        Assert.Null(store.Hash);
        var s = Settings(465, "ssl");
        store.Save(s);
        Assert.DoesNotContain("s3cret", Encoding.Latin1.GetString(File.ReadAllBytes(store.FilePath)));
        var again = new SupportMailStore(_dir.FullName, NullLog.Instance);
        Assert.Equal(s.Hash(), again.Hash);
        Assert.Equal("s3cret!", again.Current!.Password);
        again.Clear();
        Assert.False(File.Exists(store.FilePath));
    }
}
