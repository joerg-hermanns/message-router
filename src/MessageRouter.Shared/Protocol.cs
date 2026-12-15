using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MessageRouter.Shared;

public static class Protocol
{
    public const int DefaultPort = 47800;
    public const string DefaultServerName = "messagerouter";
    public const int MaxTextLength = 8000;
    public const int MaxTitleLength = 200;
    public const int SoundChunkSize = 768;
    public const int MaxSoundSize = 5 * 1024 * 1024;
    /// <summary>Client update (MessageRouter.exe): transferred in chunks like the alarm sound.</summary>
    public const int UpdateChunkSize = 768;
    public const int MaxUpdateSize = 256 * 1024 * 1024;
    /// <summary>OriginalFilename of the client EXE – the server offers and the client installs only this program.</summary>
    public const string ClientOriginalFilename = "MessageRouter.dll";
    public const int MaxClockSkewSeconds = 600;
    public const string Version = "1.0";

    public static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    public static string NewId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
    public static DateTimeOffset FromUnixMs(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms);
}

public enum Severity { Low, Medium, High, Critical }

public static class SeverityExt
{
    public static bool TryParse(string? s, out Severity sev)
    {
        sev = Severity.Low;
        if (string.IsNullOrWhiteSpace(s)) return true;
        switch (s.Trim().ToUpperInvariant())
        {
            case "LOW" or "L" or "INFO" or "1": sev = Severity.Low; return true;
            case "MEDIUM" or "M" or "MED" or "2": sev = Severity.Medium; return true;
            case "HIGH" or "H" or "3": sev = Severity.High; return true;
            case "CRITICAL" or "C" or "CRIT" or "4": sev = Severity.Critical; return true;
            default: return false;
        }
    }

    public static string Upper(this Severity s) => s.ToString().ToUpperInvariant();
}

public static class Kinds
{
    public const string Client = "client";
    public const string Sender = "sender";
}

public static class RegStatus
{
    public const string Pending = "pending";
    public const string Approved = "approved";
    public const string Rejected = "rejected";
}

// ---------------------------------------------------------------------------------------------- messages

/// <summary>Every encrypted packet carries exactly one message. Id + Ts give replay protection; Re links an answer.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "t")]
[JsonDerivedType(typeof(RegisterMsg), "register")]
[JsonDerivedType(typeof(HeartbeatMsg), "heartbeat")]
[JsonDerivedType(typeof(StatusMsg), "status")]
[JsonDerivedType(typeof(ByeMsg), "bye")]
[JsonDerivedType(typeof(DeliverMsg), "deliver")]
[JsonDerivedType(typeof(ReceivedMsg), "received")]
[JsonDerivedType(typeof(ClosedMsg), "closed")]
[JsonDerivedType(typeof(DismissMsg), "dismiss")]
[JsonDerivedType(typeof(AckMsg), "ack")]
[JsonDerivedType(typeof(SoundGetMsg), "soundGet")]
[JsonDerivedType(typeof(SoundChunkMsg), "soundChunk")]
[JsonDerivedType(typeof(SendMsg), "send")]
[JsonDerivedType(typeof(SendResultMsg), "sendResult")]
[JsonDerivedType(typeof(QueryMsg), "query")]
[JsonDerivedType(typeof(QueryResultMsg), "queryResult")]
[JsonDerivedType(typeof(RightsGetMsg), "rightsGet")]
[JsonDerivedType(typeof(RightsMsg), "rights")]
[JsonDerivedType(typeof(UpdateGetMsg), "updateGet")]
[JsonDerivedType(typeof(UpdateChunkMsg), "updateChunk")]
[JsonDerivedType(typeof(SupportMailGetMsg), "supportMailGet")]
[JsonDerivedType(typeof(SupportMailMsg), "supportMail")]
public abstract class ProtoMsg
{
    public string Id { get; set; } = Protocol.NewId();
    public string? Re { get; set; }
    public long Ts { get; set; } = Protocol.Now;

    public byte[] ToBytes() => JsonSerializer.SerializeToUtf8Bytes(this, ProtoJson.Default.ProtoMsg);

    public static ProtoMsg? FromBytes(byte[] data)
    {
        try { return JsonSerializer.Deserialize(data, ProtoJson.Default.ProtoMsg); }
        catch (JsonException) { return null; }
        catch (NotSupportedException) { return null; }
    }
}

/// <summary>Client/sender → server: announce key, identity and (clients) the dynamic port + all local addresses.</summary>
public sealed class RegisterMsg : ProtoMsg
{
    public string Kind { get; set; } = Kinds.Client;
    public string Identity { get; set; } = "";
    public string Machine { get; set; } = "";
    public string OsUser { get; set; } = "";
    public string InstanceId { get; set; } = "";
    public int Port { get; set; }
    public List<string> Addresses { get; set; } = [];
    public string Version { get; set; } = Protocol.Version;
}

public sealed class HeartbeatMsg : ProtoMsg
{
    public string InstanceId { get; set; } = "";
    public int Port { get; set; }
    public List<string> Addresses { get; set; } = [];
}

/// <summary>Server → client: answer to register / heartbeat.</summary>
public sealed class StatusMsg : ProtoMsg
{
    public string Status { get; set; } = RegStatus.Pending;
    public string? Text { get; set; }
    public int HeartbeatSeconds { get; set; } = 30;
    public string? SoundHash { get; set; }
    public int SoundSize { get; set; }
    public string? SoundExt { get; set; }
    public long ServerTime { get; set; } = Protocol.Now;
    /// <summary>Clients: set when the user may send messages; changes when the rights change (then: rightsGet).</summary>
    public string? SendRights { get; set; }
    /// <summary>Clients: newest client version stored on the server (update\MessageRouter.exe), with SHA-256 and size.</summary>
    public string? UpdateVersion { get; set; }
    public string? UpdateHash { get; set; }
    public int UpdateSize { get; set; }
    /// <summary>Release signature of the update (MessageRouter.exe.sig); clients install only a validly signed one.</summary>
    public string? UpdateSignature { get; set; }
    /// <summary>Clients: hash of the support mail settings ("Send logfile to support"); changes → supportMailGet. Null: none set.</summary>
    public string? SupportMail { get; set; }
    /// <summary>Clients wait a random time up to this before they download, so not all load at once.</summary>
    public int UpdateSpreadSeconds { get; set; }
}

public sealed class ByeMsg : ProtoMsg
{
    public string InstanceId { get; set; } = "";
}

/// <summary>Server → client: a message to show.</summary>
public sealed class DeliverMsg : ProtoMsg
{
    public string MsgId { get; set; } = "";
    public string From { get; set; } = "";
    public string? Title { get; set; }
    public string Text { get; set; } = "";
    public string Format { get; set; } = "markup";
    public Severity Severity { get; set; }
    public int TimeoutSeconds { get; set; }
    public long SentAt { get; set; }
    public string? Recipient { get; set; }
}

/// <summary>Client → server: the message has arrived (acknowledgement of a deliver).</summary>
public sealed class ReceivedMsg : ProtoMsg
{
    public string MsgId { get; set; } = "";
    public string InstanceId { get; set; } = "";
}

/// <summary>Client → server: the popup was closed – confirmed by the user, timed out or dismissed by the server.</summary>
public sealed class ClosedMsg : ProtoMsg
{
    public string MsgId { get; set; } = "";
    public string InstanceId { get; set; } = "";
    public string Reason { get; set; } = CloseReason.Confirmed;
    public long At { get; set; }
}

public static class CloseReason
{
    public const string Confirmed = "confirmed";
    public const string Timeout = "timeout";
    public const string Dismissed = "dismissed";
}

/// <summary>Server → client: close this popup (the user confirmed it on another computer).</summary>
public sealed class DismissMsg : ProtoMsg
{
    public string MsgId { get; set; } = "";
    public string? Reason { get; set; }
}

public sealed class AckMsg : ProtoMsg
{
    public bool Ok { get; set; } = true;
    public string? Error { get; set; }
}

public sealed class SoundGetMsg : ProtoMsg
{
    public int Offset { get; set; }
    public int Count { get; set; } = 1;
}

/// <summary>Client → server: a chunk of the client update with this hash.</summary>
public sealed class UpdateGetMsg : ProtoMsg
{
    public string Hash { get; set; } = "";
    public int Offset { get; set; }
}

public sealed class UpdateChunkMsg : ProtoMsg
{
    public string Hash { get; set; } = "";
    public int Offset { get; set; }
    public int Total { get; set; }
    public byte[] Data { get; set; } = [];
}

public sealed class SoundChunkMsg : ProtoMsg
{
    public string Hash { get; set; } = "";
    public int Offset { get; set; }
    public int Total { get; set; }
    public byte[] Data { get; set; } = [];
}

/// <summary>Sender → server: send a message.</summary>
public sealed class SendMsg : ProtoMsg
{
    public List<string> To { get; set; } = [];
    public string? Title { get; set; }
    public string Text { get; set; } = "";
    public string Format { get; set; } = "markup";
    public Severity Severity { get; set; }
    public int TimeoutSeconds { get; set; }
    public string? FromLabel { get; set; }
}

public sealed class SendResultMsg : ProtoMsg
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public string? MsgId { get; set; }
    public List<string> Recipients { get; set; } = [];
    public List<string> UnknownUsers { get; set; } = [];
    public int OnlineClients { get; set; }
}

/// <summary>Sender → server: delivery state of a message.</summary>
public sealed class QueryMsg : ProtoMsg
{
    public string MsgId { get; set; } = "";
}

public sealed class QueryResultMsg : ProtoMsg
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public string MsgId { get; set; } = "";
    public List<RecipientState> Recipients { get; set; } = [];
}

/// <summary>Client → server: which groups / users may the logged-on user send to?</summary>
public sealed class RightsGetMsg : ProtoMsg;

/// <summary>Client asks for the support mail account (only approved clients get it).</summary>
public sealed class SupportMailGetMsg : ProtoMsg;

public sealed class SupportMailMsg : ProtoMsg
{
    /// <summary>Null: no support mail set on the server.</summary>
    public SupportMailSettings? Settings { get; set; }
    public string? Hash { get; set; }
}

public sealed class RightsMsg : ProtoMsg
{
    public bool CanSend { get; set; }
    public string? Hash { get; set; }
    public List<RightsGroup> Groups { get; set; } = [];
}

public sealed class RightsGroup
{
    public string Name { get; set; } = "";
    public List<string> Members { get; set; } = [];
}

public sealed class RecipientState
{
    public string Upn { get; set; } = "";
    public string State { get; set; } = "";
    public long? ReceivedAt { get; set; }
    public long? ConfirmedAt { get; set; }
    public List<ClientState> Clients { get; set; } = [];
}

public sealed class ClientState
{
    public string Machine { get; set; } = "";
    public string InstanceId { get; set; } = "";
    public long? SentAt { get; set; }
    public long? ReceivedAt { get; set; }
    public long? ClosedAt { get; set; }
    public string? CloseReason { get; set; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(ProtoMsg))]
public partial class ProtoJson : JsonSerializerContext;
