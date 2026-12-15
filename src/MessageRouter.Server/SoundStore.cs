// SoundStore.cs - the custom alarm sound that clients play for CRITICAL messages.
//
// Clients learn the sound's hash/size/extension from every StatusMsg and download it in chunks (soundGet) when
// the hash differs from their cached copy. Without a file here, clients use their built-in sound.

using System.Security.Cryptography;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>The alarm sound for CRITICAL messages: one file sound\alarm.wav or alarm.mp3 in the data folder.</summary>
/// <remarks>The file is kept in memory and re-read when its name or last write time changes; thread-safe.</remarks>
public sealed class SoundStore
{
    /// <summary>Supported file types, in order of preference when both exist.</summary>
    public static readonly string[] Extensions = [".wav", ".mp3"];
    private readonly string _dir;
    /// <summary>Last write time of <see cref="_file"/> when it was read.</summary>
    private DateTime _stamp;
    private string? _file;
    private byte[]? _data;
    /// <summary>SHA-256 of <see cref="_data"/>, lower-case hex.</summary>
    private string? _hash;
    private readonly object _lock = new();

    /// <param name="dir">The sound folder (data folder\sound).</param>
    public SoundStore(string dir) { _dir = dir; }

    /// <summary>Hash, size and extension (without dot) of the current sound; (null, 0, ...) when there is none.</summary>
    public (string? Hash, int Size, string? Ext) Info
    {
        get
        {
            Refresh();
            lock (_lock) return (_hash, _data?.Length ?? 0, _file is null ? null : Path.GetExtension(_file).TrimStart('.'));
        }
    }

    /// <summary>The sound file's bytes, or null (shared array - do not modify).</summary>
    public byte[]? Data { get { Refresh(); lock (_lock) return _data; } }

    /// <summary>Path of the sound file in use, or null.</summary>
    public string? FilePath { get { Refresh(); lock (_lock) return _file; } }

    /// <summary>
    /// Re-reads the file when it appeared, disappeared or changed. An empty or too large file
    /// (&gt; <see cref="Protocol.MaxSoundSize"/>) is treated as no sound.
    /// </summary>
    private void Refresh()
    {
        lock (_lock)
        {
            var file = Extensions.Select(e => Path.Combine(_dir, "alarm" + e)).FirstOrDefault(File.Exists);
            var stamp = file is null ? DateTime.MinValue : File.GetLastWriteTimeUtc(file);
            if (file == _file && stamp == _stamp) return;
            _file = file;
            _stamp = stamp;
            _data = null;
            _hash = null;
            if (file is null) return;
            try
            {
                var data = File.ReadAllBytes(file);
                if (data.Length is 0 or > Protocol.MaxSoundSize) return;
                _data = data;
                _hash = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
            }
            // e.g. still being copied: forget the file so the next call tries again
            catch (IOException) { _file = null; }
        }
    }

    /// <summary>Copies <paramref name="source"/> as the new alarm sound (replacing any old one of either type).</summary>
    /// <exception cref="ArgumentException">Wrong file type, empty or too large.</exception>
    public void Set(string source)
    {
        var ext = Path.GetExtension(source).ToLowerInvariant();
        if (!Extensions.Contains(ext)) throw new ArgumentException("Only .wav and .mp3 are supported.");
        var len = new FileInfo(source).Length;
        if (len == 0 || len > Protocol.MaxSoundSize) throw new ArgumentException($"The file must be between 1 byte and {Protocol.MaxSoundSize / 1024 / 1024} MB in size.");
        Directory.CreateDirectory(_dir);
        Clear();
        File.Copy(source, Path.Combine(_dir, "alarm" + ext), overwrite: true);
    }

    /// <summary>Removes the alarm sound; clients fall back to their built-in sound.</summary>
    public void Clear()
    {
        foreach (var e in Extensions)
        {
            var f = Path.Combine(_dir, "alarm" + e);
            if (File.Exists(f)) File.Delete(f);
        }
    }
}
