using System.Security.Cryptography;
using MessageRouter.Shared;

namespace MessageRouter.Server;

/// <summary>The alarm sound for CRITICAL messages: one file sound\alarm.wav or alarm.mp3 in the data folder.</summary>
public sealed class SoundStore
{
    public static readonly string[] Extensions = [".wav", ".mp3"];
    private readonly string _dir;
    private DateTime _stamp;
    private string? _file;
    private byte[]? _data;
    private string? _hash;
    private readonly object _lock = new();

    public SoundStore(string dir) { _dir = dir; }

    public (string? Hash, int Size, string? Ext) Info
    {
        get
        {
            Refresh();
            lock (_lock) return (_hash, _data?.Length ?? 0, _file is null ? null : Path.GetExtension(_file).TrimStart('.'));
        }
    }

    public byte[]? Data { get { Refresh(); lock (_lock) return _data; } }

    public string? FilePath { get { Refresh(); lock (_lock) return _file; } }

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
            catch (IOException) { _file = null; }
        }
    }

    public void Set(string source)
    {
        var ext = Path.GetExtension(source).ToLowerInvariant();
        if (!Extensions.Contains(ext)) throw new ArgumentException("Nur .wav und .mp3 werden unterstützt.");
        var len = new FileInfo(source).Length;
        if (len == 0 || len > Protocol.MaxSoundSize) throw new ArgumentException($"Die Datei muss zwischen 1 Byte und {Protocol.MaxSoundSize / 1024 / 1024} MB groß sein.");
        Directory.CreateDirectory(_dir);
        Clear();
        File.Copy(source, Path.Combine(_dir, "alarm" + ext), overwrite: true);
    }

    public void Clear()
    {
        foreach (var e in Extensions)
        {
            var f = Path.Combine(_dir, "alarm" + e);
            if (File.Exists(f)) File.Delete(f);
        }
    }
}
