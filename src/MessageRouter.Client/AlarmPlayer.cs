using System.Runtime.InteropServices;
using System.Text;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Plays the alarm sound (from the server: WAV or MP3, otherwise a built-in tone) in a loop while at least one
/// CRITICAL popup is open and not muted. Uses the Windows MCI player – nothing to install.
/// </summary>
internal sealed class AlarmPlayer : IDisposable
{
    private readonly Func<string?> _soundFile;
    private readonly string _builtinFile;
    private readonly ILog _log;
    private readonly HashSet<string> _active = [];
    private bool _playing;
    private const string Alias = "mralarm";

    public AlarmPlayer(Func<string?> soundFile, string dataDir, ILog log)
    {
        _soundFile = soundFile;
        _builtinFile = Path.Combine(dataDir, "alarm-builtin.wav");
        _log = log;
    }

    public void Start(string msgId)
    {
        _active.Add(msgId);
        if (!_playing) Play();
    }

    public void Stop(string msgId)
    {
        _active.Remove(msgId);
        if (_active.Count == 0 && _playing) Halt();
    }

    private void Play()
    {
        var file = _soundFile();
        if (file is null || !File.Exists(file))
        {
            if (!File.Exists(_builtinFile)) File.WriteAllBytes(_builtinFile, BuiltinAlarm());
            file = _builtinFile;
        }
        Mci("close " + Alias);
        var type = file.EndsWith(".wav", StringComparison.OrdinalIgnoreCase) ? "waveaudio" : "mpegvideo";
        // waveaudio does not support "repeat" – mpegvideo (DirectShow) plays WAV as well
        if (Mci($"open \"{file}\" type mpegvideo alias {Alias}") != 0 && Mci($"open \"{file}\" type {type} alias {Alias}") != 0)
        {
            _log.Warn($"Alarmton kann nicht abgespielt werden: {file}");
            System.Media.SystemSounds.Hand.Play();
            return;
        }
        if (Mci($"play {Alias} repeat") != 0) Mci($"play {Alias}");
        _playing = true;
    }

    private void Halt()
    {
        Mci($"stop {Alias}");
        Mci($"close {Alias}");
        _playing = false;
    }

    public void Dispose() { if (_playing) Halt(); }

    private static int Mci(string cmd) => mciSendStringW(cmd, null, 0, IntPtr.Zero);

    [DllImport("winmm.dll", CharSet = CharSet.Unicode)]
    private static extern int mciSendStringW(string command, StringBuilder? ret, int retLen, IntPtr callback);

    /// <summary>Two-tone alarm (880 / 660 Hz), 2 seconds, 16-bit mono WAV.</summary>
    internal static byte[] BuiltinAlarm()
    {
        const int rate = 22050;
        int samples = rate * 2;
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write("RIFF"u8); w.Write(36 + samples * 2); w.Write("WAVE"u8);
        w.Write("fmt "u8); w.Write(16); w.Write((short)1); w.Write((short)1); w.Write(rate); w.Write(rate * 2); w.Write((short)2); w.Write((short)16);
        w.Write("data"u8); w.Write(samples * 2);
        int seg = rate / 4;
        for (int i = 0; i < samples; i++)
        {
            int k = i / seg, pos = i % seg;
            double f = k % 2 == 0 ? 880 : 660;
            double env = Math.Min(1, Math.Min(pos, seg - pos) / (rate * 0.01));
            w.Write((short)(Math.Sin(2 * Math.PI * f * i / rate) * 0.6 * env * short.MaxValue));
        }
        w.Flush();
        return ms.ToArray();
    }
}
