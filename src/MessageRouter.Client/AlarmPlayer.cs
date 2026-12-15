// AlarmPlayer.cs - the looping alarm sound for CRITICAL messages. TrayApp starts it per message when a
// critical popup is shown and stops it when that popup is closed or muted; the sound keeps playing as long
// as any critical message is still active. The sound file itself is synced from the server by ClientCore.

using System.Runtime.InteropServices;
using System.Text;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>
/// Plays the alarm sound (from the server: WAV or MP3, otherwise a built-in tone) in a loop while at least one
/// CRITICAL popup is open and not muted. Uses the Windows MCI player – nothing to install.
/// </summary>
/// <remarks>Not thread-safe; used from the UI thread only (MCI aliases belong to the calling thread's context).</remarks>
internal sealed class AlarmPlayer : IDisposable
{
    /// <summary>Returns the current server sound file (it can change while the client runs), or null.</summary>
    private readonly Func<string?> _soundFile;
    /// <summary>Fallback WAV generated from <see cref="BuiltinAlarm"/> on first use.</summary>
    private readonly string _builtinFile;
    private readonly ILog _log;
    /// <summary>Ids of the critical messages that currently want the alarm.</summary>
    private readonly HashSet<string> _active = [];
    private bool _playing;
    /// <summary>MCI device alias; one alarm device at a time.</summary>
    private const string Alias = "mralarm";

    /// <param name="soundFile">Returns the path of the server's alarm sound, or null for the built-in tone.</param>
    /// <param name="dataDir">Data folder where the built-in tone is written as a WAV file.</param>
    /// <param name="log">Client log.</param>
    public AlarmPlayer(Func<string?> soundFile, string dataDir, ILog log)
    {
        _soundFile = soundFile;
        _builtinFile = Path.Combine(dataDir, "alarm-builtin.wav");
        _log = log;
    }

    /// <summary>Registers a critical message and starts the loop if it is not already playing.</summary>
    public void Start(string msgId)
    {
        _active.Add(msgId);
        if (!_playing) Play();
    }

    /// <summary>Unregisters a message (closed or muted); the sound stops when no message is left.</summary>
    public void Stop(string msgId)
    {
        _active.Remove(msgId);
        if (_active.Count == 0 && _playing) Halt();
    }

    /// <summary>
    /// Opens the sound with MCI and plays it in a loop; falls back to the built-in tone, and to the Windows
    /// "critical stop" sound (once) if MCI cannot play anything.
    /// </summary>
    private void Play()
    {
        var file = _soundFile();
        if (file is null || !File.Exists(file))
        {
            // MCI can only play files, so the generated tone is written to disk once
            if (!File.Exists(_builtinFile)) File.WriteAllBytes(_builtinFile, BuiltinAlarm());
            file = _builtinFile;
        }
        // a leftover device with the same alias would make "open" fail
        Mci("close " + Alias);
        var type = file.EndsWith(".wav", StringComparison.OrdinalIgnoreCase) ? "waveaudio" : "mpegvideo";
        // waveaudio does not support "repeat" – mpegvideo (DirectShow) plays WAV as well
        if (Mci($"open \"{file}\" type mpegvideo alias {Alias}") != 0 && Mci($"open \"{file}\" type {type} alias {Alias}") != 0)
        {
            _log.Warn($"Cannot play alarm sound: {file}");
            System.Media.SystemSounds.Hand.Play();
            return;
        }
        // if the device cannot loop, play at least once
        if (Mci($"play {Alias} repeat") != 0) Mci($"play {Alias}");
        _playing = true;
    }

    /// <summary>Stops and closes the MCI device.</summary>
    private void Halt()
    {
        Mci($"stop {Alias}");
        Mci($"close {Alias}");
        _playing = false;
    }

    /// <summary>Stops the sound (on client exit).</summary>
    public void Dispose() { if (_playing) Halt(); }

    /// <summary>Sends an MCI command string; returns the MCI error code (0 = success).</summary>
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
        // 44-byte RIFF/WAVE header: PCM (1), mono (1), rate, byte rate, block align 2, 16 bits per sample
        w.Write("RIFF"u8); w.Write(36 + samples * 2); w.Write("WAVE"u8);
        w.Write("fmt "u8); w.Write(16); w.Write((short)1); w.Write((short)1); w.Write(rate); w.Write(rate * 2); w.Write((short)2); w.Write((short)16);
        w.Write("data"u8); w.Write(samples * 2);
        // alternate the two tones every quarter second
        int seg = rate / 4;
        for (int i = 0; i < samples; i++)
        {
            int k = i / seg, pos = i % seg;
            double f = k % 2 == 0 ? 880 : 660;
            // 10 ms fade in/out per segment avoids clicks at the tone changes
            double env = Math.Min(1, Math.Min(pos, seg - pos) / (rate * 0.01));
            w.Write((short)(Math.Sin(2 * Math.PI * f * i / rate) * 0.6 * env * short.MaxValue));
        }
        w.Flush();
        return ms.ToArray();
    }
}
