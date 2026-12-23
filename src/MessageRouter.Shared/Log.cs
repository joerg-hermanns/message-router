using System.Text;

// Log.cs - minimal logging abstraction used by every component: ILog (implemented by FileLog and NullLog) plus
// extension methods Debug / Info / Warn / Error. The server, client and sender each create one FileLog; shared code
// such as ServerLink receives an ILog and logs protocol details at Debug level.

namespace MessageRouter.Shared;

/// <summary>Log levels in ascending order of importance (compared with &lt; against <see cref="FileLog.MinLevel"/>).</summary>
public enum LogLevel { Debug, Info, Warning, Error }

/// <summary>A log sink. Implementations must be thread-safe: they are called from receive loops and timers.</summary>
public interface ILog
{
    /// <summary>Writes one log entry (the text may contain any characters; <see cref="FileLog"/> makes it ASCII).</summary>
    void Write(LogLevel level, string text);
}

/// <summary>Shorthands for <see cref="ILog.Write"/> per level.</summary>
public static class LogExt
{
    public static void Debug(this ILog l, string t) => l.Write(LogLevel.Debug, t);
    public static void Info(this ILog l, string t) => l.Write(LogLevel.Info, t);
    public static void Warn(this ILog l, string t) => l.Write(LogLevel.Warning, t);
    public static void Error(this ILog l, string t) => l.Write(LogLevel.Error, t);
}

/// <summary>
/// Log file with size based rotation (file.log -> file.log.1 ... .keep), optionally mirrored to the console.
/// Every line is plain ASCII (<see cref="Ascii.Clean"/>): no umlauts, dashes or other characters that look wrong
/// in an editor or tool that does not read the file as UTF-8.
/// </summary>
public sealed class FileLog : ILog
{
    private readonly string? _path;
    private readonly long _maxBytes;
    private readonly int _keep;
    private readonly object _lock = new();
    /// <summary>
    /// Several processes write this file (mrsend: one process per alarm): when another one has it open, try again
    /// for up to about half a second instead of dropping the line.
    /// </summary>
    public bool Shared { get; init; }
    /// <summary>Entries below this level are discarded (can be changed at run time, e.g. "debug" switched on).</summary>
    public LogLevel MinLevel { get; set; }
    /// <summary>Also write every line to the console (server command line / foreground mode).</summary>
    public bool Console { get; set; }
    /// <summary>
    /// Raised after each written entry with the ASCII-cleaned text (without time stamp) - e.g. for a live log view.
    /// Raised outside the lock, on the caller's thread.
    /// </summary>
    public event Action<LogLevel, string>? Written;

    /// <param name="path">Log file; null = no file (console / <see cref="Written"/> only). Its folder is created.</param>
    /// <param name="min">Initial <see cref="MinLevel"/>.</param>
    /// <param name="maxBytes">Size at which the file is rotated; 0 or less = never rotate.</param>
    /// <param name="keep">Number of old files kept (file.log.1 ... file.log.keep).</param>
    /// <param name="console">Initial <see cref="Console"/>.</param>
    public FileLog(string? path, LogLevel min = LogLevel.Info, long maxBytes = 5 * 1024 * 1024, int keep = 5, bool console = false)
    {
        _path = path;
        MinLevel = min;
        _maxBytes = maxBytes;
        _keep = keep;
        Console = console;
        if (path != null) Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
    }

    /// <summary>
    /// Writes one line "yyyy-MM-dd HH:mm:ss LEVEL text" (local time). File errors (locked, no access) are swallowed:
    /// logging must never break the program.
    /// </summary>
    public void Write(LogLevel level, string text)
    {
        if (level < MinLevel) return;
        text = Ascii.Clean(text);
        var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {Label(level)} {text}";
        lock (_lock)
        {
            if (Console) System.Console.WriteLine(line);
            if (_path != null)
            {
                for (int attempt = 1; ; attempt++)
                {
                    try
                    {
                        Rotate();
                        File.AppendAllText(_path, line + Environment.NewLine, Encoding.ASCII);
                    }
                    catch (IOException) when (Shared && attempt < 50) { Thread.Sleep(10); continue; }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                    break;
                }
            }
        }
        Written?.Invoke(level, text);
    }

    /// <summary>Fixed-width (5 characters) level label, so the text columns line up.</summary>
    private static string Label(LogLevel l) => l switch
    {
        LogLevel.Debug => "DEBUG",
        LogLevel.Info => "INFO ",
        LogLevel.Warning => "WARN ",
        _ => "ERROR",
    };

    /// <summary>
    /// When the file reached the size limit: shifts file.log.(n-1) -&gt; file.log.n down to file.log -&gt; file.log.1,
    /// dropping the oldest. Called under the lock before each write.
    /// </summary>
    private void Rotate()
    {
        if (_maxBytes <= 0 || _path == null) return;
        var fi = new FileInfo(_path);
        if (!fi.Exists || fi.Length < _maxBytes) return;
        for (int i = _keep; i >= 1; i--)
        {
            var src = i == 1 ? _path : $"{_path}.{i - 1}";
            var dst = $"{_path}.{i}";
            if (!File.Exists(src)) continue;
            if (i == _keep && File.Exists(dst)) File.Delete(dst);
            File.Move(src, dst, overwrite: true);
        }
        if (_keep <= 0) File.Delete(_path);
    }
}

/// <summary>Discards everything; the default when no log is passed in.</summary>
public sealed class NullLog : ILog
{
    public static readonly NullLog Instance = new();
    public void Write(LogLevel level, string text) { }
}
