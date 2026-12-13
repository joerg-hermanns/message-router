using System.Text;

namespace MessageRouter.Shared;

public enum LogLevel { Debug, Info, Warning, Error }

public interface ILog
{
    void Write(LogLevel level, string text);
}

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
    public LogLevel MinLevel { get; set; }
    public bool Console { get; set; }
    public event Action<LogLevel, string>? Written;

    public FileLog(string? path, LogLevel min = LogLevel.Info, long maxBytes = 5 * 1024 * 1024, int keep = 5, bool console = false)
    {
        _path = path;
        MinLevel = min;
        _maxBytes = maxBytes;
        _keep = keep;
        Console = console;
        if (path != null) Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
    }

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
                try
                {
                    Rotate();
                    File.AppendAllText(_path, line + Environment.NewLine, Encoding.ASCII);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
        Written?.Invoke(level, text);
    }

    private static string Label(LogLevel l) => l switch
    {
        LogLevel.Debug => "DEBUG",
        LogLevel.Info => "INFO ",
        LogLevel.Warning => "WARN ",
        _ => "ERROR",
    };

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

public sealed class NullLog : ILog
{
    public static readonly NullLog Instance = new();
    public void Write(LogLevel level, string text) { }
}
