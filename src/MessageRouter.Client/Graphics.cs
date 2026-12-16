// Graphics.cs - all pictures of the client (severity icons, tray icon, colors and labels per severity),
// drawn with GDI+ at runtime so the single-file EXE needs no embedded image resources. Used by PopupForm,
// HistoryForm, AboutForm and TrayApp.

using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using MessageRouter.Shared;

namespace MessageRouter.Client;

/// <summary>Severity icons and the tray icon, drawn at runtime (no image files needed in the single EXE).</summary>
internal static class Art
{
    /// <summary>Strong color of a severity (icon fill, stripe at the popup's left edge).</summary>
    public static Color ColorOf(Severity s) => s switch
    {
        Severity.Low => Color.FromArgb(0x1E, 0x6F, 0xD9),
        Severity.Medium => Color.FromArgb(0xE0, 0xA8, 0x00),
        Severity.High => Color.FromArgb(0xE8, 0x6A, 0x10),
        _ => Color.FromArgb(0xC6, 0x1C, 0x1C),
    };

    /// <summary>Light background tint of a severity (popup header).</summary>
    public static Color TintOf(Severity s) => s switch
    {
        Severity.Low => Color.FromArgb(0xEA, 0xF2, 0xFC),
        Severity.Medium => Color.FromArgb(0xFF, 0xF7, 0xDB),
        Severity.High => Color.FromArgb(0xFF, 0xEC, 0xDD),
        _ => Color.FromArgb(0xFD, 0xE3, 0xE3),
    };

    /// <summary>User-facing word for a severity, shown in the popup header.</summary>
    public static string LabelOf(Severity s) => s switch
    {
        Severity.Low => "Info",
        Severity.Medium => "Notice",
        Severity.High => "Important",
        _ => "CRITICAL",
    };

    /// <summary>LOW: blue circle "i" · MEDIUM: yellow circle "!" · HIGH: orange triangle "!" · CRITICAL: red octagon "!".</summary>
    /// <remarks>Shapes differ, not only colors, so the severity can be told apart by color-blind users too.</remarks>
    /// <param name="s">Severity.</param>
    /// <param name="size">Edge length in pixels.</param>
    /// <returns>A new bitmap; the caller owns (and should dispose) it.</returns>
    public static Bitmap SeverityIcon(Severity s, int size)
    {
        var bmp = new Bitmap(size, size);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        float m = size * 0.04f, w = size - 2 * m;
        using var fill = new SolidBrush(ColorOf(s));
        string glyph = s == Severity.Low ? "i" : "!";
        switch (s)
        {
            case Severity.Low:
            case Severity.Medium:
                g.FillEllipse(fill, m, m, w, w);
                break;
            case Severity.High:
            {
                var pts = new[] { new PointF(size / 2f, m), new PointF(size - m, size - m * 2), new PointF(m, size - m * 2) };
                using var path = RoundedPolygon(pts, size * 0.08f);
                g.FillPath(fill, path);
                break;
            }
            default:
            {
                // regular octagon (stop sign); rotated by 22.5 degrees so it has flat top and bottom edges
                var pts = Enumerable.Range(0, 8).Select(i =>
                {
                    double a = Math.PI / 8 + i * Math.PI / 4;
                    return new PointF(size / 2f + (float)Math.Cos(a) * w / 2, size / 2f + (float)Math.Sin(a) * w / 2);
                }).ToArray();
                g.FillPolygon(fill, pts);
                break;
            }
        }
        // dark glyph on yellow, white elsewhere (white on yellow would be unreadable)
        var textColor = s == Severity.Medium ? Color.FromArgb(0x33, 0x2B, 0x00) : Color.White;
        using var font = new Font("Segoe UI", size * (s == Severity.High ? 0.42f : 0.52f), FontStyle.Bold, GraphicsUnit.Pixel);
        using var tb = new SolidBrush(textColor);
        // the triangle's visual center is lower than the bitmap center - shift the "!" down for it
        var rect = new RectangleF(0, s == Severity.High ? size * 0.12f : 0, size, size);
        using var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
        g.DrawString(glyph, font, tb, rect, sf);
        return bmp;
    }

    /// <summary>Path of a polygon. Note: <paramref name="r"/> (corner radius) is currently ignored - the corners stay sharp.</summary>
    private static GraphicsPath RoundedPolygon(PointF[] pts, float r)
    {
        var path = new GraphicsPath();
        path.AddPolygon(pts);
        return path;
    }

    /// <summary>Speech bubble with a status dot: green online, yellow waiting, red offline / rejected, gray connecting.</summary>
    /// <param name="state">Connection state, selects the dot color.</param>
    /// <param name="unread">Number of open popups; when &gt; 0 the dot turns orange regardless of the state.</param>
    /// <returns>A new icon that owns its own handle; the caller disposes it (see TrayApp.UpdateIcon).</returns>
    /// <param name="silenced">"Silence for ..." is running: violet bubble with a white slash through it (muted).</param>
    public static Icon TrayIcon(ConnState state, int unread, bool silenced = false)
    {
        int size = 32;
        using var bmp = new Bitmap(size, size);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using var path = Bubble(new RectangleF(1, 3, 28, 20), 6);
            using var fill = new SolidBrush(silenced ? Color.FromArgb(0x7C, 0x3A, 0xED) : Color.FromArgb(0x1E, 0x4F, 0x9A));
            g.FillPath(fill, path);
            using var line = new Pen(Color.White, 2.2f);
            if (silenced)
            {
                // muted: the text lines faint, a bold slash from top left to bottom right
                using var faint = new Pen(Color.FromArgb(0x90, Color.White), 2.2f);
                g.DrawLine(faint, 7, 10, 23, 10);
                g.DrawLine(faint, 7, 15, 18, 15);
                using var slash = new Pen(Color.White, 3f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
                g.DrawLine(slash, 5, 4, 25, 22);
            }
            else
            {
                g.DrawLine(line, 7, 10, 23, 10);
                g.DrawLine(line, 7, 15, 18, 15);
            }
            var dot = state switch
            {
                ConnState.Online => Color.FromArgb(0x22, 0xB0, 0x45),
                ConnState.Pending => Color.FromArgb(0xF0, 0xC0, 0x00),
                ConnState.Connecting => Color.FromArgb(0x99, 0x99, 0x99),
                _ => Color.FromArgb(0xD0, 0x20, 0x20),
            };
            if (unread > 0) dot = Color.FromArgb(0xE8, 0x6A, 0x10);
            using var db = new SolidBrush(dot);
            using var ring = new Pen(Color.White, 2f);
            g.FillEllipse(db, 18, 18, 13, 13);
            g.DrawEllipse(ring, 18, 18, 13, 13);
        }
        return ToIcon(bmp);
    }

    /// <summary>Bitmap -&gt; icon that owns its data, without leaking the GDI icon handle.</summary>
    /// <remarks>
    /// Icon.FromHandle does not own the HICON: clone it into an icon that owns its data, then free the handle.
    /// (Plain Icon.FromHandle(bmp.GetHicon()) leaks one GDI handle per call.)
    /// </remarks>
    public static Icon ToIcon(Bitmap bmp)
    {
        var h = bmp.GetHicon();
        try { return (Icon)Icon.FromHandle(h).Clone(); }
        finally { DestroyIcon(h); }
    }

    /// <summary>Rounded rectangle with a small tail at the lower left (speech bubble).</summary>
    private static GraphicsPath Bubble(RectangleF r, float rad)
    {
        var p = new GraphicsPath();
        float d = rad * 2;
        p.AddArc(r.Left, r.Top, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Top, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddLine(r.Left + 12, r.Bottom, r.Left + 6, r.Bottom + 6);
        p.AddLine(r.Left + 6, r.Bottom + 6, r.Left + 7, r.Bottom);
        p.AddArc(r.Left, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }

    [DllImport("user32.dll")] private static extern bool DestroyIcon(IntPtr h);
}
