using System.Drawing;
using MessageRouter.Client;
using Xunit;

namespace MessageRouter.Tests;

/// <summary>The pop-up grows with its text, but only within limits, so it stays a pop-up (PopupForm.FitToText).</summary>
public sealed class PopupSizeTests
{
    private static readonly Rectangle Screen = new(0, 0, 1920, 1040);
    private const int Chrome = 64 + 48;

    [Fact]
    public void ShortTextKeepsTheBaseSize()
    {
        var (w, h) = PopupForm.FitToText("Server restart at 22:00.", "markup", 10f, Screen, Chrome);
        Assert.Equal(460, w);
        Assert.Equal(110, h);
    }

    [Fact]
    public void LongLinesMakeItWiderButNotWiderThanTheLimit()
    {
        var line = string.Join(" ", Enumerable.Repeat("word", 40));
        var (w, _) = PopupForm.FitToText(line, "markup", 10f, Screen, Chrome);
        Assert.True(w > 460 && w <= 760, $"width {w}");
    }

    [Fact]
    public void LongTextGrowsUpToTheLimitThenScrolls()
    {
        var text = string.Join("\n", Enumerable.Range(1, 20).Select(i => $"- line {i}"));
        var (_, mid) = PopupForm.FitToText(text, "markup", 10f, Screen, Chrome);
        Assert.True(mid > 250 && mid < 1040 * 60 / 100 - Chrome, $"height {mid}");

        // many short lines: as high as allowed, but not wider (nothing wraps)
        var huge = string.Join("\n", Enumerable.Range(1, 400).Select(i => $"line {i}"));
        var (w, h) = PopupForm.FitToText(huge, "plain", 10f, Screen, Chrome);
        Assert.Equal(1040 * 60 / 100 - Chrome, h);
        Assert.Equal(460, w);

        // long wrapping text: full width before scrolling
        var para = string.Join("\n", Enumerable.Range(1, 60).Select(i => string.Join(" ", Enumerable.Repeat("text", 30))));
        Assert.Equal(760, PopupForm.FitToText(para, "plain", 10f, Screen, Chrome).Width);

        // a tall screen: at most 640 px of text
        Assert.Equal(640, PopupForm.FitToText(huge, "plain", 10f, new Rectangle(0, 0, 2560, 1400), Chrome).BodyHeight);
        // a small screen: 60 % of its height
        Assert.Equal(600 * 60 / 100 - Chrome, PopupForm.FitToText(huge, "plain", 10f, new Rectangle(0, 0, 1024, 600), Chrome).BodyHeight);
    }

    [Fact]
    public void HeadingsNeedMoreRoomThanNormalLines()
    {
        var (_, plain) = PopupForm.FitToText("A\nB\nC\nD\nE\nF\nG\nH", "markup", 10f, Screen, Chrome);
        var (_, heads) = PopupForm.FitToText("# A\n# B\n# C\n# D\n# E\n# F\n# G\n# H", "markup", 10f, Screen, Chrome);
        Assert.True(heads > plain, $"{heads} <= {plain}");
    }
}
