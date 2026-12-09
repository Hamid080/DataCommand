using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace DataCommand;

public static class TrayIconRenderer
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public static Icon RenderShieldIcon(ShieldMode mode, bool budgetLocked)
    {
        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);

        Color accent = budgetLocked ? Theme.Crimson
            : mode == ShieldMode.Restricted ? Theme.Emerald
            : mode == ShieldMode.SmartHotspot ? Theme.Cyan
            : Theme.TextSecondary;

        // Shield polygon
        PointF[] shield =
        [
            new(16, 2),
            new(28, 6),
            new(27, 17),
            new(16, 30),
            new(5, 17),
            new(4, 6)
        ];

        using (var bgBrush = new SolidBrush(Color.FromArgb(0x0F, 0x17, 0x2A)))
            g.FillPolygon(bgBrush, shield);

        using (var borderPen = new Pen(accent, 2.5f))
            g.DrawPolygon(borderPen, shield);

        // Inner status glyph
        using var innerBrush = new SolidBrush(accent);
        if (mode == ShieldMode.Restricted || budgetLocked)
        {
            // Lock core
            g.FillRectangle(innerBrush, 11, 14, 10, 8);
            using var arcPen = new Pen(accent, 2.2f);
            g.DrawArc(arcPen, 12.5f, 9f, 7f, 8f, 180, 180);
        }
        else
        {
            g.FillEllipse(innerBrush, 11, 11, 10, 10);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            return (Icon)Icon.FromHandle(hIcon).Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }
}
