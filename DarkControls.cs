using System.Drawing;
using System.Drawing.Drawing2D;
using System.Reflection;

namespace DataCommand;

public static class Theme
{
    public static readonly Color BgWindow = Color.FromArgb(0x0B, 0x0F, 0x17);
    public static readonly Color BgCard = Color.FromArgb(0x11, 0x18, 0x27);
    public static readonly Color BgCardAlt = Color.FromArgb(0x15, 0x1F, 0x32);
    public static readonly Color BgInput = Color.FromArgb(0x0F, 0x17, 0x2A);
    public static readonly Color Border = Color.FromArgb(0x1E, 0x29, 0x3B);
    public static readonly Color BorderBright = Color.FromArgb(0x33, 0x41, 0x55);

    public static readonly Color TextPrimary = Color.FromArgb(0xF8, 0xFA, 0xFC);
    public static readonly Color TextSecondary = Color.FromArgb(0x94, 0xA3, 0xB8);
    public static readonly Color TextMuted = Color.FromArgb(0x64, 0x74, 0x8B);

    public static readonly Color Cyan = Color.FromArgb(0x22, 0xD3, 0xEE);
    public static readonly Color Emerald = Color.FromArgb(0x10, 0xB9, 0x81);
    public static readonly Color Amber = Color.FromArgb(0xF5, 0x9E, 0x0B);
    public static readonly Color Crimson = Color.FromArgb(0xEF, 0x44, 0x44);
    public static readonly Color Violet = Color.FromArgb(0xA7, 0x8B, 0xFA);

    public static void EnableDoubleBuffering(Control ctrl)
    {
        typeof(Control)
            .GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic)?
            .SetValue(ctrl, true, null);
    }
}

public class RoundedCard : Panel
{
    public int CornerRadius { get; set; } = 10;
    public Color FillColor { get; set; } = Theme.BgCard;
    public Color BorderColor { get; set; } = Theme.Border;
    public float BorderWidth { get; set; } = 1f;

    public RoundedCard()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                 ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        Color parentBg = Parent?.BackColor ?? Theme.BgWindow;
        if (parentBg == Color.Transparent) parentBg = Theme.BgWindow;
        using var bg = new SolidBrush(parentBg);
        e.Graphics.FillRectangle(bg, ClientRectangle);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var rect = new RectangleF(0.5f, 0.5f, Math.Max(1, Width - 1.5f), Math.Max(1, Height - 1.5f));
        using var path = BuildRoundedPath(rect, CornerRadius);
        using var fill = new SolidBrush(FillColor);
        g.FillPath(fill, path);
        if (BorderWidth > 0 && BorderColor.A > 0)
        {
            using var pen = new Pen(BorderColor, BorderWidth);
            g.DrawPath(pen, path);
        }
    }

    public static GraphicsPath BuildRoundedPath(RectangleF rect, float radius)
    {
        float d = Math.Min(radius * 2f, Math.Min(rect.Width, rect.Height));
        var path = new GraphicsPath();
        if (d <= 0.5f)
        {
            path.AddRectangle(rect);
            return path;
        }
        path.AddArc(rect.X, rect.Y, d, d, 180, 90);
        path.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
        path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
        path.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
}

public sealed class ModernButton : Control
{
    private bool _hover;
    private bool _pressed;

    public int CornerRadius { get; set; } = 7;
    public Color FillColor { get; set; } = Color.FromArgb(0x1E, 0x29, 0x3B);
    public Color HoverColor { get; set; } = Color.FromArgb(0x2B, 0x3A, 0x52);
    public Color BorderColor { get; set; } = Color.FromArgb(0x33, 0x41, 0x55);

    public ModernButton()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                 ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        ForeColor = Theme.TextPrimary;
        Font = new Font("Segoe UI", 8.8f, FontStyle.Bold);
        Cursor = Cursors.Hand;
        Height = 30;
    }

    protected override void OnTextChanged(EventArgs e) { base.OnTextChanged(e); Invalidate(); }
    protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); Invalidate(); }
    protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hover = false; _pressed = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs e) { if (e.Button == MouseButtons.Left) { _pressed = true; Invalidate(); } base.OnMouseDown(e); }
    protected override void OnMouseUp(MouseEventArgs e) { _pressed = false; Invalidate(); base.OnMouseUp(e); }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        Color parentBg = Parent is RoundedCard rc ? rc.FillColor : (Parent?.BackColor ?? Theme.BgWindow);
        if (parentBg == Color.Transparent) parentBg = Theme.BgCard;
        using var bg = new SolidBrush(parentBg);
        e.Graphics.FillRectangle(bg, ClientRectangle);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var rect = new RectangleF(0.5f, 0.5f, Math.Max(1, Width - 1.5f), Math.Max(1, Height - 1.5f));
        Color bgCol = !Enabled ? Color.FromArgb(0x14, 0x1C, 0x2B)
            : _pressed ? ControlPaint.Dark(FillColor, 0.1f)
            : _hover ? HoverColor : FillColor;

        using var path = RoundedCard.BuildRoundedPath(rect, CornerRadius);
        using var fill = new SolidBrush(bgCol);
        g.FillPath(fill, path);

        if (BorderColor.A > 0)
        {
            using var pen = new Pen(!Enabled ? Theme.Border : BorderColor, 1f);
            g.DrawPath(pen, path);
        }

        Color textCol = Enabled ? ForeColor : Theme.TextMuted;
        TextRenderer.DrawText(g, Text, Font, ClientRectangle, textCol,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
    }
}

public sealed class DualSparklineControl : Control
{
    private readonly double[] _down = new double[60];
    private readonly double[] _up = new double[60];
    private int _count;

    public DualSparklineControl()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                 ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
    }

    public void PushSample(double downBps, double upBps)
    {
        Array.Copy(_down, 1, _down, 0, _down.Length - 1);
        Array.Copy(_up, 1, _up, 0, _up.Length - 1);
        _down[^1] = Math.Max(0, downBps);
        _up[^1] = Math.Max(0, upBps);
        _count = Math.Min(_down.Length, _count + 1);
        Invalidate();
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        Color parentBg = Parent is RoundedCard rc ? rc.FillColor : (Parent?.BackColor ?? Theme.BgCard);
        if (parentBg == Color.Transparent) parentBg = Theme.BgCard;
        using var bg = new SolidBrush(parentBg);
        e.Graphics.FillRectangle(bg, ClientRectangle);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;

        var rect = new RectangleF(1, 2, Math.Max(4, Width - 2), Math.Max(4, Height - 4));
        using var gridPen = new Pen(Color.FromArgb(40, 148, 163, 184), 1f);
        g.DrawLine(gridPen, rect.Left, rect.Bottom - rect.Height * 0.5f, rect.Right, rect.Bottom - rect.Height * 0.5f);

        if (_count < 2) return;

        double maxVal = 1024; // at least 1 KB/s scale
        for (int i = 0; i < _down.Length; i++)
        {
            if (_down[i] > maxVal) maxVal = _down[i];
            if (_up[i] > maxVal) maxVal = _up[i];
        }

        DrawSeries(g, rect, _down, maxVal, Theme.Cyan, fillAlpha: 42);
        DrawSeries(g, rect, _up, maxVal, Theme.Amber, fillAlpha: 22);
    }

    private static void DrawSeries(Graphics g, RectangleF rect, double[] data, double maxVal, Color color, int fillAlpha)
    {
        int n = data.Length;
        var pts = new PointF[n];
        for (int i = 0; i < n; i++)
        {
            float x = rect.Left + (i / (float)(n - 1)) * rect.Width;
            float norm = (float)Math.Clamp(data[i] / maxVal, 0, 1);
            float y = rect.Bottom - norm * rect.Height;
            pts[i] = new PointF(x, y);
        }

        using var areaPath = new GraphicsPath();
        areaPath.AddLines(pts);
        areaPath.AddLine(pts[^1], new PointF(rect.Right, rect.Bottom));
        areaPath.AddLine(new PointF(rect.Right, rect.Bottom), new PointF(rect.Left, rect.Bottom));
        areaPath.CloseFigure();

        using var fill = new SolidBrush(Color.FromArgb(fillAlpha, color));
        g.FillPath(fill, areaPath);

        using var pen = new Pen(color, 1.6f);
        g.DrawLines(pen, pts);
    }
}

public sealed class BudgetBarControl : Control
{
    private double _fraction;
    public Color FillColor { get; set; } = Theme.Emerald;

    public double Fraction
    {
        get => _fraction;
        set { _fraction = Math.Clamp(value, 0, 1); Invalidate(); }
    }

    public BudgetBarControl()
    {
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                 ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                 ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        Height = 10;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        Color parentBg = Parent is RoundedCard rc ? rc.FillColor : (Parent?.BackColor ?? Theme.BgCard);
        if (parentBg == Color.Transparent) parentBg = Theme.BgCard;
        using var bg = new SolidBrush(parentBg);
        e.Graphics.FillRectangle(bg, ClientRectangle);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var fullRect = new RectangleF(0, 0, Math.Max(2, Width - 1), Math.Max(2, Height - 1));
        using var trackPath = RoundedCard.BuildRoundedPath(fullRect, 4);
        using var trackBrush = new SolidBrush(Color.FromArgb(0x1E, 0x29, 0x3B));
        g.FillPath(trackBrush, trackPath);

        if (_fraction > 0.005)
        {
            float w = Math.Max(6f, (float)(fullRect.Width * _fraction));
            var fillRect = new RectangleF(0, 0, Math.Min(fullRect.Width, w), fullRect.Height);
            using var fillPath = RoundedCard.BuildRoundedPath(fillRect, 4);
            using var fillBrush = new SolidBrush(FillColor);
            g.FillPath(fillBrush, fillPath);
        }
    }
}
