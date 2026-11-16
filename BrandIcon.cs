using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using ShapePath = Avalonia.Controls.Shapes.Path;

namespace pxdSecurityCheck;

/// <summary>
/// pxd Security Check's icon: a white shield with a green tick and a sparkle, on a lime-to-forest-green tile.
/// Drawn from vector shapes so it stays crisp at every size; used for the window and the exe's .ico.
/// </summary>
public static class BrandIcon
{
    public static Control Build(double size)
    {
        var a = new Canvas { Width = 100, Height = 100 };
        IBrush B(string c) => new SolidColorBrush(Color.Parse(c));
        void Stroke(string data, string color, double width) =>
            a.Children.Add(new ShapePath { Data = Geometry.Parse(data), Stroke = B(color), StrokeThickness = width, StrokeLineCap = PenLineCap.Round, StrokeJoin = PenLineJoin.Round });
        void Fill(string data, string color) => a.Children.Add(new ShapePath { Data = Geometry.Parse(data), Fill = B(color) });

        // The shield, with a soft inner edge.
        Fill("M50,6 L85,19 V46 Q85,76 50,94 Q15,76 15,46 V19 Z", "#FFFFFF");
        Stroke("M50,14 L77,24 V46 Q77,70 50,85 Q23,70 23,46 V24 Z", "#D9F99D", 2.5);
        // The tick.
        Stroke("M33,50 L45,62 L68,36", "#15803D", 10);
        // A sparkle: all clear.
        Fill("M88,64 Q89.2,72 96,73.2 Q89.2,74.4 88,82 Q86.8,74.4 80,73.2 Q86.8,72 88,64 Z", "#FFFFFF");
        return Tile(size, "#A3E635", "#15803D", a, 0.11);
    }

    public static RenderTargetBitmap Render(int size)
    {
        var c = Build(size);
        c.Measure(new Size(size, size));
        c.Arrange(new Rect(0, 0, size, size));
        var bitmap = new RenderTargetBitmap(new PixelSize(size, size), new Vector(96, 96));
        bitmap.Render(c);
        return bitmap;
    }

    public static WindowIcon Window(int size = 64) => new(Render(size));

    /// <summary>Writes a multi-size .ico (PNG entries) for the exe, or a 256 px PNG when the path ends in .png.</summary>
    public static void Write(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        if (path.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
        {
            using var png = File.Create(path);
            Render(256).Save(png, PngBitmapEncoderOptions.Default);
            return;
        }

        int[] sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256];
        var images = sizes.Select(s =>
        {
            using var ms = new MemoryStream();
            Render(s).Save(ms, PngBitmapEncoderOptions.Default);
            return ms.ToArray();
        }).ToList();
        using var w = new BinaryWriter(File.Create(path));
        w.Write((short)0);
        w.Write((short)1);
        w.Write((short)sizes.Length);
        var offset = 6 + 16 * sizes.Length;
        for (var i = 0; i < sizes.Length; i++)
        {
            var b = (byte)(sizes[i] >= 256 ? 0 : sizes[i]);
            w.Write(b);
            w.Write(b);
            w.Write((byte)0);
            w.Write((byte)0);
            w.Write((short)1);
            w.Write((short)32);
            w.Write(images[i].Length);
            w.Write(offset);
            offset += images[i].Length;
        }

        foreach (var img in images) w.Write(img);
    }

    private static Grid Tile(double size, string from, string to, Canvas art, double margin)
    {
        var g = new Grid { Width = size, Height = size };
        g.Children.Add(new Border
        {
            CornerRadius = new CornerRadius(size * 0.22),
            Background = new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                GradientStops = { new GradientStop(Color.Parse(from), 0), new GradientStop(Color.Parse(to), 1) },
            },
        });
        g.Children.Add(new Viewbox { Margin = new Thickness(size * margin), Child = art });
        return g;
    }
}
