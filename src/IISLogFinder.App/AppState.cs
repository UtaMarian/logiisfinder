using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using IISLogFinder.Core;

namespace IISLogFinder.App;

/// <summary>Everything the pages share: database, settings and the selected site and period.</summary>
public static class AppState
{
    public static string Folder { get; } = DataFolder.Resolve(AppContext.BaseDirectory);
    public static Store Store { get; private set; } = null!;
    public static AppSettings Settings { get; private set; } = null!;
    public static RuleSet Rules { get; private set; } = null!;
    public static Analytics Analytics => new(Store, Settings, Rules);
    public static bool ProtectedFolder { get; private set; }

    public static string? Site;
    public static DateTime From, To;
    public static (DateTime Min, DateTime Max, long Rows)? Extent;
    public static LogFilter Scope => new() { Site = Site, FromUtc = From, ToUtc = To };

    static string SettingsPath => Path.Combine(Folder, "settings.json");
    static string RulesPath => Path.Combine(Folder, "rules.json");
    public static bool CustomRules => File.Exists(RulesPath);

    public static void Start()
    {
        ProtectedFolder = DataFolder.Create(Folder);
        Settings = AppSettings.Load(SettingsPath);
        Rules = RuleSet.Parse(CustomRules ? File.ReadAllText(RulesPath) : RuleSet.DefaultJson());
        Store = new Store(Folder);
    }

    public static void Stop() => Store?.Dispose();
    public static void SaveSettings() => Settings.Save(SettingsPath);

    public static void SetRules(string? json)
    {
        Rules = RuleSet.Parse(json ?? RuleSet.DefaultJson());
        if (json is null) File.Delete(RulesPath); else File.WriteAllText(RulesPath, json);
    }

    public static DateTime Show(DateTime utc) => Settings.ShowUtc ? utc : DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime();
    public static DateTime ToUtc(DateTime shown) => Settings.ShowUtc ? DateTime.SpecifyKind(shown, DateTimeKind.Utc) : DateTime.SpecifyKind(shown, DateTimeKind.Local).ToUniversalTime();
    public static TimeSpan Offset(DateTime utc) => Settings.ShowUtc ? TimeSpan.Zero : TimeZoneInfo.Local.GetUtcOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc));

    public static string Bytes(double b)
    {
        string[] u = ["B", "KB", "MB", "GB", "TB"];
        var i = 0;
        while (b >= 1024 && i < u.Length - 1) { b /= 1024; i++; }
        return i == 0 ? $"{b:N0} B" : $"{b:0.#} {u[i]}";
    }
    public static string Short(double n) => n >= 1e9 ? $"{n / 1e9:0.##}B" : n >= 1e6 ? $"{n / 1e6:0.##}M" : n >= 1e4 ? $"{n / 1e3:0.#}K" : $"{n:N0}";
    public static string Ms(double? ms) => ms is not { } m ? "–" : m >= 10000 ? $"{m / 1000:0.#} s" : $"{m:N0} ms";
}

public abstract class OneWay : IValueConverter
{
    public abstract object Convert(object? v, Type t, object? p, CultureInfo c);
    public object ConvertBack(object v, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}
public sealed class TimeConverter : OneWay { public override object Convert(object? v, Type t, object? p, CultureInfo c) => v is DateTime d ? AppState.Show(d).ToString("yyyy-MM-dd HH:mm:ss") : ""; }
public sealed class NumberConverter : OneWay { public override object Convert(object? v, Type t, object? p, CultureInfo c) => v is null ? "" : string.Format(CultureInfo.CurrentCulture, p as string ?? "{0:N0}", v); }
public sealed class BytesConverter : OneWay { public override object Convert(object? v, Type t, object? p, CultureInfo c) => v is null ? "" : AppState.Bytes(System.Convert.ToDouble(v)); }
public sealed class SeverityConverter : OneWay { public override object Convert(object? v, Type t, object? p, CultureInfo c) => v switch { 3 => "▲ High", 2 => "◆ Medium", 1 => "● Low", _ => "" }; }
public sealed class SeverityColorConverter : OneWay { public override object Convert(object? v, Type t, object? p, CultureInfo c) => v switch { 3 => "5", 2 => "4", 1 => "2", _ => "" }; }
/// <summary>First digit of a status code, for its color.</summary>
public sealed class StatusClassConverter : OneWay { public override object Convert(object? v, Type t, object? p, CultureInfo c) => v is int s and >= 200 and < 600 ? $"{s / 100}" : ""; }
public sealed class SiteConverter : OneWay { public override object Convert(object? v, Type t, object? p, CultureInfo c) => v is string s ? AppState.Settings.NameOf(s) : ""; }

/// <summary>Base for pages: runs work off the UI thread, and a newer request replaces an older one.</summary>
public abstract class PageBase : UserControl
{
    readonly Dictionary<string, CancellationTokenSource> _running = [];
    public bool Stale = true;
    // Not Window.GetWindow(this): work may finish after the user has moved to another page.
    protected static MainWindow Main => (MainWindow)Application.Current.MainWindow;

    /// <summary>Reload for the current site and period.</summary>
    public abstract void Refresh();

    /// <summary>Returns false when the work failed or was replaced by newer work in the same slot.</summary>
    protected async Task<bool> Run<T>(Func<CancellationToken, T> work, Action<T> done, Action<string> fail, string slot = "")
    {
        if (_running.TryGetValue(slot, out var old)) old.Cancel();
        var cts = _running[slot] = new CancellationTokenSource();
        Main.Busy(+1);
        try
        {
            var r = await Task.Run(() => work(cts.Token), cts.Token);
            if (cts.IsCancellationRequested) return false;
            done(r);
            return true;
        }
        catch (OperationCanceledException) { }
        catch (Exception e) when (e is FormatException or DuckDB.NET.Data.DuckDBException or IOException or UnauthorizedAccessException)
        {
            if (e is not FormatException) App.Log(e);
            if (!cts.IsCancellationRequested) fail(e.Message.Split('\n')[0]);
        }
        finally { Main.Busy(-1); if (_running.GetValueOrDefault(slot) == cts) _running.Remove(slot); cts.Dispose(); }
        return false;
    }
}

/// <summary>Color is the name of a brush in Themes.</summary>
public sealed record Series(string Name, string Color, double[] Values);

/// <summary>Stacked column chart over time with hover details. Drag across columns to zoom into that period.</summary>
public sealed class TimeChart : FrameworkElement
{
    IReadOnlyList<DateTime> _t = [];
    TimeSpan _step;
    IReadOnlyList<Series> _s = [];
    Func<double, string> _fmt = v => $"{v:N0}";
    int _hover = -1, _drag = -1;
    readonly ToolTip _tip = new() { Placement = System.Windows.Controls.Primitives.PlacementMode.Relative };
    public event Action<DateTime, DateTime>? Zoom;

    const double Left = 56, Bottom = 22, Top = 8;
    Brush Of(string key) => (Brush)FindResource(key);

    public TimeChart() { ToolTip = _tip; ToolTipService.SetInitialShowDelay(this, 0); _tip.PlacementTarget = this; ClipToBounds = true; Theme.Changed += InvalidateVisual; }

    public void Set(IReadOnlyList<DateTime> t, TimeSpan step, IReadOnlyList<Series> s, Func<double, string>? fmt = null)
    {
        _t = t; _step = step; _s = s; _fmt = fmt ?? _fmt; _hover = _drag = -1;
        InvalidateVisual();
    }

    double Slot => _t.Count == 0 ? 1 : (ActualWidth - Left) / _t.Count;
    int At(Point p) => p.X < Left || _t.Count == 0 ? -1 : Math.Clamp((int)((p.X - Left) / Slot), 0, _t.Count - 1);

    static double Nice(double max)
    {
        if (max <= 4) return 4;
        var raw = max / 4;
        var mag = Math.Pow(10, Math.Floor(Math.Log10(raw)));
        foreach (var m in new[] { 1, 2, 2.5, 5, 10 }) if (m * mag >= raw && (m * mag) % 1 == 0) return m * mag * 4;
        return 10 * mag * 4;
    }

    FormattedText Text(string s) => new(s, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface("Segoe UI"), 11, Of("Muted"), VisualTreeHelper.GetDpi(this).PixelsPerDip);

    protected override void OnRender(DrawingContext d)
    {
        d.DrawRectangle(Brushes.Transparent, null, new Rect(RenderSize));
        double h = ActualHeight - Bottom - Top, w = ActualWidth - Left;
        if (h < 20 || w < 50 || _t.Count == 0) return;
        Pen grid = new(Of("ChartGrid"), 1), axis = new(Of("ChartBase"), 1);
        var fill = _s.Select(s => Of(s.Color)).ToArray();
        double max = 0;
        for (var i = 0; i < _t.Count; i++) max = Math.Max(max, _s.Sum(s => s.Values[i]));
        max = Nice(max);
        for (var k = 0; k <= 4; k++)
        {
            var y = Math.Round(Top + h - h * k / 4) + 0.5;
            d.DrawLine(k == 0 ? axis : grid, new Point(Left, y), new Point(ActualWidth, y));
            var l = Text(_fmt(max * k / 4));
            d.DrawText(l, new Point(Left - 8 - l.Width, y - l.Height / 2));
        }
        var slot = Slot;
        var gap = slot > 6 ? 2 : slot > 3 ? 1 : 0;
        if (_hover >= 0)
        {
            int a = _drag >= 0 ? Math.Min(_drag, _hover) : _hover, b = _drag >= 0 ? Math.Max(_drag, _hover) : _hover;
            d.DrawRectangle(Of(_drag >= 0 ? "ChartPick" : "ChartBand"), null, new Rect(Left + a * slot, Top, (b - a + 1) * slot, h));
        }
        for (var i = 0; i < _t.Count; i++)
        {
            double y = Top + h;
            for (var j = 0; j < _s.Count; j++)
            {
                var v = _s[j].Values[i];
                if (v <= 0) continue;
                // Rare errors must stay visible beside large counts.
                var bh = Math.Max(1.5, v / max * h);
                d.DrawRectangle(fill[j], null, new Rect(Left + i * slot + gap / 2.0, y - bh, Math.Max(1, slot - gap), bh > 4 ? bh - 1 : bh));
                y -= bh;
            }
        }
        double next = Left;
        var multi = AppState.Show(_t[0]).Date != AppState.Show(_t[^1]).Date;
        var fmt = _step.TotalHours >= 24 ? "d MMM" : multi ? "d MMM HH:mm" : "HH:mm";
        for (var i = 0; i < _t.Count; i++)
        {
            var x = Left + i * slot;
            if (x < next) continue;
            var l = Text(AppState.Show(_t[i]).ToString(fmt));
            if (x + l.Width > ActualWidth) break;
            d.DrawLine(axis, new Point(x, Top + h), new Point(x, Top + h + 4));
            d.DrawText(l, new Point(x, Top + h + 5));
            next = x + l.Width + 40;
        }
    }

    protected override void OnMouseMove(System.Windows.Input.MouseEventArgs e)
    {
        var p = e.GetPosition(this);
        var i = At(p);
        if (i != _hover) { _hover = i; InvalidateVisual(); }
        if (i < 0) { _tip.IsOpen = false; return; }
        var total = _s.Sum(s => s.Values[i]);
        _tip.Content = $"{AppState.Show(_t[i]):ddd d MMM yyyy HH:mm} – {AppState.Show(_t[i] + _step):HH:mm}\n" + string.Join("\n", _s.Select(s => $"{s.Name}: {_fmt(s.Values[i])}"))
            + (_s.Count > 1 ? $"\nTotal: {_fmt(total)}" : "");
        _tip.HorizontalOffset = p.X + 16; _tip.VerticalOffset = p.Y + 12;
        _tip.IsOpen = true;
    }
    protected override void OnMouseLeave(System.Windows.Input.MouseEventArgs e) { if (!IsMouseCaptured) { _hover = -1; _tip.IsOpen = false; InvalidateVisual(); } }
    protected override void OnMouseLeftButtonDown(System.Windows.Input.MouseButtonEventArgs e) { _drag = At(e.GetPosition(this)); if (_drag >= 0) CaptureMouse(); }
    protected override void OnMouseLeftButtonUp(System.Windows.Input.MouseButtonEventArgs e)
    {
        ReleaseMouseCapture();
        int a = _drag, b = At(e.GetPosition(this));
        _drag = -1; InvalidateVisual();
        if (a < 0 || b < 0) return;
        _tip.IsOpen = false;
        Zoom?.Invoke(_t[Math.Min(a, b)], _t[Math.Max(a, b)] + _step);
    }
}
