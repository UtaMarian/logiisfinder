using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Shapes;
using IISLogFinder.Core;

namespace IISLogFinder.App;

public partial class DashboardPage : PageBase
{
    sealed record TopRow(TopItem Item, string Text);
    TimeSpan _step;
    List<Bucket> _buckets = [];
    string? _wafSite;

    public DashboardPage()
    {
        InitializeComponent();
        Dim.ItemsSource = Analytics.Dimensions.Keys; Dim.SelectedIndex = 0;
        Order.ItemsSource = Analytics.TopOrders.Keys; Order.SelectedIndex = 0;
        Chart.Zoom += (a, b) => Main.SetPeriod(a > AppState.From ? a : AppState.From, b < AppState.To ? b : AppState.To);
        // Small windows need the room for the numbers.
        Tiles.SizeChanged += (_, _) => ShowChips();
        Fill(null);
    }

    readonly List<Border> _chips = [];
    void ShowChips() { foreach (var c in _chips) c.Visibility = Tiles.ActualWidth is > 0 and < 960 ? Visibility.Collapsed : Visibility.Visible; }

    public override async void Refresh()
    {
        if (AppState.Extent is null) { Fill(null); _buckets = []; Draw(); Grid.ItemsSource = null; WafBar.Visibility = Visibility.Collapsed; return; }
        var (scope, from, to, an) = (AppState.Scope, AppState.From, AppState.To, AppState.Analytics);
        var top = LoadTop();
        await Run(ct => (an.Summarize(scope, ct), an.Series(scope, from, to, AppState.Offset(to), ct), an.SuggestWaf(ct)), r =>
        {
            Fill(r.Item1);
            (_step, _buckets) = r.Item2;
            Draw();
            Waf(r.Item3);
        }, m => Message.Text = m);
        await top;
    }

    void Waf(List<Analytics.WafHint> hints)
    {
        var h = hints.FirstOrDefault(x => AppState.Site is null || x.Site == AppState.Site);
        WafBar.Visibility = h is null ? Visibility.Collapsed : Visibility.Visible;
        if (h is null) return;
        _wafSite = h.Site;
        WafText.Text = $"{h.Top.Sum(t => t.Share):0}% of requests to {AppState.Settings.NameOf(h.Site)} come from {string.Join(", ", h.Top.Select(t => t.Ip))}. This may be a WAF or proxy. "
            + (h.ForwardedLogged ? "The real client address is logged and can be used." : "The real client address is not in these logs.");
    }

    void OpenWaf(object s, RoutedEventArgs e) => Main.OpenSettings(_wafSite!);

    void Fill(Summary? s)
    {
        Tiles.Children.Clear();
        _chips.Clear();
        string Pct(long n) => s!.Requests == 0 ? "0%" : $"{100.0 * n / s.Requests:0.##}%";
        Tile("Requests", s is null ? "–" : AppState.Short(s.Requests), "List", 2, s is { HttpErr: > 0 } ? $"+ {s.HttpErr:N0} HTTPERR" : "");
        Tile("Client IPs", s is null ? "–" : AppState.Short(s.Clients), "Users", 3, s is null ? "" : "approximate");
        Tile("4xx errors", s is null ? "–" : Pct(s.Errors4), "Warning", 4, s is null ? "" : $"{s.Errors4:N0} requests");
        Tile("5xx errors", s is null ? "–" : Pct(s.Errors5), "Error", 5, s is null ? "" : $"{s.Errors5:N0} requests");
        Tile("Response (P95)", s is null ? "–" : AppState.Ms(s.P95), "Clock", 2, s is null ? "" : $"median {AppState.Ms(s.P50)}, P99 {AppState.Ms(s.P99)}");
        Tile("Data sent", s is null ? "–" : s.BytesOut == 0 ? "–" : AppState.Bytes(s.BytesOut), "Transfer", 3, s is null ? "" : s.BytesOut == 0 ? "size is not logged" : $"received {AppState.Bytes(s.BytesIn)}");
        ShowChips();
    }

    /// <summary>Color: 2 blue, 3 green, 4 yellow, 5 red, as in the chart.</summary>
    void Tile(string name, string value, string icon, int color, string note)
    {
        var p = new StackPanel();
        var i = new Icon { Data = Icon.Get(icon), Size = 17 };
        i.SetResourceReference(Icon.ForegroundProperty, "Ink" + color);
        var chip = new Border { Width = 28, Height = 28, CornerRadius = new CornerRadius(8), Child = i };
        chip.SetResourceReference(Border.BackgroundProperty, "Soft" + color);
        DockPanel.SetDock(chip, Dock.Right);
        _chips.Add(chip);
        p.Children.Add(new TextBlock { Text = name, Style = (Style)FindResource("Label"), TextTrimming = TextTrimming.CharacterEllipsis });
        p.Children.Add(new DockPanel { Children = { chip, new TextBlock { Text = value, FontSize = 22, FontWeight = FontWeights.SemiBold } } });
        p.Children.Add(new TextBlock { Text = note, Style = (Style)FindResource("Note"), FontSize = 12, TextWrapping = TextWrapping.NoWrap, TextTrimming = TextTrimming.CharacterEllipsis });
        Tiles.Children.Add(new Border { Style = (Style)FindResource("Card"), Margin = new Thickness(5, 0, 5, 0), Child = p });
    }

    void MeasurePicked(object s, SelectionChangedEventArgs e) { if (IsInitialized) Draw(); }

    void Draw()
    {
        var b = _buckets;
        Series[] list = MeasureBox.SelectedIndex switch
        {
            0 => [new("2xx", "Chart2", [.. b.Select(x => (double)x.S2)]), new("3xx", "Chart3", [.. b.Select(x => (double)x.S3)]),
                  new("4xx", "Chart4", [.. b.Select(x => (double)x.S4)]), new("5xx", "Chart5", [.. b.Select(x => (double)x.S5)])],
            1 => [new("4xx", "Chart4", [.. b.Select(x => (double)x.S4)]), new("5xx", "Chart5", [.. b.Select(x => (double)x.S5)])],
            _ => [new("P95 response time", "Chart2", [.. b.Select(x => x.P95 ?? 0)])],
        };
        Chart.Set([.. b.Select(x => x.Start)], _step, list, MeasureBox.SelectedIndex == 2 ? v => AppState.Ms(v) : AppState.Short);
        ShowLegend(Legend, list.Length > 1 ? list : []);
    }

    /// <summary>Totals in the legend mean no value depends on color alone.</summary>
    public static void ShowLegend(Panel p, IEnumerable<Series> list)
    {
        p.Children.Clear();
        foreach (var s in list)
        {
            var r = new Rectangle { Width = 10, Height = 10, RadiusX = 2, RadiusY = 2, Margin = new Thickness(14, 0, 5, 0), VerticalAlignment = VerticalAlignment.Center };
            r.SetResourceReference(Shape.FillProperty, s.Color);
            p.Children.Add(r);
            p.Children.Add(new TextBlock { Text = $"{s.Name}  {s.Values.Sum():N0}", Style = (Style)Application.Current.FindResource("Note"), VerticalAlignment = VerticalAlignment.Center });
        }
    }

    void TopPicked(object s, SelectionChangedEventArgs e) { if (IsLoaded && AppState.Extent is not null) _ = LoadTop(); }

    async Task LoadTop()
    {
        var (scope, d, o, an) = (AppState.Scope, (string)Dim.SelectedItem, (string)Order.SelectedItem, AppState.Analytics);
        await Run(ct => an.Top(scope, d, o, 100, ct), l =>
        {
            Grid.ItemsSource = l.Select(i => new TopRow(i, i.Value is null ? "(none)" : d switch
            {
                "Status" => Describe(i.Value), "Site" => AppState.Settings.NameOf(i.Value), "User agent" => i.Value.Replace('+', ' '), _ => i.Value,
            })).ToList();
        }, m => Message.Text = m, "top");
        static string Describe(string v)
        {
            var p = v.Split('.');
            return $"{v}  {StatusText.Describe(int.Parse(p[0]), p.Length > 1 ? int.Parse(p[1]) : null)}";
        }
    }

    void Open(object s, MouseButtonEventArgs e)
    {
        if (Grid.SelectedItem is not TopRow r) return;
        var x = LogFilter.Exact(r.Item.Value);
        var f = AppState.Scope with { HttpErr = false };
        Main.OpenSearch((string)Dim.SelectedItem switch
        {
            "URL" => f with { Url = x }, "Client IP" => f with { Ip = x }, "Status" => f with { Status = r.Item.Value ?? x }, "Method" => f with { Method = x },
            "User agent" => f with { Agent = x }, "Host" => f with { Host = x }, "User" => f with { User = x }, "Site" => f with { Site = r.Item.Value },
            "HTTPERR reason" => f with { Reason = x, HttpErr = true }, _ => f with { Text = r.Item.Value ?? "" },
        });
    }
}
