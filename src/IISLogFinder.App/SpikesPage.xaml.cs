using System.Windows.Input;
using IISLogFinder.Core;

namespace IISLogFinder.App;

public partial class SpikesPage : PageBase
{
    public SpikesPage()
    {
        InitializeComponent();
        Chart.Zoom += (a, b) => Main.SetPeriod(a > AppState.From ? a : AppState.From, b < AppState.To ? b : AppState.To);
    }

    public override async void Refresh()
    {
        var (scope, from, to, an) = (AppState.Scope, AppState.From, AppState.To, AppState.Analytics);
        await Run(ct => (an.Series(scope, from, to, AppState.Offset(to), ct), an.Spikes(scope, from, to, ct)), r =>
        {
            var b = r.Item1.Buckets;
            Series[] s = [new("4xx", "Chart4", [.. b.Select(x => (double)x.S4)]), new("5xx", "Chart5", [.. b.Select(x => (double)x.S5)])];
            Chart.Set([.. b.Select(x => x.Start)], r.Item1.Step, s, AppState.Short);
            DashboardPage.ShowLegend(Legend, s);
            Grid.ItemsSource = r.Item2;
            Message.Text = r.Item2.Count == 0 ? "No error spikes in this period." : $"{r.Item2.Count} spike{(r.Item2.Count == 1 ? "" : "s")} found. Server errors come first. Double-click a row to see its requests.";
        }, m => Message.Text = m);
    }

    void Open(object s, MouseButtonEventArgs e) { if (Grid.SelectedItem is Spike x) Main.OpenSearch(x.Drill); }
}
