using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using IISLogFinder.Core;

namespace IISLogFinder.App;

public sealed class KindConverter : OneWay
{
    public static readonly KindConverter It = new();
    public static string Text(FindingKind k) => k switch { FindingKind.SqlInjection => "SQL injection", FindingKind.PathTraversal => "Path traversal", FindingKind.Scanner => "Scanner", _ => "Brute force" };
    public override object Convert(object? v, Type t, object? p, CultureInfo c) => v is FindingKind k ? Text(k) : "";
}

public partial class SecurityPage : PageBase
{
    List<Finding> _all = [];
    public SecurityPage()
    {
        InitializeComponent();
        KindBox.ItemsSource = new[] { "All findings", "SQL injection", "Path traversal", "Scanner", "Brute force" };
        KindBox.SelectedIndex = 0;
    }

    public override async void Refresh()
    {
        var (scope, an) = (AppState.Scope, AppState.Analytics);
        await Run(ct => an.Security(scope, ct), l => { _all = l; Fill(); }, m => Message.Text = m);
    }

    void Pick(object s, SelectionChangedEventArgs e) { if (IsLoaded) Fill(); }

    void Fill()
    {
        var l = KindBox.SelectedIndex <= 0 ? _all : _all.Where(f => (int)f.Kind == KindBox.SelectedIndex - 1).ToList();
        Grid.ItemsSource = l;
        Detail.Visibility = Visibility.Collapsed;
        Message.Text = l.Count == 0 ? "Nothing suspicious found in this period."
            : $"{l.Count:N0} finding{(l.Count == 1 ? "" : "s")}: {l.Count(f => f.Severity == 3):N0} high, {l.Count(f => f.Severity == 2):N0} medium, {l.Count(f => f.Severity == 1):N0} low";
    }

    void Show(object s, SelectionChangedEventArgs e)
    {
        if (Grid.SelectedItem is not Finding f) { Detail.Visibility = Visibility.Collapsed; return; }
        Detail.Visibility = Visibility.Visible;
        DTitle.Text = $"{KindConverter.Text(f.Kind)} from {f.Actor}";
        DWhy.Text = $"{f.Reason}. {f.Outcome}. Seen {AppState.Show(f.First):yyyy-MM-dd HH:mm:ss} to {AppState.Show(f.Last):yyyy-MM-dd HH:mm:ss}.";
        DWaf.Text = f.HiddenByWaf ? $"Lower confidence: the real address is not in the log, so requests are grouped by user agent ({f.Agent?.Replace('+', ' ') ?? "none"}). Do not block {f.ClientIp}: it is your WAF." : "";
        DWaf.Visibility = f.HiddenByWaf ? Visibility.Visible : Visibility.Collapsed;
        DEvidence.Text = f.Evidence;
    }

    void Open(object s, RoutedEventArgs e) { if (Grid.SelectedItem is Finding f) Main.OpenSearch(f.Drill); }
}
