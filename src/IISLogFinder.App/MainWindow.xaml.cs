using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using IISLogFinder.Core;

namespace IISLogFinder.App;

public partial class MainWindow : Window
{
    sealed record SiteItem(string? Key, string Text) { public override string ToString() => Text; }
    static readonly (string Name, TimeSpan? Span)[] Periods =
    [
        ("All data", null), ("Last hour of data", TimeSpan.FromHours(1)), ("Last 24 hours of data", TimeSpan.FromDays(1)),
        ("Last 7 days of data", TimeSpan.FromDays(7)), ("Last 30 days of data", TimeSpan.FromDays(30)), ("Custom", null),
    ];
    const string Fmt = "yyyy-MM-dd HH:mm";

    readonly DashboardPage _dash = new();
    readonly SearchPage _search = new();
    readonly SpikesPage _spikes = new();
    readonly SecurityPage _security = new();
    readonly ImportPage _import = new();
    readonly SettingsPage _settings = new();
    bool _quiet;
    int _busy;

    public MainWindow()
    {
        InitializeComponent();
        Theme.TitleBar(this);
        Theme.Changed += ShowTheme;
        ShowTheme();
        PeriodBox.ItemsSource = Periods.Select(p => p.Name).ToList();
        _quiet = true; PeriodBox.SelectedIndex = 0; _quiet = false;
        Loaded += async (_, _) =>
        {
            await ApplyRetention();
            await DataChanged();
            (AppState.Extent is null ? NavImport : NavDash).IsChecked = true;
        };
        Closing += (_, e) =>
        {
            if (!_import.Running) return;
            if (!Dialogs.Confirm(this, "Import is running", "An import is running. Stop it and close? Files that are already finished stay imported.", "Stop and close")) { e.Cancel = true; return; }
            _import.StopAndWait();
        };
    }

    void ShowTheme() { ThemeButton.Content = Theme.Dark ? "Light theme" : "Dark theme"; Ui.SetIcon(ThemeButton, IISLogFinder.App.Icon.Get(Theme.Dark ? "Sun" : "Moon")); }
    void SwitchTheme(object s, RoutedEventArgs e) => Theme.Set(Theme.Dark ? "light" : "dark");

    IEnumerable<PageBase> Pages => [_dash, _search, _spikes, _security, _import, _settings];

    public void Busy(int d) { _busy += d; BusyBar.IsIndeterminate = _busy > 0; }

    async Task ApplyRetention()
    {
        if (AppState.Settings.RetentionDays <= 0) return;
        var cut = DateTime.UtcNow.AddDays(-AppState.Settings.RetentionDays);
        Busy(+1);
        try { await Task.Run(() => AppState.Store.DeleteBefore(cut)); } finally { Busy(-1); }
    }

    /// <summary>Call after requests were added, removed or changed.</summary>
    public async Task DataChanged()
    {
        var (ext, sites) = await Task.Run(() => (AppState.Store.Extent(), AppState.Store.Sites()));
        AppState.Extent = ext;
        foreach (var s in sites) AppState.Settings.Site(s);
        _quiet = true;
        List<SiteItem> items = [new(null, "All sites"), .. sites.Select(s => new SiteItem(s, AppState.Settings.NameOf(s)))];
        SiteBox.ItemsSource = items;
        SiteBox.SelectedItem = items.FirstOrDefault(i => i.Key == AppState.Site) ?? items[0];
        AppState.Site = ((SiteItem)SiteBox.SelectedItem).Key;
        _quiet = false;
        Foot.Text = $"{ext?.Rows ?? 0:N0} requests\n{AppState.Bytes(AppState.Store.SizeOnDisk())} on disk\nTimes: {(AppState.Settings.ShowUtc ? "UTC" : "local")}";
        if (PeriodBox.SelectedIndex < Periods.Length - 1) UsePeriod(); else ShowRange();
        ScopeChanged();
    }

    void UsePeriod()
    {
        var (min, max, _) = AppState.Extent ?? (DateTime.UtcNow.AddDays(-1), DateTime.UtcNow, 0L);
        AppState.To = max.AddSeconds(1);
        var span = Periods[PeriodBox.SelectedIndex].Span;
        AppState.From = span is { } s && AppState.To - s > min ? AppState.To - s : min;
        ShowRange();
    }

    void ShowRange()
    {
        FromLabel.Text = AppState.Settings.ShowUtc ? "From (UTC)" : "From";
        FromBox.Text = AppState.Show(AppState.From).ToString(Fmt);
        // Round up so the last partial minute is included when the text is applied again.
        ToBox.Text = AppState.Show(AppState.To.AddTicks(TimeSpan.TicksPerMinute - 1)).ToString(Fmt);
        RangeError.Text = "";
    }

    void ScopeChanged()
    {
        foreach (var p in Pages) p.Stale = true;
        RefreshCurrent();
    }

    void RefreshCurrent()
    {
        if (Host.Content is PageBase { Stale: true, IsLoaded: true } p) { p.Stale = false; p.Refresh(); }
    }

    public void SetPeriod(DateTime fromUtc, DateTime toUtc)
    {
        AppState.From = fromUtc; AppState.To = toUtc;
        _quiet = true; PeriodBox.SelectedIndex = Periods.Length - 1; _quiet = false;
        ShowRange();
        ScopeChanged();
    }

    /// <summary>Opens Search with the given criteria, including its site and period.</summary>
    public void OpenSearch(LogFilter f)
    {
        _search.Load(f);
        _quiet = true;
        SiteBox.SelectedItem = SiteBox.Items.Cast<SiteItem>().FirstOrDefault(i => i.Key == f.Site) ?? SiteBox.Items[0];
        AppState.Site = f.Site;
        if (f.FromUtc is { } a && f.ToUtc is { } b && (a != AppState.From || b != AppState.To))
        {
            AppState.From = a; AppState.To = b;
            PeriodBox.SelectedIndex = Periods.Length - 1;
            ShowRange();
        }
        _quiet = false;
        foreach (var p in Pages) p.Stale = true;
        if (NavSearch.IsChecked == true) RefreshCurrent(); else NavSearch.IsChecked = true;
    }

    public void OpenImport() => NavImport.IsChecked = true;
    public void OpenSettings(string site) { _settings.Select(site); NavSettings.IsChecked = true; }

    void Nav(object s, RoutedEventArgs e)
    {
        PageBase p = s == NavDash ? _dash : s == NavSearch ? _search : s == NavSpikes ? _spikes : s == NavSecurity ? _security : s == NavImport ? _import : _settings;
        ScopeBar.Visibility = p == _import || p == _settings ? Visibility.Collapsed : Visibility.Visible;
        Host.Content = p;
        Dispatcher.BeginInvoke(RefreshCurrent, System.Windows.Threading.DispatcherPriority.Loaded);
    }

    void SitePicked(object s, SelectionChangedEventArgs e)
    {
        if (_quiet || SiteBox.SelectedItem is not SiteItem i) return;
        AppState.Site = i.Key;
        ScopeChanged();
    }

    void PeriodPicked(object s, SelectionChangedEventArgs e)
    {
        if (_quiet) return;
        if (PeriodBox.SelectedIndex == Periods.Length - 1) { FromBox.Focus(); FromBox.SelectAll(); return; }
        UsePeriod();
        ScopeChanged();
    }

    void RangeKey(object s, KeyEventArgs e) { if (e.Key == Key.Enter) ApplyRange(s, e); }

    void ApplyRange(object s, RoutedEventArgs e)
    {
        if (!Parse(FromBox.Text, out var a) || !Parse(ToBox.Text, out var b)) { RangeError.Text = "Use a date like 2026-01-31 14:30"; return; }
        if (b <= a) { RangeError.Text = "\"To\" must be later than \"From\""; return; }
        SetPeriod(AppState.ToUtc(a), AppState.ToUtc(b));
    }

    static bool Parse(string t, out DateTime d) =>
        DateTime.TryParseExact(t.Trim(), [Fmt, "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd"], CultureInfo.InvariantCulture, DateTimeStyles.None, out d);
}
