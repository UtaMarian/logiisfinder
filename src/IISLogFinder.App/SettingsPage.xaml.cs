using System.IO;
using System.Windows;
using System.Windows.Controls;
using IISLogFinder.Core;
using Microsoft.Win32;

namespace IISLogFinder.App;

public partial class SettingsPage : PageBase
{
    sealed record Item(string Key) { public override string ToString() => AppState.Settings.NameOf(Key); }
    string? _want;

    static readonly string[] Themes = ["auto", "light", "dark"];

    public SettingsPage() { InitializeComponent(); ShowTheme(); Theme.Changed += ShowTheme; }
    void ShowTheme() => ThemeBox.SelectedIndex = Math.Max(0, Array.IndexOf(Themes, AppState.Settings.Theme));
    void ThemePicked(object s, SelectionChangedEventArgs e) { if (Themes[ThemeBox.SelectedIndex] is var t && t != AppState.Settings.Theme) Theme.Set(t); }
    public void Select(string site) { _want = site; Stale = true; }

    string? Current => (Sites.SelectedItem as Item)?.Key;

    public override void Refresh()
    {
        var keep = _want ?? Current;
        _want = null;
        var items = AppState.Settings.Sites.Keys.Order(StringComparer.OrdinalIgnoreCase).Select(k => new Item(k)).ToList();
        Sites.ItemsSource = items;
        SitePanel.Visibility = items.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        NoSites.Visibility = items.Count > 0 ? Visibility.Collapsed : Visibility.Visible;
        Sites.SelectedItem = items.FirstOrDefault(i => i.Key == keep) ?? items.FirstOrDefault();
        var s = AppState.Settings;
        UtcBox.IsChecked = s.ShowUtc;
        DaysBox.Text = s.RetentionDays.ToString();
        FieldsBox.Text = string.Join(", ", s.RealIpFields);
        RulesText.Text = $"{AppState.Rules.Defs.Count} {(AppState.CustomRules ? "rules from your file" : "built-in rules")}. To update offline, load a new rules file. Requests already imported are checked again.";
        ResetButton.IsEnabled = AppState.CustomRules;
        DataText.Text = $"{AppState.Extent?.Rows ?? 0:N0} requests, {AppState.Bytes(AppState.Store.SizeOnDisk())}\n{AppState.Folder}"
            + (AppState.ProtectedFolder ? "" : "\nThis drive does not support file permissions, so anyone with access to it can read the imported logs.");
    }

    void SitePicked(object s, SelectionChangedEventArgs e)
    {
        if (Current is not { } k) return;
        var x = AppState.Settings.Site(k);
        NameBox.Text = x.DisplayName;
        WafBox.IsChecked = x.BehindWaf;
        ProxyBox.Text = string.Join("\r\n", x.Proxies);
        LoginBox.Text = string.Join("\r\n", x.LoginUrls);
        SiteMessage.Text = "";
        WafToggled(s, e);
    }

    void WafToggled(object s, RoutedEventArgs e) => WafPanel.Visibility = WafBox.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    static List<string> Lines(string t) => [.. t.Split(['\r', '\n', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct()];

    async void UseDetected(object s, RoutedEventArgs e)
    {
        if (Current is not { } k) return;
        await Run(ct => AppState.Store.Query("""
            WITH g AS (SELECT c_ip, count(*) n FROM req WHERE site = ? AND NOT httperr AND c_ip IS NOT NULL GROUP BY c_ip), t AS (SELECT sum(n) t FROM g)
            SELECT c_ip, 100.0 * n / t FROM g, t WHERE n >= 0.02 * t ORDER BY n DESC LIMIT 3
            """, [k], r => (Ip: r.GetString(0), Share: Convert.ToDouble(r.GetValue(1))), ct), l =>
        {
            if (l.Count == 0) { SiteMessage.Text = "No address stands out."; return; }
            ProxyBox.Text = string.Join("\r\n", l.Select(x => x.Ip));
            SiteMessage.Text = "Share of requests: " + string.Join(", ", l.Select(x => $"{x.Ip} {x.Share:0.#}%")) + ". Check that these are your WAF, then save.";
        }, m => SiteMessage.Text = m);
    }

    async void SaveSite(object s, RoutedEventArgs e)
    {
        if (Current is not { } k) return;
        var x = AppState.Settings.Site(k);
        var n = new SiteSettings { DisplayName = NameBox.Text.Trim(), BehindWaf = WafBox.IsChecked == true, Proxies = Lines(ProxyBox.Text), LoginUrls = Lines(LoginBox.Text) };
        try { _ = new IpSet(n.Proxies); } catch (FormatException f) { SiteMessage.Text = f.Message; return; }
        if (n.BehindWaf && n.Proxies.Count == 0) { SiteMessage.Text = "Enter at least one WAF address."; return; }
        if (n.LoginUrls.Any(u => !u.StartsWith('/'))) { SiteMessage.Text = "Login pages must start with /."; return; }
        var waf = n.BehindWaf != x.BehindWaf || (n.BehindWaf && !n.Proxies.SequenceEqual(x.Proxies));
        SiteMessage.Text = waf ? "Updating client addresses…" : "";
        string? done = null;
        await Run(ct => waf ? Reprocess.ClientIps(AppState.Store, k, n, ct) : 0, c => done = waf ? $"Saved. {c:N0} requests updated." : "Saved.", m => SiteMessage.Text = m);
        if (done is null) return;
        AppState.Settings.Sites[k] = n;
        AppState.SaveSettings();
        await Main.DataChanged();
        SiteMessage.Text = done;
    }

    async void SaveGeneral(object s, RoutedEventArgs e)
    {
        if (!int.TryParse(DaysBox.Text.Trim(), out var d) || d is < 0 or > 36500) { GeneralMessage.Text = "Days must be a whole number, 0 or more."; return; }
        var set = AppState.Settings;
        if (d > 0 && d != set.RetentionDays && AppState.Extent is { } x && x.Min < DateTime.UtcNow.AddDays(-d))
        {
            var cut = DateTime.UtcNow.AddDays(-d);
            var n = await Task.Run(() => AppState.Analytics.Count(new LogFilter { ToUtc = cut }));
            if (!Dialogs.Confirm(Main, "Delete old requests", $"{n:N0} requests are already older than {d} days. They will be deleted from this app the next time it starts. The original log files are not touched.", "Continue")) return;
        }
        set.RetentionDays = d;
        set.ShowUtc = UtcBox.IsChecked == true;
        set.RealIpFields = Lines(FieldsBox.Text);
        AppState.SaveSettings();
        await Main.DataChanged();
        GeneralMessage.Text = "Saved.";
    }

    void LoadRules(object s, RoutedEventArgs e)
    {
        var d = new OpenFileDialog { Filter = "Rules file|*.json" };
        if (d.ShowDialog(Main) == true) Apply(() => File.ReadAllText(d.FileName));
    }
    void ResetRules(object s, RoutedEventArgs e) => Apply(() => null);

    async void Apply(Func<string?> json)
    {
        try { AppState.SetRules(json()); }
        catch (Exception x) when (x is FormatException or System.Text.Json.JsonException or IOException or UnauthorizedAccessException) { RulesMessage.Text = "Rules not changed: " + x.Message; return; }
        RulesMessage.Text = "Checking imported requests…";
        var text = "";
        await Run(ct => Reprocess.Rules(AppState.Store, AppState.Rules, ct), n => text = $"Rules loaded. {n:N0} requests changed.", m => text = m);
        await Main.DataChanged();
        RulesMessage.Text = text;
    }

    void SaveRules(object s, RoutedEventArgs e)
    {
        var d = new SaveFileDialog { Filter = "Rules file|*.json", FileName = "rules.json" };
        if (d.ShowDialog(Main) != true) return;
        var own = Path.Combine(AppState.Folder, "rules.json");
        File.WriteAllText(d.FileName, AppState.CustomRules ? File.ReadAllText(own) : RuleSet.DefaultJson());
        RulesMessage.Text = "Saved.";
    }

    void DeleteSite(object s, RoutedEventArgs e) { if (Current is { } k) Delete(k, AppState.Settings.NameOf(k)); }
    void DeleteAll(object s, RoutedEventArgs e) => Delete(null, "all sites");

    async void Delete(string? site, string name)
    {
        if (!Dialogs.Confirm(Main, "Delete requests", $"Delete the imported requests of {name} from this app?\n\nThe original log files are not touched and can be imported again.", "Delete")) return;
        await Run(_ => { AppState.Store.Clear(site); return 0; }, _ => { }, m => Dialogs.Tell(Main, "Delete requests", m));
        await Main.DataChanged();
    }
}
