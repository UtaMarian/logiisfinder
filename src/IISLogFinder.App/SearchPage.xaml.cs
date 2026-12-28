using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using IISLogFinder.Core;
using AttackTag = IISLogFinder.Core.Tag;

namespace IISLogFinder.App;

public partial class SearchPage : PageBase
{
    const int PageSize = 500;
    readonly Dictionary<string, TextBox> _box = [];
    readonly ComboBox _type, _attack;
    int _page;
    long _total = -1;
    bool _quiet = true;
    LogFilter _shown = new();

    static readonly AttackTag[] Attacks = [AttackTag.None, AttackTag.Sqli | AttackTag.Traversal | AttackTag.Scanner, AttackTag.Sqli, AttackTag.Traversal, AttackTag.Scanner];

    public SearchPage()
    {
        InitializeComponent();
        foreach (var (name, w, tip) in new[]
        {
            ("Anywhere", 180, "Text in the URL, query, IP, user, host, referer or user agent"), ("Status", 110, "404   5xx   500-503   401.1   !200"), ("Method", 80, "GET, POST"),
            ("Client IP", 150, "10.1.2.3   10.1.   10.0.0.0/8   !10.1.2.3"), ("URL", 200, "Contains, or * and ? for the whole path, or re: for a regular expression"),
            ("Query", 160, "Query string"), ("User agent", 150, "Browser or tool"), ("User", 110, "Signed-in user"), ("Host", 130, "Host name, if logged"),
            ("Min. ms", 70, "Only requests that took at least this long"), ("Reason", 120, "HTTPERR reason, such as Timer_ConnectionIdle"),
        })
        {
            var t = new TextBox { Width = w, ToolTip = tip };
            System.Windows.Automation.AutomationProperties.SetName(t, name);
            _box[name] = t;
            Add(name, t);
        }
        Add("Type", _type = new ComboBox { Width = 110, ItemsSource = new[] { "All", "IIS", "HTTPERR" }, SelectedIndex = 0 });
        Add("Attack signs", _attack = new ComboBox { Width = 130, ItemsSource = new[] { "Any request", "Any attack", "SQL injection", "Path traversal", "Scanner" }, SelectedIndex = 0 });
        System.Windows.Automation.AutomationProperties.SetName(_type, "Type");
        System.Windows.Automation.AutomationProperties.SetName(_attack, "Attack signs");
        Sort.ItemsSource = Analytics.Sorts.Keys; Sort.SelectedIndex = 0;
        ListSaved(null);
        _quiet = false;

        void Add(string name, Control c)
        {
            var p = new StackPanel { Margin = new Thickness(0, 0, 8, 8) };
            p.Children.Add(new TextBlock { Text = name, Style = (Style)FindResource("Label") });
            p.Children.Add(c);
            Fields.Children.Add(p);
        }
    }

    LogFilter Read()
    {
        long? ms = null;
        var m = _box["Min. ms"].Text.Trim();
        if (m.Length > 0) ms = long.TryParse(m, out var v) && v >= 0 ? v : throw new FormatException("Min. ms: enter a whole number of milliseconds.");
        return AppState.Scope with
        {
            Text = _box["Anywhere"].Text, Status = _box["Status"].Text, Method = _box["Method"].Text, Ip = _box["Client IP"].Text, Url = _box["URL"].Text,
            Query = _box["Query"].Text, Agent = _box["User agent"].Text, User = _box["User"].Text, Host = _box["Host"].Text, Reason = _box["Reason"].Text, MinTimeMs = ms,
            HttpErr = _type.SelectedIndex switch { 1 => false, 2 => true, _ => null }, Tags = Attacks[Math.Max(0, _attack.SelectedIndex)],
        };
    }

    /// <summary>Shows the criteria without running them. Site and period belong to the bar at the top.</summary>
    public void Load(LogFilter f)
    {
        _quiet = true;
        foreach (var (k, v) in new[] { ("Anywhere", f.Text), ("Status", f.Status), ("Method", f.Method), ("Client IP", f.Ip), ("URL", f.Url), ("Query", f.Query),
            ("User agent", f.Agent), ("User", f.User), ("Host", f.Host), ("Reason", f.Reason), ("Min. ms", f.MinTimeMs?.ToString() ?? "") }) _box[k].Text = v;
        _type.SelectedIndex = f.HttpErr switch { false => 1, true => 2, _ => 0 };
        _attack.SelectedIndex = Math.Max(0, Array.IndexOf(Attacks, f.Tags));
        Saved.SelectedIndex = 0;
        _quiet = false;
        _page = 0;
    }

    public override void Refresh() { _page = 0; Go(true); }

    async void Go(bool recount)
    {
        LogFilter f;
        try { f = Read(); f.Build(); }
        catch (FormatException e) { Message.Text = e.Message; Message.SetResourceReference(TextBlock.ForegroundProperty, "Bad"); return; }
        Message.SetResourceReference(TextBlock.ForegroundProperty, "Ink");
        if (recount) { _total = -1; Message.Text = "Searching…"; }
        var (sort, page, an) = ((string)Sort.SelectedItem, _page, AppState.Analytics);
        List<RowView>? rows = null;
        await Run(ct => an.Search(f, sort, PageSize, (long)page * PageSize, ct), r => rows = r, Fail);
        if (rows is null) return;
        _shown = f;
        Grid.ItemsSource = rows;
        if (rows.Count > 0) Grid.ScrollIntoView(rows[0]);
        ShowPage(rows.Count);
        // The first page appears immediately; the exact total follows.
        if (recount) await Run(ct => an.Count(f, ct), n => { _total = n; ShowPage(rows.Count); }, Fail);

        void Fail(string m) { Message.Text = m; Message.SetResourceReference(TextBlock.ForegroundProperty, "Bad"); }
    }

    void ShowPage(int n)
    {
        var a = (long)_page * PageSize;
        Message.Text = n == 0 ? "No requests match. Try a longer period or fewer filters." : $"{a + 1:N0}–{a + n:N0} of {(_total < 0 ? "…" : _total.ToString("N0"))} requests";
        Prev.IsEnabled = _page > 0;
        Next.IsEnabled = _total < 0 ? n == PageSize : a + n < _total;
    }

    void Search(object s, RoutedEventArgs e) => Refresh();
    void FilterKey(object s, KeyEventArgs e) { if (e.Key == Key.Enter && e.OriginalSource is TextBox) { Refresh(); e.Handled = true; } }
    void Clear(object s, RoutedEventArgs e) { Load(new LogFilter()); Refresh(); }
    void SortPicked(object s, SelectionChangedEventArgs e) { if (!_quiet && IsLoaded) { _page = 0; Go(false); } }
    void PrevPage(object s, RoutedEventArgs e) { _page--; Go(false); }
    void NextPage(object s, RoutedEventArgs e) { _page++; Go(false); }

    // ---- click to filter

    void RightClick(object s, MouseButtonEventArgs e)
    {
        Menu.Items.Clear();
        var d = e.OriginalSource as DependencyObject;
        while (d is not null and not DataGridCell) d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d);
        if (d is not DataGridCell { DataContext: RowView r } c) { e.Handled = true; return; }
        Grid.SelectedItem = r;
        var col = c.Column.SortMemberPath;
        var (box, val, raw) = col switch
        {
            "Status" => ("Status", r.StatusFull, r.StatusFull), "Method" => ("Method", LogFilter.Exact(r.Method), r.Method), "Stem" => ("URL", LogFilter.Exact(r.Stem), r.Stem),
            "Query" => ("Query", LogFilter.Exact(r.Query), r.Query), "ClientIp" => ("Client IP", LogFilter.Exact(r.ClientIp), r.ClientIp), "User" => ("User", LogFilter.Exact(r.User), r.User),
            "Host" => ("Host", LogFilter.Exact(r.Host), r.Host), "Agent" => ("User agent", LogFilter.Exact(r.Agent), r.Agent), "Reason" => ("Reason", LogFilter.Exact(r.Reason), r.Reason),
            "TimeTaken" => ("Min. ms", $"{r.TimeTaken}", $"{r.TimeTaken}"), _ => ("", "", ""),
        };
        if (box.Length > 0 && val.Length > 0)
        {
            Item(box == "Min. ms" ? "Show requests at least this slow" : "Show only this value", () => { _box[box].Text = val; Refresh(); });
            if (box != "Min. ms") Item("Exclude this value", () => { var t = _box[box]; t.Text = (t.Text.Trim().Length > 0 ? t.Text.Trim() + ", " : "") + "!" + val; Refresh(); });
        }
        if (r.ClientIp is not null) Item("Follow this visitor (IP and user agent)", () => { Load(new LogFilter { Ip = LogFilter.Exact(r.ClientIp), Agent = LogFilter.Exact(r.Agent) }); Refresh(); });
        Item("Show the 5 minutes around this request", () => { Load(new LogFilter()); Main.SetPeriod(r.Ts.AddMinutes(-2.5), r.Ts.AddMinutes(2.5)); });
        if (!string.IsNullOrEmpty(raw)) Item("Copy value", () => Copy(raw));

        void Item(string h, Action a) { var m = new MenuItem { Header = h }; m.Click += (_, _) => a(); Menu.Items.Add(m); }
    }

    static void Copy(string t)
    {
        // Another program, often an RDP session, can hold the clipboard briefly.
        try { Clipboard.SetDataObject(t, true); } catch (System.Runtime.InteropServices.COMException) { }
    }

    // ---- details

    void ShowDetail(object s, SelectionChangedEventArgs e)
    {
        if (Grid.SelectedItem is not RowView r) return;
        if (DetailCard.Visibility != Visibility.Visible) { DetailCard.Visibility = Split.Visibility = Visibility.Visible; DetailCol.Width = new GridLength(360); }
        Details.Children.Clear();
        D("Time (local)", DateTime.SpecifyKind(r.Ts, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")); D("Time (UTC)", r.Ts.ToString("yyyy-MM-dd HH:mm:ss"));
        D("Status", $"{r.StatusFull}  {r.StatusMeaning}".Trim());
        D("Win32 status", r.Win32 is null or 0 ? null : $"{r.Win32}  {StatusText.DescribeWin32(r.Win32)}".Trim());
        D("HTTPERR reason", r.Reason);
        if (r.Severity > 0) D("Attack signs", string.Join("\n", (r.Rules ?? "").Split(',').Select(x => AppState.Rules.Defs.GetValueOrDefault(x)?.Name ?? x)));
        D("Method", r.Method); D("URL", r.Stem); D("Query", r.Query); D("Host", r.Host); D("Referer", r.Referer);
        D("Client IP", r.ClientIp + r.Via switch { Via.Resolved => "  (from the forwarded header)", Via.Hidden => "  (WAF address: the real client is not logged)", _ => "" });
        if (r.CIp != r.ClientIp) D("Connection from", r.CIp);
        D("Forwarded for", r.Forwarded); D("User", r.User); D("User agent", r.Agent?.Replace('+', ' '));
        D("Time taken", r.TimeTaken is { } t ? $"{t:N0} ms" : null); D("Sent", r.ScBytes is { } b ? $"{b:N0} bytes" : null); D("Received", r.CsBytes is { } q ? $"{q:N0} bytes" : null);
        D("Site", AppState.Settings.NameOf(r.Site)); D("Server", string.Join("  ", new[] { r.Server, r.SIp is null ? null : $"{r.SIp}:{r.Port}" }.Where(x => x is not null))); D("Protocol", r.Protocol);
        D("Other fields", r.Extra); D("Log file", r.SourceFile);

        void D(string name, string? value)
        {
            if (string.IsNullOrEmpty(value)) return;
            Details.Children.Add(new TextBlock { Text = name, Style = (Style)FindResource("Label"), Margin = new Thickness(0, 8, 0, 0) });
            Details.Children.Add(new TextBox { Text = value, IsReadOnly = true, BorderThickness = new Thickness(0), Padding = new Thickness(-2, 0, 0, 0), TextWrapping = TextWrapping.Wrap, Background = Brushes.Transparent });
        }
    }

    void CloseDetail(object s, RoutedEventArgs e) { DetailCard.Visibility = Split.Visibility = Visibility.Collapsed; DetailCol.Width = new GridLength(0); Grid.UnselectAll(); }

    // ---- saved searches

    void ListSaved(string? pick)
    {
        var was = _quiet; _quiet = true;
        List<string> names = ["Saved searches", .. AppState.Settings.SavedSearches.Select(x => x.Name)];
        Saved.ItemsSource = names;
        Saved.SelectedItem = pick ?? names[0];
        DeleteSavedButton.Visibility = pick is null ? Visibility.Collapsed : Visibility.Visible;
        _quiet = was;
    }

    void PickSaved(object s, SelectionChangedEventArgs e)
    {
        DeleteSavedButton.Visibility = Saved.SelectedIndex > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (_quiet || Saved.SelectedIndex <= 0) return;
        var i = Saved.SelectedIndex;
        Load(AppState.Settings.SavedSearches[i - 1].Filter);
        _quiet = true; Saved.SelectedIndex = i; _quiet = false;
        Refresh();
    }

    void Save(object s, RoutedEventArgs e)
    {
        LogFilter f;
        try { f = Read() with { Site = null, FromUtc = null, ToUtc = null }; f.Build(); } catch (FormatException x) { Message.Text = x.Message; return; }
        var name = Dialogs.AskName(Main, "Save search", "Name for this search (site and period are not saved):", Saved.SelectedIndex > 0 ? (string)Saved.SelectedItem : "");
        if (name is null) return;
        var l = AppState.Settings.SavedSearches;
        l.RemoveAll(x => x.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        l.Add(new SavedSearch { Name = name, Filter = f });
        l.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase));
        AppState.SaveSettings();
        ListSaved(name);
    }

    void DeleteSaved(object s, RoutedEventArgs e)
    {
        var name = (string)Saved.SelectedItem;
        if (!Dialogs.Confirm(Main, "Delete saved search", $"Delete the saved search \"{name}\"?", "Delete")) return;
        AppState.Settings.SavedSearches.RemoveAll(x => x.Name == name);
        AppState.SaveSettings();
        ListSaved(null);
    }

    void Export(object s, RoutedEventArgs e)
    {
        try { var f = Read(); f.Build(); new ExportDialog(f) { Owner = Main }.ShowDialog(); }
        catch (FormatException x) { Message.Text = x.Message; Message.SetResourceReference(TextBlock.ForegroundProperty, "Bad"); }
    }
}
