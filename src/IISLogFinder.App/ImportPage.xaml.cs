using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using IISLogFinder.Core;
using Microsoft.Win32;

namespace IISLogFinder.App;

public partial class ImportPage : PageBase
{
    sealed record Line(string File, string Result, long Rows, long Skipped);
    CancellationTokenSource? _cts;
    Task _work = Task.CompletedTask;
    bool _keepResults;
    public bool Running => _cts is not null;

    public ImportPage()
    {
        InitializeComponent();
        if (!File.Exists(IisConfig.ConfigPath) && !Directory.Exists(Path.GetDirectoryName(IisConfig.ConfigPath))) ServerButton.Visibility = Visibility.Collapsed;
    }

    public override async void Refresh()
    {
        if (Running) return;
        // Leave the results of the last import on screen until the page is opened again.
        if (_keepResults) { _keepResults = false; return; }
        await Run(_ => AppState.Store.Files(), l =>
        {
            if (Running) return;
            ListTitle.Text = l.Count == 0 ? "No files imported yet" : $"Imported files ({l.Count:N0})";
            Grid.ItemsSource = l.Select(f => new Line(f.Path, $"Imported {AppState.Show(f.ImportedAt):yyyy-MM-dd HH:mm}", f.Rows, f.Skipped)).ToList();
        }, m => ListTitle.Text = m);
    }

    void AddFiles(object s, RoutedEventArgs e)
    {
        var d = new OpenFileDialog { Multiselect = true, Filter = "IIS logs and archives|*.log;*.zip;*.gz|All files|*.*" };
        if (d.ShowDialog(Main) == true) Start(d.FileNames);
    }

    void AddFolder(object s, RoutedEventArgs e)
    {
        var d = new OpenFolderDialog { Multiselect = true, Title = "Choose log folders" };
        if (d.ShowDialog(Main) == true) Start(d.FolderNames);
    }

    void AddServer(object s, RoutedEventArgs e)
    {
        try
        {
            if (IisConfig.Read() is not { } iis) { Warn("IIS is not installed on this computer.", false); return; }
            foreach (var (k, n) in iis.SiteNames) { var x = AppState.Settings.Site(k); if (x.DisplayName.Length == 0) x.DisplayName = n; }
            AppState.SaveSettings();
            if (iis.LogFolders.Count == 0) { Warn("No IIS log folder was found, or it cannot be read without administrator rights.", !Environment.IsPrivilegedProcess); return; }
            Start([.. iis.LogFolders]);
        }
        catch (UnauthorizedAccessException) { Warn("Windows allows only administrators to read this server's IIS configuration and logs.", true); }
        catch (System.Xml.XmlException) { Warn("The IIS configuration could not be read. Use Add folder instead.", false); }
    }

    void Over(object s, DragEventArgs e) { e.Effects = !Running && e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None; e.Handled = true; }
    void Dropped(object s, DragEventArgs e) { if (!Running && e.Data.GetData(DataFormats.FileDrop) is string[] p) Start(p); }

    void Warn(string t, bool admin) { AdminBar.Visibility = Visibility.Visible; AdminText.Text = t; AdminButton.Visibility = admin ? Visibility.Visible : Visibility.Collapsed; }

    void Elevate(object s, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!, $"--wait {Environment.ProcessId}") { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (Win32Exception) { AdminText.Text = "Administrator rights were not granted. Nothing has changed."; }
    }

    void Start(string[] paths) { if (!Running) _work = Import(paths); }

    async Task Import(string[] paths)
    {
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        AdminBar.Visibility = Visibility.Collapsed;
        Buttons.IsEnabled = false;
        RunCard.Visibility = CancelButton.Visibility = Visibility.Visible;
        CancelButton.IsEnabled = true;
        RunText.Text = "Looking for logs…";
        Bar.Value = 0;
        ListTitle.Text = "This import";
        var lines = new ObservableCollection<Line>();
        Grid.ItemsSource = lines;
        var p = new ImportProgress();
        var denied = new List<string>();
        var site = SiteBox.Text.Trim() is { Length: > 0 } t ? t : "default";
        var (store, settings, rules) = (AppState.Store, AppState.Settings, AppState.Rules);
        long all = 0, ok = 0, failed = 0;
        var watch = Stopwatch.StartNew();
        void Drain()
        {
            while (p.Results.TryDequeue(out var r))
            {
                all += r.Rows;
                if (r.Status == ImportStatus.Failed) failed++; else ok++;
                var line = new Line(r.File, r.Status switch
                {
                    ImportStatus.Imported => "Imported", ImportStatus.Continued => "New lines added", ImportStatus.Duplicate => "Skipped: already imported",
                    ImportStatus.NoData => r.Message ?? "No requests in this file", _ => "Failed: " + r.Message,
                }, r.Rows, r.Skipped);
                if (r.Status == ImportStatus.Failed) lines.Insert(0, line); else lines.Add(line);
            }
        }
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        timer.Tick += (_, _) =>
        {
            Drain();
            if (p.BytesTotal == 0) return;
            var done = Interlocked.Read(ref p.BytesDone);
            Bar.Value = (double)done / p.BytesTotal;
            RunText.Text = $"{p.FilesDone:N0} of {p.FilesTotal:N0} files, {AppState.Bytes(done)} of {AppState.Bytes(p.BytesTotal)}, {Interlocked.Read(ref p.Rows):N0} requests"
                + (done >= p.BytesTotal ? ". Saving…" : $", {AppState.Bytes(done / Math.Max(0.5, watch.Elapsed.TotalSeconds))}/s");
        };
        timer.Start();
        string end;
        using var me = Process.GetCurrentProcess();
        try
        {
            // Web sites on the same server keep priority while logs are read.
            me.PriorityClass = ProcessPriorityClass.BelowNormal;
            await Task.Run(() => new Importer(store, settings, rules).Run(LogSources.Expand(paths, denied), site, p, ct));
            Drain();
            end = p.FilesTotal == 0 ? "No .log, .zip or .gz files were found." : $"Finished: {ok:N0} file{(ok == 1 ? "" : "s")} processed, {all:N0} requests added in {watch.Elapsed.TotalSeconds:N0} s." + (failed > 0 ? $" {failed:N0} failed: see the list below." : "");
        }
        catch (OperationCanceledException) { Drain(); end = $"Cancelled. {all:N0} requests from finished files were kept."; }
        catch (Exception x) when (x is IOException or DuckDB.NET.Data.DuckDBException or FormatException or AggregateException) { App.Log(x); Drain(); end = "Import stopped: " + x.GetBaseException().Message.Split('\n')[0]; }
        finally { timer.Stop(); me.PriorityClass = ProcessPriorityClass.Normal; _cts.Dispose(); _cts = null; }
        Bar.Value = p.BytesTotal == 0 ? 0 : (double)p.BytesDone / p.BytesTotal;
        RunText.Text = end;
        CancelButton.Visibility = Visibility.Collapsed;
        Buttons.IsEnabled = true;
        if (denied.Count > 0)
            Warn($"{denied.Count:N0} files or folders could not be read, for example {denied[0]}.", !Environment.IsPrivilegedProcess);
        _keepResults = true;
        await Main.DataChanged();
    }

    void CancelRun(object s, RoutedEventArgs e) { _cts?.Cancel(); CancelButton.IsEnabled = false; }

    /// <summary>Stops the import and lets it roll back the unfinished files before the window closes.</summary>
    public void StopAndWait()
    {
        _cts?.Cancel();
        var frame = new DispatcherFrame();
        _work.ContinueWith(_ => frame.Continue = false);
        Dispatcher.PushFrame(frame);
    }
}
