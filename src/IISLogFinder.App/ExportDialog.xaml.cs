using System.IO;
using System.Windows;
using System.Windows.Controls;
using IISLogFinder.Core;
using Microsoft.Win32;

namespace IISLogFinder.App;

public partial class ExportDialog : Window
{
    readonly LogFilter _f;
    CancellationTokenSource? _cts;

    public ExportDialog(LogFilter f)
    {
        InitializeComponent();
        Theme.TitleBar(this);
        _f = f;
        foreach (var (name, _) in Exporter.Columns) Cols.Children.Add(new CheckBox { Content = new TextBlock { Text = name }, Tag = name, IsChecked = true, Margin = new Thickness(0, 2, 0, 2) });
        Closing += (_, e) => { if (_cts is not null) { _cts.Cancel(); e.Cancel = true; } };
    }

    IEnumerable<CheckBox> Boxes => Cols.Children.Cast<CheckBox>();
    void All(object s, RoutedEventArgs e) { foreach (var b in Boxes) b.IsChecked = true; }
    void None(object s, RoutedEventArgs e) { foreach (var b in Boxes) b.IsChecked = false; }
    void Stop(object s, RoutedEventArgs e) { if (_cts is not null) _cts.Cancel(); else Close(); }

    async void Start(object s, RoutedEventArgs e)
    {
        var cols = Boxes.Where(b => b.IsChecked == true).Select(b => (string)b.Tag).ToList();
        if (cols.Count == 0) { Status.Text = "Choose at least one column."; return; }
        var fmt = (ExportFormat)Format.SelectedIndex;
        var ext = new[] { "csv", "json", "ndjson", "xlsx", "parquet" }[(int)fmt];
        var d = new SaveFileDialog { FileName = $"iis-logs-{DateTime.Now:yyyyMMdd-HHmm}.{ext}", DefaultExt = ext, Filter = $"{ext.ToUpperInvariant()} file|*.{ext}" };
        if (d.ShowDialog(this) != true) return;
        var mask = MaskBox.IsChecked == true;
        _cts = new CancellationTokenSource();
        Go.IsEnabled = false; CloseButton.Content = "Cancel";
        Status.Text = "Exporting…";
        var progress = new Progress<long>(n => { if (_cts is not null) Status.Text = $"Exporting… {n:N0} requests"; });
        string text;
        try
        {
            var ct = _cts.Token;
            var n = await Task.Run(() => Exporter.Run(AppState.Store, _f, cols, fmt, mask, d.FileName, progress, ct));
            text = $"Done: {n:N0} requests, {AppState.Bytes(new FileInfo(d.FileName).Length)}. Saved to {d.FileName}";
        }
        catch (OperationCanceledException) { text = "Export cancelled. No file was written."; }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException or DuckDB.NET.Data.DuckDBException) { App.Log(x); text = "Export failed: " + x.Message.Split('\n')[0]; }
        _cts.Dispose(); _cts = null;
        Status.Text = text;
        Go.IsEnabled = true; CloseButton.Content = "Close";
    }
}
