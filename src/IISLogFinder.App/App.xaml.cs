using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using DuckDB.NET.Data;

namespace IISLogFinder.App;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnError;
        TaskScheduler.UnobservedTaskException += (_, a) => { Log(a.Exception); a.SetObserved(); };

        // For servers whose display driver draws WPF windows incorrectly.
        if (e.Args.Contains("--software-rendering")) System.Windows.Media.RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;

        // After "Restart as administrator" the first copy needs a moment to release the database.
        if (e.Args is ["--wait", var id, ..] && int.TryParse(id, out var pid))
            try { Process.GetProcessById(pid).WaitForExit(15000); } catch (ArgumentException) { }

        try { AppState.Start(); }
        catch (Exception x) when (x is DuckDBException or IOException or UnauthorizedAccessException or FormatException or System.Text.Json.JsonException)
        {
            Log(x);
            MessageBox.Show(x is DuckDBException && (x.Message.Contains("another process", StringComparison.OrdinalIgnoreCase) || x.Message.Contains("lock", StringComparison.OrdinalIgnoreCase)) || x is IOException
                    ? $"The data folder is in use or cannot be opened. IIS Log Finder may already be running.\n\n{AppState.Folder}"
                    : $"IIS Log Finder could not start.\n\n{x.Message}\n\nData folder: {AppState.Folder}",
                "IIS Log Finder", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }
        Theme.Start();
        new MainWindow().Show();
    }

    void OnError(object s, DispatcherUnhandledExceptionEventArgs e)
    {
        Log(e.Exception);
        MessageBox.Show(e.Exception.Message, "Something went wrong", MessageBoxButton.OK, MessageBoxImage.Warning);
        e.Handled = true;
    }

    public static void Log(Exception x)
    {
        try
        {
            var f = Path.Combine(AppState.Folder, "errors.txt");
            if (File.Exists(f) && new FileInfo(f).Length > 1 << 20) File.Delete(f);
            File.AppendAllText(f, $"{DateTime.UtcNow:u} {x}\r\n\r\n");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    protected override void OnExit(ExitEventArgs e) { AppState.Stop(); base.OnExit(e); }
}
