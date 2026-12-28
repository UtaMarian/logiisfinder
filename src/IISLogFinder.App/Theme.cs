using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace IISLogFinder.App;

/// <summary>Light and dark colors. Settings hold "light", "dark" or "auto", which follows Windows.</summary>
public static partial class Theme
{
    public static bool Dark { get; private set; }
    public static event Action? Changed;

    public static void Start()
    {
        Apply();
        SystemEvents.UserPreferenceChanged += (_, e) => { if (e.Category == UserPreferenceCategory.General) Application.Current?.Dispatcher.BeginInvoke(Apply); };
    }

    public static void Set(string name)
    {
        AppState.Settings.Theme = name;
        AppState.SaveSettings();
        Apply();
    }

    static void Apply()
    {
        var dark = AppState.Settings.Theme switch { "light" => false, "dark" => true, _ => WindowsIsDark() };
        if (dark == Dark) return;
        Dark = dark;
        Application.Current.Resources.MergedDictionaries[0] = new ResourceDictionary { Source = new Uri($"/IISLogFinder;component/Themes/{(dark ? "Dark" : "Light")}.xaml", UriKind.Relative) };
        foreach (Window w in Application.Current.Windows) TitleBar(w);
        Changed?.Invoke();
    }

    static bool WindowsIsDark()
    {
        try { return Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0; }
        catch (Exception e) when (e is System.Security.SecurityException or System.IO.IOException) { return false; }
    }

    /// <summary>Colors the title bar now or, for a new window, before it is first shown.</summary>
    public static void TitleBar(Window w)
    {
        var h = new WindowInteropHelper(w).Handle;
        if (h == 0) { w.SourceInitialized += (_, _) => TitleBar(w); return; }
        var on = Dark ? 1 : 0;
        // 20 since Windows 10 2004, 19 before. Older versions, such as Server 2016, keep a light title bar.
        if (DwmSetWindowAttribute(h, 20, in on, 4) != 0) _ = DwmSetWindowAttribute(h, 19, in on, 4);
    }

    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(nint hwnd, int attribute, in int value, int size);
}

/// <summary>Draws a line icon from Themes/Icons.xaml in the color of the text around it.</summary>
public sealed class Icon : FrameworkElement
{
    public static readonly DependencyProperty DataProperty = DependencyProperty.Register(nameof(Data), typeof(Geometry), typeof(Icon), new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty SizeProperty = DependencyProperty.Register(nameof(Size), typeof(double), typeof(Icon), new FrameworkPropertyMetadata(16.0, FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty ForegroundProperty = TextElement.ForegroundProperty.AddOwner(typeof(Icon), new FrameworkPropertyMetadata(Brushes.Black, FrameworkPropertyMetadataOptions.Inherits | FrameworkPropertyMetadataOptions.AffectsRender));
    static Icon()
    {
        VerticalAlignmentProperty.OverrideMetadata(typeof(Icon), new FrameworkPropertyMetadata(VerticalAlignment.Center));
        HorizontalAlignmentProperty.OverrideMetadata(typeof(Icon), new FrameworkPropertyMetadata(HorizontalAlignment.Center));
    }

    public Geometry? Data { get => (Geometry?)GetValue(DataProperty); set => SetValue(DataProperty, value); }
    public double Size { get => (double)GetValue(SizeProperty); set => SetValue(SizeProperty, value); }
    public Brush Foreground { get => (Brush)GetValue(ForegroundProperty); set => SetValue(ForegroundProperty, value); }

    protected override Size MeasureOverride(Size a) => new(Size, Size);
    protected override void OnRender(DrawingContext d)
    {
        if (Data is null) return;
        d.PushTransform(new ScaleTransform(Size / 24, Size / 24));
        d.DrawGeometry(null, new Pen(Foreground, 1.9) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round, LineJoin = PenLineJoin.Round }, Data);
        d.Pop();
    }

    public static Geometry Get(string name) => (Geometry)Application.Current.FindResource("I." + name);
}

/// <summary>Extra properties for the control styles in App.xaml.</summary>
public static class Ui
{
    public static readonly DependencyProperty IconProperty = DependencyProperty.RegisterAttached("Icon", typeof(Geometry), typeof(Ui));
    public static Geometry? GetIcon(DependencyObject o) => (Geometry?)o.GetValue(IconProperty);
    public static void SetIcon(DependencyObject o, Geometry? v) => o.SetValue(IconProperty, v);

    public static readonly DependencyProperty HoverBrushProperty = DependencyProperty.RegisterAttached("HoverBrush", typeof(Brush), typeof(Ui));
    public static Brush? GetHoverBrush(DependencyObject o) => (Brush?)o.GetValue(HoverBrushProperty);
    public static void SetHoverBrush(DependencyObject o, Brush? v) => o.SetValue(HoverBrushProperty, v);

    public static readonly DependencyProperty FocusBrushProperty = DependencyProperty.RegisterAttached("FocusBrush", typeof(Brush), typeof(Ui));
    public static Brush? GetFocusBrush(DependencyObject o) => (Brush?)o.GetValue(FocusBrushProperty);
    public static void SetFocusBrush(DependencyObject o, Brush? v) => o.SetValue(FocusBrushProperty, v);
}

/// <summary>Small dialogs in the colors of the app.</summary>
public static class Dialogs
{
    public static string? AskName(Window owner, string title, string prompt, string value)
    {
        var box = new TextBox { Text = value, Width = 340, Margin = new Thickness(0, 6, 0, 0), MaxLength = 80 };
        System.Windows.Automation.AutomationProperties.SetName(box, "Name");
        var w = Build(owner, title, new StackPanel { Children = { new TextBlock { Text = prompt }, box } }, "Save", "Cancel", "Primary", () => box.Text.Trim().Length > 0);
        w.Loaded += (_, _) => { box.Focus(); box.SelectAll(); };
        return w.ShowDialog() == true ? box.Text.Trim() : null;
    }

    /// <summary>Asks before something is lost. Enter and Esc both cancel.</summary>
    public static bool Confirm(Window owner, string title, string text, string yes) => Build(owner, title, Message(text), yes, "Cancel", "Danger", null).ShowDialog() == true;
    public static void Tell(Window owner, string title, string text) => Build(owner, title, Message(text), null, "Close", "Primary", null).ShowDialog();

    static DockPanel Message(string text) => new()
    {
        Children = { new Icon { Style = (Style)Application.Current.FindResource("WarnIcon"), Size = 28, Margin = new Thickness(0, 0, 14, 0), VerticalAlignment = VerticalAlignment.Top }, new TextBlock { Text = text, MaxWidth = 400, TextWrapping = TextWrapping.Wrap } },
    };

    static Window Build(Window owner, string title, UIElement body, string? yes, string no, string yesStyle, Func<bool>? valid)
    {
        var w = new Window
        {
            Title = title, Owner = owner, SizeToContent = SizeToContent.WidthAndHeight, ResizeMode = ResizeMode.NoResize, WindowStartupLocation = WindowStartupLocation.CenterOwner, ShowInTaskbar = false,
        };
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 18, 0, 0) };
        if (yes is not null)
        {
            var ok = new Button { Content = yes, IsDefault = yesStyle == "Primary", Style = (Style)Application.Current.FindResource(yesStyle) };
            ok.Click += (_, _) => { if (valid?.Invoke() ?? true) w.DialogResult = true; };
            row.Children.Add(ok);
        }
        var cancel = new Button { Content = no, IsCancel = true, IsDefault = yesStyle != "Primary" || yes is null, Margin = new Thickness(0) };
        row.Children.Add(cancel);
        if (yesStyle == "Danger") w.Loaded += (_, _) => cancel.Focus();
        w.Content = new StackPanel { Margin = new Thickness(20, 18, 20, 18), Children = { body, row } };
        Theme.TitleBar(w);
        return w;
    }
}
