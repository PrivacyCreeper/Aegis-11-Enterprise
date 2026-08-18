using System.Windows;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using AegisUI.Core;
using AegisUI.ViewModels;

namespace AegisUI;

public partial class MainWindow : Window
{
    private readonly UnifiedMainViewModel _vm;
    private readonly AegisWatchdogEngine _watchdog;
    private bool _animationsEnabled = true;
    private bool _logCollapsed = false;

    public MainWindow()
    {
        InitializeComponent();

        _vm = new UnifiedMainViewModel();
        DataContext = _vm;

        _vm.LogMessage += AppendLog;
        _vm.ProtectionApplyStarted += () =>
        {
            Dispatcher.Invoke(() => MatrixRain.SetSpeedBoost(3.0, TimeSpan.FromSeconds(3)));
        };

        _watchdog = new AegisWatchdogEngine(_vm);

        Loaded += async (s, e) =>
        {
            _watchdog.Start();

            // Wire mouse attraction for NeuralWeb animation layer
            this.MouseMove += (sender, me) =>
            {
                if (NeuralWeb != null && _animationsEnabled)
                {
                    var pos = me.GetPosition(NeuralWeb);
                    NeuralWeb.UpdateMousePosition(pos);
                }
            };

            AppendLog(">> AEGIS-11 ENTERPRISE ENGINE INITIALIZED");
            AppendLog(">> Running startup baseline diagnostics...");
            await _vm.RefreshAllAsync();
        };

        Closing += (s, e) =>
        {
            _watchdog.Stop();
        };
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Key == Key.F12)
        {
            ToggleAnimations();
        }
    }

    private void ToggleAnimations()
    {
        _animationsEnabled = !_animationsEnabled;
        MatrixRain.SetActive(_animationsEnabled);
        NeuralWeb.SetActive(_animationsEnabled);
        BinaryStream.SetActive(_animationsEnabled);

        FxToggleButton.Content = _animationsEnabled ? "[🎨 FX: ON]" : "[🎨 FX: OFF]";
        AppendLog($">> Graphic effects {(_animationsEnabled ? "ENABLED" : "DISABLED")} (F12)");
    }

    private void FxToggle_Click(object sender, RoutedEventArgs e)
    {
        ToggleAnimations();
    }

    private void AppendLog(string message)
    {
        Dispatcher.InvokeAsync(() =>
        {
            string timestamp = DateTime.Now.ToString("HH:mm:ss");
            var paragraph = new Paragraph(new Run($"[{timestamp}] {message}"))
            {
                Margin = new Thickness(0, 1, 0, 1),
                Foreground = message.Contains("ERROR") || message.Contains("FAILED") || message.Contains("⚠️")
                    ? new SolidColorBrush(Color.FromRgb(255, 80, 80))
                    : (message.Contains("APPLIED") || message.Contains("✓") || message.Contains("VERIFIED")
                        ? new SolidColorBrush(Color.FromRgb(0, 255, 102))
                        : new SolidColorBrush(Color.FromRgb(0, 204, 255)))
            };

            LogTerminal.Document.Blocks.Add(paragraph);
            LogTerminal.ScrollToEnd();
        });
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e)
    {
        LogTerminal.Document.Blocks.Clear();
    }

    private void ToggleLog_Click(object sender, RoutedEventArgs e)
    {
        _logCollapsed = !_logCollapsed;
        LogTerminal.Visibility = _logCollapsed ? Visibility.Collapsed : Visibility.Visible;
        CollapseLogButton.Content = _logCollapsed ? "[▲ SHOW]" : "[▼ HIDE]";
    }

    private void Header_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.LeftButton == MouseButtonState.Pressed)
        {
            DragMove();
        }
    }

    private void MinimizeButton_Click(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState.Minimized;
    }

    private void MaximizeButton_Click(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
