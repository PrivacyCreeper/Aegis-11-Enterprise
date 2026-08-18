using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace AegisUI.Animations;

public partial class BinaryStreamControl : UserControl
{
    private class BinaryDigit
    {
        public TextBlock TB = null!;
        public double LifeMs;
        public double MaxLife;
        public bool FadingOut;
        public bool Active;
    }

    private readonly List<BinaryDigit> _digits = new();
    private readonly DispatcherTimer _timer;
    private readonly Random _rng = new();
    private bool _isActive = true;
    private const int MaxPoolSize = 40;

    private static readonly SolidColorBrush DigitBrush = new(Color.FromRgb(0, 255, 102));

    public BinaryStreamControl()
    {
        InitializeComponent();

        _timer = new DispatcherTimer(DispatcherPriority.Render)
        {
            Interval = TimeSpan.FromMilliseconds(150)
        };
        _timer.Tick += OnTimerTick;

        Loaded += BinaryStreamControl_Loaded;
        Unloaded += BinaryStreamControl_Unloaded;
        SizeChanged += BinaryStreamControl_SizeChanged;
    }

    private void BinaryStreamControl_Loaded(object sender, RoutedEventArgs e)
    {
        InitPool();
        if (_isActive) _timer.Start();

        var parentWindow = Window.GetWindow(this);
        if (parentWindow != null)
        {
            parentWindow.StateChanged += ParentWindow_StateChanged;
        }
    }

    private void BinaryStreamControl_Unloaded(object sender, RoutedEventArgs e)
    {
        _timer.Stop();
    }

    private void ParentWindow_StateChanged(object? sender, EventArgs e)
    {
        if (sender is Window w)
        {
            if (w.WindowState == WindowState.Minimized)
            {
                _timer.Stop();
            }
            else if (_isActive)
            {
                _timer.Start();
            }
        }
    }

    private void BinaryStreamControl_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        InitPool();
    }

    public void SetActive(bool active)
    {
        _isActive = active;
        if (!_isActive)
        {
            _timer.Stop();
            StreamCanvas.Children.Clear();
            _digits.Clear();
        }
        else
        {
            InitPool();
            _timer.Start();
        }
    }

    private void InitPool()
    {
        StreamCanvas.Children.Clear();
        _digits.Clear();

        for (int i = 0; i < MaxPoolSize; i++)
        {
            var tb = new TextBlock
            {
                FontFamily = new FontFamily("Consolas"),
                Foreground = DigitBrush,
                Opacity = 0,
                IsHitTestVisible = false
            };
            StreamCanvas.Children.Add(tb);

            var digit = new BinaryDigit
            {
                TB = tb,
                Active = false
            };
            _digits.Add(digit);
        }
    }

    private void OnTimerTick(object? sender, EventArgs e)
    {
        double width = ActualWidth > 0 ? ActualWidth : 1200;
        double height = ActualHeight > 0 ? ActualHeight : 800;

        foreach (var d in _digits)
        {
            if (!d.Active) continue;

            d.LifeMs += 150;
            double progress = d.LifeMs / d.MaxLife;

            if (!d.FadingOut && progress > 0.7)
            {
                d.FadingOut = true;
            }

            if (d.FadingOut)
            {
                d.TB.Opacity -= 0.18;
                if (d.TB.Opacity <= 0)
                {
                    d.Active = false;
                    d.TB.Opacity = 0;
                }
            }
            else if (progress < 0.25)
            {
                d.TB.Opacity = Math.Min(0.4, (progress / 0.25) * 0.4);
            }
        }

        // Spawn inactive digits
        int toSpawn = _rng.Next(1, 4);
        for (int s = 0; s < toSpawn; s++)
        {
            var freeDigit = _digits.FirstOrDefault(d => !d.Active);
            if (freeDigit != null)
            {
                freeDigit.Active = true;
                freeDigit.LifeMs = 0;
                freeDigit.MaxLife = _rng.Next(600, 2000);
                freeDigit.FadingOut = false;
                freeDigit.TB.Text = _rng.Next(2).ToString();
                freeDigit.TB.FontSize = _rng.Next(9, 22);
                freeDigit.TB.Opacity = 0;

                double x = _rng.NextDouble() * (width - 30);
                double y = _rng.NextDouble() * (height - 30);
                Canvas.SetLeft(freeDigit.TB, x);
                Canvas.SetTop(freeDigit.TB, y);
            }
        }
    }
}
