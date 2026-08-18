using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace AegisUI.Animations;

public partial class MatrixRainControl : UserControl
{
    private class RainColumn
    {
        public double X;
        public double Y;
        public double Speed;
        public int Length;
    }

    private readonly List<RainColumn> _columns = new();
    private readonly List<TextBlock[]> _columnTextBlocks = new();
    private readonly DispatcherTimer _timer;
    private readonly DispatcherTimer _boostTimer;
    private readonly Random _rng = new();
    private bool _isActive = true;
    private double _speedMultiplier = 1.0;

    private static readonly string Charset =
        "アイウエオカキクケコサシスセソタチツテトナニヌネノ0123456789ABCDEF!@#$%^&*()<>{}+=";

    private static readonly SolidColorBrush HeadBrush = new(Color.FromRgb(225, 255, 225));
    private static readonly SolidColorBrush[] TrailBrushes =
    {
        new(Color.FromArgb(255, 0, 255, 102)),
        new(Color.FromArgb(240, 0, 240, 95)),
        new(Color.FromArgb(220, 0, 220, 85)),
        new(Color.FromArgb(200, 0, 200, 75)),
        new(Color.FromArgb(180, 0, 180, 65)),
        new(Color.FromArgb(160, 0, 160, 55)),
        new(Color.FromArgb(140, 0, 140, 48)),
        new(Color.FromArgb(115, 0, 120, 40)),
        new(Color.FromArgb(90, 0, 100, 32)),
        new(Color.FromArgb(70, 0, 80, 25)),
        new(Color.FromArgb(50, 0, 60, 18)),
        new(Color.FromArgb(30, 0, 40, 12))
    };

    public MatrixRainControl()
    {
        InitializeComponent();

        _timer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(33) // ~30 fps
        };
        _timer.Tick += OnTimerTick;

        _boostTimer = new DispatcherTimer(DispatcherPriority.Normal);
        _boostTimer.Tick += (s, e) =>
        {
            _speedMultiplier = 1.0;
            _boostTimer.Stop();
        };

        Loaded += MatrixRainControl_Loaded;
        Unloaded += MatrixRainControl_Unloaded;
        SizeChanged += MatrixRainControl_SizeChanged;
    }

    private void MatrixRainControl_Loaded(object sender, RoutedEventArgs e)
    {
        InitColumns();
        if (_isActive) _timer.Start();

        var parentWindow = Window.GetWindow(this);
        if (parentWindow != null)
        {
            parentWindow.StateChanged += ParentWindow_StateChanged;
        }
    }

    private void MatrixRainControl_Unloaded(object sender, RoutedEventArgs e)
    {
        _timer.Stop();
        _boostTimer.Stop();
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

    private void MatrixRainControl_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        InitColumns();
    }

    public void SetSpeedBoost(double multiplier, TimeSpan duration)
    {
        _speedMultiplier = multiplier;
        _boostTimer.Stop();
        _boostTimer.Interval = duration;
        _boostTimer.Start();
    }

    public void SetActive(bool active)
    {
        _isActive = active;
        if (!_isActive)
        {
            _timer.Stop();
            RainCanvas.Children.Clear();
            _columns.Clear();
            _columnTextBlocks.Clear();
        }
        else
        {
            InitColumns();
            _timer.Start();
        }
    }

    private void InitColumns()
    {
        RainCanvas.Children.Clear();
        _columns.Clear();
        _columnTextBlocks.Clear();

        double width = ActualWidth > 0 ? ActualWidth : 1200;
        double height = ActualHeight > 0 ? ActualHeight : 800;

        int columnCount = (int)(width / 16);
        if (columnCount <= 0) columnCount = 75;

        for (int i = 0; i < columnCount; i++)
        {
            var col = new RainColumn
            {
                X = i * 16 + _rng.Next(-2, 3),
                Y = -_rng.Next(50, (int)height + 200),
                Speed = _rng.Next(2, 6) + _rng.NextDouble(),
                Length = 12
            };
            _columns.Add(col);

            var tbs = new TextBlock[col.Length];
            for (int t = 0; t < col.Length; t++)
            {
                var tb = new TextBlock
                {
                    FontFamily = new FontFamily("Consolas"),
                    FontSize = 12,
                    FontWeight = t == 0 ? FontWeights.Bold : FontWeights.Normal,
                    Foreground = t == 0 ? HeadBrush : TrailBrushes[Math.Min(t, TrailBrushes.Length - 1)],
                    Text = GetRandomChar()
                };
                Canvas.SetLeft(tb, col.X);
                Canvas.SetTop(tb, -100);
                RainCanvas.Children.Add(tb);
                tbs[t] = tb;
            }
            _columnTextBlocks.Add(tbs);
        }
    }

    private void OnTimerTick(object? sender, EventArgs e)
    {
        double height = ActualHeight > 0 ? ActualHeight : 800;

        for (int i = 0; i < _columns.Count; i++)
        {
            var col = _columns[i];
            var tbs = _columnTextBlocks[i];

            col.Y += col.Speed * _speedMultiplier;
            if (col.Y - (col.Length * 14) > height)
            {
                col.Y = -_rng.Next(50, 200);
                col.Speed = _rng.Next(2, 6) + _rng.NextDouble();
            }

            for (int t = 0; t < col.Length; t++)
            {
                var tb = tbs[t];
                double posY = col.Y - (t * 14);

                if (posY >= -20 && posY <= height + 20)
                {
                    Canvas.SetTop(tb, posY);
                    if (_rng.Next(10) == 0 || t == 0)
                    {
                        tb.Text = GetRandomChar();
                    }
                }
                else
                {
                    Canvas.SetTop(tb, -100);
                }
            }
        }
    }

    private string GetRandomChar()
    {
        int idx = _rng.Next(Charset.Length);
        return Charset[idx].ToString();
    }
}
