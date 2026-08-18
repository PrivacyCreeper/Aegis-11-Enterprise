using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace AegisUI.Animations;

public partial class NeuralWebControl : UserControl
{
    private class NeuralNode
    {
        public double X;
        public double Y;
        public double VX;
        public double VY;
    }

    private readonly List<NeuralNode> _nodes = new();
    private readonly List<Ellipse> _nodeEllipses = new();
    private readonly List<Line> _connectionLines = new();
    private readonly DispatcherTimer _timer;
    private readonly Random _rng = new();
    private Point _mousePos = new(-1000, -1000);
    private bool _isActive = true;
    private const int NodeCount = 28;
    private const int MaxLines = 300;
    private const double MaxConnectionDist = 130.0;

    private static readonly SolidColorBrush NodeBrush = new(Color.FromRgb(0, 204, 255));
    private static readonly SolidColorBrush LineBrush = new(Color.FromRgb(0, 204, 255));

    public NeuralWebControl()
    {
        InitializeComponent();

        _timer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(50) // ~20 fps
        };
        _timer.Tick += OnTimerTick;

        Loaded += NeuralWebControl_Loaded;
        Unloaded += NeuralWebControl_Unloaded;
        SizeChanged += NeuralWebControl_SizeChanged;
    }

    private void NeuralWebControl_Loaded(object sender, RoutedEventArgs e)
    {
        InitWeb();
        if (_isActive) _timer.Start();

        var parentWindow = Window.GetWindow(this);
        if (parentWindow != null)
        {
            parentWindow.StateChanged += ParentWindow_StateChanged;
        }
    }

    public void UpdateMousePosition(Point position)
    {
        _mousePos = position;
    }

    private void NeuralWebControl_Unloaded(object sender, RoutedEventArgs e)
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

    private void NeuralWebControl_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        InitWeb();
    }

    public void SetActive(bool active)
    {
        _isActive = active;
        if (!_isActive)
        {
            _timer.Stop();
            WebCanvas.Children.Clear();
            _nodes.Clear();
            _nodeEllipses.Clear();
            _connectionLines.Clear();
        }
        else
        {
            InitWeb();
            _timer.Start();
        }
    }

    private void InitWeb()
    {
        WebCanvas.Children.Clear();
        _nodes.Clear();
        _nodeEllipses.Clear();
        _connectionLines.Clear();

        double width = ActualWidth > 0 ? ActualWidth : 1200;
        double height = ActualHeight > 0 ? ActualHeight : 800;

        // Pre-allocate lines first so they render under nodes
        for (int i = 0; i < MaxLines; i++)
        {
            var line = new Line
            {
                Stroke = LineBrush,
                StrokeThickness = 1,
                Opacity = 0,
                Visibility = Visibility.Hidden
            };
            _connectionLines.Add(line);
            WebCanvas.Children.Add(line);
        }

        // Pre-allocate nodes and ellipses
        for (int i = 0; i < NodeCount; i++)
        {
            var node = new NeuralNode
            {
                X = _rng.NextDouble() * width,
                Y = _rng.NextDouble() * height,
                VX = (_rng.NextDouble() - 0.5) * 1.2,
                VY = (_rng.NextDouble() - 0.5) * 1.2
            };
            _nodes.Add(node);

            var ellipse = new Ellipse
            {
                Width = 5,
                Height = 5,
                Fill = NodeBrush,
                Opacity = 0.8
            };
            Canvas.SetLeft(ellipse, node.X - 2.5);
            Canvas.SetTop(ellipse, node.Y - 2.5);
            _nodeEllipses.Add(ellipse);
            WebCanvas.Children.Add(ellipse);
        }
    }

    private void OnTimerTick(object? sender, EventArgs e)
    {
        double width = ActualWidth > 0 ? ActualWidth : 1200;
        double height = ActualHeight > 0 ? ActualHeight : 800;

        // Find closest node to mouse
        int closestNodeIdx = -1;
        double minMouseDist = double.MaxValue;
        for (int i = 0; i < _nodes.Count; i++)
        {
            double dx = _nodes[i].X - _mousePos.X;
            double dy = _nodes[i].Y - _mousePos.Y;
            double dist = Math.Sqrt(dx * dx + dy * dy);
            if (dist < minMouseDist)
            {
                minMouseDist = dist;
                closestNodeIdx = i;
            }
        }

        // Update node positions
        for (int i = 0; i < _nodes.Count; i++)
        {
            var n = _nodes[i];

            if (i == closestNodeIdx && minMouseDist < 160)
            {
                // Magnetic pull toward mouse
                n.VX += (_mousePos.X - n.X) * 0.015;
                n.VY += (_mousePos.Y - n.Y) * 0.015;
            }
            else
            {
                n.VX += (_rng.NextDouble() - 0.5) * 0.2;
                n.VY += (_rng.NextDouble() - 0.5) * 0.2;
            }

            // Damping
            n.VX *= 0.96;
            n.VY *= 0.96;

            n.X += n.VX;
            n.Y += n.VY;

            // Bounce off boundaries
            if (n.X < 5) { n.X = 5; n.VX = Math.Abs(n.VX); }
            if (n.X > width - 5) { n.X = width - 5; n.VX = -Math.Abs(n.VX); }
            if (n.Y < 5) { n.Y = 5; n.VY = Math.Abs(n.VY); }
            if (n.Y > height - 5) { n.Y = height - 5; n.VY = -Math.Abs(n.VY); }

            Canvas.SetLeft(_nodeEllipses[i], n.X - 2.5);
            Canvas.SetTop(_nodeEllipses[i], n.Y - 2.5);
        }

        // Update connection lines
        int lineIdx = 0;
        for (int i = 0; i < _nodes.Count; i++)
        {
            for (int j = i + 1; j < _nodes.Count; j++)
            {
                double dx = _nodes[i].X - _nodes[j].X;
                double dy = _nodes[i].Y - _nodes[j].Y;
                double dist = Math.Sqrt(dx * dx + dy * dy);

                if (dist < MaxConnectionDist && lineIdx < _connectionLines.Count)
                {
                    var line = _connectionLines[lineIdx++];
                    line.X1 = _nodes[i].X;
                    line.Y1 = _nodes[i].Y;
                    line.X2 = _nodes[j].X;
                    line.Y2 = _nodes[j].Y;
                    line.Opacity = (1.0 - (dist / MaxConnectionDist)) * 0.85;
                    line.Visibility = Visibility.Visible;
                }
            }
        }

        for (int k = lineIdx; k < _connectionLines.Count; k++)
        {
            _connectionLines[k].Visibility = Visibility.Hidden;
        }
    }
}
