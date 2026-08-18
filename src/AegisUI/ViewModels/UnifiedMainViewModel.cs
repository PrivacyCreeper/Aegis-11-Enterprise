using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using AegisShared.Security;
using AegisUI.Core;
using AegisUI.Core.Protections;

namespace AegisUI.ViewModels;

public class StringToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return string.IsNullOrWhiteSpace(value as string) ? Visibility.Collapsed : Visibility.Visible;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => throw new NotImplementedException();
}

public class AsyncRelayCommand : ICommand
{
    private readonly Func<Task> _execute;
    private readonly Func<bool>? _canExecute;
    private bool _isExecuting;

    public AsyncRelayCommand(Func<Task> execute, Func<bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter)
        => !_isExecuting && (_canExecute?.Invoke() ?? true);

    public async void Execute(object? parameter)
    {
        if (!CanExecute(parameter)) return;
        _isExecuting = true;
        RaiseCanExecuteChanged();
        try
        {
            await _execute();
        }
        finally
        {
            _isExecuting = false;
            RaiseCanExecuteChanged();
        }
    }

    public void RaiseCanExecuteChanged()
        => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public class ProtectionViewModel : INotifyPropertyChanged
{
    private readonly IProtection _protection;
    private readonly Action<string>? _logAction;
    private readonly Action? _applyStarted;
    private readonly Action? _applyCompleted;
    private string _status = "Unknown";
    private bool _isActive;
    private bool _isBusy;
    private string _lastResult = string.Empty;

    public string Id => _protection.Id;
    public string Name => _protection.Name;
    public ProtectionCategory Category { get; }

    public bool RequiresReboot => _protection.RequiresReboot;
    public string RiskLevel => _protection.RiskLevel;
    public string RiskBadge => RiskLevel == "HIGH" ? " ⚠" : (RiskLevel == "MEDIUM" ? " ●" : "");

    public SolidColorBrush RiskBadgeBrush => RiskLevel == "HIGH"
        ? new SolidColorBrush(Color.FromRgb(255, 80, 80))
        : new SolidColorBrush(Color.FromRgb(255, 204, 0));

    public string Status
    {
        get => _status;
        private set { _status = value; OnPropertyChanged(); }
    }

    public bool IsActive
    {
        get => _isActive;
        private set
        {
            _isActive = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(StatusBrush));
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set { _isBusy = value; OnPropertyChanged(); }
    }

    public string LastResult
    {
        get => _lastResult;
        private set { _lastResult = value; OnPropertyChanged(); }
    }

    public SolidColorBrush StatusBrush => IsActive
        ? new SolidColorBrush(Color.FromRgb(0, 255, 102))  // #00FF66
        : new SolidColorBrush(Color.FromRgb(255, 80, 80));  // #FF5050

    public ICommand ApplyCommand { get; }
    public ICommand RevertCommand { get; }
    public ICommand RefreshCommand { get; }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ProtectionViewModel(
        IProtection protection,
        ProtectionCategory category,
        Action<string>? logAction = null,
        Action? applyStarted = null,
        Action? applyCompleted = null)
    {
        _protection = protection;
        Category = category;
        _logAction = logAction;
        _applyStarted = applyStarted;
        _applyCompleted = applyCompleted;

        ApplyCommand = new AsyncRelayCommand(ApplyAsync);
        RevertCommand = new AsyncRelayCommand(RevertAsync);
        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
    }

    public async Task RefreshAsync()
    {
        IsBusy = true;
        try
        {
            var status = await Task.Run(() => _protection.CheckStatus());
            IsActive = status.IsActive;
            Status = status.Details;
        }
        catch (Exception ex)
        {
            Status = $"Error: {ex.Message}";
            IsActive = false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task ApplyAsync()
    {
        IsBusy = true;
        _applyStarted?.Invoke();
        try
        {
            _logAction?.Invoke($"Applying {Name}...");
            var result = await _protection.Apply();
            LastResult = result.Message;
            _logAction?.Invoke($"[{Name}] {(result.Success ? "APPLIED" : "FAILED")}: {result.Message}");
            
            var status = await Task.Run(() => _protection.CheckStatus());
            IsActive = result.Success && status.IsActive;
            Status = status.Details;
        }
        catch (Exception ex)
        {
            LastResult = $"Apply failed: {ex.Message}";
            _logAction?.Invoke($"[{Name}] ERROR: {ex.Message}");
            IsActive = false;
        }
        finally
        {
            IsBusy = false;
            _applyCompleted?.Invoke();
        }
    }

    public async Task RevertAsync()
    {
        IsBusy = true;
        try
        {
            _logAction?.Invoke($"Reverting {Name}...");
            var result = await _protection.Revert();
            LastResult = result.Message;
            _logAction?.Invoke($"[{Name}] {(result.Success ? "REVERTED" : "FAILED")}: {result.Message}");
            
            var status = await Task.Run(() => _protection.CheckStatus());
            IsActive = result.Success ? status.IsActive : true;
            Status = status.Details;
        }
        catch (Exception ex)
        {
            LastResult = $"Revert failed: {ex.Message}";
            _logAction?.Invoke($"[{Name}] ERROR: {ex.Message}");
            IsActive = true;
        }
        finally
        {
            IsBusy = false;
        }
    }

    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public class UnifiedMainViewModel : INotifyPropertyChanged
{
    private string _statusBarText = "Aegis-11 Enterprise — Ready";
    private bool _isBusy;
    private int _activeCount;
    private int _totalCount;

    public event Action<string>? LogMessage;
    public event Action? ProtectionApplyStarted;
    public event Action? ProtectionApplyCompleted;

    public ObservableCollection<ProtectionViewModel> TelemetryProtections { get; }
    public ObservableCollection<ProtectionViewModel> NetworkProtections { get; }
    public ObservableCollection<ProtectionViewModel> ForensicsProtections { get; }
    public ObservableCollection<ProtectionViewModel> KernelProtections { get; }
    public ObservableCollection<ProtectionViewModel> AntiRatProtections { get; }
    public ObservableCollection<ProtectionViewModel> TalonProtections { get; }

    public int ActiveCount
    {
        get => _activeCount;
        set { _activeCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(ScoreDisplayText)); }
    }

    public int TotalCount
    {
        get => _totalCount;
        set { _totalCount = value; OnPropertyChanged(); OnPropertyChanged(nameof(ScoreDisplayText)); }
    }

    public string ScoreDisplayText => $"{ActiveCount}/{TotalCount} HARDENED";

    public string StatusBarText
    {
        get => _statusBarText;
        set
        {
            _statusBarText = value;
            OnPropertyChanged();
            LogMessage?.Invoke(value);
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        set { _isBusy = value; OnPropertyChanged(); }
    }

    public ICommand ApplyAllCommand { get; }
    public ICommand ApplyRecommendedCommand { get; }
    public ICommand RevertAllCommand { get; }
    public ICommand RefreshAllCommand { get; }
    public ICommand AuditCommand { get; }
    public ICommand EmergencyRescueCommand { get; }

    public event PropertyChangedEventHandler? PropertyChanged;

    public UnifiedMainViewModel()
    {
        var categorized = ProtectionRegistry.GetAllCategorized();

        TelemetryProtections = BuildCollection(categorized, ProtectionCategory.Telemetry);
        NetworkProtections = BuildCollection(categorized, ProtectionCategory.Network);
        ForensicsProtections = BuildCollection(categorized, ProtectionCategory.AntiForensics);
        KernelProtections = BuildCollection(categorized, ProtectionCategory.Kernel);
        AntiRatProtections = BuildCollection(categorized, ProtectionCategory.AntiRAT);
        TalonProtections = BuildCollection(categorized, ProtectionCategory.Talon);

        TotalCount = ProtectionRegistry.TotalCount;

        ApplyAllCommand = new AsyncRelayCommand(ApplyAllAsync);
        ApplyRecommendedCommand = new AsyncRelayCommand(ApplyRecommendedAsync);
        RevertAllCommand = new AsyncRelayCommand(RevertAllAsync);
        RefreshAllCommand = new AsyncRelayCommand(RefreshAllAsync);
        AuditCommand = new AsyncRelayCommand(RunAndExportAuditAsync);
        EmergencyRescueCommand = new AsyncRelayCommand(EmergencyRescueAsync);
    }

    private ObservableCollection<ProtectionViewModel> BuildCollection(
        IReadOnlyList<CategorizedProtection> all,
        ProtectionCategory category)
    {
        return new ObservableCollection<ProtectionViewModel>(
            all.Where(cp => cp.Category == category)
               .Select(cp => new ProtectionViewModel(
                   cp.Protection,
                   cp.Category,
                   msg => LogMessage?.Invoke(msg),
                   () => ProtectionApplyStarted?.Invoke(),
                   () => ProtectionApplyCompleted?.Invoke())));
    }

    public async Task RefreshAllAsync()
    {
        IsBusy = true;
        StatusBarText = "Refreshing all protection statuses...";
        try
        {
            var allVms = GetAllViewModels();
            var tasks = allVms.Select(vm => vm.RefreshAsync());
            await Task.WhenAll(tasks);
            ActiveCount = allVms.Count(vm => vm.IsActive);
            TotalCount = allVms.Count;
            StatusBarText = $"Refresh complete — {ActiveCount}/{TotalCount} protections active | {DateTime.Now:HH:mm:ss}";
        }
        catch (Exception ex)
        {
            StatusBarText = $"Refresh error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task ApplyAllAsync()
    {
        IsBusy = true;
        StatusBarText = "Applying all protections sequentially...";
        try
        {
            var allVms = GetAllViewModels();
            foreach (var vm in allVms)
            {
                StatusBarText = $"Applying: {vm.Name}...";
                await vm.ApplyAsync();
            }
            StatusBarText = $"Apply All complete — {DateTime.Now:HH:mm:ss}";
            await RefreshAllAsync();
        }
        catch (Exception ex)
        {
            StatusBarText = $"Apply All error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task ApplyRecommendedAsync()
    {
        IsBusy = true;
        StatusBarText = "Applying recommended protections...";
        try
        {
            var allVms = GetAllViewModels();
            var inactive = allVms.Where(vm => !vm.IsActive &&
                !vm.Status.Contains("Not installed", StringComparison.OrdinalIgnoreCase) &&
                !vm.Status.Contains("No scan", StringComparison.OrdinalIgnoreCase) &&
                !vm.Status.Contains("not found", StringComparison.OrdinalIgnoreCase)).ToList();

            StatusBarText = $"Applying {inactive.Count} recommended protections...";
            foreach (var vm in inactive)
            {
                StatusBarText = $"Applying: {vm.Name}...";
                await vm.ApplyAsync();
                LogMessage?.Invoke($"> Applied: {vm.Name} — {vm.LastResult}");
            }
            StatusBarText = $"Recommended apply complete — {DateTime.Now:HH:mm:ss}";
            await RefreshAllAsync();
        }
        catch (Exception ex)
        {
            StatusBarText = $"Recommended apply error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RevertAllAsync()
    {
        IsBusy = true;
        StatusBarText = "Reverting all protections sequentially...";
        try
        {
            var allVms = GetAllViewModels();
            foreach (var vm in allVms)
            {
                StatusBarText = $"Reverting: {vm.Name}...";
                await vm.RevertAsync();
            }
            StatusBarText = $"Revert All complete — {DateTime.Now:HH:mm:ss}";
            await RefreshAllAsync();
        }
        catch (Exception ex)
        {
            StatusBarText = $"Revert All error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RunAndExportAuditAsync()
    {
        IsBusy = true;
        StatusBarText = "Running full security audit...";
        LogMessage?.Invoke("> Starting comprehensive diagnostic audit...");
        try
        {
            var audit = new AegisDiagnosticAudit();
            var progress = new Progress<string>(msg =>
            {
                LogMessage?.Invoke($"> {msg}");
            });
            var results = await audit.RunFullAuditAsync(progress);
            string report = audit.GenerateReport(results);
            LogMessage?.Invoke(report);
            try
            {
                audit.ExportToFile(report);
                LogMessage?.Invoke("> 🎉 Full audit report exported to Desktop!");
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"⚠️ Desktop export failed: {ex.Message}");
            }

            int pass = results.Count(r => r.Status == "PASS");
            StatusBarText = $"Audit complete — {pass}/{results.Count} PASS | {DateTime.Now:HH:mm:ss}";
            await RefreshAllAsync();
        }
        catch (Exception ex)
        {
            StatusBarText = $"Audit error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task EmergencyRescueAsync()
    {
        IsBusy = true;
        StatusBarText = "🚨 RUNNING EMERGENCY NETWORK & WI-FI RESCUE...";
        LogMessage?.Invoke("═══════════════════════════════════════════════════════════");
        LogMessage?.Invoke("🚨 AEGIS-11 EMERGENCY NETWORK & WI-FI RESCUE TRIGGERED");
        LogMessage?.Invoke("═══════════════════════════════════════════════════════════");

        try
        {
            await Task.Run(() =>
            {
                EmergencyRescueService.ExecuteFullNetworkRescue(msg =>
                {
                    LogMessage?.Invoke(msg);
                });
            });

            StatusBarText = $"Emergency Rescue complete — Network restored | {DateTime.Now:HH:mm:ss}";
            await RefreshAllAsync();
        }
        catch (Exception ex)
        {
            StatusBarText = $"Emergency Rescue error: {ex.Message}";
            LogMessage?.Invoke($"❌ Rescue error: {ex.Message}");
        }
        finally
        {
            IsBusy = false;
        }
    }

    public List<ProtectionViewModel> GetAllViewModels()
    {
        return TelemetryProtections
            .Concat(NetworkProtections)
            .Concat(ForensicsProtections)
            .Concat(KernelProtections)
            .Concat(AntiRatProtections)
            .Concat(TalonProtections)
            .ToList();
    }

    protected void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
