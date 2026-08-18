using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class EtwAutologgerProtection : IProtection
{
    // NOTE: WiFiSession is permanently excluded.
    // Windows Connection Manager (wcmsvc.dll) and WLAN AutoConfig (WlanSvc) rely on the WiFiSession
    // autologger during boot initialization. Disabling WiFiSession causes Error 1068 and takes down Wi-Fi.
    private static readonly (string Path, string Name)[] Autologgers =
    {
        (@"SYSTEM\CurrentControlSet\Control\WMI\Autologger\AutoLogger-Diagtrack-Listener", "AutoLogger-Diagtrack-Listener"),
        (@"SYSTEM\CurrentControlSet\Control\WMI\Autologger\SQMLogger", "SQMLogger"),
        (@"SYSTEM\CurrentControlSet\Control\WMI\Autologger\DiagLog", "DiagLog")
    };

    private const string WiFiSessionPath = @"SYSTEM\CurrentControlSet\Control\WMI\Autologger\WiFiSession";
    private const string ValueName = "Start";

    public string Id => "telemetry_etw_autologgers";
    public string Name => "Disable ETW Telemetry Autologgers";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            // Auto-heal WiFiSession if it was ever disabled by legacy builds
            RepairWiFiSessionIfDisabled();

            var detailsList = new List<string>();
            bool allExistingDisabled = true;
            int existingCount = 0;

            foreach (var (path, name) in Autologgers)
            {
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key == null)
                {
                    detailsList.Add($"{name}: Not Found");
                    continue;
                }

                existingCount++;
                object? val = key.GetValue(ValueName);
                if (val is int intVal)
                {
                    string state = intVal == 0 ? "Disabled (0)" : $"Enabled ({intVal})";
                    detailsList.Add($"{name}: {state}");

                    if (intVal != 0)
                    {
                        allExistingDisabled = false;
                    }
                }
                else
                {
                    detailsList.Add($"{name}: Not Configured");
                    allExistingDisabled = false;
                }
            }

            if (existingCount == 0)
            {
                return new ProtectionStatus(true, "No targeted ETW autologger sessions exist on this system.");
            }

            string details = string.Join(", ", detailsList);
            return new ProtectionStatus(allExistingDisabled, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking ETW autologger status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Ensure WiFiSession is never touched/disabled
                RepairWiFiSessionIfDisabled();

                var messages = new List<string>();

                foreach (var (path, name) in Autologgers)
                {
                    using (var readKey = Registry.LocalMachine.OpenSubKey(path))
                    {
                        if (readKey == null)
                        {
                            messages.Add($"{name}: Skipped (not found)");
                            continue;
                        }
                    }

                    BackupManager.SaveValue(path, ValueName);

                    using (var writeKey = Registry.LocalMachine.OpenSubKey(path, writable: true))
                    {
                        if (writeKey != null)
                        {
                            writeKey.SetValue(ValueName, 0, RegistryValueKind.DWord);
                            messages.Add($"{name}: Disabled (Start=0)");
                        }
                    }
                }

                return ProtectionResult.Ok($"ETW Telemetry Autologgers disabled: {string.Join("; ", messages)}. (WiFiSession preserved for Wi-Fi stability)");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying ETW registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying ETW autologger keys.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling ETW autologgers: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                RepairWiFiSessionIfDisabled();

                var messages = new List<string>();

                foreach (var (path, name) in Autologgers)
                {
                    using (var checkKey = Registry.LocalMachine.OpenSubKey(path))
                    {
                        if (checkKey == null)
                        {
                            continue;
                        }
                    }

                    BackupManager.RestoreValue(path, ValueName);

                    using (var writeKey = Registry.LocalMachine.OpenSubKey(path, writable: true))
                    {
                        if (writeKey != null)
                        {
                            object? current = writeKey.GetValue(ValueName);
                            if (current == null || (current is int intVal && intVal == 0))
                            {
                                writeKey.SetValue(ValueName, 1, RegistryValueKind.DWord);
                            }
                            messages.Add($"{name}: Restored (Start=1)");
                        }
                    }
                }

                return ProtectionResult.Ok($"ETW Autologgers reverted to Windows default: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting ETW registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting ETW autologger keys.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting ETW autologgers: {ex.Message}", ex);
            }
        });
    }

    private static void RepairWiFiSessionIfDisabled()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(WiFiSessionPath, writable: true);
            if (key != null)
            {
                object? val = key.GetValue(ValueName);
                if (val is int intVal && intVal == 0)
                {
                    key.SetValue(ValueName, 1, RegistryValueKind.DWord);
                }
            }
        }
        catch { }
    }
}
