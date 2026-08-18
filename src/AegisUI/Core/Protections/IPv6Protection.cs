using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class IPv6Protection : IProtection
{
    private const string Tcpip6ParamsPath = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";
    private const string Tcpip6InterfacesPath = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";
    private const string DisabledComponentsVal = "DisabledComponents";

    public string Id => "network_ipv6_disable";
    public string Name => "Disable IPv6 to Prevent VPN Tunnel Bypass Leaks";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            // Check Global IPv6 DisabledComponents (255 = 0xFF = All IPv6 disabled)
            bool globalDisabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(Tcpip6ParamsPath))
            {
                globalDisabled = key?.GetValue(DisabledComponentsVal) is int val && val == 255;
            }

            string details = globalDisabled
                ? "IPv6: Disabled via Microsoft DisabledComponents=255 (prevents VPN leaks) ✓"
                : "IPv6: Enabled (traffic may bypass VPN tunnel if VPN is IPv4-only)";

            return new ProtectionStatus(globalDisabled, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking IPv6 status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                // Set Global DisabledComponents = 255 (Microsoft officially supported method)
                BackupManager.SaveValue(Tcpip6ParamsPath, DisabledComponentsVal);
                using (var key = Registry.LocalMachine.CreateSubKey(Tcpip6ParamsPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{Tcpip6ParamsPath}");
                    }
                    key.SetValue(DisabledComponentsVal, 255, RegistryValueKind.DWord);
                }
                messages.Add("Global IPv6 DisabledComponents set to 255");

                return ProtectionResult.Ok($"IPv6 leak protection applied: {string.Join("; ", messages)}. (NDIS adapter bindings preserved for Wi-Fi driver stability)");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying IPv6 registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying IPv6 protection: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                var globalBackup = BackupManager.GetBackupValue(Tcpip6ParamsPath, DisabledComponentsVal);
                if (globalBackup == null)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(Tcpip6ParamsPath, writable: true);
                    key?.DeleteValue(DisabledComponentsVal, throwOnMissingValue: false);
                }
                else
                {
                    BackupManager.RestoreValue(Tcpip6ParamsPath, DisabledComponentsVal);
                }
                messages.Add("Global IPv6 DisabledComponents reverted (0 / Default)");

                // Also clean any per-interface subkeys if present
                using (var baseKey = Registry.LocalMachine.OpenSubKey(Tcpip6InterfacesPath, writable: true))
                {
                    if (baseKey != null)
                    {
                        foreach (var subkeyName in baseKey.GetSubKeyNames())
                        {
                            try
                            {
                                using var adapterKey = baseKey.OpenSubKey(subkeyName, writable: true);
                                adapterKey?.DeleteValue(DisabledComponentsVal, throwOnMissingValue: false);
                            }
                            catch { }
                        }
                    }
                }

                return ProtectionResult.Ok($"IPv6 leak protection reverted: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting IPv6 registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting IPv6 protection: {ex.Message}", ex);
            }
        });
    }
}
