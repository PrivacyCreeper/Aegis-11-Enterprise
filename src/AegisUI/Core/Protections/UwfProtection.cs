using System.ComponentModel;
using System.IO;
using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class UwfProtection : IProtection
{
    private const string UwfFeatureName = "Client-UnifiedWriteFilter";
    private const string UwfManagerPath = @"C:\Windows\System32\uwfmgr.exe";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string UwfSentinelVal = "UwfEnabled";

    public string Id => "kernel_uwf";
    public string Name => "Unified Write Filter — RAM Disk Overlay";
    public bool RequiresReboot => true;
    public string RiskLevel => "HIGH";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            bool managerExists = File.Exists(UwfManagerPath);
            if (!managerExists)
            {
                return new ProtectionStatus(false,
                    "UWF: Not installed (optional feature absent). Apply to install Client-UnifiedWriteFilter feature.");
            }

            bool filterEnabled = false;
            var (cfgCode, cfgOut, _) = ProcessRunner.Run(UwfManagerPath, "get-config", 15000);
            if (cfgCode == 0 && !string.IsNullOrWhiteSpace(cfgOut))
            {
                using var reader = new StringReader(cfgOut);
                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Contains("Filter", StringComparison.OrdinalIgnoreCase) &&
                        (line.Contains("ON", StringComparison.OrdinalIgnoreCase) ||
                         line.Contains("YES", StringComparison.OrdinalIgnoreCase) ||
                         line.Contains("ENABLED", StringComparison.OrdinalIgnoreCase)))
                    {
                        if (!line.Contains("Next Session", StringComparison.OrdinalIgnoreCase))
                        {
                            filterEnabled = true;
                            break;
                        }
                    }
                }
            }

            bool sentinelActive = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AegisStatePath))
            {
                sentinelActive = key?.GetValue(UwfSentinelVal) is int val && val == 1;
            }

            bool isProtected = sentinelActive && managerExists;

            string details = $"UWF: {(filterEnabled ? "Enabled" : "Disabled")} | Overlay: RAM | C: drive: {(isProtected ? "Protected" : "Unprotected")}";
            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking UWF status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // STAGE 1: Install feature if uwfmgr.exe not present
                if (!File.Exists(UwfManagerPath))
                {
                    string psCommand = "Enable-WindowsOptionalFeature -Online -FeatureName Client-UnifiedWriteFilter -NoRestart";
                    var (exitCode, stdout, stderr) = ProcessRunner.Run(
                        "powershell.exe",
                        $"-NonInteractive -NoProfile -ExecutionPolicy Bypass -Command \"{psCommand}\"",
                        300000); // 5 minute timeout

                    if (exitCode != 0)
                    {
                        return ProtectionResult.Fail($"UWF feature installation failed: {stderr.Trim()} {stdout.Trim()}");
                    }

                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(UwfSentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok(
                        "⚠️ REBOOT REQUIRED: Client-UnifiedWriteFilter feature installed. " +
                        "After reboot, run Apply again to enable volume protection on C: drive.");
                }

                // STAGE 2: Enable UWF filter and protect C: volume
                var (fCode, _, fErr) = ProcessRunner.Run(UwfManagerPath, "filter enable", 30000);
                if (fCode != 0)
                {
                    return ProtectionResult.Fail($"uwfmgr filter enable failed: {fErr.Trim()}");
                }

                var (vCode, _, vErr) = ProcessRunner.Run(UwfManagerPath, "volume protect C:", 30000);
                if (vCode != 0)
                {
                    return ProtectionResult.Fail($"uwfmgr volume protect failed: {vErr.Trim()}");
                }

                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(UwfSentinelVal, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok(
                    "⚠️ REBOOT REQUIRED + 8GB RAM REQUIRED: UWF RAM overlay enabled on C: drive. " +
                    "After reboot, ALL disk writes are redirected to RAM and discarded on shutdown. " +
                    "Malware active during this session will be eliminated on reboot. " +
                    "WARNING: Application installs, Windows updates, and file saves will NOT persist until UWF is disabled and system rebooted.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied configuring UWF. Administrator privileges required.", ex);
            }
            catch (Win32Exception ex)
            {
                return ProtectionResult.Fail("uwfmgr.exe or powershell.exe could not be launched.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File access error configuring UWF: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying UWF: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                if (!File.Exists(UwfManagerPath))
                {
                    return ProtectionResult.Fail("UWF not installed. Cannot revert.");
                }

                // Step 1: Unprotect C: volume (best effort)
                ProcessRunner.Run(UwfManagerPath, "volume unprotect C:", 30000);

                // Step 2: Disable UWF filter
                var (fCode, _, fErr) = ProcessRunner.Run(UwfManagerPath, "filter disable", 30000);
                if (fCode != 0)
                {
                    return ProtectionResult.Fail($"uwfmgr filter disable failed: {fErr.Trim()}");
                }

                // Step 3: Remove sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(UwfSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "⚠️ REBOOT REQUIRED: UWF filter disabled and C: unprotected. " +
                    "After reboot, disk writes will persist normally. " +
                    "UWF feature remains installed for future use.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting UWF. Administrator privileges required.", ex);
            }
            catch (Win32Exception ex)
            {
                return ProtectionResult.Fail("uwfmgr.exe could not be launched.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File access error reverting UWF: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting UWF: {ex.Message}", ex);
            }
        });
    }
}
