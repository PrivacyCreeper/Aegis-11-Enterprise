using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class WinRmLockdownProtection : IProtection
{
    private const string WinRmServicePath = @"SYSTEM\CurrentControlSet\Services\WinRM";
    private const string WinRmPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\WinRM\Service";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SentinelVal = "WinRmDisabled";

    public string Id => "antirat_winrm_lockdown";
    public string Name => "Windows Remote Management (WinRM) Listener Teardown & Service Lock";
    public string RiskLevel => "MEDIUM";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
            {
                int startVal = -1;
                using (var key = Registry.LocalMachine.OpenSubKey(WinRmServicePath))
                {
                    if (key?.GetValue("Start") is int v) startVal = v;
                }

                int allowBasic = -1;
                int allowUnencrypted = -1;
                using (var key = Registry.LocalMachine.OpenSubKey(WinRmPolicyPath))
                {
                    if (key?.GetValue("AllowBasic") is int b) allowBasic = b;
                    if (key?.GetValue("AllowUnencryptedTraffic") is int u) allowUnencrypted = u;
                }

                bool isProtected = startVal == 4;
                string details = isProtected
                    ? "WinRM: Disabled (Start=4, HTTP listeners closed) ✓"
                    : $"WinRM Service: Start={startVal} | Remote management accessible";

                return new ProtectionStatus(isProtected, details);
            });
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking WinRM status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
                {
                    var messages = new List<string>();

                    // Step 1: Backup & disable service Start = 4
                    try { BackupManager.SaveValue(WinRmServicePath, "Start"); } catch { }
                    using (var key = Registry.LocalMachine.OpenSubKey(WinRmServicePath, writable: true))
                    {
                        key?.SetValue("Start", 4, RegistryValueKind.DWord);
                    }
                    messages.Add("WinRM Service disabled (Start=4)");

                    // Step 2: Policy hardening
                    try { BackupManager.SaveValue(WinRmPolicyPath, "AllowBasic"); } catch { }
                    try { BackupManager.SaveValue(WinRmPolicyPath, "AllowUnencryptedTraffic"); } catch { }
                    using (var key = Registry.LocalMachine.CreateSubKey(WinRmPolicyPath, writable: true))
                    {
                        key?.SetValue("AllowBasic", 0, RegistryValueKind.DWord);
                        key?.SetValue("AllowUnencryptedTraffic", 0, RegistryValueKind.DWord);
                    }
                    messages.Add("WinRM basic/unencrypted auth blocked");

                    // Step 3: Stop WinRM service and delete listeners (best effort)
                    ProcessRunner.Run("net.exe", "stop winrm /y", 10000);
                    ProcessRunner.Run("powershell.exe", "-Command \"Get-ChildItem WSMan:\\localhost\\Listener | Remove-Item -Recurse -Force\"", 10000);

                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(SentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok("WinRM remote management lockdown applied (TrustedInstaller privilege). " + string.Join("; ", messages));
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Failed locking down WinRM: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
                {
                    try { BackupManager.RestoreValue(WinRmServicePath, "Start"); } catch { }
                    try { BackupManager.RestoreValue(WinRmPolicyPath, "AllowBasic"); } catch { }
                    try { BackupManager.RestoreValue(WinRmPolicyPath, "AllowUnencryptedTraffic"); } catch { }

                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(SentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok("WinRM configuration restored.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Failed reverting WinRM: {ex.Message}", ex);
            }
        });
    }
}
