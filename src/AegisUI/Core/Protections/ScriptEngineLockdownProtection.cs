using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class ScriptEngineLockdownProtection : IProtection
{
    private const string WshHklmPath = @"SOFTWARE\Microsoft\Windows Script Host\Settings";
    private const string WshHkcuPath = @"Software\Microsoft\Windows Script Host\Settings";
    private const string PowerShellPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell";
    private const string HtaClassPath = @"SOFTWARE\Classes\.hta";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string ScriptLockSentinelVal = "ScriptEngineLocked";

    public string Id => "antirat_script_lockdown";
    public string Name => "Disable WScript/CScript/MSHTA & Enforce PowerShell AllSigned";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int hklmEnabled = 1;
            using (var key = Registry.LocalMachine.OpenSubKey(WshHklmPath))
            {
                if (key?.GetValue("Enabled") is int val) hklmEnabled = val;
            }

            int hkcuEnabled = 1;
            using (var key = Registry.CurrentUser.OpenSubKey(WshHkcuPath))
            {
                if (key?.GetValue("Enabled") is int val) hkcuEnabled = val;
            }

            string execPolicy = string.Empty;
            using (var key = Registry.LocalMachine.OpenSubKey(PowerShellPolicyPath))
            {
                if (key?.GetValue("ExecutionPolicy") is string pol) execPolicy = pol;
            }

            string htaDefault = string.Empty;
            using (var key = Registry.LocalMachine.OpenSubKey(HtaClassPath))
            {
                if (key?.GetValue("") is string def) htaDefault = def;
            }

            bool wshHklmDisabled = (hklmEnabled == 0);
            bool wshHkcuDisabled = (hkcuEnabled == 0);
            bool psLocked = string.Equals(execPolicy, "AllSigned", StringComparison.OrdinalIgnoreCase);
            bool htaRedirected = htaDefault.Contains("Notepad", StringComparison.OrdinalIgnoreCase);

            bool isProtected = wshHklmDisabled && psLocked;

            string details = $"WSH (HKLM): {(wshHklmDisabled ? "Disabled" : "Enabled")} | " +
                             $"WSH (HKCU): {(wshHkcuDisabled ? "Disabled" : "Enabled")} | " +
                             $"PS Policy: {(string.IsNullOrEmpty(execPolicy) ? "Not set" : execPolicy)} | " +
                             $"MSHTA: {(htaRedirected ? "Redirected" : "Default")}";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking script engine status: {ex.Message}");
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

                    // Step 1: Backup registry keys
                    try { BackupManager.SaveValue(WshHklmPath, "Enabled"); } catch { }
                    try { BackupManager.SaveValue(PowerShellPolicyPath, "EnableScripts"); } catch { }
                    try { BackupManager.SaveValue(PowerShellPolicyPath, "ExecutionPolicy"); } catch { }
                    try { BackupManager.SaveValue(HtaClassPath, ""); } catch { }

                    // Step 2: Disable Windows Script Host — HKLM
                    using (var wshKey = Registry.LocalMachine.CreateSubKey(WshHklmPath, writable: true))
                    {
                        wshKey?.SetValue("Enabled", 0, RegistryValueKind.DWord);
                        messages.Add("WSH disabled (HKLM)");
                    }

                    // Step 3: Disable Windows Script Host — Across all users
                    BackupManager.SaveHkcuValue(WshHkcuPath, "Enabled");
                    BackupManager.SetHkcuAcrossAllUsers(WshHkcuPath, "Enabled", 0, RegistryValueKind.DWord);
                    messages.Add("WSH disabled across all user profiles");

                    // Step 4: Enforce PowerShell AllSigned policy (HKLM)
                    using (var psKey = Registry.LocalMachine.CreateSubKey(PowerShellPolicyPath, writable: true))
                    {
                        if (psKey != null)
                        {
                            psKey.SetValue("EnableScripts", 1, RegistryValueKind.DWord);
                            psKey.SetValue("ExecutionPolicy", "AllSigned", RegistryValueKind.String);
                            messages.Add("PowerShell execution policy: AllSigned (HKLM policy)");
                        }
                    }

                    // Step 5: Redirect .hta file association to Notepad
                    try
                    {
                        using var htaKey = Registry.LocalMachine.CreateSubKey(HtaClassPath, writable: true);
                        if (htaKey != null)
                        {
                            htaKey.SetValue("", "Notepad.exe", RegistryValueKind.String);
                            messages.Add("MSHTA .hta association redirected to Notepad");
                        }
                    }
                    catch
                    {
                        messages.Add(".hta association update skipped");
                    }

                    // Step 6: Mark Aegis State Sentinel
                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(ScriptLockSentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok(
                        "Script engine attack vectors eliminated. " + string.Join("; ", messages));
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying script engine policies. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying script engine lockdown: {ex.Message}", ex);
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
                    // Step 1: Restore or delete WSH HKLM
                    if (BackupManager.GetBackupValue(WshHklmPath, "Enabled") == null)
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(WshHklmPath, writable: true);
                        key?.DeleteValue("Enabled", throwOnMissingValue: false);
                    }
                    else
                    {
                        BackupManager.RestoreValue(WshHklmPath, "Enabled");
                    }

                    // Step 2: Restore or delete PowerShell policies
                    if (BackupManager.GetBackupValue(PowerShellPolicyPath, "EnableScripts") == null)
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(PowerShellPolicyPath, writable: true);
                        key?.DeleteValue("EnableScripts", throwOnMissingValue: false);
                    }
                    else
                    {
                        BackupManager.RestoreValue(PowerShellPolicyPath, "EnableScripts");
                    }

                    if (BackupManager.GetBackupValue(PowerShellPolicyPath, "ExecutionPolicy") == null)
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(PowerShellPolicyPath, writable: true);
                        key?.DeleteValue("ExecutionPolicy", throwOnMissingValue: false);
                    }
                    else
                    {
                        BackupManager.RestoreValue(PowerShellPolicyPath, "ExecutionPolicy");
                    }

                    // Step 3: Re-enable WSH across all users
                    if (BackupManager.GetHkcuBackupValue(WshHkcuPath, "Enabled") == null)
                    {
                        BackupManager.DeleteHkcuAcrossAllUsers(WshHkcuPath, "Enabled");
                    }
                    else
                    {
                        BackupManager.RestoreHkcuValue(WshHkcuPath, "Enabled");
                    }

                    // Step 4: Restore .hta association
                    try
                    {
                        BackupManager.RestoreValue(HtaClassPath, "");
                        using var htaKey = Registry.LocalMachine.OpenSubKey(HtaClassPath, writable: true);
                        if (htaKey?.GetValue("") is string def && def.Contains("Notepad", StringComparison.OrdinalIgnoreCase))
                        {
                            htaKey.DeleteValue("", throwOnMissingValue: false);
                        }
                    }
                    catch { }

                    // Step 5: Remove sentinel
                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(ScriptLockSentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok(
                        "Script engine lockdown reverted. WSH, MSHTA and PowerShell restored to Windows defaults.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting script engine policies. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting script engine lockdown: {ex.Message}", ex);
            }
        });
    }
}
