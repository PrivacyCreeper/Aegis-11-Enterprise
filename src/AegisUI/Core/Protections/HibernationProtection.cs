using System.ComponentModel;
using System.IO;
using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class HibernationProtection : IProtection
{
    private const string PowerRegPath = @"SYSTEM\CurrentControlSet\Control\Power";
    private const string HibernateEnabledVal = "HibernateEnabled";
    private const string HiberfilPath = @"C:\hiberfil.sys";

    public string Id => "forensics_hibernation";
    public string Name => "Disable Hibernation & Delete hiberfil.sys";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            bool hibernateDisabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(PowerRegPath))
            {
                hibernateDisabled = key?.GetValue(HibernateEnabledVal) is int val && val == 0;
            }

            bool hiberfilExists = false;
            string hiberfilDetail = "Not found";

            try
            {
                if (File.Exists(HiberfilPath))
                {
                    hiberfilExists = true;
                    var fi = new FileInfo(HiberfilPath);
                    long sizeMb = fi.Length / (1024 * 1024);
                    hiberfilDetail = $"Present ({sizeMb:N0} MB)";
                }
            }
            catch
            {
                hiberfilDetail = "Present (locked/unknown size)";
                hiberfilExists = true;
            }

            bool isProtected = hibernateDisabled && !hiberfilExists;

            string details = $"Hibernation: {(hibernateDisabled ? "Disabled" : "Enabled")} | hiberfil.sys: {hiberfilDetail}";
            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking hibernation status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Backup current registry value
                BackupManager.SaveValue(PowerRegPath, HibernateEnabledVal);

                // Step 2: Execute powercfg -h off
                var (exitCode, _, stderr) = ProcessRunner.Run("powercfg.exe", "-h off", 15000);
                if (exitCode != 0)
                {
                    return ProtectionResult.Fail($"powercfg.exe returned error code {exitCode}: {stderr.Trim()}");
                }

                // Step 3: Verify post-state
                bool hibernateDisabled = false;
                using (var key = Registry.LocalMachine.OpenSubKey(PowerRegPath))
                {
                    hibernateDisabled = key?.GetValue(HibernateEnabledVal) is int val && val == 0;
                }

                bool hiberfilExists = File.Exists(HiberfilPath);

                if (hiberfilExists)
                {
                    return ProtectionResult.Ok(
                        "Hibernation disabled via powercfg. " +
                        "Note: hiberfil.sys is currently locked by the OS and will be cleared automatically on next system reboot.");
                }

                if (!hibernateDisabled)
                {
                    return ProtectionResult.Ok(
                        "Hibernation disabled via powercfg command. Registry not yet updated (reboot may be needed).");
                }

                return ProtectionResult.Ok(
                    "Hibernation disabled. hiberfil.sys deleted. RAM dump forensic vector eliminated.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying power configuration. Administrator privileges required.", ex);
            }
            catch (Win32Exception ex)
            {
                return ProtectionResult.Fail("powercfg.exe could not be found or executed.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File access error checking hiberfil.sys: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling hibernation: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Restore backup registry value
                BackupManager.RestoreValue(PowerRegPath, HibernateEnabledVal);

                // Step 2: Execute powercfg -h on
                var (exitCode, _, stderr) = ProcessRunner.Run("powercfg.exe", "-h on", 15000);
                if (exitCode != 0)
                {
                    return ProtectionResult.Fail($"powercfg.exe returned error code {exitCode}: {stderr.Trim()}");
                }

                return ProtectionResult.Ok(
                    "Hibernation re-enabled. hiberfil.sys will be recreated on next hibernate or fast-startup cycle.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying power configuration. Administrator privileges required.", ex);
            }
            catch (Win32Exception ex)
            {
                return ProtectionResult.Fail("powercfg.exe could not be found or executed.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File access error verifying hibernation restore: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error re-enabling hibernation: {ex.Message}", ex);
            }
        });
    }
}
