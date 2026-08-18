using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class MachineGuidProtection : IProtection
{
    private const string CryptoRegPath = @"SOFTWARE\Microsoft\Cryptography";
    private const string SqmRegPath = @"SOFTWARE\Microsoft\SQMClient";
    private const string AegisStateRegPath = @"SOFTWARE\Aegis11\State";

    private const string MachineGuidVal = "MachineGuid";
    private const string MachineIdVal = "MachineId";
    private const string CycledSentinelVal = "MachineGuidCycled";

    public string Id => "forensics_machine_guid";
    public string Name => "Cycle MachineGuid & SQM Client ID";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            bool isCycled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AegisStateRegPath))
            {
                isCycled = key?.GetValue(CycledSentinelVal) is int val && val == 1;
            }

            string currentGuidPrefix = "Unknown";
            using (var key = Registry.LocalMachine.OpenSubKey(CryptoRegPath))
            {
                if (key?.GetValue(MachineGuidVal) is string guid && guid.Length >= 8)
                {
                    currentGuidPrefix = guid.Substring(0, 8);
                }
            }

            string details = $"MachineGuid: {currentGuidPrefix}... | State: {(isCycled ? "Cycled (Aegis Protected)" : "Original / Default")}";
            return new ProtectionStatus(isCycled, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking MachineGuid status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                // Step 1: Backup current MachineGuid and SQM MachineId
                BackupManager.SaveValue(CryptoRegPath, MachineGuidVal);
                using (var sqmTest = Registry.LocalMachine.OpenSubKey(SqmRegPath))
                {
                    if (sqmTest != null)
                    {
                        BackupManager.SaveValue(SqmRegPath, MachineIdVal);
                    }
                }

                // Step 2: Read old prefix for report
                string oldPrefix = "unknown";
                using (var key = Registry.LocalMachine.OpenSubKey(CryptoRegPath))
                {
                    if (key?.GetValue(MachineGuidVal) is string oldG && oldG.Length >= 8)
                    {
                        oldPrefix = oldG.Substring(0, 8);
                    }
                }

                // Step 3: Generate and set new MachineGuid
                string newGuid = Guid.NewGuid().ToString();
                string newPrefix = newGuid.Substring(0, 8);

                using (var key = Registry.LocalMachine.CreateSubKey(CryptoRegPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{CryptoRegPath}");
                    }
                    key.SetValue(MachineGuidVal, newGuid, RegistryValueKind.String);
                }
                messages.Add($"MachineGuid rotated ({oldPrefix}... -> {newPrefix}...)");

                // Step 4: Rotate SQM Client MachineId if key exists
                using (var sqmKey = Registry.LocalMachine.OpenSubKey(SqmRegPath, writable: true))
                {
                    if (sqmKey != null)
                    {
                        string newSqmGuid = "{" + Guid.NewGuid().ToString().ToUpperInvariant() + "}";
                        sqmKey.SetValue(MachineIdVal, newSqmGuid, RegistryValueKind.String);
                        messages.Add("SQM Client MachineId rotated");
                    }
                }

                // Step 5: Mark state sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStateRegPath, writable: true))
                {
                    stateKey?.SetValue(CycledSentinelVal, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok($"Durable machine identifiers cycled: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying MachineGuid registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error cycling MachineGuid: {ex.Message}", ex);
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

                // Step 1: Restore Cryptography MachineGuid
                BackupManager.RestoreValue(CryptoRegPath, MachineGuidVal);
                messages.Add("MachineGuid restored from backup");

                // Step 2: Restore SQMClient MachineId
                using (var sqmTest = Registry.LocalMachine.OpenSubKey(SqmRegPath))
                {
                    if (sqmTest != null)
                    {
                        BackupManager.RestoreValue(SqmRegPath, MachineIdVal);
                        messages.Add("SQM MachineId restored from backup");
                    }
                }

                // Step 3: Remove state sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStateRegPath, writable: true))
                {
                    stateKey?.DeleteValue(CycledSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok($"Machine identity values restored to original state: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting MachineGuid registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting MachineGuid: {ex.Message}", ex);
            }
        });
    }
}
