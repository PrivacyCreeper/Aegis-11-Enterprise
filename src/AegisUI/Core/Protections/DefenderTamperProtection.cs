using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class DefenderTamperProtection : IProtection
{
    private const string DefenderFeaturesPath = @"SOFTWARE\Microsoft\Windows Defender\Features";
    private const string TamperProtectionVal = "TamperProtection";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string TamperSentinelVal = "TamperProtectionChecked";

    public string Id => "antirat_defender_tamper";
    public string Name => "Monitor & Enforce Windows Defender Tamper Protection";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(DefenderFeaturesPath);
            if (key == null)
            {
                return new ProtectionStatus(false, "Tamper Protection: Registry key not found");
            }

            object? val = key.GetValue(TamperProtectionVal);
            if (val is int intVal)
            {
                if (intVal == 5)
                {
                    return new ProtectionStatus(true,
                        "Tamper Protection: ACTIVE (5) ✓ — Defender cannot be disabled by malware");
                }
                if (intVal == 4)
                {
                    return new ProtectionStatus(false,
                        "⚠️ ALERT: Tamper Protection: DISABLED (4) — Defender may have been tampered with by malware");
                }

                return new ProtectionStatus(false, $"Tamper Protection: Unknown state ({intVal})");
            }

            return new ProtectionStatus(false, "Tamper Protection: Value not configured");
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking Tamper Protection status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Read current value
                using (var readKey = Registry.LocalMachine.OpenSubKey(DefenderFeaturesPath))
                {
                    if (readKey?.GetValue(TamperProtectionVal) is int val && val == 5)
                    {
                        using var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true);
                        stateKey?.SetValue(TamperSentinelVal, 1, RegistryValueKind.DWord);

                        return ProtectionResult.Ok("Tamper Protection is already ACTIVE (5). No changes needed.");
                    }
                }

                // Step 2: Attempt to write TamperProtection = 5
                using (var key = Registry.LocalMachine.OpenSubKey(DefenderFeaturesPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail("Defender Features registry key not accessible.");
                    }

                    key.SetValue(TamperProtectionVal, 5, RegistryValueKind.DWord);
                }

                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(TamperSentinelVal, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok("Tamper Protection set to 5 (Active).");
            }
            catch (UnauthorizedAccessException)
            {
                // Defender self-protects its Features key from programmatic modification
                return ProtectionResult.Fail(
                    "⚠️ Tamper Protection can only be re-enabled via the Windows Security UI. " +
                    "Automated write was blocked by Defender self-protection (this is expected behavior).\n" +
                    "MANUAL STEPS:\n" +
                    "1. Open Windows Security (search 'Windows Security')\n" +
                    "2. Go to: Virus & Threat Protection\n" +
                    "3. Click: Manage Settings\n" +
                    "4. Toggle: Tamper Protection → ON\n" +
                    "If Tamper Protection is already ON in the UI but shows disabled here, your Defender installation may be corrupted.");
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error setting Tamper Protection: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(TamperSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "Defender Tamper Protection monitor cleared. " +
                    "Tamper Protection state was NOT modified (by design — Aegis never disables Tamper Protection).");
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error clearing Tamper Protection monitor: {ex.Message}", ex);
            }
        });
    }
}
