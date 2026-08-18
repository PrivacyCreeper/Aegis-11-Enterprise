using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class WidgetsAndSuggestionsProtection : IProtection
{
    private const string DshPolicyPath = @"SOFTWARE\Policies\Microsoft\Dsh";
    private const string ContentDeliveryHklmPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
    private const string ContentDeliveryHkcuPath = @"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string WidgetsSentinelVal = "WidgetsDisabled";

    public string Id => "talon_widgets_suggestions";
    public string Name => "Disable Widgets Feed, Spotlight Ads & Start Menu Suggestions";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int allowNews = 1;
            using (var key = Registry.LocalMachine.OpenSubKey(DshPolicyPath))
            {
                if (key?.GetValue("AllowNewsAndInterests") is int val)
                {
                    allowNews = val;
                }
            }

            int sub338387 = 1;
            int sub338388 = 1;
            int softLanding = 1;
            int sysPane = 1;

            using (var key = Registry.CurrentUser.OpenSubKey(ContentDeliveryHkcuPath))
            {
                if (key != null)
                {
                    if (key.GetValue("SubscribedContent-338387Enabled") is int v1) sub338387 = v1;
                    if (key.GetValue("SubscribedContent-338388Enabled") is int v2) sub338388 = v2;
                    if (key.GetValue("SoftLandingEnabled") is int v3) softLanding = v3;
                    if (key.GetValue("SystemPaneSuggestionsEnabled") is int v4) sysPane = v4;
                }
            }

            bool widgetsBlocked = (allowNews == 0);
            bool spotlightOff = (sub338387 == 0 && sub338388 == 0);
            bool startSuggestionsOff = (softLanding == 0 && sysPane == 0);

            bool isProtected = widgetsBlocked && spotlightOff && startSuggestionsOff;

            string details = $"Widgets: {(widgetsBlocked ? "Blocked" : "Allowed")} | " +
                             $"Spotlight: {(spotlightOff ? "Off" : "On")} | " +
                             $"StartSuggestions: {(startSuggestionsOff ? "Off" : "On")}";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking widgets status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                // Step 1: Backup HKLM DSH Policy
                try
                {
                    BackupManager.SaveValue(DshPolicyPath, "AllowNewsAndInterests");
                }
                catch { }

                // Step 2: Block Widgets via HKLM policy
                using (var dshKey = Registry.LocalMachine.CreateSubKey(DshPolicyPath, writable: true))
                {
                    dshKey?.SetValue("AllowNewsAndInterests", 0, RegistryValueKind.DWord);
                    messages.Add("Windows Widgets feed blocked (policy)");
                }

                // Step 3: Disable HKCU ContentDelivery suggestion values
                try
                {
                    using var hkcuKey = Registry.CurrentUser.CreateSubKey(ContentDeliveryHkcuPath, writable: true);
                    if (hkcuKey != null)
                    {
                        hkcuKey.SetValue("SubscribedContent-338387Enabled", 0, RegistryValueKind.DWord);
                        hkcuKey.SetValue("SubscribedContent-338388Enabled", 0, RegistryValueKind.DWord);
                        hkcuKey.SetValue("SoftLandingEnabled", 0, RegistryValueKind.DWord);
                        hkcuKey.SetValue("SystemPaneSuggestionsEnabled", 0, RegistryValueKind.DWord);
                        messages.Add("Spotlight tips and Start suggestions disabled (HKCU)");
                    }
                }
                catch { }

                // Step 4: Write to HKLM ContentDelivery path for system-wide enforcement
                try
                {
                    using var hklmKey = Registry.LocalMachine.CreateSubKey(ContentDeliveryHklmPath, writable: true);
                    if (hklmKey != null)
                    {
                        hklmKey.SetValue("SubscribedContent-338387Enabled", 0, RegistryValueKind.DWord);
                        hklmKey.SetValue("SubscribedContent-338388Enabled", 0, RegistryValueKind.DWord);
                        hklmKey.SetValue("SoftLandingEnabled", 0, RegistryValueKind.DWord);
                        hklmKey.SetValue("SystemPaneSuggestionsEnabled", 0, RegistryValueKind.DWord);

                        hklmKey.SetValue("FeatureManagementEnabled", 0, RegistryValueKind.DWord);
                        hklmKey.SetValue("RotatingLockScreenEnabled", 0, RegistryValueKind.DWord);
                        hklmKey.SetValue("RotatingLockScreenOverlayEnabled", 0, RegistryValueKind.DWord);
                        hklmKey.SetValue("SubscribedContentEnabled", 0, RegistryValueKind.DWord);

                        messages.Add("ContentDelivery HKLM system values disabled");
                    }
                }
                catch { }

                // Step 5: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(WidgetsSentinelVal, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok(
                    "Widgets and suggestions eliminated. " + string.Join("; ", messages));
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying Widgets policies. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling widgets and suggestions: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Restore HKLM DSH Policy
                try
                {
                    BackupManager.RestoreValue(DshPolicyPath, "AllowNewsAndInterests");
                    using var dshKey = Registry.LocalMachine.OpenSubKey(DshPolicyPath, writable: true);
                    if (dshKey?.GetValue("AllowNewsAndInterests") is int val && val == 0)
                    {
                        dshKey.DeleteValue("AllowNewsAndInterests", throwOnMissingValue: false);
                    }
                }
                catch { }

                // Step 2: Restore HKCU ContentDelivery to default (1)
                try
                {
                    using var hkcuKey = Registry.CurrentUser.OpenSubKey(ContentDeliveryHkcuPath, writable: true);
                    if (hkcuKey != null)
                    {
                        hkcuKey.SetValue("SubscribedContent-338387Enabled", 1, RegistryValueKind.DWord);
                        hkcuKey.SetValue("SubscribedContent-338388Enabled", 1, RegistryValueKind.DWord);
                        hkcuKey.SetValue("SoftLandingEnabled", 1, RegistryValueKind.DWord);
                        hkcuKey.SetValue("SystemPaneSuggestionsEnabled", 1, RegistryValueKind.DWord);
                    }
                }
                catch { }

                // Step 3: Restore HKLM ContentDelivery values to 1
                try
                {
                    using var hklmKey = Registry.LocalMachine.OpenSubKey(ContentDeliveryHklmPath, writable: true);
                    if (hklmKey != null)
                    {
                        hklmKey.SetValue("SubscribedContent-338387Enabled", 1, RegistryValueKind.DWord);
                        hklmKey.SetValue("SubscribedContent-338388Enabled", 1, RegistryValueKind.DWord);
                        hklmKey.SetValue("SoftLandingEnabled", 1, RegistryValueKind.DWord);
                        hklmKey.SetValue("SystemPaneSuggestionsEnabled", 1, RegistryValueKind.DWord);
                        hklmKey.SetValue("FeatureManagementEnabled", 1, RegistryValueKind.DWord);
                        hklmKey.SetValue("RotatingLockScreenEnabled", 1, RegistryValueKind.DWord);
                        hklmKey.SetValue("RotatingLockScreenOverlayEnabled", 1, RegistryValueKind.DWord);
                        hklmKey.SetValue("SubscribedContentEnabled", 1, RegistryValueKind.DWord);
                    }
                }
                catch { }

                // Step 4: Remove sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(WidgetsSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok("Widgets and suggestions policies restored.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting widgets policies. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting widgets and suggestions: {ex.Message}", ex);
            }
        });
    }
}
