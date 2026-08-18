using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class TelemetryExpansionProtection : IProtection
{
    private const string AdvInfoPath = @"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo";
    private const string PrivacyPath = @"Software\Microsoft\Windows\CurrentVersion\Privacy";
    private const string ExplorerAdvPath = @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
    private const string SiufPath = @"SOFTWARE\Microsoft\Siuf\Rules";
    private const string InputPersonalizationPath = @"Software\Microsoft\InputPersonalization";
    private const string SystemPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\System";

    public string Id => "telemetry_expansion";
    public string Name => "Advertising, Activity & Input Harvest Block";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            var detailsList = new List<string>();
            bool allProtected = true;

            // A) Advertising ID (HKCU)
            bool advDisabled = false;
            using (var key = Registry.CurrentUser.OpenSubKey(AdvInfoPath))
            {
                advDisabled = key?.GetValue("Enabled") is int e && e == 0;
            }
            detailsList.Add($"AdvertisingID: {(advDisabled ? "OFF (0)" : "ON")}");
            if (!advDisabled) allProtected = false;

            // B) Tailored Experiences (HKCU)
            bool tailoredDisabled = false;
            using (var key = Registry.CurrentUser.OpenSubKey(PrivacyPath))
            {
                tailoredDisabled = key?.GetValue("TailoredExperiencesWithDiagnosticDataEnabled") is int t && t == 0;
            }
            detailsList.Add($"TailoredExp: {(tailoredDisabled ? "OFF (0)" : "ON")}");
            if (!tailoredDisabled) allProtected = false;

            // C) App Launch Tracking (HKCU)
            bool trackProgsDisabled = false;
            using (var key = Registry.CurrentUser.OpenSubKey(ExplorerAdvPath))
            {
                trackProgsDisabled = key?.GetValue("Start_TrackProgs") is int tp && tp == 0;
            }
            detailsList.Add($"AppTracking: {(trackProgsDisabled ? "OFF (0)" : "ON")}");
            if (!trackProgsDisabled) allProtected = false;

            // D) SIUF Feedback Frequency (HKCU)
            bool siufDisabled = false;
            using (var key = Registry.CurrentUser.OpenSubKey(SiufPath))
            {
                siufDisabled = key?.GetValue("NumberOfSIUFInPeriod") is int s && s == 0;
            }
            detailsList.Add($"SIUF: {(siufDisabled ? "Never (0)" : "Active")}");
            if (!siufDisabled) allProtected = false;

            // E) Inking & Typing Collection (HKCU)
            bool inkRestricted = false;
            bool textRestricted = false;
            using (var key = Registry.CurrentUser.OpenSubKey(InputPersonalizationPath))
            {
                inkRestricted = key?.GetValue("RestrictImplicitInkCollection") is int ink && ink == 1;
                textRestricted = key?.GetValue("RestrictImplicitTextCollection") is int txt && txt == 1;
            }
            detailsList.Add($"InkHarvest: {(inkRestricted ? "Blocked (1)" : "Allowed")}");
            detailsList.Add($"TextHarvest: {(textRestricted ? "Blocked (1)" : "Allowed")}");
            if (!inkRestricted || !textRestricted) allProtected = false;

            // F) Activity History (HKLM)
            bool activitiesDisabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(SystemPolicyPath))
            {
                activitiesDisabled = key?.GetValue("PublishUserActivities") is int a && a == 0;
            }
            detailsList.Add($"PublishActivities: {(activitiesDisabled ? "Blocked (0)" : "Allowed")}");
            if (!activitiesDisabled) allProtected = false;

            string details = string.Join(" | ", detailsList);
            return new ProtectionStatus(allProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking telemetry expansion status: {ex.Message}");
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

                    // A) Advertising ID across all user profiles
                    BackupManager.SaveHkcuValue(AdvInfoPath, "Enabled");
                    BackupManager.SetHkcuAcrossAllUsers(AdvInfoPath, "Enabled", 0, RegistryValueKind.DWord);
                    messages.Add("Advertising ID disabled");

                    // B) Tailored Experiences across all profiles
                    BackupManager.SaveHkcuValue(PrivacyPath, "TailoredExperiencesWithDiagnosticDataEnabled");
                    BackupManager.SetHkcuAcrossAllUsers(PrivacyPath, "TailoredExperiencesWithDiagnosticDataEnabled", 0, RegistryValueKind.DWord);
                    messages.Add("Tailored Experiences disabled");

                    // C) App Launch Tracking across all profiles
                    BackupManager.SaveHkcuValue(ExplorerAdvPath, "Start_TrackProgs");
                    BackupManager.SetHkcuAcrossAllUsers(ExplorerAdvPath, "Start_TrackProgs", 0, RegistryValueKind.DWord);
                    messages.Add("Start App Tracking disabled");

                    // D) SIUF Feedback Frequency across all profiles
                    BackupManager.SaveHkcuValue(SiufPath, "NumberOfSIUFInPeriod");
                    BackupManager.SetHkcuAcrossAllUsers(SiufPath, "NumberOfSIUFInPeriod", 0, RegistryValueKind.DWord);
                    messages.Add("SIUF feedback prompts set to 0");

                    // E) Inking & Typing across all profiles
                    BackupManager.SaveHkcuValue(InputPersonalizationPath, "RestrictImplicitInkCollection");
                    BackupManager.SaveHkcuValue(InputPersonalizationPath, "RestrictImplicitTextCollection");
                    BackupManager.SetHkcuAcrossAllUsers(InputPersonalizationPath, "RestrictImplicitInkCollection", 1, RegistryValueKind.DWord);
                    BackupManager.SetHkcuAcrossAllUsers(InputPersonalizationPath, "RestrictImplicitTextCollection", 1, RegistryValueKind.DWord);
                    messages.Add("Ink & Text implicit harvest restricted");

                    // F) Activity History (HKLM)
                    BackupManager.SaveValue(SystemPolicyPath, "PublishUserActivities");
                    using (var key = Registry.LocalMachine.CreateSubKey(SystemPolicyPath, writable: true))
                    {
                        key?.SetValue("PublishUserActivities", 0, RegistryValueKind.DWord);
                    }
                    messages.Add("PublishUserActivities policy set to 0");

                    return ProtectionResult.Ok($"Telemetry expansion policies applied across all user profiles: {string.Join("; ", messages)}.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying telemetry expansion registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying telemetry expansion policies: {ex.Message}", ex);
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
                    var messages = new List<string>();

                    // A) Advertising ID (HKCU)
                    RestoreOrDeleteHkcu(AdvInfoPath, "Enabled");
                    messages.Add("Advertising ID policy restored");

                    // B) Tailored Experiences (HKCU)
                    RestoreOrDeleteHkcu(PrivacyPath, "TailoredExperiencesWithDiagnosticDataEnabled");
                    messages.Add("Tailored Experiences policy restored");

                    // C) App Launch Tracking (HKCU)
                    RestoreOrDeleteHkcu(ExplorerAdvPath, "Start_TrackProgs");
                    messages.Add("App Tracking policy restored");

                    // D) SIUF Feedback Frequency (HKCU)
                    RestoreOrDeleteHkcu(SiufPath, "NumberOfSIUFInPeriod");
                    messages.Add("SIUF rules policy restored");

                    // E) Inking & Typing (HKCU)
                    RestoreOrDeleteHkcu(InputPersonalizationPath, "RestrictImplicitInkCollection");
                    RestoreOrDeleteHkcu(InputPersonalizationPath, "RestrictImplicitTextCollection");
                    messages.Add("Ink & Text restriction policies restored");

                    // F) Activity History (HKLM)
                    var backup = BackupManager.GetBackupValue(SystemPolicyPath, "PublishUserActivities");
                    if (backup == null)
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(SystemPolicyPath, writable: true);
                        key?.DeleteValue("PublishUserActivities", throwOnMissingValue: false);
                    }
                    else
                    {
                        BackupManager.RestoreValue(SystemPolicyPath, "PublishUserActivities");
                    }
                    messages.Add("PublishUserActivities policy restored");

                    return ProtectionResult.Ok($"Telemetry expansion policies reverted across all user profiles: {string.Join("; ", messages)}.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting telemetry expansion registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting telemetry expansion policies: {ex.Message}", ex);
            }
        });
    }

    private static void RestoreOrDeleteHkcu(string path, string val)
    {
        var backup = BackupManager.GetHkcuBackupValue(path, val);
        if (backup == null)
        {
            BackupManager.DeleteHkcuAcrossAllUsers(path, val);
        }
        else
        {
            BackupManager.RestoreHkcuValue(path, val);
        }
    }
}
