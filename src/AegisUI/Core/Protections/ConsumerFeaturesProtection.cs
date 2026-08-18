using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class ConsumerFeaturesProtection : IProtection
{
    private const string CloudContentPath = @"SOFTWARE\Policies\Microsoft\Windows\CloudContent";
    private const string DeviceMetadataPath = @"SOFTWARE\Policies\Microsoft\Windows\Device Metadata";
    private const string ContentDeliveryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string ConsumerSentinelVal = "ConsumerFeaturesDisabled";

    private static readonly string[] ContentDeliveryKeys =
    {
        "SubscribedContent-338387Enabled",
        "SubscribedContent-338388Enabled",
        "SoftLandingEnabled",
        "SystemPaneSuggestionsEnabled",
        "ContentDeliveryAllowed",
        "OemPreInstalledAppsEnabled",
        "PreInstalledAppsEnabled",
        "SilentInstalledAppsEnabled"
    };

    public string Id => "talon_consumer_features";
    public string Name => "Block Consumer Features & Silent App Auto-Install";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int consumerFeatures = 0;
            using (var key = Registry.LocalMachine.OpenSubKey(CloudContentPath))
            {
                if (key?.GetValue("DisableWindowsConsumerFeatures") is int val)
                {
                    consumerFeatures = val;
                }
            }

            int preventMetadata = 0;
            using (var key = Registry.LocalMachine.OpenSubKey(DeviceMetadataPath))
            {
                if (key?.GetValue("PreventDeviceMetadataFromNetwork") is int val)
                {
                    preventMetadata = val;
                }
            }

            bool consumerBlocked = (consumerFeatures == 1);
            bool deviceMetaBlocked = (preventMetadata == 1);

            bool isProtected = consumerBlocked && deviceMetaBlocked;

            string details = $"Consumer Apps: {(consumerBlocked ? "Blocked" : "Allowed")} | " +
                             $"DeviceMeta: {(deviceMetaBlocked ? "Blocked" : "Allowed")}";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking consumer features status: {ex.Message}");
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

                    // Step 1: Backup registry policies
                    try { BackupManager.SaveValue(CloudContentPath, "DisableWindowsConsumerFeatures"); } catch { }
                    try { BackupManager.SaveValue(DeviceMetadataPath, "PreventDeviceMetadataFromNetwork"); } catch { }

                    // Step 2: Block Consumer Features (Enterprise auto-install suppression)
                    using (var cloudKey = Registry.LocalMachine.CreateSubKey(CloudContentPath, writable: true))
                    {
                        cloudKey?.SetValue("DisableWindowsConsumerFeatures", 1, RegistryValueKind.DWord);
                        messages.Add("Windows Consumer Features auto-install: Blocked");
                    }

                    // Step 3: Block Device Metadata network download
                    using (var metaKey = Registry.LocalMachine.CreateSubKey(DeviceMetadataPath, writable: true))
                    {
                        metaKey?.SetValue("PreventDeviceMetadataFromNetwork", 1, RegistryValueKind.DWord);
                        messages.Add("Device Metadata network download: Blocked");
                    }

                    // Step 4: Disable ContentDeliveryManager suggested apps
                    try
                    {
                        using var cdmKey = Registry.LocalMachine.CreateSubKey(ContentDeliveryPath, writable: true);
                        if (cdmKey != null)
                        {
                            foreach (var keyName in ContentDeliveryKeys)
                            {
                                cdmKey.SetValue(keyName, 0, RegistryValueKind.DWord);
                            }
                            messages.Add("ContentDelivery silent installs: Disabled");
                        }
                    }
                    catch { }

                    // Step 5: Mark Aegis State Sentinel
                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(ConsumerSentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok(
                        "Consumer experience telemetry eliminated. " + string.Join("; ", messages));
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying consumer feature policies.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying consumer features protection: {ex.Message}", ex);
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
                    // Step 1: Restore policy values
                    try { BackupManager.RestoreValue(CloudContentPath, "DisableWindowsConsumerFeatures"); } catch { }
                    try { BackupManager.RestoreValue(DeviceMetadataPath, "PreventDeviceMetadataFromNetwork"); } catch { }

                    // Step 2: Restore ContentDeliveryManager keys to 1 (default)
                    try
                    {
                        using var cdmKey = Registry.LocalMachine.OpenSubKey(ContentDeliveryPath, writable: true);
                        if (cdmKey != null)
                        {
                            foreach (var keyName in ContentDeliveryKeys)
                            {
                                cdmKey.SetValue(keyName, 1, RegistryValueKind.DWord);
                            }
                        }
                    }
                    catch { }

                    // Step 3: Remove sentinel
                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(ConsumerSentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok("Consumer features policy restored.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting consumer feature policies.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting consumer features protection: {ex.Message}", ex);
            }
        });
    }
}
