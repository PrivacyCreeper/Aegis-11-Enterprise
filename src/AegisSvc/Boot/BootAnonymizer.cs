using System.Net.NetworkInformation;
using Microsoft.Extensions.Logging;
using AegisShared.Constants;
using AegisShared.Models;
using AegisSvc.Core;
using AegisSvc.Modules;
using AegisSvc.Watchdogs;

namespace AegisSvc.Boot;

public static class BootAnonymizer
{
    public static async Task ExecuteBootSequenceAsync(ILogger logger, CancellationToken cancellationToken)
    {
        logger.LogInformation("[BOOT] 🚀 Starting Aegis-11 Boot Anonymization Sequence v4.3...");

        var config = AegisConfiguration.Load();

        // Step 1: MachineGUID Cycling
        logger.LogInformation("[BOOT] Step 1/9: Cycling MachineGUID...");
        await IdentityEngine.CycleMachineGuidAsync();

        // Step 2: Advertising ID Wipe
        logger.LogInformation("[BOOT] Step 2/9: Wiping Advertising ID...");
        await IdentityEngine.WipeAdvertisingIdAsync();

        // Step 3: Timezone Enforcement
        var preset = LocationPresets.Cities.FirstOrDefault(c => c.Id.Equals(config.SelectedLocationPresetId, StringComparison.OrdinalIgnoreCase)) ?? LocationPresets.Cities[0];
        logger.LogInformation("[BOOT] Step 3/9: Enforcing Timezone ({TZ})...", preset.Timezone);
        await IdentityEngine.EnsureTimezoneUtcAsync(preset.Timezone);

        // Step 4: BAM/DAM Forensic Wipe
        logger.LogInformation("[BOOT] Step 4/9: Wiping BAM/DAM Forensic Registry Hives...");
        await BamDamWiper.WipeOnBootAsync();

        // Step 5: Location Spoofing
        logger.LogInformation("[BOOT] Step 5/9: Applying 5-Vector Location Spoofing ({Preset})...", preset.DisplayName);
        await LocationSpoofer.ApplyLocationSpoofAsync(preset, logger);

        // Step 6: MAC Address Randomization
        logger.LogInformation("[BOOT] Step 6/9: Randomizing MAC Addresses across physical NICs...");
        await IdentityEngine.RandomizeMacAddressesAsync();

        // Step 7: NIC Stabilization Wait (Fix 1 - Race Condition Fix)
        logger.LogInformation("[BOOT] Step 7/9: Waiting for NIC Link & NLA Stabilization...");
        await WaitForNetworkLinkUpAsync(logger, cancellationToken);

        // Step 8: Multi-VPN Aware DNS Enforcement
        var (vpnConnected, activeProvider) = VpnEnforcer.DetectActiveVpn();
        logger.LogInformation("[BOOT] Step 8/9: Enforcing VPN-Aware DNS (Provider: {Provider})...", activeProvider?.DisplayName ?? "None");
        await DnsShield.EnforceVpnAwareDnsAsync(activeProvider, logger, cancellationToken);

        // Step 9: VPN Kill Switch Firewall Deployment
        logger.LogInformation("[BOOT] Step 9/9: Deploying Multi-VPN Kill Switch Architecture...");
        VpnEnforcer.DeployKillSwitchArchitectureStatic();

        logger.LogInformation("[BOOT] ✅ Boot Anonymization Sequence Complete!");
    }

    private static async Task WaitForNetworkLinkUpAsync(ILogger logger, CancellationToken cancellationToken)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        int maxWaitMs = 20000;
        int pollIntervalMs = 500;

        while (sw.ElapsedMilliseconds < maxWaitMs && !cancellationToken.IsCancellationRequested)
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            bool hasUp = interfaces.Any(nic =>
                nic.OperationalStatus == OperationalStatus.Up &&
                nic.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                nic.NetworkInterfaceType != NetworkInterfaceType.Tunnel &&
                !nic.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase));

            if (hasUp)
            {
                logger.LogInformation("[BOOT] NIC Link UP detected in {Ms}ms. Waiting 1500ms for NLA IP routing stabilization...", sw.ElapsedMilliseconds);
                await Task.Delay(1500, cancellationToken);
                return;
            }
            await Task.Delay(pollIntervalMs, cancellationToken);
        }
        logger.LogWarning("[BOOT] NIC link check timed out after 20s. Proceeding with sequence.");
    }
}
