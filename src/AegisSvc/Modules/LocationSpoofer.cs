using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using AegisShared.Constants;
using AegisShared.Models;
using AegisSvc.Core;

namespace AegisSvc.Modules;

public static class LocationSpoofer
{
    private static LocationPreset _activePreset = LocationPresets.Cities[0];

    public static async Task ApplyLocationSpoofAsync(LocationPreset preset, ILogger logger)
    {
        _activePreset = preset;
        logger.LogInformation("[LOC] Applying location spoof: {Location} ({Lat}, {Lon})", preset.DisplayName, preset.Latitude, preset.Longitude);

        await Task.WhenAll(
            SpoofWindowsLocationServiceAsync(preset, logger),
            Task.Run(() => SpoofBrowserGeolocationPolicy(preset, logger)),
            Task.Run(() => DisableWifiGeolocation(logger)),
            Task.Run(() => SpoofDefaultLocation(preset, logger))
        );

        logger.LogInformation("[LOC] ✅ All location vectors spoofed to: {Location}", preset.DisplayName);
    }

    private static async Task SpoofWindowsLocationServiceAsync(LocationPreset preset, ILogger logger)
    {
        await ScheduledTaskElevator.RunAsAsync(() =>
        {
            const string locationPath = @"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors";
            using (var key = Registry.LocalMachine.CreateSubKey(locationPath))
            {
                key?.SetValue("DisableLocation", 1, RegistryValueKind.DWord);
                key?.SetValue("DisableLocationScripting", 1, RegistryValueKind.DWord);
                key?.SetValue("DisableWindowsLocationProvider", 1, RegistryValueKind.DWord);
                key?.SetValue("DisableSensors", 1, RegistryValueKind.DWord);
            }

            const string defaultLocPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}";
            using (var locKey = Registry.LocalMachine.CreateSubKey(defaultLocPath))
            {
                locKey?.SetValue("SensorPermissionState", 0, RegistryValueKind.DWord);
            }

            const string platformPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Location\Defaults";
            using (var platformKey = Registry.LocalMachine.CreateSubKey(platformPath))
            {
                platformKey?.SetValue("Latitude", preset.Latitude.ToString("F6"), RegistryValueKind.String);
                platformKey?.SetValue("Longitude", preset.Longitude.ToString("F6"), RegistryValueKind.String);
                platformKey?.SetValue("Altitude", preset.Altitude.ToString("F2"), RegistryValueKind.String);
                platformKey?.SetValue("HorizontalAccuracy", "1000", RegistryValueKind.String);
            }
        });

        logger.LogInformation("[LOC] ✅ Windows Location Service disabled & default coords set to ({Lat},{Lon})", preset.Latitude, preset.Longitude);
    }

    private static void SpoofBrowserGeolocationPolicy(LocationPreset preset, ILogger logger)
    {
        string[] browserPaths = new[]
        {
            @"SOFTWARE\Policies\Microsoft\Edge",
            @"SOFTWARE\Policies\Google\Chrome",
            @"SOFTWARE\Policies\BraveSoftware\Brave",
            @"SOFTWARE\Policies\Chromium"
        };

        foreach (var path in browserPaths)
        {
            using var key = Registry.LocalMachine.CreateSubKey(path);
            key?.SetValue("DefaultGeolocationSetting", 2, RegistryValueKind.DWord);
            key?.SetValue("SensorsAllowedForUrls", "", RegistryValueKind.String);
            key?.SetValue("SensorsBlockedForUrls", "*", RegistryValueKind.String);
        }

        logger.LogInformation("[LOC] ✅ Browser geolocation API blocked across Chromium browsers.");
    }

    public static string GetVpnAlignmentRecommendation(LocationPreset preset)
    {
        return preset.Id switch
        {
            "REYKJAVIK"  => "Connect to: Mullvad Iceland / ProtonVPN Iceland server",
            "ZURICH"     => "Connect to: Mullvad Switzerland / ProtonVPN Switzerland server",
            "OSLO"       => "Connect to: Mullvad Norway / ProtonVPN Norway server",
            "AMSTERDAM"  => "Connect to: Mullvad Netherlands / ProtonVPN Netherlands server",
            "TORONTO"    => "Connect to: Mullvad Canada / ProtonVPN Canada server",
            "SINGAPORE"  => "Connect to: Mullvad Singapore / ProtonVPN Singapore server",
            "TOKYO"      => "Connect to: Mullvad Japan / ProtonVPN Japan server",
            _            => "Connect to a VPN server in the same country as your spoofed location"
        };
    }

    private static void DisableWifiGeolocation(ILogger logger)
    {
        const string wifiSensePath = @"SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config";
        using (var wifiKey = Registry.LocalMachine.CreateSubKey(wifiSensePath))
        {
            wifiKey?.SetValue("AutoConnectAllowedOEM", 0, RegistryValueKind.DWord);
        }

        RunProcess("netsh", "wlan set autoconfig enabled=no interface=\"Wi-Fi\"");

        const string wifiLocPath = @"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors";
        using (var wifiLocKey = Registry.LocalMachine.CreateSubKey(wifiLocPath))
        {
            wifiLocKey?.SetValue("DisableWindowsLocationProvider", 1, RegistryValueKind.DWord);
        }

        const string nlaPath = @"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet";
        using (var nlaKey = Registry.LocalMachine.OpenSubKey(nlaPath, writable: true))
        {
            nlaKey?.SetValue("EnableActiveProbing", 0, RegistryValueKind.DWord);
        }

        logger.LogInformation("[LOC] ✅ Wi-Fi geolocation disabled (BSSID scanning + Wi-Fi Sense killed)");
    }

    private static void SpoofDefaultLocation(LocationPreset preset, ILogger logger)
    {
        RunProcess("tzutil.exe", $"/s \"{preset.Timezone}\"");
        logger.LogInformation("[LOC] ✅ Timezone aligned to spoofed location: {TZ}", preset.Timezone);
    }

    public static bool VerifyLocationDisabled()
    {
        var val = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors")?.GetValue("DisableLocation");
        return val is int i && i == 1;
    }

    public static bool VerifyBrowserGeoBlocked()
    {
        var val = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Edge")?.GetValue("DefaultGeolocationSetting");
        return val is int i && i == 2;
    }

    public static bool VerifySmhnrDisabled()
    {
        var val = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient")?.GetValue("DisableSmartNameResolution");
        return val is int i && i == 1;
    }

    private static void RunProcess(string filename, string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = filename,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit();
        }
        catch
        {
        }
    }
}
