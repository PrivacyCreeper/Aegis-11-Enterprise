using System.Diagnostics;

namespace AegisSvc.Modules;

/// <summary>
/// Removes Windows 11 AppX bloatware packages and disables provisioned package reinstallation.
/// Targets Microsoft-curated list of privacy-invasive and telemetry-linked packages.
/// </summary>
public static class DebloatEngine
{
    private static readonly string[] BloatwarePackages = new[]
    {
        // Microsoft telemetry / advertising
        "Microsoft.549981C3F5F10",           // Cortana
        "Microsoft.BingNews",
        "Microsoft.BingWeather",
        "Microsoft.BingFinance",
        "Microsoft.BingSports",
        "Microsoft.BingSearch",
        "Microsoft.GamingApp",
        "Microsoft.GetHelp",
        "Microsoft.Getstarted",
        "Microsoft.MicrosoftOfficeHub",
        "Microsoft.MicrosoftSolitaireCollection",
        "Microsoft.MicrosoftStickyNotes",
        "Microsoft.MixedReality.Portal",
        "Microsoft.People",
        "Microsoft.PowerAutomateDesktop",
        "Microsoft.SkypeApp",
        "Microsoft.Teams",
        "Microsoft.Todo",
        "Microsoft.WindowsAlarms",
        "Microsoft.WindowsFeedbackHub",
        "Microsoft.WindowsMaps",
        "Microsoft.WindowsSoundRecorder",
        "Microsoft.Xbox.TCUI",
        "Microsoft.XboxApp",
        "Microsoft.XboxGameOverlay",
        "Microsoft.XboxGamingOverlay",
        "Microsoft.XboxIdentityProvider",
        "Microsoft.XboxSpeechToTextOverlay",
        "Microsoft.YourPhone",
        "Microsoft.ZuneMusic",
        "Microsoft.ZuneVideo",
        "MicrosoftCorporationII.MicrosoftFamily",
        "MicrosoftCorporationII.QuickAssist",
        // Third-party OEM bloat
        "SpotifyAB.SpotifyMusic",
        "Disney.37853FC22B2CE",
        "Amazon.com.Amazon",
        "BytedanceInd.ClipNow",
        "CandyCrush*",
        "king.com*",
        "7EE7776C.LinkedInforWindows"
    };

    public static void RemoveBloatwarePackages()
    {
        // Remove installed packages for all users
        foreach (var pkg in BloatwarePackages)
        {
            RemoveAppxPackage(pkg);
        }

        // Remove provisioned packages (prevents reinstall after new user creation / OEM reset)
        RemoveAllProvisionedPackages();

        // Disable Windows Recall (AI screenshot history) via registry
        DisableWindowsRecall();

        // Disable Windows Copilot
        DisableWindowsCopilot();
    }

    private static void RemoveAppxPackage(string packageName)
    {
        // Handles wildcard names via PowerShell
        string script = $"Get-AppxPackage -Name \"{packageName}\" -AllUsers | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue";
        RunPowerShell(script);
    }

    private static void RemoveAllProvisionedPackages()
    {
        // Remove all provisioned AppX packages matching our list
        foreach (var pkg in BloatwarePackages)
        {
            string script = $"Get-AppxProvisionedPackage -Online | Where-Object DisplayName -Like \"{pkg}\" | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue";
            RunPowerShell(script);
        }
    }

    private static void DisableWindowsRecall()
    {
        // Disable Windows Recall (Copilot+ AI screenshot history)
        RunPowerShell("Disable-WindowsOptionalFeature -Online -FeatureName 'Recall' -NoRestart -ErrorAction SilentlyContinue");

        // Registry enforcement
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WindowsAI");
            key?.SetValue("DisableAIDataAnalysis", 1, Microsoft.Win32.RegistryValueKind.DWord);
            key?.SetValue("AllowRecallEnablement", 0, Microsoft.Win32.RegistryValueKind.DWord);
        }
        catch { }
    }

    private static void DisableWindowsCopilot()
    {
        try
        {
            // User policy key
            using var userKey = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(@"Software\Policies\Microsoft\Windows\WindowsCopilot");
            userKey?.SetValue("TurnOffWindowsCopilot", 1, Microsoft.Win32.RegistryValueKind.DWord);

            // Machine policy key
            using var machineKey = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot");
            machineKey?.SetValue("TurnOffWindowsCopilot", 1, Microsoft.Win32.RegistryValueKind.DWord);
        }
        catch { }
    }

    private static void RunPowerShell(string script)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit(30000); // 30-second timeout per package
        }
        catch { }
    }
}
