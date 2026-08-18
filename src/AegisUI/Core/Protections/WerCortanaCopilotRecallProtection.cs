using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class WerCortanaCopilotRecallProtection : IProtection
{
    private const string WerPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting";
    private const string WerServicePath = @"SYSTEM\CurrentControlSet\Services\WerSvc";
    private const string SearchPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\Windows Search";
    private const string CopilotPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot";
    private const string AiPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\WindowsAI";

    private const string ExplorerAdvHkcuPath = @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
    private const string WindowsAiHkcuPath = @"Software\Policies\Microsoft\Windows\WindowsAI";
    private const string ExplorerPolicyHkcuPath = @"Software\Policies\Microsoft\Windows\Explorer";

    private static readonly string[] RecallTasks =
    {
        @"\Microsoft\Windows\WindowsAI\CreateSavedNetworkCapture",
        @"\Microsoft\Windows\WindowsAI\PeriodicSavedNetworkCapture"
    };

    public string Id => "telemetry_wer_cortana_copilot_recall";
    public string Name => "Disable WER, Cortana, Copilot & Recall AI";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            var detailsList = new List<string>();
            bool allProtected = true;

            // A) Windows Error Reporting (HKLM)
            bool werDisabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(WerPolicyPath))
            {
                werDisabled = key?.GetValue("Disabled") is int d && d == 1;
            }

            bool werSvcDisabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(WerServicePath))
            {
                werSvcDisabled = key?.GetValue("Start") is int s && s == 4;
            }

            if (werDisabled && werSvcDisabled)
            {
                detailsList.Add("WER: Disabled (Policy=1, Svc=4)");
            }
            else
            {
                detailsList.Add("WER: Enabled");
                allProtected = false;
            }

            // B) Cortana & Search (HKLM)
            bool cortanaDisabled = false;
            bool cloudSearchDisabled = false;
            bool cortanaConsentZero = false;
            using (var key = Registry.LocalMachine.OpenSubKey(SearchPolicyPath))
            {
                cortanaDisabled = key?.GetValue("AllowCortana") is int c && c == 0;
                cloudSearchDisabled = key?.GetValue("AllowCloudSearch") is int cs && cs == 0;
                cortanaConsentZero = key?.GetValue("CortanaConsent") is int cc && cc == 0;
            }

            if (cortanaDisabled && cloudSearchDisabled && cortanaConsentZero)
            {
                detailsList.Add("Cortana: Disabled (Allow=0, Cloud=0, Consent=0)");
            }
            else
            {
                detailsList.Add("Cortana: Enabled");
                allProtected = false;
            }

            // C) Copilot (HKLM & HKCU) & Copilot Button (HKCU)
            bool copilotHklm = false;
            using (var key = Registry.LocalMachine.OpenSubKey(CopilotPolicyPath))
            {
                copilotHklm = key?.GetValue("TurnOffWindowsCopilot") is int cp && cp == 1;
            }

            bool copilotHkcu = false;
            using (var key = Registry.CurrentUser.OpenSubKey(CopilotPolicyPath))
            {
                copilotHkcu = key?.GetValue("TurnOffWindowsCopilot") is int cp && cp == 1;
            }

            bool copilotBtnHidden = false;
            using (var key = Registry.CurrentUser.OpenSubKey(ExplorerAdvHkcuPath))
            {
                copilotBtnHidden = key?.GetValue("ShowCopilotButton") is int btn && btn == 0;
            }

            if (copilotHklm && copilotHkcu && copilotBtnHidden)
            {
                detailsList.Add("Copilot: Disabled (HKLM+HKCU, Button=0)");
            }
            else
            {
                detailsList.Add("Copilot: Enabled");
                allProtected = false;
            }

            // D) Windows Recall AI (HKLM & HKCU)
            bool recallHklmDisabled = false;
            bool recallEnablementBlocked = false;
            bool recallSnapshotsKilled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AiPolicyPath))
            {
                recallHklmDisabled = key?.GetValue("DisableAIDataAnalysis") is int ai && ai == 1;
                recallEnablementBlocked = key?.GetValue("AllowRecallEnablement") is int re && re == 0;
                recallSnapshotsKilled = key?.GetValue("TurnOffSavingSnapshots") is int ss && ss == 1;
            }

            bool recallHkcuDisabled = false;
            using (var key = Registry.CurrentUser.OpenSubKey(WindowsAiHkcuPath))
            {
                recallHkcuDisabled = key?.GetValue("DisableAIDataAnalysis") is int ai && ai == 1;
            }

            if (recallHklmDisabled && recallEnablementBlocked && recallSnapshotsKilled && recallHkcuDisabled)
            {
                detailsList.Add("Recall: Disabled (HKLM+HKCU, Snapshots=Off)");
            }
            else
            {
                detailsList.Add("Recall: Enabled");
                allProtected = false;
            }

            // E) Search Box Suggestions (HKCU)
            bool searchSuggestionsBlocked = false;
            using (var key = Registry.CurrentUser.OpenSubKey(ExplorerPolicyHkcuPath))
            {
                searchSuggestionsBlocked = key?.GetValue("DisableSearchBoxSuggestions") is int sbs && sbs == 1;
            }

            if (searchSuggestionsBlocked)
            {
                detailsList.Add("SearchBoxSuggestions: Disabled");
            }
            else
            {
                detailsList.Add("SearchBoxSuggestions: Enabled");
                allProtected = false;
            }

            string details = string.Join(" | ", detailsList);
            return new ProtectionStatus(allProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                // A) WER (HKLM)
                BackupManager.SaveValue(WerPolicyPath, "Disabled");
                BackupManager.SaveValue(WerPolicyPath, "DontSendAdditionalData");
                BackupManager.SaveValue(WerServicePath, "Start");

                using (var key = Registry.LocalMachine.CreateSubKey(WerPolicyPath, writable: true))
                {
                    key?.SetValue("Disabled", 1, RegistryValueKind.DWord);
                    key?.SetValue("DontSendAdditionalData", 1, RegistryValueKind.DWord);
                }

                try
                {
                    using var sc = new ServiceController("WerSvc");
                    if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                    {
                        sc.Stop();
                        try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10)); } catch { }
                    }
                }
                catch { }

                using (var key = Registry.LocalMachine.CreateSubKey(WerServicePath, writable: true))
                {
                    key?.SetValue("Start", 4, RegistryValueKind.DWord);
                }
                messages.Add("WER disabled & WerSvc stopped");

                // B) Cortana & Search (HKLM)
                BackupManager.SaveValue(SearchPolicyPath, "AllowCortana");
                BackupManager.SaveValue(SearchPolicyPath, "AllowCloudSearch");
                BackupManager.SaveValue(SearchPolicyPath, "ConnectedSearchUseWeb");
                BackupManager.SaveValue(SearchPolicyPath, "CortanaConsent");

                using (var key = Registry.LocalMachine.CreateSubKey(SearchPolicyPath, writable: true))
                {
                    key?.SetValue("AllowCortana", 0, RegistryValueKind.DWord);
                    key?.SetValue("AllowCloudSearch", 0, RegistryValueKind.DWord);
                    key?.SetValue("ConnectedSearchUseWeb", 0, RegistryValueKind.DWord);
                    key?.SetValue("CortanaConsent", 0, RegistryValueKind.DWord);
                }
                messages.Add("Cortana & CloudSearch blocked");

                // C) Copilot Policies & Button
                BackupManager.SaveValue(CopilotPolicyPath, "TurnOffWindowsCopilot");
                using (var key = Registry.LocalMachine.CreateSubKey(CopilotPolicyPath, writable: true))
                {
                    key?.SetValue("TurnOffWindowsCopilot", 1, RegistryValueKind.DWord);
                }
                using (var key = Registry.CurrentUser.CreateSubKey(CopilotPolicyPath, writable: true))
                {
                    key?.SetValue("TurnOffWindowsCopilot", 1, RegistryValueKind.DWord);
                }

                BackupManager.SaveHkcuValue(ExplorerAdvHkcuPath, "ShowCopilotButton");
                using (var key = Registry.CurrentUser.CreateSubKey(ExplorerAdvHkcuPath, writable: true))
                {
                    key?.SetValue("ShowCopilotButton", 0, RegistryValueKind.DWord);
                }
                messages.Add("Copilot turned off & taskbar button hidden");

                // D) Windows Recall AI (HKLM & HKCU)
                BackupManager.SaveValue(AiPolicyPath, "DisableAIDataAnalysis");
                BackupManager.SaveValue(AiPolicyPath, "AllowRecallEnablement");
                BackupManager.SaveValue(AiPolicyPath, "TurnOffSavingSnapshots");

                using (var key = Registry.LocalMachine.CreateSubKey(AiPolicyPath, writable: true))
                {
                    key?.SetValue("DisableAIDataAnalysis", 1, RegistryValueKind.DWord);
                    key?.SetValue("AllowRecallEnablement", 0, RegistryValueKind.DWord);
                    key?.SetValue("TurnOffSavingSnapshots", 1, RegistryValueKind.DWord);
                }

                BackupManager.SaveHkcuValue(WindowsAiHkcuPath, "DisableAIDataAnalysis");
                using (var key = Registry.CurrentUser.CreateSubKey(WindowsAiHkcuPath, writable: true))
                {
                    key?.SetValue("DisableAIDataAnalysis", 1, RegistryValueKind.DWord);
                }

                foreach (var task in RecallTasks)
                {
                    ProcessRunner.Run("schtasks.exe", $"/Change /TN \"{task}\" /Disable", 15000);
                }
                messages.Add("Recall AI snapshot capture & enablement disabled (HKLM+HKCU)");

                // E) Search Box Suggestions (HKCU)
                BackupManager.SaveHkcuValue(ExplorerPolicyHkcuPath, "DisableSearchBoxSuggestions");
                using (var key = Registry.CurrentUser.CreateSubKey(ExplorerPolicyHkcuPath, writable: true))
                {
                    key?.SetValue("DisableSearchBoxSuggestions", 1, RegistryValueKind.DWord);
                }
                messages.Add("Search box suggestions disabled");

                return ProtectionResult.Ok($"AI & Reporting hardened successfully: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying AI/Reporting registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying protection: {ex.Message}", ex);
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

                // A) WER
                RestoreOrDelete(WerPolicyPath, "Disabled");
                RestoreOrDelete(WerPolicyPath, "DontSendAdditionalData");

                object? werSvcBackup = BackupManager.GetBackupValue(WerServicePath, "Start");
                if (werSvcBackup is int sVal)
                {
                    BackupManager.RestoreValue(WerServicePath, "Start");
                }
                else
                {
                    using var key = Registry.LocalMachine.OpenSubKey(WerServicePath, writable: true);
                    key?.SetValue("Start", 3, RegistryValueKind.DWord); // 3 = Manual
                }
                messages.Add("WER restored to stock/manual");

                // B) Cortana & Search (HKLM)
                RestoreOrDelete(SearchPolicyPath, "AllowCortana");
                RestoreOrDelete(SearchPolicyPath, "AllowCloudSearch");
                RestoreOrDelete(SearchPolicyPath, "ConnectedSearchUseWeb");
                RestoreOrDelete(SearchPolicyPath, "CortanaConsent");
                messages.Add("Cortana policies restored");

                // C) Copilot Policies & Button
                RestoreOrDelete(CopilotPolicyPath, "TurnOffWindowsCopilot");
                RestoreOrDeleteHkcu(CopilotPolicyPath, "TurnOffWindowsCopilot");
                RestoreOrDeleteHkcu(ExplorerAdvHkcuPath, "ShowCopilotButton");
                messages.Add("Copilot policies & button setting restored");

                // D) Windows Recall (HKLM & HKCU)
                RestoreOrDelete(AiPolicyPath, "DisableAIDataAnalysis");
                RestoreOrDelete(AiPolicyPath, "AllowRecallEnablement");
                RestoreOrDelete(AiPolicyPath, "TurnOffSavingSnapshots");
                RestoreOrDeleteHkcu(WindowsAiHkcuPath, "DisableAIDataAnalysis");

                foreach (var task in RecallTasks)
                {
                    ProcessRunner.Run("schtasks.exe", $"/Change /TN \"{task}\" /Enable", 15000);
                }
                messages.Add("Recall AI policies restored");

                // E) Search Box Suggestions (HKCU)
                RestoreOrDeleteHkcu(ExplorerPolicyHkcuPath, "DisableSearchBoxSuggestions");
                messages.Add("Search box suggestions policy restored");

                return ProtectionResult.Ok($"AI & Reporting reverted to Windows defaults: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting AI/Reporting registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting protection: {ex.Message}", ex);
            }
        });
    }

    private static void RestoreOrDelete(string path, string val)
    {
        var backup = BackupManager.GetBackupValue(path, val);
        if (backup == null)
        {
            using var key = Registry.LocalMachine.OpenSubKey(path, writable: true);
            key?.DeleteValue(val, throwOnMissingValue: false);
        }
        else
        {
            BackupManager.RestoreValue(path, val);
        }
    }

    private static void RestoreOrDeleteHkcu(string path, string val)
    {
        var backup = BackupManager.GetHkcuBackupValue(path, val);
        if (backup == null)
        {
            using var key = Registry.CurrentUser.OpenSubKey(path, writable: true);
            key?.DeleteValue(val, throwOnMissingValue: false);
        }
        else
        {
            BackupManager.RestoreHkcuValue(path, val);
        }
    }
}
