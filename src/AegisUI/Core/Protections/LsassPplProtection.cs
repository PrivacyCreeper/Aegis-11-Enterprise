using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class LsassPplProtection : IProtection
{
    private const string LsaRegPath = @"SYSTEM\CurrentControlSet\Control\Lsa";
    private const string LsaMsvRegPath = @"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0";
    private const string DeviceGuardPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string LsassSentinelVal = "LsassPplEnabled";

    public string Id => "kernel_lsass_ppl";
    public string Name => "LSASS Protected Process Light + Credential Guard + NTLMv1 Block";
    public bool RequiresReboot => true;
    public string RiskLevel => "HIGH";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
            {
                int runAsPpl = 0;
                int runAsPplBoot = 0;
                using (var key = Registry.LocalMachine.OpenSubKey(LsaRegPath))
                {
                    if (key?.GetValue("RunAsPPL") is int ppl) runAsPpl = ppl;
                    if (key?.GetValue("RunAsPPLBoot") is int pplBoot) runAsPplBoot = pplBoot;
                }

                int lsaCfgFlags = 0;
                using (var key = Registry.LocalMachine.OpenSubKey(DeviceGuardPolicyPath))
                {
                    if (key?.GetValue("LsaCfgFlags") is int flags) lsaCfgFlags = flags;
                }

                int blockNtlmv1 = 0;
                using (var key = Registry.LocalMachine.OpenSubKey(LsaMsvRegPath))
                {
                    if (key?.GetValue("BlockNTLMv1SSO") is int ntlm) blockNtlmv1 = ntlm;
                }

                bool pplActive = (runAsPpl == 1 || runAsPplBoot == 1);
                bool credGuardActive = (lsaCfgFlags == 1);
                bool ntlmBlocked = (blockNtlmv1 == 1);

                bool isProtected = pplActive && credGuardActive && ntlmBlocked;

                string details = $"PPL: {(pplActive ? "On (1)" : "Off")} | " +
                                 $"PPLBoot: {(runAsPplBoot == 1 ? "On (1)" : "Off")} | " +
                                 $"CredGuard: {(credGuardActive ? "On (1)" : "Off")} | " +
                                 $"NTLMv1Block: {(ntlmBlocked ? "On (1)" : "Off")}";

                return new ProtectionStatus(isProtected, details);
            });
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking LSASS PPL status: {ex.Message}");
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

                    // Step 1: Backup existing values
                    BackupManager.SaveValue(LsaRegPath, "RunAsPPL");
                    BackupManager.SaveValue(LsaRegPath, "RunAsPPLBoot");
                    BackupManager.SaveValue(DeviceGuardPolicyPath, "EnableVirtualizationBasedSecurity");
                    BackupManager.SaveValue(DeviceGuardPolicyPath, "RequirePlatformSecurityFeatures");
                    BackupManager.SaveValue(DeviceGuardPolicyPath, "HypervisorEnforcedCodeIntegrity");
                    BackupManager.SaveValue(DeviceGuardPolicyPath, "LsaCfgFlags");
                    BackupManager.SaveValue(LsaMsvRegPath, "BlockNTLMv1SSO");

                    // Step 2: Configure LSASS PPL
                    using (var lsaKey = Registry.LocalMachine.CreateSubKey(LsaRegPath, writable: true))
                    {
                        if (lsaKey != null)
                        {
                            lsaKey.SetValue("RunAsPPL", 1, RegistryValueKind.DWord);
                            messages.Add("RunAsPPL=1");

                            try
                            {
                                lsaKey.SetValue("RunAsPPLBoot", 1, RegistryValueKind.DWord);
                                messages.Add("RunAsPPLBoot=1");
                            }
                            catch (UnauthorizedAccessException)
                            {
                                messages.Add("RunAsPPLBoot skipped (requires Secure Boot signing)");
                            }
                        }
                    }

                    // Step 3: Configure Device Guard / Credential Guard
                    using (var dgKey = Registry.LocalMachine.CreateSubKey(DeviceGuardPolicyPath, writable: true))
                    {
                        if (dgKey != null)
                        {
                            dgKey.SetValue("EnableVirtualizationBasedSecurity", 1, RegistryValueKind.DWord);
                            dgKey.SetValue("RequirePlatformSecurityFeatures", 1, RegistryValueKind.DWord);
                            dgKey.SetValue("HypervisorEnforcedCodeIntegrity", 1, RegistryValueKind.DWord);
                            dgKey.SetValue("LsaCfgFlags", 1, RegistryValueKind.DWord);
                            messages.Add("Credential Guard VBS policy enabled (LsaCfgFlags=1)");
                        }
                    }

                    // Step 4: Block NTLMv1 SSO
                    using (var msvKey = Registry.LocalMachine.CreateSubKey(LsaMsvRegPath, writable: true))
                    {
                        if (msvKey != null)
                        {
                            msvKey.SetValue("BlockNTLMv1SSO", 1, RegistryValueKind.DWord);
                            messages.Add("BlockNTLMv1SSO=1");
                        }
                    }

                    // Step 5: Mark Aegis State Sentinel
                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(LsassSentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok(
                        "⚠️ REBOOT REQUIRED (TrustedInstaller privilege): PPL and Credential Guard activate on next restart. " +
                        "NTLMv1 block is effective immediately. Applied: " + string.Join("; ", messages));
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying LSASS/DeviceGuard policies.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying LSASS PPL protection: {ex.Message}", ex);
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
                    // Restore all saved values from BackupManager
                    BackupManager.RestoreValue(LsaRegPath, "RunAsPPL");
                    BackupManager.RestoreValue(LsaRegPath, "RunAsPPLBoot");
                    BackupManager.RestoreValue(DeviceGuardPolicyPath, "EnableVirtualizationBasedSecurity");
                    BackupManager.RestoreValue(DeviceGuardPolicyPath, "RequirePlatformSecurityFeatures");
                    BackupManager.RestoreValue(DeviceGuardPolicyPath, "HypervisorEnforcedCodeIntegrity");
                    BackupManager.RestoreValue(DeviceGuardPolicyPath, "LsaCfgFlags");
                    BackupManager.RestoreValue(LsaMsvRegPath, "BlockNTLMv1SSO");

                    // Remove sentinel
                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(LsassSentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok(
                        "LSASS PPL, Credential Guard, and NTLMv1 block reverted. Reboot required to fully deactivate PPL.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting LSASS PPL protection: {ex.Message}", ex);
            }
        });
    }
}
