using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class RemoteAccessLockdownProtection : IProtection
{
    private const string RdpRegPath = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    private const string RemoteAssistanceRegPath = @"SYSTEM\CurrentControlSet\Control\Remote Assistance";
    private const string RemoteAssistancePolicyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    private const string RemoteRegistryServiceRegPath = @"SYSTEM\CurrentControlSet\Services\RemoteRegistry";
    private const string WinRmServiceRegPath = @"SYSTEM\CurrentControlSet\Services\WinRM";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";

    private const string RemoteAccessSentinelVal = "RemoteAccessDisabled";
    private const string RemoteRegistryServiceName = "RemoteRegistry";
    private const string WinRmServiceName = "WinRM";

    public string Id => "antirat_remote_access";
    public string Name => "Disable RDP, Remote Assistance, RemoteRegistry & WinRM";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int rdpDeny = 0;
            using (var key = Registry.LocalMachine.OpenSubKey(RdpRegPath))
            {
                if (key?.GetValue("fDenyTSConnections") is int val) rdpDeny = val;
            }

            int allowHelp = 1;
            using (var key = Registry.LocalMachine.OpenSubKey(RemoteAssistanceRegPath))
            {
                if (key?.GetValue("AllowToGetHelp") is int val) allowHelp = val;
            }
            using (var polKey = Registry.LocalMachine.OpenSubKey(RemoteAssistancePolicyPath))
            {
                if (polKey?.GetValue("fAllowToGetHelp") is int polVal && polVal == 0)
                {
                    allowHelp = 0;
                }
            }

            int remoteRegStart = -1;
            using (var key = Registry.LocalMachine.OpenSubKey(RemoteRegistryServiceRegPath))
            {
                if (key?.GetValue("Start") is int val) remoteRegStart = val;
            }

            int winRmStart = -1;
            using (var key = Registry.LocalMachine.OpenSubKey(WinRmServiceRegPath))
            {
                if (key?.GetValue("Start") is int val) winRmStart = val;
            }

            bool rdpBlocked = (rdpDeny == 1);
            bool remoteAssistDisabled = (allowHelp == 0);
            bool remoteRegDisabled = (remoteRegStart == 4 || remoteRegStart == -1);
            bool winRmDisabled = (winRmStart == 4 || winRmStart == -1);

            bool isProtected = rdpBlocked && remoteAssistDisabled && remoteRegDisabled && winRmDisabled;

            string details = $"RDP: {(rdpBlocked ? "Blocked" : "Open")} | " +
                             $"RemoteAssist: {(remoteAssistDisabled ? "Off" : "On")} | " +
                             $"RemoteReg: {(remoteRegDisabled ? "Disabled" : "Active")} | " +
                             $"WinRM: {(winRmDisabled ? "Disabled" : "Active")}";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking remote access status: {ex.Message}");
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

                    // Step 1: Backup registry paths before modifying
                    try { BackupManager.SaveValue(RdpRegPath, "fDenyTSConnections"); } catch { }
                    try { BackupManager.SaveValue(RemoteAssistanceRegPath, "AllowToGetHelp"); } catch { }
                    try { BackupManager.SaveValue(RemoteAssistancePolicyPath, "fAllowToGetHelp"); } catch { }
                    try { BackupManager.SaveValue(RemoteRegistryServiceRegPath, "Start"); } catch { }
                    try { BackupManager.SaveValue(WinRmServiceRegPath, "Start"); } catch { }

                    // Step 2: Block RDP
                    using (var rdpKey = Registry.LocalMachine.CreateSubKey(RdpRegPath, writable: true))
                    {
                        rdpKey?.SetValue("fDenyTSConnections", 1, RegistryValueKind.DWord);
                        messages.Add("RDP disabled (fDenyTSConnections=1)");
                    }

                    // Step 3: Block Remote Assistance (both Control and Policy paths)
                    using (var raKey = Registry.LocalMachine.CreateSubKey(RemoteAssistanceRegPath, writable: true))
                    {
                        raKey?.SetValue("AllowToGetHelp", 0, RegistryValueKind.DWord);
                    }

                    using (var raPolKey = Registry.LocalMachine.CreateSubKey(RemoteAssistancePolicyPath, writable: true))
                    {
                        raPolKey?.SetValue("fAllowToGetHelp", 0, RegistryValueKind.DWord);
                        messages.Add("Remote Assistance disabled (AllowToGetHelp=0, fAllowToGetHelp=0)");
                    }

                    // Step 4: Stop and disable RemoteRegistry service
                    try
                    {
                        using var sc = new ServiceController(RemoteRegistryServiceName);
                        if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                        {
                            sc.Stop();
                            try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } catch { }
                        }
                    }
                    catch (InvalidOperationException) { }

                    using (var rrKey = Registry.LocalMachine.OpenSubKey(RemoteRegistryServiceRegPath, writable: true))
                    {
                        if (rrKey != null)
                        {
                            rrKey.SetValue("Start", 4, RegistryValueKind.DWord);
                            messages.Add("RemoteRegistry stopped and disabled");
                        }
                    }

                    // Step 5: Stop and disable WinRM service
                    try
                    {
                        using var sc = new ServiceController(WinRmServiceName);
                        if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                        {
                            sc.Stop();
                            try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } catch { }
                        }
                    }
                    catch (InvalidOperationException) { }

                    using (var winrmKey = Registry.LocalMachine.OpenSubKey(WinRmServiceRegPath, writable: true))
                    {
                        if (winrmKey != null)
                        {
                            winrmKey.SetValue("Start", 4, RegistryValueKind.DWord);
                            messages.Add("WinRM stopped and disabled");
                        }
                    }

                    // Step 6: Add firewall block rule for RDP port 3389
                    var (fwCode, _, _) = ProcessRunner.Run(
                        "netsh.exe",
                        "advfirewall firewall add rule name=\"AEGIS_BLOCK_RDP_IN\" dir=in action=block protocol=TCP localport=3389",
                        15000);

                    if (fwCode == 0)
                    {
                        messages.Add("Firewall rule AEGIS_BLOCK_RDP_IN added");
                    }
                    else
                    {
                        messages.Add("Firewall rule failed (non-fatal)");
                    }

                    // Step 7: Mark Aegis State Sentinel
                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(RemoteAccessSentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok(
                        "Remote access attack surface eliminated. " + string.Join("; ", messages));
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying remote access configuration. Administrator privileges required.", ex);
            }
            catch (InvalidOperationException ex)
            {
                return ProtectionResult.Fail($"Service interaction failed: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling remote access: {ex.Message}", ex);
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
                    // Step 1: Restore registry values
                    try { BackupManager.RestoreValue(RdpRegPath, "fDenyTSConnections"); } catch { }
                    try { BackupManager.RestoreValue(RemoteAssistanceRegPath, "AllowToGetHelp"); } catch { }
                    
                    try 
                    { 
                        if (BackupManager.GetBackupValue(RemoteAssistancePolicyPath, "fAllowToGetHelp") == null)
                        {
                            using var polKey = Registry.LocalMachine.OpenSubKey(RemoteAssistancePolicyPath, writable: true);
                            polKey?.DeleteValue("fAllowToGetHelp", throwOnMissingValue: false);
                        }
                        else
                        {
                            BackupManager.RestoreValue(RemoteAssistancePolicyPath, "fAllowToGetHelp"); 
                        }
                    } catch { }

                    try { BackupManager.RestoreValue(RemoteRegistryServiceRegPath, "Start"); } catch { }
                    try { BackupManager.RestoreValue(WinRmServiceRegPath, "Start"); } catch { }

                    // Step 2: Restart RemoteRegistry if restored to Auto/Manual
                    try
                    {
                        using var rrKey = Registry.LocalMachine.OpenSubKey(RemoteRegistryServiceRegPath);
                        if (rrKey?.GetValue("Start") is int startVal && (startVal == 2 || startVal == 3))
                        {
                            using var sc = new ServiceController(RemoteRegistryServiceName);
                            if (sc.Status == ServiceControllerStatus.Stopped)
                            {
                                sc.Start();
                                try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15)); } catch { }
                            }
                        }
                    }
                    catch { }

                    // Step 3: Restart WinRM if restored to Auto/Manual
                    try
                    {
                        using var winrmKey = Registry.LocalMachine.OpenSubKey(WinRmServiceRegPath);
                        if (winrmKey?.GetValue("Start") is int startVal && (startVal == 2 || startVal == 3))
                        {
                            using var sc = new ServiceController(WinRmServiceName);
                            if (sc.Status == ServiceControllerStatus.Stopped)
                            {
                                sc.Start();
                                try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15)); } catch { }
                            }
                        }
                    }
                    catch { }

                    // Step 4: Remove firewall rule
                    ProcessRunner.Run("netsh.exe", "advfirewall firewall delete rule name=\"AEGIS_BLOCK_RDP_IN\"", 15000);

                    // Step 5: Remove sentinel
                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(RemoteAccessSentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok("Remote access services restored to previous state.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting remote access settings. Administrator privileges required.", ex);
            }
            catch (InvalidOperationException ex)
            {
                return ProtectionResult.Fail($"Service interaction failed: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting remote access: {ex.Message}", ex);
            }
        });
    }
}
