using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class LlmnrNetBiosProtection : IProtection
{
    private const string DnsClientPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
    private const string NetBtParamsPath = @"SYSTEM\CurrentControlSet\Services\NetBT\Parameters";
    private const string NetBtInterfacesBasePath = @"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";

    public string Id => "network_llmnr_netbios";
    public string Name => "Disable LLMNR & NetBIOS Broadcast Protocols";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            // A) Check LLMNR Group Policy
            bool llmnrDisabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(DnsClientPolicyPath))
            {
                llmnrDisabled = key?.GetValue("EnableMulticast") is int m && m == 0;
            }

            // B) Check NetBIOS Global NodeType (2 = P-Node)
            bool nodeTypePNode = false;
            using (var key = Registry.LocalMachine.OpenSubKey(NetBtParamsPath))
            {
                nodeTypePNode = key?.GetValue("NodeType") is int n && n == 2;
            }

            // C) Check NetBIOS per-adapter options
            int totalAdapters = 0;
            int disabledAdapters = 0;

            using (var baseKey = Registry.LocalMachine.OpenSubKey(NetBtInterfacesBasePath))
            {
                if (baseKey != null)
                {
                    string[] subkeyNames = baseKey.GetSubKeyNames();
                    totalAdapters = subkeyNames.Length;

                    foreach (var subkeyName in subkeyNames)
                    {
                        using var adapterKey = baseKey.OpenSubKey(subkeyName);
                        if (adapterKey?.GetValue("NetbiosOptions") is int opt && opt == 2)
                        {
                            disabledAdapters++;
                        }
                    }
                }
            }

            bool adaptersProtected = totalAdapters == 0 || (disabledAdapters == totalAdapters);
            bool isProtected = llmnrDisabled && nodeTypePNode && adaptersProtected;

            string details = $"LLMNR: {(llmnrDisabled ? "Disabled (0)" : "Enabled")} | " +
                             $"NodeType: {(nodeTypePNode ? "P-Node (2)" : "Default/B-Node")} | " +
                             $"NetBIOS Adapters: {disabledAdapters}/{totalAdapters} disabled";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking LLMNR/NetBIOS status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                // A) Disable LLMNR via Group Policy
                BackupManager.SaveValue(DnsClientPolicyPath, "EnableMulticast");
                using (var key = Registry.LocalMachine.CreateSubKey(DnsClientPolicyPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{DnsClientPolicyPath}");
                    }
                    key.SetValue("EnableMulticast", 0, RegistryValueKind.DWord);
                }
                messages.Add("LLMNR disabled (EnableMulticast=0)");

                // B) Set NetBIOS Global NodeType to P-Node (2)
                BackupManager.SaveValue(NetBtParamsPath, "NodeType");
                using (var key = Registry.LocalMachine.CreateSubKey(NetBtParamsPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{NetBtParamsPath}");
                    }
                    key.SetValue("NodeType", 2, RegistryValueKind.DWord);
                }
                messages.Add("NetBIOS NodeType set to P-Node (2)");

                // C) Disable NetBIOS on all network adapter interfaces (Tcpip_{GUID} subkeys)
                int modifiedAdapters = 0;
                using (var baseKey = Registry.LocalMachine.OpenSubKey(NetBtInterfacesBasePath, writable: true) ??
                                     Registry.LocalMachine.CreateSubKey(NetBtInterfacesBasePath, writable: true))
                {
                    if (baseKey != null)
                    {
                        foreach (var subkeyName in baseKey.GetSubKeyNames())
                        {
                            try
                            {
                                string fullSubkeyPath = $@"{NetBtInterfacesBasePath}\{subkeyName}";
                                BackupManager.SaveValue(fullSubkeyPath, "NetbiosOptions");

                                using var adapterKey = baseKey.OpenSubKey(subkeyName, writable: true) ??
                                                       baseKey.CreateSubKey(subkeyName, writable: true);
                                if (adapterKey != null)
                                {
                                    adapterKey.SetValue("NetbiosOptions", 2, RegistryValueKind.DWord);
                                    modifiedAdapters++;
                                }
                            }
                            catch { }
                        }
                    }
                }
                messages.Add($"NetBIOS disabled on {modifiedAdapters} adapter interfaces (NetbiosOptions=2)");

                return ProtectionResult.Ok($"LLMNR & NetBIOS broadcast protocols disabled: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying LLMNR/NetBIOS registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying LLMNR/NetBIOS protection: {ex.Message}", ex);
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

                // A) Revert LLMNR
                var llmnrBackup = BackupManager.GetBackupValue(DnsClientPolicyPath, "EnableMulticast");
                if (llmnrBackup == null)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(DnsClientPolicyPath, writable: true);
                    key?.DeleteValue("EnableMulticast", throwOnMissingValue: false);
                }
                else
                {
                    BackupManager.RestoreValue(DnsClientPolicyPath, "EnableMulticast");
                }
                messages.Add("LLMNR policy restored");

                // B) Revert NetBIOS Global NodeType
                var nodeBackup = BackupManager.GetBackupValue(NetBtParamsPath, "NodeType");
                if (nodeBackup == null)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(NetBtParamsPath, writable: true);
                    key?.DeleteValue("NodeType", throwOnMissingValue: false);
                }
                else
                {
                    BackupManager.RestoreValue(NetBtParamsPath, "NodeType");
                }
                messages.Add("NodeType policy restored");

                // C) Revert NetBIOS per-adapter to DHCP default (0)
                int revertedAdapters = 0;
                using (var baseKey = Registry.LocalMachine.OpenSubKey(NetBtInterfacesBasePath, writable: true))
                {
                    if (baseKey != null)
                    {
                        foreach (var subkeyName in baseKey.GetSubKeyNames())
                        {
                            try
                            {
                                string fullSubkeyPath = $@"{NetBtInterfacesBasePath}\{subkeyName}";
                                var backup = BackupManager.GetBackupValue(fullSubkeyPath, "NetbiosOptions");
                                using var adapterKey = baseKey.OpenSubKey(subkeyName, writable: true);
                                if (adapterKey != null)
                                {
                                    if (backup == null)
                                    {
                                        adapterKey.SetValue("NetbiosOptions", 0, RegistryValueKind.DWord);
                                    }
                                    else
                                    {
                                        BackupManager.RestoreValue(fullSubkeyPath, "NetbiosOptions");
                                    }
                                    revertedAdapters++;
                                }
                            }
                            catch { }
                        }
                    }
                }
                messages.Add($"NetBIOS restored on {revertedAdapters} adapter interfaces");

                return ProtectionResult.Ok($"LLMNR & NetBIOS reverted to Windows defaults: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting LLMNR/NetBIOS registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting LLMNR/NetBIOS protection: {ex.Message}", ex);
            }
        });
    }
}
