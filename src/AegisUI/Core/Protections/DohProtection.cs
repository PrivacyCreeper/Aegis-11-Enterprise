using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class DohProtection : IProtection
{
    private const string DnsClientPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
    private const string DnscacheParamsPath = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";
    private const string DohServersBasePath = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers";

    private static readonly (string Ip, string Host, string Template)[] MullvadServers =
    {
        ("194.242.2.5", "extended.dns.mullvad.net", "https://extended.dns.mullvad.net/dns-query"),
        ("194.242.2.4", "base.dns.mullvad.net", "https://base.dns.mullvad.net/dns-query")
    };

    private static readonly (string Ip, string Host, string Template)[] MullvadServersV6 =
    {
        ("2a07:e340::5", "extended.dns.mullvad.net", "https://extended.dns.mullvad.net/dns-query"),
        ("2a07:e340::4", "base.dns.mullvad.net", "https://base.dns.mullvad.net/dns-query")
    };

    public string Id => "network_doh_enforce";
    public string Name => "Enforce DNS-over-HTTPS (DoH) Encrypted Resolution";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            // A) Check DoH Policy (3 = Require with UDP fallback, 4 = Require strict)
            bool dohPolicyEnforced = false;
            int dohPolicyVal = 0;
            using (var key = Registry.LocalMachine.OpenSubKey(DnsClientPolicyPath))
            {
                if (key?.GetValue("DoHPolicy") is int val)
                {
                    dohPolicyVal = val;
                    dohPolicyEnforced = val == 3 || val == 4;
                }
            }

            // B) Check DNS Cache Service Auto-DoH (2 = Required)
            bool autoDohRequired = false;
            using (var key = Registry.LocalMachine.OpenSubKey(DnscacheParamsPath))
            {
                autoDohRequired = key?.GetValue("EnableAutoDoh") is int val && val == 2;
            }

            // C) Check Mullvad Extended DoH Server Template Registration
            bool mullvadRegistered = false;
            using (var key = Registry.LocalMachine.OpenSubKey($@"{DohServersBasePath}\194.242.2.5"))
            {
                if (key != null)
                {
                    object? template = key.GetValue("DohTemplate");
                    mullvadRegistered = template is string t && !string.IsNullOrWhiteSpace(t);
                }
            }

            bool isProtected = dohPolicyEnforced && autoDohRequired && mullvadRegistered;

            string details = $"DoHPolicy: {(dohPolicyEnforced ? $"Enforced ({dohPolicyVal})" : "Default/Disabled")} | " +
                             $"AutoDoh: {(autoDohRequired ? "Required (2)" : "Disabled/Auto")} | " +
                             $"Mullvad Extended Template: {(mullvadRegistered ? "Registered" : "Not Configured")}";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking DoH status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                // A) Enforce DoH via Group Policy (DoHPolicy = 3)
                BackupManager.SaveValue(DnsClientPolicyPath, "DoHPolicy");
                using (var key = Registry.LocalMachine.CreateSubKey(DnsClientPolicyPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{DnsClientPolicyPath}");
                    }
                    key.SetValue("DoHPolicy", 3, RegistryValueKind.DWord);
                }
                messages.Add("DoHPolicy set to 3 (Require DoH with UDP fallback)");

                // B) Require Auto-DoH in DNS Cache Service (EnableAutoDoh = 2)
                BackupManager.SaveValue(DnscacheParamsPath, "EnableAutoDoh");
                using (var key = Registry.LocalMachine.CreateSubKey(DnscacheParamsPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{DnscacheParamsPath}");
                    }
                    key.SetValue("EnableAutoDoh", 2, RegistryValueKind.DWord);
                }
                messages.Add("EnableAutoDoh set to 2 (Always use DoH)");

                // C) Register Mullvad IPv4 and IPv6 DoH server templates with 24H2 flags
                foreach (var (ip, host, template) in MullvadServers)
                {
                    string subPath = $@"{DohServersBasePath}\{ip}";
                    using var key = Registry.LocalMachine.CreateSubKey(subPath, writable: true);
                    if (key != null)
                    {
                        key.SetValue("ServerName", host, RegistryValueKind.String);
                        key.SetValue("DohTemplate", template, RegistryValueKind.String);
                        key.SetValue("AutoUpgrade", 1, RegistryValueKind.DWord);
                        key.SetValue("AllowFallbackToUdp", 1, RegistryValueKind.DWord);
                        key.SetValue("FallbackToUdp", 0, RegistryValueKind.DWord);
                    }
                }

                foreach (var (ip, host, template) in MullvadServersV6)
                {
                    string subPath = $@"{DohServersBasePath}\{ip}";
                    using var key = Registry.LocalMachine.CreateSubKey(subPath, writable: true);
                    if (key != null)
                    {
                        key.SetValue("ServerName", host, RegistryValueKind.String);
                        key.SetValue("DohTemplate", template, RegistryValueKind.String);
                        key.SetValue("AutoUpgrade", 1, RegistryValueKind.DWord);
                        key.SetValue("AllowFallbackToUdp", 1, RegistryValueKind.DWord);
                        key.SetValue("FallbackToUdp", 0, RegistryValueKind.DWord);
                    }
                }
                messages.Add("Mullvad Extended + Base DoH server templates registered (IPv4 + IPv6, 24H2 flags active)");

                return ProtectionResult.Ok($"DoH encrypted DNS enforcement applied: {string.Join("; ", messages)}. (Note: Set your adapter DNS to 194.242.2.5 (Mullvad Extended) to activate malware/tracker blocking + DoH encryption.)");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying DoH registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying DoH protection: {ex.Message}", ex);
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

                // A) Revert DoH Policy
                var dohBackup = BackupManager.GetBackupValue(DnsClientPolicyPath, "DoHPolicy");
                if (dohBackup == null)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(DnsClientPolicyPath, writable: true);
                    key?.DeleteValue("DoHPolicy", throwOnMissingValue: false);
                }
                else
                {
                    BackupManager.RestoreValue(DnsClientPolicyPath, "DoHPolicy");
                }
                messages.Add("DoHPolicy restored");

                // B) Revert EnableAutoDoh
                var autoDohBackup = BackupManager.GetBackupValue(DnscacheParamsPath, "EnableAutoDoh");
                if (autoDohBackup == null)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(DnscacheParamsPath, writable: true);
                    key?.DeleteValue("EnableAutoDoh", throwOnMissingValue: false);
                }
                else
                {
                    BackupManager.RestoreValue(DnscacheParamsPath, "EnableAutoDoh");
                }
                messages.Add("EnableAutoDoh restored");

                // C) Remove Mullvad IPv4 & IPv6 DoH Server Subkeys
                using (var baseKey = Registry.LocalMachine.OpenSubKey(DohServersBasePath, writable: true))
                {
                    if (baseKey != null)
                    {
                        foreach (var (ip, _, _) in MullvadServers)
                        {
                            baseKey.DeleteSubKeyTree(ip, throwOnMissingSubKey: false);
                        }
                        foreach (var (ip, _, _) in MullvadServersV6)
                        {
                            baseKey.DeleteSubKeyTree(ip, throwOnMissingSubKey: false);
                        }
                    }
                }
                messages.Add("Mullvad DoH server templates removed");

                return ProtectionResult.Ok($"DoH configuration reverted to Windows defaults: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting DoH registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting DoH protection: {ex.Message}", ex);
            }
        });
    }
}
