using System.IO;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class BrowserCredentialProtection : IProtection
{
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string AclSentinelVal = "BrowserCredAclApplied";

    private static readonly (string Browser, string LoginDataPath)[] BrowserPaths =
    {
        ("Chrome", Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            @"Google\Chrome\User Data\Default\Login Data")),
        ("Edge", Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            @"Microsoft\Edge\User Data\Default\Login Data")),
        ("Brave", Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            @"BraveSoftware\Brave-Browser\User Data\Default\Login Data"))
    };

    public string Id => "antirat_browser_creds";
    public string Name => "Browser Credential Store Exposure Audit & ACL Lock";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            var foundFiles = new List<(string Browser, string Path, long SizeKb, DateTime LastModified)>();

            foreach (var (browser, path) in BrowserPaths)
            {
                if (File.Exists(path))
                {
                    try
                    {
                        var fi = new FileInfo(path);
                        foundFiles.Add((browser, path, fi.Length / 1024, fi.LastWriteTime));
                    }
                    catch
                    {
                        foundFiles.Add((browser, path, 0, DateTime.MinValue));
                    }
                }
            }

            bool aclApplied = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AegisStatePath))
            {
                aclApplied = key?.GetValue(AclSentinelVal) is int v && v == 1;
            }

            bool isProtected = (foundFiles.Count == 0 || aclApplied);

            string details;
            if (foundFiles.Count == 0)
            {
                details = "No browser credential stores found on this system.";
            }
            else
            {
                string fileList = string.Join(" | ",
                    foundFiles.Select(f => $"{f.Browser}: {f.SizeKb:N0} KB (modified {f.LastModified:yyyy-MM-dd})"));
                details = $"⚠️ {foundFiles.Count} credential store(s) found: {fileList}" +
                          (aclApplied ? " | ACL: Locked (Owner Only)" : " | ACL: Default (unlocked)");
            }

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking browser credential status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();
                int appliedCount = 0;

                using var identity = WindowsIdentity.GetCurrent();
                var userSid = identity.User;
                if (userSid == null)
                {
                    return ProtectionResult.Fail("Unable to resolve current user SID for ACL configuration.");
                }

                foreach (var (browser, path) in BrowserPaths)
                {
                    if (File.Exists(path))
                    {
                        try
                        {
                            var fi = new FileInfo(path);
                            FileSecurity security = fi.GetAccessControl();

                            // Disable inheritance and remove existing inherited rules
                            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

                            // Purge any existing explicit rules
                            var existingRules = security.GetAccessRules(true, false, typeof(SecurityIdentifier));
                            foreach (FileSystemAccessRule rule in existingRules)
                            {
                                security.RemoveAccessRule(rule);
                            }

                            // Add explicit FullControl/Read for the current user and SYSTEM
                            var userRule = new FileSystemAccessRule(
                                userSid,
                                FileSystemRights.FullControl,
                                AccessControlType.Allow);
                            security.AddAccessRule(userRule);

                            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                            var systemRule = new FileSystemAccessRule(
                                systemSid,
                                FileSystemRights.FullControl,
                                AccessControlType.Allow);
                            security.AddAccessRule(systemRule);

                            fi.SetAccessControl(security);
                            messages.Add($"{browser} Login Data: ACL locked to Owner + SYSTEM only");
                            appliedCount++;
                        }
                        catch (Exception ex)
                        {
                            messages.Add($"{browser} Login Data: ACL failed ({ex.Message})");
                        }
                    }
                }

                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(AclSentinelVal, 1, RegistryValueKind.DWord);
                }

                if (appliedCount == 0 && messages.Count == 0)
                {
                    return ProtectionResult.Ok("No browser credential stores found. No action required.");
                }

                return ProtectionResult.Ok(
                    "Browser credential ACL locked to Current User. " + string.Join("; ", messages) +
                    " ⚠️ RECOMMENDATION: Migrate all saved passwords to a dedicated password manager (Bitwarden/KeePass) and clear browser saved passwords.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying browser file permissions. Administrator privileges required.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error locking browser credentials: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                foreach (var (_, path) in BrowserPaths)
                {
                    if (File.Exists(path))
                    {
                        try
                        {
                            var fi = new FileInfo(path);
                            FileSecurity security = fi.GetAccessControl();

                            // Re-enable ACL inheritance
                            security.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
                            fi.SetAccessControl(security);
                        }
                        catch
                        {
                            // Ignore missing or locked file on revert
                        }
                    }
                }

                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(AclSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "Browser credential ACL restrictions removed. Login Data files restored to inherited permissions.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting file permissions. Administrator privileges required.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting browser credential protection: {ex.Message}", ex);
            }
        });
    }
}
