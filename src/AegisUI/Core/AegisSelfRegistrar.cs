using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace AegisUI.Core;

public static class AegisSelfRegistrar
{
    public static void RegisterAndLockSelf()
    {
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath)) return;

            var fi = new FileInfo(exePath);
            FileSecurity fs = fi.GetAccessControl();

            // Remove any old deny rules
            var rules = fs.GetAccessRules(true, false, typeof(SecurityIdentifier));
            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.AccessControlType == AccessControlType.Deny)
                {
                    fs.RemoveAccessRule(rule);
                }
            }

            // Ensure Administrators and SYSTEM have FullControl
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

            fs.SetOwner(adminSid);
            fs.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fs.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));

            fi.SetAccessControl(fs);
        }
        catch { }

        try
        {
            // Register in registry as a known-good application
            using var regKey = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Aegis11\Registration", writable: true);
            if (regKey != null)
            {
                regKey.SetValue("ExePath", Environment.ProcessPath ?? string.Empty, RegistryValueKind.String);
                regKey.SetValue("RegisteredAt", DateTime.UtcNow.ToString("O"), RegistryValueKind.String);
                regKey.SetValue("Version", "1.1.0", RegistryValueKind.String);
            }
        }
        catch { }
    }
}
