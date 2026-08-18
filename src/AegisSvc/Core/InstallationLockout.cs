using System.Security.AccessControl;
using System.Security.Principal;

namespace AegisSvc.Core;

public static class InstallationLockout
{
    public static void LockDirectory(string path = @"C:\Program Files\Aegis11")
    {
        if (!Directory.Exists(path)) Directory.CreateDirectory(path);

        try
        {
            var dirInfo = new DirectoryInfo(path);
            var security = dirInfo.GetAccessControl();

            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var tiSid = new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

            security.AddAccessRule(new FileSystemAccessRule(tiSid, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));

            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Lockdown fallback
        }
    }
}
