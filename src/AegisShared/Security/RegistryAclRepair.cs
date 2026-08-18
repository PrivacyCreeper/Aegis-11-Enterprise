using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;

namespace AegisShared.Security;

public static class RegistryAclRepair
{
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern bool LookupPrivilegeValue(string? lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint SetNamedSecurityInfo(
        string pObjectName,
        int ObjectType, // 4 = SE_REGISTRY_KEY
        int SecurityInfo,
        IntPtr psidOwner,
        IntPtr psidGroup,
        IntPtr pDacl,
        IntPtr pSacl);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int RegOpenKeyEx(
        IntPtr hKey,
        string lpSubKey,
        uint ulOptions,
        uint samDesired,
        out IntPtr phkResult);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int RegCloseKey(IntPtr hKey);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern int RegSetKeySecurity(
        IntPtr hKey,
        int SecurityInformation,
        byte[] pSecurityDescriptor);

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID_AND_ATTRIBUTES
    {
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privileges;
    }

    private static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));

    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    private const int SE_REGISTRY_KEY = 4;
    private const int OWNER_SECURITY_INFORMATION = 1;
    private const int DACL_SECURITY_INFORMATION = 4;
    private const int UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000;

    private const uint WRITE_OWNER = 0x00080000;
    private const uint WRITE_DAC = 0x00040000;
    private const uint READ_CONTROL = 0x00020000;
    private const uint KEY_ALL_ACCESS = 0xF003F;

    public static void EnableAllPrivileges()
    {
        string[] privs = {
            "SeDebugPrivilege",
            "SeTakeOwnershipPrivilege",
            "SeRestorePrivilege",
            "SeBackupPrivilege",
            "SeSecurityPrivilege",
            "SeImpersonatePrivilege",
            "SeTcbPrivilege",
            "SeAssignPrimaryTokenPrivilege",
            "SeIncreaseQuotaPrivilege"
        };

        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out IntPtr tokenHandle))
        {
            try
            {
                foreach (var priv in privs)
                {
                    if (LookupPrivilegeValue(null, priv, out LUID luid))
                    {
                        var tp = new TOKEN_PRIVILEGES
                        {
                            PrivilegeCount = 1,
                            Privileges = new LUID_AND_ATTRIBUTES
                            {
                                Luid = luid,
                                Attributes = SE_PRIVILEGE_ENABLED
                            }
                        };
                        AdjustTokenPrivileges(tokenHandle, false, ref tp, (uint)Marshal.SizeOf<TOKEN_PRIVILEGES>(), IntPtr.Zero, IntPtr.Zero);
                    }
                }
            }
            finally
            {
                CloseHandle(tokenHandle);
            }
        }
    }

    public static void RepairAegisRegistryAcl()
    {
        try
        {
            EnableAllPrivileges();

            // Step 1: Repair the root Aegis11 key
            UnlockAndRepairKeyPath(@"MACHINE\SOFTWARE\Aegis11");
            UnlockAndRepairKeyPath(@"MACHINE\SOFTWARE\Aegis11\State");
            UnlockAndRepairKeyPath(@"MACHINE\SOFTWARE\Aegis11\Backup");
            UnlockAndRepairKeyPath(@"MACHINE\SOFTWARE\Aegis11\Registration");
            UnlockAndRepairKeyPath(@"MACHINE\SOFTWARE\Aegis11\StartupSnapshot");

            // Step 2: Ensure the keys are created and fully openable via managed API
            try
            {
                using var root = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Aegis11", writable: true);
                if (root != null)
                {
                    using var state = root.CreateSubKey("State", writable: true);
                    using var backup = root.CreateSubKey("Backup", writable: true);
                    using var reg = root.CreateSubKey("Registration", writable: true);
                    using var snap = root.CreateSubKey("StartupSnapshot", writable: true);
                }
            }
            catch { }
        }
        catch { }
    }

    private static void UnlockAndRepairKeyPath(string keyPath)
    {
        try
        {
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

            byte[] adminSidBytes = new byte[adminSid.BinaryLength];
            adminSid.GetBinaryForm(adminSidBytes, 0);

            GCHandle pinAdmin = GCHandle.Alloc(adminSidBytes, GCHandleType.Pinned);
            try
            {
                // Take Ownership via SetNamedSecurityInfo (Kernel-level)
                SetNamedSecurityInfo(
                    keyPath,
                    SE_REGISTRY_KEY,
                    OWNER_SECURITY_INFORMATION,
                    pinAdmin.AddrOfPinnedObject(),
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero);
            }
            finally
            {
                pinAdmin.Free();
            }

            // Now apply clean DACL without Deny rules
            var regSec = new RegistrySecurity();
            regSec.SetOwner(adminSid);
            regSec.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);

            regSec.AddAccessRule(new RegistryAccessRule(
                adminSid,
                RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            regSec.AddAccessRule(new RegistryAccessRule(
                systemSid,
                RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            regSec.AddAccessRule(new RegistryAccessRule(
                usersSid,
                RegistryRights.ReadKey | RegistryRights.WriteKey,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            byte[] sdBytes = regSec.GetSecurityDescriptorBinaryForm();

            // Apply via RegSetKeySecurity with WRITE_DAC
            string subkeyOnly = keyPath.StartsWith(@"MACHINE\", StringComparison.OrdinalIgnoreCase)
                ? keyPath.Substring(@"MACHINE\".Length)
                : keyPath;

            if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, subkeyOnly, 0, WRITE_DAC | WRITE_OWNER | READ_CONTROL, out IntPtr hKey) == 0)
            {
                try
                {
                    RegSetKeySecurity(hKey, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, sdBytes);
                }
                finally
                {
                    RegCloseKey(hKey);
                }
            }
        }
        catch { }
    }
}
