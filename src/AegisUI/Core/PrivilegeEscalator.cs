using System.Diagnostics;
using System.Runtime.InteropServices;

namespace AegisUI.Core;

/// <summary>
/// Enables available administrative privileges on the PROCESS primary token.
/// Call this before any thread impersonation begins.
/// Note: AdjustTokenPrivileges only enables privileges already present in the caller's token;
/// it cannot grant privileges that are not assigned to the account.
/// </summary>
public static class PrivilegeEscalator
{
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(
        IntPtr ProcessHandle,
        uint DesiredAccess,
        out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(
        string? lpSystemName,
        string lpName,
        out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr TokenHandle,
        bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES NewState,
        uint BufferLength,
        IntPtr PreviousState,
        IntPtr ReturnLength);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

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

    // NOTE: This struct only holds 1 privilege entry. We call AdjustTokenPrivileges once per
    // privilege intentionally to capture granular per-privilege grant/status codes.
    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privileges;
    }

    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    private static readonly object _lock = new();

    private static readonly string[] RequiredPrivileges =
    {
        "SeDebugPrivilege",               // Read/write any process memory
        "SeTakeOwnershipPrivilege",       // Take ownership of any object
        "SeRestorePrivilege",             // Restore files/registry (bypasses ACL)
        "SeBackupPrivilege",              // Read any file/registry (bypasses ACL)
        "SeSecurityPrivilege",            // Manage audit and security log
        "SeImpersonatePrivilege",         // Impersonate tokens
        "SeSystemEnvironmentPrivilege",   // Read/write firmware variables
        "SeManageVolumePrivilege",        // Perform volume operations
        "SeLoadDriverPrivilege",          // Load/unload kernel device drivers
        "SeShutdownPrivilege",            // Shut down the system
        "SeSystemtimePrivilege"           // Change system time
    };

    public enum PrivilegeStatus
    {
        Granted,
        NotHeld,
        Failed
    }

    public record PrivilegeResult(string Name, PrivilegeStatus Status, string Details);

    public static List<string> AcquireAllPrivileges()
    {
        var structured = TryEnablePrivileges();
        var results = new List<string>();
        foreach (var r in structured)
        {
            results.Add($"{r.Name}: {r.Details}");
            Debug.WriteLine($"[PrivilegeEscalator] {r.Name} -> {r.Status} ({r.Details})");
        }
        return results;
    }

    public static List<PrivilegeResult> TryEnablePrivileges()
    {
        lock (_lock)
        {
            var results = new List<PrivilegeResult>();
            IntPtr tokenHandle = IntPtr.Zero;

            try
            {
                if (!OpenProcessToken(GetCurrentProcess(),
                    TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                    out tokenHandle))
                {
                    int err = Marshal.GetLastWin32Error();
                    results.Add(new PrivilegeResult("OpenProcessToken", PrivilegeStatus.Failed, $"Win32 error {err}"));
                    return results;
                }

                foreach (var privName in RequiredPrivileges)
                {
                    try
                    {
                        if (!LookupPrivilegeValue(null, privName, out LUID luid))
                        {
                            results.Add(new PrivilegeResult(privName, PrivilegeStatus.Failed, "LookupFailed"));
                            continue;
                        }

                        var tp = new TOKEN_PRIVILEGES
                        {
                            PrivilegeCount = 1,
                            Privileges = new LUID_AND_ATTRIBUTES
                            {
                                Luid = luid,
                                Attributes = SE_PRIVILEGE_ENABLED
                            }
                        };

                        bool adjusted = AdjustTokenPrivileges(
                            tokenHandle, false, ref tp,
                            (uint)Marshal.SizeOf<TOKEN_PRIVILEGES>(),
                            IntPtr.Zero, IntPtr.Zero);

                        int err = Marshal.GetLastWin32Error();
                        if (adjusted && err == 0)
                        {
                            results.Add(new PrivilegeResult(privName, PrivilegeStatus.Granted, "GRANTED ✓"));
                        }
                        else if (adjusted && err == 1300) // ERROR_NOT_ALL_ASSIGNED
                        {
                            results.Add(new PrivilegeResult(privName, PrivilegeStatus.NotHeld, "NOT_HELD (not present in token)"));
                        }
                        else
                        {
                            results.Add(new PrivilegeResult(privName, PrivilegeStatus.Failed, $"FAILED (adjusted={adjusted}, err={err})"));
                        }
                    }
                    catch (Exception ex)
                    {
                        results.Add(new PrivilegeResult(privName, PrivilegeStatus.Failed, $"Exception: {ex.Message}"));
                    }
                }
            }
            finally
            {
                if (tokenHandle != IntPtr.Zero)
                    CloseHandle(tokenHandle);
            }

            return results;
        }
    }
}
