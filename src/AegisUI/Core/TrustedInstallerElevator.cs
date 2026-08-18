using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using AegisShared.Security;
using Microsoft.Win32.SafeHandles;

namespace AegisUI.Core;

public static class TrustedInstallerElevator
{
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(
        IntPtr ProcessHandle,
        uint DesiredAccess,
        out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenThreadToken(
        IntPtr ThreadHandle,
        uint DesiredAccess,
        bool OpenAsSelf,
        out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        SECURITY_IMPERSONATION_LEVEL ImpersonationLevel,
        TOKEN_TYPE TokenType,
        out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ImpersonateLoggedOnUser(IntPtr hToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool RevertToSelf();

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManagerW(
        string? lpMachineName,
        string? lpDatabaseName,
        uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenServiceW(
        IntPtr hSCManager,
        string lpServiceName,
        uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool StartServiceW(
        IntPtr hService,
        uint dwNumServiceArgs,
        IntPtr lpServiceArgVectors);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(
        IntPtr hService,
        int InfoLevel,
        ref SERVICE_STATUS_PROCESS lpBuffer,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint processAccess,
        bool bInheritHandle,
        int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(
        uint dwDesiredAccess,
        bool bInheritHandle,
        uint dwThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(
        uint dwFlags,
        uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32First(
        IntPtr hSnapshot,
        ref THREADENTRY32 lpte);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32Next(
        IntPtr hSnapshot,
        ref THREADENTRY32 lpte);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll", SetLastError = true)]
    private static extern int NtImpersonateThread(
        IntPtr ServerThreadHandle,
        IntPtr ClientThreadHandle,
        ref SECURITY_QUALITY_OF_SERVICE SecurityQOS);

    private enum SECURITY_IMPERSONATION_LEVEL
    {
        SecurityAnonymous = 0,
        SecurityIdentification = 1,
        SecurityImpersonation = 2,
        SecurityDelegation = 3
    }

    private enum TOKEN_TYPE
    {
        TokenPrimary = 1,
        TokenImpersonation = 2
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_QUALITY_OF_SERVICE
    {
        public uint Length;
        public SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
        public byte ContextTrackingMode;
        public byte EffectiveOnly;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct THREADENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ThreadID;
        public uint th32OwnerProcessID;
        public uint tpBasePri;
        public uint tpDeltaPri;
        public uint dwFlags;
    }

    private const uint STANDARD_RIGHTS_REQUIRED = 0x000F0000;
    private const uint SYNCHRONIZE = 0x00100000;
    private const uint PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint PROCESS_DUP_HANDLE = 0x0040;
    private const uint THREAD_DIRECT_IMPERSONATION = 0x0200;
    private const uint TH32CS_SNAPTHREAD = 0x00000004;

    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_IMPERSONATE = 0x0004;
    private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
    private const uint TOKEN_ALL_ACCESS = 0x000F01FF;
    private const uint MAXIMUM_ALLOWED = 0x02000000;

    private const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    private const uint SERVICE_START = 0x0010;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const int SC_STATUS_PROCESS_INFO = 0;

    private const uint SERVICE_STOPPED = 1;
    private const uint SERVICE_START_PENDING = 2;
    private const uint SERVICE_RUNNING = 4;

    [ThreadStatic]
    private static bool _isTrustedInstallerActive;

    public static bool IsTrustedInstallerActive => _isTrustedInstallerActive;

    public static void RunAsTrustedInstaller(Action action)
    {
        // Step 0: Acquire process privileges & ensure Aegis registry ACLs are healthy
        PrivilegeEscalator.AcquireAllPrivileges();
        RegistryAclRepair.RepairAegisRegistryAcl();

        IntPtr hTiToken = IntPtr.Zero;
        IntPtr hSysToken = IntPtr.Zero;
        IntPtr hDupToken = IntPtr.Zero;
        SafeAccessTokenHandle? safeHandle = null;
        IntPtr ownedBySafeHandle = IntPtr.Zero;

        try
        {
            // Step 1: Elevate thread to SYSTEM via Winlogon token
            hSysToken = GetSystemToken();
            if (hSysToken != IntPtr.Zero)
            {
                ImpersonateLoggedOnUser(hSysToken);
            }

            // Step 2: Start TrustedInstaller service & capture thread token
            try
            {
                hTiToken = AcquireTrustedInstallerToken();
            }
            finally
            {
                // Drop intermediate thread impersonation after token acquisition
                RevertToSelf();
            }

            // Step 3: Duplicate chosen token for impersonation
            IntPtr sourceToken = (hTiToken != IntPtr.Zero) ? hTiToken : hSysToken;
            if (sourceToken != IntPtr.Zero)
            {
                if (DuplicateTokenEx(sourceToken, MAXIMUM_ALLOWED, IntPtr.Zero,
                    SECURITY_IMPERSONATION_LEVEL.SecurityImpersonation,
                    TOKEN_TYPE.TokenImpersonation, out hDupToken))
                {
                    safeHandle = new SafeAccessTokenHandle(hDupToken);
                    ownedBySafeHandle = hDupToken; // SafeAccessTokenHandle owns hDupToken and will close it on dispose
                    _isTrustedInstallerActive = (hTiToken != IntPtr.Zero);
                    WindowsIdentity.RunImpersonated(safeHandle, action);
                    return;
                }
            }

            // Fallback: Run with current elevated administrative identity
            _isTrustedInstallerActive = false;
            action();
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[TrustedInstallerElevator] Impersonation failed, fallback to elevated admin: {ex.Message}");
            _isTrustedInstallerActive = false;
            action();
        }
        finally
        {
            _isTrustedInstallerActive = false;
            RevertToSelf();

            // SafeAccessTokenHandle closes ownedBySafeHandle on dispose
            safeHandle?.Dispose();

            // Only close hDupToken if safeHandle did not take ownership
            if (hDupToken != IntPtr.Zero && hDupToken != ownedBySafeHandle)
            {
                CloseHandle(hDupToken);
            }

            if (hTiToken != IntPtr.Zero) CloseHandle(hTiToken);
            if (hSysToken != IntPtr.Zero) CloseHandle(hSysToken);
        }
    }

    public static T RunAsTrustedInstaller<T>(Func<T> func)
    {
        T result = default!;
        RunAsTrustedInstaller(() =>
        {
            result = func();
        });
        return result;
    }

    private static IntPtr GetSystemToken()
    {
        string[] candidateProcesses = { "winlogon", "lsass", "services" };
        foreach (var procName in candidateProcesses)
        {
            Process[] procs = Array.Empty<Process>();
            try
            {
                procs = Process.GetProcessesByName(procName);
                if (procs.Length > 0)
                {
                    IntPtr hProcess = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION, false, procs[0].Id);
                    if (hProcess != IntPtr.Zero)
                    {
                        try
                        {
                            if (OpenProcessToken(hProcess, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, out IntPtr hToken))
                            {
                                return hToken;
                            }
                        }
                        finally
                        {
                            CloseHandle(hProcess);
                        }
                    }
                }
            }
            catch { }
            finally
            {
                foreach (var p in procs)
                {
                    try { p.Dispose(); } catch { }
                }
            }
        }
        return IntPtr.Zero;
    }

    private static IntPtr AcquireTrustedInstallerToken()
    {
        IntPtr hSCM = OpenSCManagerW(null, null, SC_MANAGER_ALL_ACCESS);
        if (hSCM == IntPtr.Zero) return IntPtr.Zero;

        IntPtr hService = IntPtr.Zero;
        try
        {
            hService = OpenServiceW(hSCM, "TrustedInstaller", SERVICE_START | SERVICE_QUERY_STATUS);
            if (hService == IntPtr.Zero) return IntPtr.Zero;

            var status = new SERVICE_STATUS_PROCESS();
            uint bytesNeeded = 0;

            int waitTries = 0;
            while (waitTries++ < 40)
            {
                if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, ref status, (uint)Marshal.SizeOf<SERVICE_STATUS_PROCESS>(), out bytesNeeded))
                {
                    break;
                }

                if (status.dwCurrentState == SERVICE_STOPPED)
                {
                    StartServiceW(hService, 0, IntPtr.Zero);
                    Thread.Sleep(100);
                }
                else if (status.dwCurrentState == SERVICE_START_PENDING)
                {
                    Thread.Sleep((int)Math.Max(100, status.dwWaitHint));
                }
                else if (status.dwCurrentState == SERVICE_RUNNING)
                {
                    break;
                }
            }

            if (status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0)
            {
                return IntPtr.Zero;
            }

            // Find first thread of TrustedInstaller
            uint tiPid = status.dwProcessId;
            uint tiTid = GetFirstThreadOfProcess(tiPid);
            if (tiTid == 0) return IntPtr.Zero;

            IntPtr hThread = OpenThread(THREAD_DIRECT_IMPERSONATION, false, tiTid);
            if (hThread == IntPtr.Zero) return IntPtr.Zero;

            try
            {
                var sqos = new SECURITY_QUALITY_OF_SERVICE
                {
                    Length = (uint)Marshal.SizeOf<SECURITY_QUALITY_OF_SERVICE>(),
                    ImpersonationLevel = SECURITY_IMPERSONATION_LEVEL.SecurityImpersonation,
                    ContextTrackingMode = 1,
                    EffectiveOnly = 0
                };

                int ntStatus = NtImpersonateThread(GetCurrentThread(), hThread, ref sqos);
                if (ntStatus == 0) // STATUS_SUCCESS
                {
                    try
                    {
                        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, false, out IntPtr hTiToken))
                        {
                            return hTiToken;
                        }
                    }
                    finally
                    {
                        // Clean up thread impersonation immediately after token extraction
                        RevertToSelf();
                    }
                }
            }
            finally
            {
                CloseHandle(hThread);
            }
        }
        finally
        {
            if (hService != IntPtr.Zero) CloseServiceHandle(hService);
            if (hSCM != IntPtr.Zero) CloseServiceHandle(hSCM);
        }

        return IntPtr.Zero;
    }

    private static uint GetFirstThreadOfProcess(uint pid)
    {
        IntPtr hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnapshot == IntPtr.Zero || hSnapshot == new IntPtr(-1)) return 0;

        try
        {
            var te = new THREADENTRY32();
            te.dwSize = (uint)Marshal.SizeOf<THREADENTRY32>();

            if (Thread32First(hSnapshot, ref te))
            {
                do
                {
                    if (te.th32OwnerProcessID == pid)
                    {
                        return te.th32ThreadID;
                    }
                } while (Thread32Next(hSnapshot, ref te));
            }
        }
        finally
        {
            CloseHandle(hSnapshot);
        }

        return 0;
    }
}
