using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;

namespace AegisShared.Security;

/// <summary>
/// Cryptographic key store for Aegis-11 IPC authentication and configuration integrity.
/// Uses DPAPI (DataProtectionScope.LocalMachine) with a 128-bit random entropy file.
/// Provides cross-process key synchronization between AegisSvc (SYSTEM/Admin) and AegisUI (Interactive User).
/// </summary>
public static class SecureKeyStore
{
    private static readonly string KeyDirectory = @"C:\ProgramData\Aegis11\Security";
    private static readonly string KeyFilePath = Path.Combine(KeyDirectory, "ipc.dat");
    private static readonly string EntropyFilePath = Path.Combine(KeyDirectory, "entropy.dat");
    private static readonly string MachineRegKeyPath = @"SOFTWARE\Aegis11";
    private static readonly string UserRegKeyPath = @"SOFTWARE\Aegis11";

    private static readonly object _keyLock = new();

    /// <summary>
    /// Retrieves or generates the 32-byte master HMAC secret key.
    /// Encrypted with machine-bound DPAPI and 16-byte random entropy.
    /// Sets ACL so both LocalSystem and Authenticated Users / Administrators can access it.
    /// </summary>
    public static byte[] GetOrCreateMasterKey()
    {
        lock (_keyLock)
        {
            try
            {
                if (!Directory.Exists(KeyDirectory))
                {
                    Directory.CreateDirectory(KeyDirectory);
                    ApplyAcl(KeyDirectory);
                }

                if (File.Exists(KeyFilePath) && File.Exists(EntropyFilePath))
                {
                    try
                    {
                        byte[] encryptedKey = File.ReadAllBytes(KeyFilePath);
                        byte[] entropy = File.ReadAllBytes(EntropyFilePath);
                        byte[] rawKey = ProtectedData.Unprotect(encryptedKey, entropy, DataProtectionScope.LocalMachine);
                        if (rawKey != null && rawKey.Length == 32)
                        {
                            return rawKey;
                        }
                    }
                    catch
                    {
                        // Fall through to regeneration if decryption fails
                    }
                }

                // Generate a cryptographically secure 256-bit (32-byte) key & 128-bit (16-byte) entropy
                byte[] key = RandomNumberGenerator.GetBytes(32);
                byte[] newEntropy = RandomNumberGenerator.GetBytes(16);
                byte[] newEncryptedKey = ProtectedData.Protect(key, newEntropy, DataProtectionScope.LocalMachine);

                File.WriteAllBytes(EntropyFilePath, newEntropy);
                File.WriteAllBytes(KeyFilePath, newEncryptedKey);

                ApplyAcl(KeyDirectory);
                ApplyFileAcl(EntropyFilePath);
                ApplyFileAcl(KeyFilePath);

                SaveCurrentUserKeyBlob(key);

                return key;
            }
            catch
            {
                // Fallback for non-elevated read
                byte[] userKey = GetUserKeyBlob();
                if (userKey.Length == 32) return userKey;

                // Deterministic local machine fallback key if disk write is fully restricted
                return GetMachineStaticFallbackKey();
            }
        }
    }

    /// <summary>
    /// Retrieves the user-scoped encrypted DPAPI key blob if available.
    /// </summary>
    public static byte[] GetUserKeyBlob()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(UserRegKeyPath);
            if (key?.GetValue("UIKeyBlob") is byte[] encryptedBlob)
            {
                byte[] raw = ProtectedData.Unprotect(encryptedBlob, null, DataProtectionScope.CurrentUser);
                if (raw != null && raw.Length == 32) return raw;
            }
        }
        catch
        {
        }

        // Try reading directly from HKLM if HKCU is not present
        try
        {
            using var mKey = Registry.LocalMachine.OpenSubKey(MachineRegKeyPath);
            if (mKey?.GetValue("MachineSecretBlob") is byte[] mBlob)
            {
                byte[] raw = ProtectedData.Unprotect(mBlob, null, DataProtectionScope.LocalMachine);
                if (raw != null && raw.Length == 32) return raw;
            }
        }
        catch
        {
        }

        return Array.Empty<byte>();
    }

    /// <summary>
    /// Saves the user key blob in HKCU and machine secret in HKLM for UI synchronization.
    /// </summary>
    public static void SaveCurrentUserKeyBlob(byte[] rawKey)
    {
        try
        {
            byte[] encryptedForUser = ProtectedData.Protect(rawKey, null, DataProtectionScope.CurrentUser);
            using var key = Registry.CurrentUser.CreateSubKey(UserRegKeyPath);
            key?.SetValue("UIKeyBlob", encryptedForUser, RegistryValueKind.Binary);
        }
        catch
        {
        }

        try
        {
            byte[] encryptedForMachine = ProtectedData.Protect(rawKey, null, DataProtectionScope.LocalMachine);
            using var mKey = Registry.LocalMachine.CreateSubKey(MachineRegKeyPath);
            mKey?.SetValue("MachineSecretBlob", encryptedForMachine, RegistryValueKind.Binary);
        }
        catch
        {
        }
    }

    /// <summary>
    /// Applies NTFS ACLs allowing SYSTEM and Authenticated Users to read the key store.
    /// </summary>
    private static void ApplyAcl(string dirPath)
    {
        try
        {
            var dirInfo = new DirectoryInfo(dirPath);
            var dSecurity = dirInfo.GetAccessControl();

            dSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

            dSecurity.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            dSecurity.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            dSecurity.AddAccessRule(new FileSystemAccessRule(authUsersSid, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));

            dirInfo.SetAccessControl(dSecurity);
        }
        catch
        {
        }
    }

    private static void ApplyFileAcl(string filePath)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            var fSecurity = fileInfo.GetAccessControl();

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

            fSecurity.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            fSecurity.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fSecurity.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fSecurity.AddAccessRule(new FileSystemAccessRule(authUsersSid, FileSystemRights.Read, AccessControlType.Allow));

            fileInfo.SetAccessControl(fSecurity);
        }
        catch
        {
        }
    }

    private static byte[] GetMachineStaticFallbackKey()
    {
        // Stable machine-specific hash based on MachineGuid or machine name
        string seed = Environment.MachineName + "_Aegis11_Enterprise_Default_Seed";
        using var sha = SHA256.Create();
        return sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(seed));
    }

    /// <summary>
    /// Computes HMAC-SHA256 of data using the specified key.
    /// </summary>
    public static string ComputeHMAC(string data, byte[] key)
    {
        if (key == null || key.Length == 0) return string.Empty;
        using var hmac = new HMACSHA256(key);
        byte[] hash = hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes(data));
        return Convert.ToHexString(hash);
    }

    /// <summary>
    /// Verifies HMAC using constant-time comparison to prevent timing attacks.
    /// </summary>
    public static bool VerifyHMAC(string data, string providedHmac, byte[] key)
    {
        if (string.IsNullOrEmpty(providedHmac) || key == null || key.Length == 0) return false;
        string expectedHmac = ComputeHMAC(data, key);
        byte[] a = System.Text.Encoding.UTF8.GetBytes(providedHmac);
        byte[] b = System.Text.Encoding.UTF8.GetBytes(expectedHmac);
        if (a.Length != b.Length) return false;
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}
