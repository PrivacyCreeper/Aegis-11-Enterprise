using Microsoft.Win32;

namespace AegisUI.Core;

public static class BackupManager
{
    private const string BackupRoot = @"SOFTWARE\Aegis11\Backup";
    private const string NonExistentPrefix = "__NON_EXISTENT__";

    private static string NormalizeKeyPath(string keyPath)
    {
        string path = keyPath.TrimStart('\\').TrimEnd('\\');
        if (path.StartsWith(@"HKEY_LOCAL_MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            path = path.Substring(@"HKEY_LOCAL_MACHINE\".Length);
        }
        else if (path.StartsWith(@"HKLM\", StringComparison.OrdinalIgnoreCase))
        {
            path = path.Substring(@"HKLM\".Length);
        }
        else if (path.StartsWith(@"HKEY_CURRENT_USER\", StringComparison.OrdinalIgnoreCase))
        {
            path = path.Substring(@"HKEY_CURRENT_USER\".Length);
        }
        else if (path.StartsWith(@"HKCU\", StringComparison.OrdinalIgnoreCase))
        {
            path = path.Substring(@"HKCU\".Length);
        }
        return path;
    }

    public static void SaveValue(string keyPath, string valueName)
    {
        try
        {
            string originalRelativePath = NormalizeKeyPath(keyPath);
            string targetBackupPath = $@"{BackupRoot}\{originalRelativePath}";

            using var sourceKey = Registry.LocalMachine.OpenSubKey(originalRelativePath);
            object? val = sourceKey?.GetValue(valueName);

            using var backupKey = Registry.LocalMachine.CreateSubKey(targetBackupPath);
            if (backupKey != null)
            {
                // Only save if not already recorded
                if (backupKey.GetValue(valueName) == null && backupKey.GetValue(NonExistentPrefix + valueName) == null)
                {
                    if (val != null && sourceKey != null)
                    {
                        var kind = sourceKey.GetValueKind(valueName);
                        backupKey.SetValue(valueName, val, kind);
                    }
                    else
                    {
                        // Record that the value was absent in stock Windows
                        backupKey.SetValue(NonExistentPrefix + valueName, 1, RegistryValueKind.DWord);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[BackupManager] SaveValue {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static void SaveHkcuValue(string keyPath, string valueName)
    {
        try
        {
            string originalRelativePath = NormalizeKeyPath(keyPath);
            string targetBackupPath = $@"{BackupRoot}\HKCU\{originalRelativePath}";

            using var sourceKey = Registry.CurrentUser.OpenSubKey(originalRelativePath);
            object? val = sourceKey?.GetValue(valueName);

            using var backupKey = Registry.LocalMachine.CreateSubKey(targetBackupPath);
            if (backupKey != null)
            {
                if (backupKey.GetValue(valueName) == null && backupKey.GetValue(NonExistentPrefix + valueName) == null)
                {
                    if (val != null && sourceKey != null)
                    {
                        var kind = sourceKey.GetValueKind(valueName);
                        backupKey.SetValue(valueName, val, kind);
                    }
                    else
                    {
                        backupKey.SetValue(NonExistentPrefix + valueName, 1, RegistryValueKind.DWord);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[BackupManager] SaveHkcuValue {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static void RestoreValue(string keyPath, string valueName)
    {
        try
        {
            string originalRelativePath = NormalizeKeyPath(keyPath);
            string targetBackupPath = $@"{BackupRoot}\{originalRelativePath}";

            using var backupKey = Registry.LocalMachine.OpenSubKey(targetBackupPath);
            object? val = backupKey?.GetValue(valueName);
            bool wasNonExistent = backupKey?.GetValue(NonExistentPrefix + valueName) != null;

            using var destinationKey = Registry.LocalMachine.OpenSubKey(originalRelativePath, writable: true);
            if (destinationKey != null)
            {
                if (val != null && backupKey != null)
                {
                    var kind = backupKey.GetValueKind(valueName);
                    destinationKey.SetValue(valueName, val, kind);
                }
                else
                {
                    // Value was originally absent or never backed up -> delete the override
                    destinationKey.DeleteValue(valueName, throwOnMissingValue: false);
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[BackupManager] RestoreValue {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static void RestoreHkcuValue(string keyPath, string valueName)
    {
        try
        {
            string originalRelativePath = NormalizeKeyPath(keyPath);
            string targetBackupPath = $@"{BackupRoot}\HKCU\{originalRelativePath}";

            using var backupKey = Registry.LocalMachine.OpenSubKey(targetBackupPath);
            object? val = backupKey?.GetValue(valueName);
            bool wasNonExistent = backupKey?.GetValue(NonExistentPrefix + valueName) != null;

            // Restore in current user
            using (var destinationKey = Registry.CurrentUser.OpenSubKey(originalRelativePath, writable: true))
            {
                if (destinationKey != null)
                {
                    if (val != null && backupKey != null)
                    {
                        var kind = backupKey.GetValueKind(valueName);
                        destinationKey.SetValue(valueName, val, kind);
                    }
                    else
                    {
                        destinationKey.DeleteValue(valueName, throwOnMissingValue: false);
                    }
                }
            }

            // Restore across all loaded user profiles in HKEY_USERS
            RestoreAcrossAllUsers(originalRelativePath, valueName, val, backupKey);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[BackupManager] RestoreHkcuValue {ex.GetType().Name}: {ex.Message}");
        }
    }

    public static object? GetBackupValue(string keyPath, string valueName)
    {
        try
        {
            string originalRelativePath = NormalizeKeyPath(keyPath);
            string targetBackupPath = $@"{BackupRoot}\{originalRelativePath}";

            using var backupKey = Registry.LocalMachine.OpenSubKey(targetBackupPath);
            return backupKey?.GetValue(valueName);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[BackupManager] {ex.GetType().Name}: {ex.Message}");
            return null;
        }
    }

    public static object? GetHkcuBackupValue(string keyPath, string valueName)
    {
        try
        {
            string originalRelativePath = NormalizeKeyPath(keyPath);
            string targetBackupPath = $@"{BackupRoot}\HKCU\{originalRelativePath}";

            using var backupKey = Registry.LocalMachine.OpenSubKey(targetBackupPath);
            return backupKey?.GetValue(valueName);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[BackupManager] {ex.GetType().Name}: {ex.Message}");
            return null;
        }
    }

    public static bool HasBackup(string keyPath, string valueName)
    {
        try
        {
            string originalRelativePath = NormalizeKeyPath(keyPath);
            string targetBackupPath = $@"{BackupRoot}\{originalRelativePath}";

            using var backupKey = Registry.LocalMachine.OpenSubKey(targetBackupPath);
            return backupKey?.GetValue(valueName) != null || backupKey?.GetValue(NonExistentPrefix + valueName) != null;
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[BackupManager] HasBackup {ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    public static bool HasHkcuBackup(string keyPath, string valueName)
    {
        try
        {
            string originalRelativePath = NormalizeKeyPath(keyPath);
            string targetBackupPath = $@"{BackupRoot}\HKCU\{originalRelativePath}";

            using var backupKey = Registry.LocalMachine.OpenSubKey(targetBackupPath);
            return backupKey?.GetValue(valueName) != null || backupKey?.GetValue(NonExistentPrefix + valueName) != null;
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"[BackupManager] HasHkcuBackup {ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    public static void SetHkcuAcrossAllUsers(string relativePath, string valueName, object val, RegistryValueKind kind)
    {
        try
        {
            // Set in HKCU
            using (var key = Registry.CurrentUser.CreateSubKey(relativePath, writable: true))
            {
                key?.SetValue(valueName, val, kind);
            }

            // Set in all loaded interactive user SIDs under HKEY_USERS
            using var usersRoot = Registry.Users;
            foreach (var sid in usersRoot.GetSubKeyNames())
            {
                if (sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && !sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        using var userKey = usersRoot.CreateSubKey($@"{sid}\{relativePath}", writable: true);
                        userKey?.SetValue(valueName, val, kind);
                    }
                    catch { }
                }
            }
        }
        catch { }
    }

    public static void DeleteHkcuAcrossAllUsers(string relativePath, string valueName)
    {
        try
        {
            // Delete in HKCU
            using (var key = Registry.CurrentUser.OpenSubKey(relativePath, writable: true))
            {
                key?.DeleteValue(valueName, throwOnMissingValue: false);
            }

            // Delete in all loaded user SIDs
            using var usersRoot = Registry.Users;
            foreach (var sid in usersRoot.GetSubKeyNames())
            {
                if (sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && !sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        using var userKey = usersRoot.OpenSubKey($@"{sid}\{relativePath}", writable: true);
                        userKey?.DeleteValue(valueName, throwOnMissingValue: false);
                    }
                    catch { }
                }
            }
        }
        catch { }
    }

    private static void RestoreAcrossAllUsers(string relativePath, string valueName, object? val, RegistryKey? backupKey)
    {
        try
        {
            using var usersRoot = Registry.Users;
            foreach (var sid in usersRoot.GetSubKeyNames())
            {
                if (sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && !sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        using var userKey = usersRoot.OpenSubKey($@"{sid}\{relativePath}", writable: true);
                        if (userKey != null)
                        {
                            if (val != null && backupKey != null)
                            {
                                var kind = backupKey.GetValueKind(valueName);
                                userKey.SetValue(valueName, val, kind);
                            }
                            else
                            {
                                userKey.DeleteValue(valueName, throwOnMissingValue: false);
                            }
                        }
                    }
                    catch { }
                }
            }
        }
        catch { }
    }
}
