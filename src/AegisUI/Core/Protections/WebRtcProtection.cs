using System.IO;
using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class WebRtcProtection : IProtection
{
    private const string ChromePolicyPath = @"SOFTWARE\Policies\Google\Chrome";
    private const string EdgePolicyPath = @"SOFTWARE\Policies\Microsoft\Edge";
    private const string BravePolicyPath = @"SOFTWARE\Policies\BraveSoftware\Brave";
    private const string WebRtcPolicyValue = "WebRtcIPHandlingPolicy";
    private const string WebRtcPolicyTarget = "disable_non_proxied_udp";

    private static readonly string[] FirefoxAegisPrefs =
    {
        "user_pref(\"media.peerconnection.enabled\", false);",
        "user_pref(\"media.peerconnection.ice.no_host\", true);",
        "user_pref(\"media.peerconnection.ice.proxy_only\", true);"
    };

    public string Id => "network_webrtc_leak";
    public string Name => "Block WebRTC Real-IP Exposure in Browsers";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            var detailsList = new List<string>();

            // A) Google Chrome
            bool chromeProtected = false;
            using (var key = Registry.LocalMachine.OpenSubKey(ChromePolicyPath))
            {
                chromeProtected = key?.GetValue(WebRtcPolicyValue) is string s &&
                                  string.Equals(s, WebRtcPolicyTarget, StringComparison.OrdinalIgnoreCase);
            }
            detailsList.Add($"Chrome: {(chromeProtected ? "Blocked" : "Exposed")}");

            // B) Microsoft Edge
            bool edgeProtected = false;
            using (var key = Registry.LocalMachine.OpenSubKey(EdgePolicyPath))
            {
                edgeProtected = key?.GetValue(WebRtcPolicyValue) is string s &&
                                string.Equals(s, WebRtcPolicyTarget, StringComparison.OrdinalIgnoreCase);
            }
            detailsList.Add($"Edge: {(edgeProtected ? "Blocked" : "Exposed")}");

            // C) Brave Browser (Optional)
            bool braveInstalled = false;
            bool braveProtected = false;
            using (var key = Registry.LocalMachine.OpenSubKey(BravePolicyPath))
            {
                if (key != null)
                {
                    braveInstalled = true;
                    braveProtected = key.GetValue(WebRtcPolicyValue) is string s &&
                                     string.Equals(s, WebRtcPolicyTarget, StringComparison.OrdinalIgnoreCase);
                }
            }
            detailsList.Add(braveInstalled
                ? $"Brave: {(braveProtected ? "Blocked" : "Exposed")}"
                : "Brave: N/A (not installed)");

            // D) Firefox user.js (Optional)
            string? firefoxProfile = FindFirefoxProfilePath();
            bool firefoxConfigured = false;
            if (firefoxProfile != null)
            {
                string userJsPath = Path.Combine(firefoxProfile, "user.js");
                if (File.Exists(userJsPath))
                {
                    string content = File.ReadAllText(userJsPath);
                    firefoxConfigured = content.Contains("media.peerconnection.enabled", StringComparison.OrdinalIgnoreCase);
                }
                detailsList.Add($"Firefox user.js: {(firefoxConfigured ? "Applied" : "Unset")}");
            }
            else
            {
                detailsList.Add("Firefox: N/A (not found)");
            }

            // Core protection requires Chrome and Edge.
            bool isProtected = chromeProtected && edgeProtected &&
                               (!braveInstalled || braveProtected);

            string details = string.Join(" | ", detailsList);
            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (IOException ex)
        {
            return new ProtectionStatus(false, $"I/O error checking browser files: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking WebRTC leak status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
                {
                    var messages = new List<string>();

                    // A) Google Chrome Policy
                    BackupManager.SaveValue(ChromePolicyPath, WebRtcPolicyValue);
                    using (var key = Registry.LocalMachine.CreateSubKey(ChromePolicyPath, writable: true))
                    {
                        key?.SetValue(WebRtcPolicyValue, WebRtcPolicyTarget, RegistryValueKind.String);
                    }
                    messages.Add("Chrome WebRTC UDP proxy policy applied");

                    // B) Microsoft Edge Policy
                    BackupManager.SaveValue(EdgePolicyPath, WebRtcPolicyValue);
                    using (var key = Registry.LocalMachine.CreateSubKey(EdgePolicyPath, writable: true))
                    {
                        key?.SetValue(WebRtcPolicyValue, WebRtcPolicyTarget, RegistryValueKind.String);
                    }
                    messages.Add("Edge WebRTC UDP proxy policy applied");

                    // C) Brave Browser Policy (if key exists or parent exists)
                    using (var testKey = Registry.LocalMachine.OpenSubKey(BravePolicyPath))
                    {
                        if (testKey != null)
                        {
                            BackupManager.SaveValue(BravePolicyPath, WebRtcPolicyValue);
                            using var writeKey = Registry.LocalMachine.CreateSubKey(BravePolicyPath, writable: true);
                            writeKey?.SetValue(WebRtcPolicyValue, WebRtcPolicyTarget, RegistryValueKind.String);
                            messages.Add("Brave WebRTC UDP proxy policy applied");
                        }
                        else
                        {
                            messages.Add("Brave: Skipped (not installed)");
                        }
                    }

                    // D) Firefox user.js hardening
                    string? firefoxProfile = FindFirefoxProfilePath();
                    if (firefoxProfile != null && Directory.Exists(firefoxProfile))
                    {
                        string userJsPath = Path.Combine(firefoxProfile, "user.js");
                        var existingLines = File.Exists(userJsPath)
                            ? new List<string>(File.ReadAllLines(userJsPath))
                            : new List<string>();

                        bool modified = false;
                        foreach (var pref in FirefoxAegisPrefs)
                        {
                            if (!existingLines.Any(l => l.Trim().Equals(pref, StringComparison.OrdinalIgnoreCase)))
                            {
                                existingLines.Add(pref);
                                modified = true;
                            }
                        }

                        if (modified)
                        {
                            File.WriteAllLines(userJsPath, existingLines);
                            messages.Add("Firefox user.js hardened (media.peerconnection disabled)");
                        }
                        else
                        {
                            messages.Add("Firefox user.js already hardened");
                        }
                    }
                    else
                    {
                        messages.Add("Firefox: Skipped (not found)");
                    }

                    return ProtectionResult.Ok($"WebRTC leak protection applied: {string.Join("; ", messages)}.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying browser policies. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File error updating Firefox configuration: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying WebRTC protection: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
                {
                    var messages = new List<string>();

                    void RestoreOrDelete(string path)
                    {
                        if (BackupManager.GetBackupValue(path, WebRtcPolicyValue) == null)
                        {
                            using var key = Registry.LocalMachine.OpenSubKey(path, writable: true);
                            key?.DeleteValue(WebRtcPolicyValue, throwOnMissingValue: false);
                        }
                        else
                        {
                            BackupManager.RestoreValue(path, WebRtcPolicyValue);
                        }
                    }

                    // A) Revert Chrome
                    RestoreOrDelete(ChromePolicyPath);
                    messages.Add("Chrome policy restored/removed");

                    // B) Revert Edge
                    RestoreOrDelete(EdgePolicyPath);
                    messages.Add("Edge policy restored/removed");

                    // C) Revert Brave
                    if (Registry.LocalMachine.OpenSubKey(BravePolicyPath) != null)
                    {
                        RestoreOrDelete(BravePolicyPath);
                        messages.Add("Brave policy restored/removed");
                    }

                    // D) Revert Firefox user.js
                    string? firefoxProfile = FindFirefoxProfilePath();
                    if (firefoxProfile != null)
                    {
                        string userJsPath = Path.Combine(firefoxProfile, "user.js");
                        if (File.Exists(userJsPath))
                        {
                            var lines = File.ReadAllLines(userJsPath);
                            var filteredLines = lines
                                .Where(l => !FirefoxAegisPrefs.Contains(l.Trim()))
                                .ToList();

                            if (filteredLines.All(string.IsNullOrWhiteSpace))
                            {
                                File.Delete(userJsPath);
                                messages.Add("Firefox user.js removed (empty)");
                            }
                            else
                            {
                                File.WriteAllLines(userJsPath, filteredLines);
                                messages.Add("Firefox user.js restored");
                            }
                        }
                    }

                    return ProtectionResult.Ok($"WebRTC leak protection reverted to browser defaults: {string.Join("; ", messages)}.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting browser policies. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File error reverting Firefox configuration: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting WebRTC protection: {ex.Message}", ex);
            }
        });
    }

    private static string? FindFirefoxProfilePath()
    {
        try
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string firefoxDir = Path.Combine(appData, "Mozilla", "Firefox");
            string profilesIniPath = Path.Combine(firefoxDir, "profiles.ini");

            if (!File.Exists(profilesIniPath))
            {
                return null;
            }

            // Pass 1: Parse all sections into Dictionary<string, Dictionary<string, string>>
            var sections = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
            string currentSection = "General";
            sections[currentSection] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (var rawLine in File.ReadAllLines(profilesIniPath))
            {
                string line = rawLine.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith(";") || line.StartsWith("#")) continue;

                if (line.StartsWith("[") && line.EndsWith("]"))
                {
                    currentSection = line.Substring(1, line.Length - 2);
                    if (!sections.ContainsKey(currentSection))
                    {
                        sections[currentSection] = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    }
                    continue;
                }

                int eqIdx = line.IndexOf('=');
                if (eqIdx > 0)
                {
                    string key = line.Substring(0, eqIdx).Trim();
                    string val = line.Substring(eqIdx + 1).Trim();
                    sections[currentSection][key] = val;
                }
            }

            // Pass 2: Look for section where Default == "1"
            string? firstProfilePath = null;
            foreach (var kvp in sections)
            {
                var dict = kvp.Value;
                if (!dict.TryGetValue("Path", out var relPath)) continue;

                bool isRelative = !dict.TryGetValue("IsRelative", out var isRelStr) || isRelStr == "1";
                string fullPath = isRelative
                    ? Path.Combine(firefoxDir, relPath.Replace('/', Path.DirectorySeparatorChar))
                    : relPath.Replace('/', Path.DirectorySeparatorChar);

                firstProfilePath ??= fullPath;

                if (dict.TryGetValue("Default", out var isDefault) && isDefault == "1")
                {
                    return fullPath;
                }
            }

            return firstProfilePath;
        }
        catch
        {
            return null;
        }
    }
}
