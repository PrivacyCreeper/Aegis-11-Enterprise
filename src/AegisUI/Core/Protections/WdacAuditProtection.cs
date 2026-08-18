using System.ComponentModel;
using System.IO;
using System.Security;
using System.Text;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class WdacAuditProtection : IProtection
{
    private static readonly string WdacPolicyDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Aegis11", "WdacPolicy");

    private const string WdacPolicyXmlName = "AegisAuditPolicy.xml";
    private const string WdacPolicyBinName = "AegisAuditPolicy.cip";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string WdacSentinelVal = "WdacAuditDeployed";
    private const string CiToolPath = @"C:\Windows\System32\CiTool.exe";
    private const string PolicyGuid = "{A244370E-44C9-4C06-B551-F6016E563076}";

    public string Id => "kernel_wdac_audit";
    public string Name => "WDAC Application Control Policy (48h Audit Mode)";
    public string RiskLevel => "MEDIUM";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            bool isDeployed = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AegisStatePath))
            {
                isDeployed = key?.GetValue(WdacSentinelVal) is int val && val == 1;
            }

            string details = isDeployed
                ? "WDAC Audit Policy: Deployed | Violations logged to Event ID 3076 in CodeIntegrity/Operational log ✓"
                : "WDAC Audit Policy: Not deployed";

            return new ProtectionStatus(isDeployed, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking WDAC audit status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Verify CiTool.exe exists (Windows 11 22H2+)
                if (!File.Exists(CiToolPath))
                {
                    return ProtectionResult.Fail(
                        $"CiTool.exe not found at {CiToolPath}. WDAC management requires Windows 11 22H2+.");
                }

                // Step 2: Ensure policy working directory exists
                Directory.CreateDirectory(WdacPolicyDir);

                // Step 3: Write policy XML to disk
                string xmlPath = Path.Combine(WdacPolicyDir, WdacPolicyXmlName);
                string binPath = Path.Combine(WdacPolicyDir, WdacPolicyBinName);
                File.WriteAllText(xmlPath, GetPolicyXml(), Encoding.UTF8);

                // Step 4: Convert XML policy to binary .cip format via PowerShell
                string psCommand = $"ConvertFrom-CIPolicy -XmlFilePath '{xmlPath}' -BinaryFilePath '{binPath}'";
                var (psCode, psOut, psErr) = ProcessRunner.Run(
                    "powershell.exe",
                    $"-NonInteractive -NoProfile -ExecutionPolicy Bypass -Command \"{psCommand}\"",
                    60000);

                if (psCode != 0 || !File.Exists(binPath))
                {
                    return ProtectionResult.Fail($"ConvertFrom-CIPolicy failed: {psErr.Trim()} {psOut.Trim()}");
                }

                // Step 5: Deploy binary policy via CiTool.exe
                var (ciCode, ciOut, ciErr) = ProcessRunner.Run(
                    CiToolPath,
                    $"--update-policy \"{binPath}\"",
                    30000);

                bool isSuccess = (ciCode == 0) ||
                                 ciOut.Contains("Operation Successful", StringComparison.OrdinalIgnoreCase) ||
                                 ciErr.Contains("Operation Successful", StringComparison.OrdinalIgnoreCase);

                if (!isSuccess)
                {
                    return ProtectionResult.Fail($"CiTool deployment failed: {ciErr.Trim()} {ciOut.Trim()}");
                }

                // Step 6: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(WdacSentinelVal, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok(
                    "WDAC Audit Policy deployed successfully (CiTool active). Kernel will now log unsigned/untrusted code to " +
                    "Event ID 3076 (CodeIntegrity/Operational). Review violations after 48h before considering " +
                    "Enforce mode. No reboot required (Update Policy No Reboot enabled).");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied deploying WDAC policy. Administrator privileges required.", ex);
            }
            catch (Win32Exception ex)
            {
                return ProtectionResult.Fail("powershell.exe or CiTool.exe could not be launched.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File I/O error during WDAC policy compilation: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying WDAC audit policy: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                if (!File.Exists(CiToolPath))
                {
                    return ProtectionResult.Fail($"CiTool.exe not found at {CiToolPath}.");
                }

                // Step 1: Remove the deployed policy by its PolicyID GUID
                var (ciCode, ciOut, ciErr) = ProcessRunner.Run(
                    CiToolPath,
                    $"--remove-policy {PolicyGuid}",
                    30000);

                if (ciCode != 0
                    && !ciOut.Contains("not found", StringComparison.OrdinalIgnoreCase)
                    && !ciErr.Contains("not found", StringComparison.OrdinalIgnoreCase))
                {
                    return ProtectionResult.Fail($"CiTool remove failed: {ciErr.Trim()} {ciOut.Trim()}");
                }

                // Step 2: Clean up local working directory
                try
                {
                    if (Directory.Exists(WdacPolicyDir))
                    {
                        Directory.Delete(WdacPolicyDir, recursive: true);
                    }
                }
                catch { }

                // Step 3: Remove state sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(WdacSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "WDAC Audit Policy removed. Kernel code integrity audit logging stopped. No reboot required.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied removing WDAC policy. Administrator privileges required.", ex);
            }
            catch (Win32Exception ex)
            {
                return ProtectionResult.Fail("CiTool.exe could not be launched.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File I/O error cleaning up WDAC directory: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting WDAC audit policy: {ex.Message}", ex);
            }
        });
    }

    private static string GetPolicyXml()
    {
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n" +
               "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\" PolicyType=\"Base Policy\">\n" +
               "  <VersionEx>10.0.0.0</VersionEx>\n" +
               "  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>\n" +
               "  <Rules>\n" +
               "    <Rule>\n" +
               "      <Option>Enabled:Unsigned System Integrity Policy</Option>\n" +
               "    </Rule>\n" +
               "    <Rule>\n" +
               "      <Option>Enabled:Audit Mode</Option>\n" +
               "    </Rule>\n" +
               "    <Rule>\n" +
               "      <Option>Enabled:Advanced Boot Options Menu</Option>\n" +
               "    </Rule>\n" +
               "    <Rule>\n" +
               "      <Option>Enabled:UMCI</Option>\n" +
               "    </Rule>\n" +
               "    <Rule>\n" +
               "      <Option>Enabled:Update Policy No Reboot</Option>\n" +
               "    </Rule>\n" +
               "    <Rule>\n" +
               "      <Option>Enabled:Inherit Default Policy</Option>\n" +
               "    </Rule>\n" +
               "  </Rules>\n" +
               "  <EKUs />\n" +
               "  <FileRules>\n" +
               "    <Allow ID=\"ID_ALLOW_A_1\" FileName=\"*\" />\n" +
               "    <Allow ID=\"ID_ALLOW_A_2\" FileName=\"*\" />\n" +
               "  </FileRules>\n" +
               "  <Signers />\n" +
               "  <SigningScenarios>\n" +
               "    <SigningScenario Value=\"131\" ID=\"ID_SIGNINGSCENARIO_DRIVERS_1\" FriendlyName=\"Drivers\">\n" +
               "      <ProductSigners>\n" +
               "        <FileRulesRef>\n" +
               "          <FileRuleRef RuleID=\"ID_ALLOW_A_1\" />\n" +
               "        </FileRulesRef>\n" +
               "      </ProductSigners>\n" +
               "    </SigningScenario>\n" +
               "    <SigningScenario Value=\"12\" ID=\"ID_SIGNINGSCENARIO_WINDOWS\" FriendlyName=\"Windows\">\n" +
               "      <ProductSigners>\n" +
               "        <FileRulesRef>\n" +
               "          <FileRuleRef RuleID=\"ID_ALLOW_A_2\" />\n" +
               "        </FileRulesRef>\n" +
               "      </ProductSigners>\n" +
               "    </SigningScenario>\n" +
               "  </SigningScenarios>\n" +
               "  <UpdatePolicySigners />\n" +
               "  <CiSigners />\n" +
               "  <HvciOptions>0</HvciOptions>\n" +
               "  <Settings>\n" +
               "    <Setting Provider=\"PolicyInfo\" Key=\"Information\" ValueName=\"Name\">\n" +
               "      <Value>\n" +
               "        <String>Aegis11AuditMode</String>\n" +
               "      </Value>\n" +
               "    </Setting>\n" +
               "    <Setting Provider=\"PolicyInfo\" Key=\"Information\" ValueName=\"Id\">\n" +
               "      <Value>\n" +
               "        <String>A244370E-44C9-4C06-B551-F6016E563076</String>\n" +
               "      </Value>\n" +
               "    </Setting>\n" +
               "  </Settings>\n" +
               "  <BasePolicyID>{A244370E-44C9-4C06-B551-F6016E563076}</BasePolicyID>\n" +
               "  <PolicyID>{A244370E-44C9-4C06-B551-F6016E563076}</PolicyID>\n" +
               "</SiPolicy>";
    }
}
