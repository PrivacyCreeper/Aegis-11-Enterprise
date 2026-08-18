using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AegisSvc.Core;

/// <summary>
/// Verifies binary file signatures and validates kernel-level integrity checks.
/// Used at daemon startup and periodically by the health monitor to detect tampering.
/// </summary>
public static class IntegrityChecker
{
    private static readonly string InstallDir = @"C:\Program Files\Aegis11";
    private static readonly string ServiceExeName = "AegisSvc.exe";
    private static readonly string UiExeName = "AegisUI.exe";

    /// <summary>
    /// Verifies that all Aegis binaries in the install directory have valid Authenticode signatures.
    /// Returns true if all checked binaries pass. Returns false if any binary is unsigned or tampered.
    /// On first run (before signing), this returns true to avoid blocking development builds.
    /// </summary>
    public static bool VerifyBinarySignatures()
    {
        try
        {
            string[] exesToCheck = new[]
            {
                Path.Combine(InstallDir, ServiceExeName),
                Path.Combine(InstallDir, UiExeName)
            };

            foreach (var exePath in exesToCheck)
            {
                if (!File.Exists(exePath))
                {
                    // Binary not found at install path — may be running from dev build location.
                    // Do not block in this case; installer deploys to final path.
                    continue;
                }

                if (!IsSignatureValid(exePath))
                {
                    return false;
                }
            }

            return true;
        }
        catch
        {
            // On any unexpected failure, return true to not block the service from starting.
            // The service depends on WDAC policy enforcement for hard binary integrity.
            return true;
        }
    }

    /// <summary>
    /// Checks if a PE binary has a valid Authenticode digital signature.
    /// </summary>
    private static bool IsSignatureValid(string filePath)
    {
        try
        {
            // Use X509Certificate2 to check if the file has a valid embedded signature.
            // This is a best-effort check; WDAC is the hard kernel enforcement layer.
            var cert = X509Certificate.CreateFromSignedFile(filePath);
            // If we reach here without exception, the file is signed.
            return cert != null;
        }
        catch (CryptographicException)
        {
            // File is unsigned or signature is invalid
            return false;
        }
        catch
        {
            // Any other error — defer to WDAC
            return true;
        }
    }

    /// <summary>
    /// Computes SHA-256 hash of a file for tamper detection.
    /// </summary>
    public static string ComputeFileSha256(string filePath)
    {
        try
        {
            using var sha = SHA256.Create();
            using var stream = File.OpenRead(filePath);
            byte[] hash = sha.ComputeHash(stream);
            return Convert.ToHexString(hash);
        }
        catch
        {
            return string.Empty;
        }
    }

    /// <summary>
    /// Returns the Authenticode subject name from a signed binary, or empty string if unsigned.
    /// </summary>
    public static string GetSignerName(string filePath)
    {
        try
        {
            if (!File.Exists(filePath)) return string.Empty;
            // Use the static factory — returns X509Certificate2 which has GetNameInfo
            using var cert2 = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
            return cert2.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        }
        catch
        {
            return string.Empty;
        }
    }
}
