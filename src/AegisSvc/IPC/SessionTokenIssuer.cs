using System.Security.Cryptography;

namespace AegisSvc.IPC;

/// <summary>
/// Issues and validates session tokens for the IPC handshake protocol.
/// Protocol: Server sends 32-byte nonce → Client signs it with HMAC-SHA256 using master key.
/// Token binds the session to the current nonce to prevent replay attacks.
/// </summary>
public static class SessionTokenIssuer
{
    private const int NONCE_SIZE_BYTES = 32;
    private const int TOKEN_EXPIRY_SECONDS = 30;

    // Active nonces (nonce → issued timestamp) — cleared after use or expiry
    private static readonly Dictionary<string, DateTime> _activeNonces = new();
    private static readonly object _nonceLock = new();

    /// <summary>
    /// Generates a fresh cryptographic nonce and records its issuance time.
    /// </summary>
    public static byte[] GenerateNonce()
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NONCE_SIZE_BYTES);
        string nonceHex = Convert.ToHexString(nonce);

        lock (_nonceLock)
        {
            // Purge expired nonces
            PurgeExpiredNonces();
            _activeNonces[nonceHex] = DateTime.UtcNow;
        }

        return nonce;
    }

    /// <summary>
    /// Validates a session token — verifies that the nonce was issued by this server
    /// and has not expired (30-second window). Consumes the nonce to prevent replay.
    /// </summary>
    public static bool ValidateAndConsumeNonce(byte[] nonce)
    {
        if (nonce == null || nonce.Length != NONCE_SIZE_BYTES)
            return false;

        string nonceHex = Convert.ToHexString(nonce);

        lock (_nonceLock)
        {
            if (!_activeNonces.TryGetValue(nonceHex, out DateTime issuedAt))
                return false; // Nonce not recognized — not issued by this server

            bool withinWindow = (DateTime.UtcNow - issuedAt).TotalSeconds <= TOKEN_EXPIRY_SECONDS;

            // Always consume nonce (prevent replay even if expired)
            _activeNonces.Remove(nonceHex);

            return withinWindow;
        }
    }

    /// <summary>
    /// Computes the expected HMAC token a client should send after receiving the nonce.
    /// Used server-side for verification. Nonce is included in HMAC to bind the signature to this session.
    /// </summary>
    public static string ComputeExpectedToken(byte[] nonce, string commandSignature, byte[] masterKey)
    {
        // Token = HMAC-SHA256(key, hex(nonce) + commandSignature)
        string input = Convert.ToHexString(nonce) + commandSignature;
        using var hmac = new HMACSHA256(masterKey);
        byte[] hash = hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(hash);
    }

    private static void PurgeExpiredNonces()
    {
        // Called under _nonceLock
        var expired = _activeNonces
            .Where(kv => (DateTime.UtcNow - kv.Value).TotalSeconds > TOKEN_EXPIRY_SECONDS * 2)
            .Select(kv => kv.Key)
            .ToList();

        foreach (var k in expired)
            _activeNonces.Remove(k);
    }
}
