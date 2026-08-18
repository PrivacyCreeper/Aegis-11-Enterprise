namespace AegisUI.Core;

public class ProtectionResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public Exception? Error { get; set; }

    public static ProtectionResult Ok(string message) => new() { Success = true, Message = message };

    public static ProtectionResult Fail(string message, Exception? error = null) => new() { Success = false, Message = message, Error = error };
}
