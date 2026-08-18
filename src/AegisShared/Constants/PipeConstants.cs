namespace AegisShared.Constants;

public static class PipeConstants
{
    public const string PIPE_NAME = "Aegis11_Kernel_IPC_v4";
    public const string PIPE_FULL_PATH = @"\\.\pipe\" + PIPE_NAME;
    public const int BUFFER_SIZE = 65536;
    public const int AUTH_NONCE_SIZE = 32;
    public const int CONNECT_TIMEOUT_MS = 5000;
}
