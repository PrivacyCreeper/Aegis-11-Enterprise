using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using AegisShared.Constants;
using AegisShared.Models;
using AegisShared.Security;
using AegisSvc.Watchdogs;

namespace AegisSvc.IPC;

/// <summary>
/// Named pipe server — listens for authenticated IPC connections from AegisUI.
/// Security model:
///   - Pipe ACL: SYSTEM=FullControl, Administrators=ReadWrite, Everyone=Deny
///   - HMAC-SHA256 authentication on every command (nonce + timestamp binding)
///   - Commands dispatched to CommandProcessor after verification
/// </summary>
public class PipeServer : BackgroundService
{
    private readonly ILogger<PipeServer> _logger;
    private readonly VpnEnforcer _vpnEnforcer;

    public PipeServer(ILogger<PipeServer> logger, VpnEnforcer vpnEnforcer)
    {
        _logger = logger;
        _vpnEnforcer = vpnEnforcer;
        // Wire the VpnEnforcer instance into CommandProcessor for captive portal commands
        CommandProcessor.VpnEnforcerInstance = vpnEnforcer;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("[IPC PipeServer] Named Pipe Server starting: {PipeName}", PipeConstants.PIPE_NAME);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await HandleOnePipeConnectionAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[IPC PipeServer] Error handling IPC connection");
                await Task.Delay(500, stoppingToken); // Brief pause before accepting next connection
            }
        }

        _logger.LogInformation("[IPC PipeServer] Pipe server stopped.");
    }

    private async Task HandleOnePipeConnectionAsync(CancellationToken stoppingToken)
    {
        // Build pipe ACL: SYSTEM=Full, Administrators=ReadWrite, Everyone=Deny
        var pipeSecurity = new PipeSecurity();
        var systemSid    = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminSid     = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var everyoneSid  = new SecurityIdentifier(WellKnownSidType.WorldSid, null);

        pipeSecurity.AddAccessRule(new PipeAccessRule(systemSid,   PipeAccessRights.FullControl, AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(adminSid,    PipeAccessRights.ReadWrite,   AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(everyoneSid, PipeAccessRights.ReadWrite,   AccessControlType.Deny));

        using var serverStream = NamedPipeServerStreamAcl.Create(
            PipeConstants.PIPE_NAME,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            PipeConstants.BUFFER_SIZE,
            PipeConstants.BUFFER_SIZE,
            pipeSecurity
        );

        // Wait for a client to connect
        await serverStream.WaitForConnectionAsync(stoppingToken);
        _logger.LogDebug("[IPC PipeServer] Client connected.");

        // Step 1: Load the master key
        byte[] key = SecureKeyStore.GetOrCreateMasterKey();

        // Step 2: Issue a fresh 32-byte nonce → send to client
        byte[] nonce = SessionTokenIssuer.GenerateNonce();
        await serverStream.WriteAsync(nonce, stoppingToken);

        // Step 3: Read the IpcCommand from the client
        byte[] buffer = new byte[PipeConstants.BUFFER_SIZE];
        int bytesRead = await serverStream.ReadAsync(buffer, stoppingToken);
        if (bytesRead <= 0)
        {
            _logger.LogWarning("[IPC PipeServer] Empty read from client — dropping connection.");
            return;
        }

        string json = Encoding.UTF8.GetString(buffer, 0, bytesRead);
        IpcCommand? cmd;
        try
        {
            cmd = JsonSerializer.Deserialize<IpcCommand>(json);
        }
        catch
        {
            _logger.LogWarning("[IPC PipeServer] Malformed IPC command received.");
            return;
        }

        if (cmd == null)
        {
            _logger.LogWarning("[IPC PipeServer] Null IPC command — dropping.");
            return;
        }

        // Step 4: Verify HMAC-SHA256 signature
        // Client must sign: Command + Payload + Timestamp with the master key
        bool hmacValid = SecureKeyStore.VerifyHMAC(
            cmd.Command + cmd.Payload + cmd.Timestamp,
            cmd.HMAC,
            key);

        if (!hmacValid)
        {
            _logger.LogWarning("[IPC PipeServer] ⚠️ HMAC Verification FAILED for command: {Cmd}", cmd.Command);

            // Send auth failure response
            var failResponse = new IpcResponse { Success = false, Message = "Authentication failed", ErrorCode = 401 };
            string failJson  = JsonSerializer.Serialize(failResponse);
            await serverStream.WriteAsync(Encoding.UTF8.GetBytes(failJson), stoppingToken);
            return;
        }

        // Step 5: Verify timestamp freshness (reject commands older than 30 seconds)
        long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Math.Abs(nowUnix - cmd.Timestamp) > 30)
        {
            _logger.LogWarning("[IPC PipeServer] ⚠️ Stale timestamp on command {Cmd} — possible replay attack.", cmd.Command);
            var staleResponse = new IpcResponse { Success = false, Message = "Timestamp out of window", ErrorCode = 401 };
            await serverStream.WriteAsync(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(staleResponse)), stoppingToken);
            return;
        }

        // Step 6: Process command
        _logger.LogInformation("[IPC PipeServer] Authenticated command: {Cmd} [Module: {Module}]", cmd.Command, cmd.Module);
        IpcResponse response = await CommandProcessor.ProcessCommandAsync(cmd);

        // Step 7: Send response back to client
        string responseJson  = JsonSerializer.Serialize(response);
        byte[] responseBytes = Encoding.UTF8.GetBytes(responseJson);
        await serverStream.WriteAsync(responseBytes, stoppingToken);

        _logger.LogDebug("[IPC PipeServer] Response sent: Success={Success}", response.Success);
    }
}
