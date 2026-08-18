using System.Diagnostics;

namespace AegisUI.Core;

public static class ProcessRunner
{
    public static (int ExitCode, string StdOut, string StdErr) Run(string fileName, string arguments, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var process = new Process { StartInfo = psi };
            bool started = process.Start();
            if (!started)
            {
                return (-1, string.Empty, $"Failed to launch process: {fileName}");
            }

            // Read stdout and stderr concurrently to prevent deadlock
            var stdoutTask = process.StandardOutput.ReadToEndAsync();
            var stderrTask = process.StandardError.ReadToEndAsync();

            bool exited = process.WaitForExit(timeoutMs);
            if (!exited)
            {
                try { process.Kill(); } catch { }
            }

            // Ensure stream tasks complete without deadlocking
            Task.WhenAll(stdoutTask, stderrTask)
                .GetAwaiter().GetResult();

            return (exited ? process.ExitCode : -1,
                    stdoutTask.Result,
                    stderrTask.Result);
        }
        catch (Exception ex)
        {
            return (-1, string.Empty, $"Process execution error ({fileName}): {ex.Message}");
        }
    }
}
