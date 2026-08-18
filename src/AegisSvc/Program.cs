using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using AegisSvc.IPC;
using AegisSvc.Watchdogs;

namespace AegisSvc;

public class Program
{
    public static void Main(string[] args)
    {
        var builder = Host.CreateDefaultBuilder(args)
            .UseWindowsService(options =>
            {
                options.ServiceName = "AegisSvc";
            })
            .ConfigureServices((hostContext, services) =>
            {
                services.Configure<HostOptions>(options =>
                {
                    options.ShutdownTimeout = TimeSpan.FromSeconds(30);
                    options.BackgroundServiceExceptionBehavior = BackgroundServiceExceptionBehavior.Ignore;
                });

                // Register VpnEnforcer as a singleton so PipeServer can inject it
                // for captive portal command routing.
                services.AddSingleton<VpnEnforcer>();

                // Hosted services — run as background workers
                services.AddHostedService<AegisDaemon>();
                services.AddHostedService(sp => sp.GetRequiredService<VpnEnforcer>());
                services.AddHostedService<PipeServer>();
                services.AddHostedService<UwfWatchdog>();
                services.AddHostedService<TelemetryGuard>();
                services.AddHostedService<AsrEventWatcher>();
                services.AddHostedService<NetworkLeakDetector>();
                services.AddHostedService<ServiceHealthMonitor>();
                services.AddHostedService<TrafficChaffing>();
            });

        IHost host = builder.Build();
        host.Run();
    }
}
