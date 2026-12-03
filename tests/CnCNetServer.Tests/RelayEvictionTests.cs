using CnCNetServer.Security;
using CnCNetServer.Tunnels;

namespace CnCNetServer.Tests;

/// <summary>
/// Audit 02.12.2026, CN-2: the limits of replacing sessions on a full relay.
/// </summary>
public class RelayEvictionTests
{
    [Fact]
    public async Task A_client_that_keeps_talking_is_not_replaced_even_before_it_relays()
    {
        var options = Lab.Options(o => o.Server.MaxClients = 4);
        using var http = new HttpClient();
        using var security = new IpSecurityManager(options.Security, Lab.Logger);
        using var tunnel = new TunnelV3(options, security, Lab.Logger, http);
        using var cts = new CancellationTokenSource();
        var run = tunnel.RunAsync(cts.Token);
        var server = new System.Net.IPEndPoint(Lab.Server, options.TunnelV3.Port);

        // Four clients waiting for their game: registered, nothing relayed yet, re-sending their
        // registration once a second.
        var waiting = Enumerable.Range(0, 4).Select(i => Lab.Client(Lab.Address(0, 1, 1 + i))).ToArray();
        var until = Environment.TickCount64 + (TunnelV3.UnrelayedEvictionMinIdleSeconds + 2) * 1000;
        uint newcomer = 0x50000000;

        while (Environment.TickCount64 < until)
        {
            for (var i = 0; i < waiting.Length; i++)
                waiting[i].SendTo(Lab.V3Registration(0x20000001 + (uint)i), server);

            // ... while registrations from other addresses keep arriving.
            for (var i = 0; i < 20; i++)
                Lab.SendOnce(Lab.Address(4, 0, 1 + i), options.TunnelV3.Port, Lab.V3Registration(newcomer++));

            await Task.Delay(1000);
        }

        Assert.Equal(4, tunnel.ConnectedClients);
        Assert.Equal(0, tunnel.SessionsEvicted);

        // Nothing leaked in the per-address accounting: the refused newcomers hold no slot.
        Assert.Equal(4, security.GetStatistics().TrackedIps);

        foreach (var socket in waiting)
            socket.Dispose();
        cts.Cancel();
        await run;
    }
}
