using CnCNetServer.PeerToPeer;
using CnCNetServer.Security;
using CnCNetServer.Tunnels;

namespace CnCNetServer.Tests;

/// <summary>
/// Audit 02.12.2026, CN-1: datagrams from many source addresses must not switch off ping and STUN
/// answers for everybody else.
/// </summary>
public class PingFloodTests
{
    private const int MaxPingsGlobal = 300;

    [Fact]
    public async Task Pings_from_many_addresses_do_not_silence_ping_and_stun_for_others()
    {
        var options = Lab.Options(o =>
        {
            o.Security.MaxPingsGlobal = MaxPingsGlobal;
            o.Security.MaxPingsPerIp = 20;
        });
        var stunPort = Lab.FreePort();

        using var http = new HttpClient();
        using var security = new IpSecurityManager(options.Security, Lab.Logger);
        using var v3 = new TunnelV3(options, security, Lab.Logger, http);
        using var v2 = new TunnelV2(options, security, Lab.Logger, http);
        using var stun = new StunServer(stunPort, security, Lab.Logger);
        using var cts = new CancellationTokenSource();
        var tasks = new[] { v3.RunAsync(cts.Token), v2.RunAsync(cts.Token), stun.RunAsync(cts.Token) };

        using var player = Lab.Client(Lab.Address(0, 0, 2));
        Assert.True(Lab.GetsAnswer(player, options.TunnelV3.Port, Lab.V3Ping(), attempts: 3), "V3 ping before the flood");

        // One ping each from more addresses than the global limit - what a flood with forged
        // source addresses looks like to the server.
        for (var i = 0; i < MaxPingsGlobal + 50; i++)
            Lab.SendOnce(Lab.Address(1, i / 250, 1 + i % 250), options.TunnelV3.Port, Lab.V3Ping());

        await Task.Delay(1500);

        // STUN and the V2 tunnel were not flooded at all and have to keep answering.
        using var other = Lab.Client(Lab.Address(0, 0, 3));
        Assert.True(Lab.GetsAnswer(other, stunPort, Lab.StunRequest(), attempts: 3), "STUN after a V3 ping flood");
        Assert.True(Lab.GetsAnswer(other, options.TunnelV2.Port, Lab.V2Ping(), attempts: 3), "V2 ping after a V3 ping flood");

        // The flooded listener recovers on its own once the flood is over (budget refill), instead
        // of staying silent until the forged entries age out minutes later.
        using var late = Lab.Client(Lab.Address(0, 0, 4));
        Assert.True(Lab.GetsAnswer(late, options.TunnelV3.Port, Lab.V3Ping(), attempts: 3), "V3 ping after the flood");

        cts.Cancel();
        await Task.WhenAll(tasks);
    }

    [Fact]
    public void Connection_tracking_keeps_no_entry_for_addresses_without_a_session()
    {
        var options = Lab.Options();
        using var security = new IpSecurityManager(options.Security, Lab.Logger);

        for (uint address = 1; address <= 10000; address++)
        {
            Assert.True(security.TrackConnection(address, 8));
            security.ReleaseConnection(address);
        }

        Assert.Equal(0, security.GetStatistics().TrackedIps);

        // The per-address limit itself is unchanged.
        for (var i = 0; i < 8; i++)
            Assert.True(security.TrackConnection(0x01010101u, 8));
        Assert.False(security.TrackConnection(0x01010101u, 8));
        security.ReleaseConnection(0x01010101u);
        Assert.True(security.TrackConnection(0x01010101u, 8));
    }
}
