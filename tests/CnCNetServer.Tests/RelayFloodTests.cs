using System.Net.Sockets;
using CnCNetServer.Security;
using CnCNetServer.Tunnels;

namespace CnCNetServer.Tests;

/// <summary>
/// Audit 02.12.2026, CN-2: V3 registrations cost one datagram from an unverified address. They must
/// not be able to hold every slot of a relay, and dead sessions must not outlive their timeout by
/// a whole announce interval.
/// </summary>
public class RelayFloodTests
{
    // TunnelV3.UnrelayedEvictionMinIdleSeconds plus a margin. Written out so that this file also
    // compiles against the code before the fix.
    private const int IdleBeforeReplacementMs = 5500;

    private sealed class Relay : IDisposable
    {
        private readonly HttpClient _http = new();
        private readonly CancellationTokenSource _cts = new();
        private readonly IpSecurityManager _security;
        private readonly Task _run;

        public Relay(Action<Configuration.ServiceOptions> configure)
        {
            Options = Lab.Options(configure);
            _security = new IpSecurityManager(Options.Security, Lab.Logger);
            Tunnel = new TunnelV3(Options, _security, Lab.Logger, _http);
            _run = Tunnel.RunAsync(_cts.Token);
        }

        public Configuration.ServiceOptions Options { get; }
        public TunnelV3 Tunnel { get; }
        public int Port => Options.TunnelV3.Port;

        public void Dispose()
        {
            _cts.Cancel();
            _run.Wait(2000);
            Tunnel.Dispose();
            _security.Dispose();
            _http.Dispose();
        }
    }

    /// <summary>One registration each, <paramref name="count"/> sessions spread over enough addresses to stay under the per-IP limit.</summary>
    private static void RegisterOnce(Relay relay, int count, uint firstId, int addressBlock)
    {
        for (var i = 0; i < count; i++)
            Lab.SendOnce(Lab.Address(addressBlock, 0, 1 + i / 8), relay.Port, Lab.V3Registration(firstId + (uint)i));
    }

    private static bool Relays(Relay relay, Socket from, uint fromId, Socket to, uint toId)
    {
        Lab.Drain(to);
        from.SendTo(Lab.V3Data(fromId, toId), new System.Net.IPEndPoint(Lab.Server, relay.Port));
        return Lab.Receives(to);
    }

    [Fact]
    public async Task Stale_registrations_do_not_lock_new_players_out_of_a_full_relay()
    {
        using var relay = new Relay(o => o.Server.MaxClients = 20);

        RegisterOnce(relay, 20, 0x10000000, addressBlock: 2);
        Assert.True(await Lab.Eventually(() => relay.Tunnel.ConnectedClients == 20, 2000), "relay is full");

        await Task.Delay(IdleBeforeReplacementMs);

        using var alice = Lab.Client(Lab.Address(0, 0, 5));
        using var bob = Lab.Client(Lab.Address(0, 0, 6));
        const uint aliceId = 0x20000001, bobId = 0x20000002;
        alice.SendTo(Lab.V3Registration(aliceId), new System.Net.IPEndPoint(Lab.Server, relay.Port));
        bob.SendTo(Lab.V3Registration(bobId), new System.Net.IPEndPoint(Lab.Server, relay.Port));
        await Task.Delay(200);

        Assert.True(Relays(relay, alice, aliceId, bob, bobId), "alice -> bob through a relay that was full of stale registrations");
        Assert.True(Relays(relay, bob, bobId, alice, aliceId), "bob -> alice");
        Assert.True(relay.Tunnel.ConnectedClients <= 20, "client limit still holds");
    }

    [Fact]
    public async Task Sessions_that_have_relayed_are_not_replaced()
    {
        using var relay = new Relay(o => o.Server.MaxClients = 4);

        using var alice = Lab.Client(Lab.Address(0, 0, 5));
        using var bob = Lab.Client(Lab.Address(0, 0, 6));
        const uint aliceId = 0x20000001, bobId = 0x20000002;
        var server = new System.Net.IPEndPoint(Lab.Server, relay.Port);
        alice.SendTo(Lab.V3Registration(aliceId), server);
        bob.SendTo(Lab.V3Registration(bobId), server);
        await Task.Delay(200);
        Assert.True(Relays(relay, alice, aliceId, bob, bobId), "alice -> bob before the flood");
        Assert.True(Relays(relay, bob, bobId, alice, aliceId), "bob -> alice before the flood");

        RegisterOnce(relay, 2, 0x10000000, addressBlock: 2);
        Assert.True(await Lab.Eventually(() => relay.Tunnel.ConnectedClients == 4, 2000), "relay is full");

        // Everybody is silent for longer than the replacement threshold, the two players included.
        await Task.Delay(IdleBeforeReplacementMs);

        // Four newcomers want in. Two can take the place of the stale registrations; the other two
        // must be refused, because the only sessions left are the players'.
        using var carol = Lab.Client(Lab.Address(0, 0, 7));
        using var dave = Lab.Client(Lab.Address(0, 0, 8));
        carol.SendTo(Lab.V3Registration(0x30000001), server);
        dave.SendTo(Lab.V3Registration(0x30000002), server);
        await Task.Delay(100);
        RegisterOnce(relay, 2, 0x40000000, addressBlock: 3);
        await Task.Delay(200);

        Assert.Equal(4, relay.Tunnel.ConnectedClients);
        Assert.True(Relays(relay, carol, 0x30000001, dave, 0x30000002), "newcomers took the stale slots");

        // Bob never re-registers here: he only receives. If his session had been replaced, the
        // packet would have nowhere to go.
        Assert.True(Relays(relay, alice, aliceId, bob, bobId), "alice -> bob after the flood");
    }

    [Fact]
    public async Task Timed_out_sessions_are_removed_without_waiting_for_the_next_announce()
    {
        using var relay = new Relay(o =>
        {
            o.Server.ClientTimeout = 2;
            o.MasterServer.AnnounceIntervalSeconds = 60;
        });

        RegisterOnce(relay, 3, 0x10000000, addressBlock: 2);
        Assert.True(await Lab.Eventually(() => relay.Tunnel.ConnectedClients == 3, 2000), "sessions registered");
        Assert.True(await Lab.Eventually(() => relay.Tunnel.ConnectedClients == 0, 9000), "sessions gone a few seconds after their timeout");
    }
}
