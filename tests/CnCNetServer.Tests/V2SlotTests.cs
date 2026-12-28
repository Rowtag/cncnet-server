using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using CnCNetServer.Security;
using CnCNetServer.Tunnels;

namespace CnCNetServer.Tests;

/// <summary>
/// Audit 02.12.2026, CN-3: the V2 tunnel hands out slots over HTTP and binds each slot to whoever
/// sends the first UDP packet for its id. Limits have to exist on both paths.
/// </summary>
public class V2SlotTests
{
    private sealed class V2 : IDisposable
    {
        private readonly HttpClient _serverHttp = new();
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _run;

        public V2(Action<Configuration.ServiceOptions>? configure = null)
        {
            Options = Lab.Options(configure);
            Security = new IpSecurityManager(Options.Security, Lab.Logger);
            Tunnel = new TunnelV2(Options, Security, Lab.Logger, _serverHttp);
            _run = Tunnel.RunAsync(_cts.Token);
            Thread.Sleep(300);
        }

        public Configuration.ServiceOptions Options { get; }
        public IpSecurityManager Security { get; }
        public TunnelV2 Tunnel { get; }
        public int Port => Options.TunnelV2.Port;
        public IPEndPoint EndPoint => new(Lab.Server, Port);

        /// <summary>GET /request?clients=n from the given local address. Returns the status code and the ids.</summary>
        public async Task<(int Status, short[] Ids)> RequestSlots(int clients, IPAddress? from = null)
        {
            using var handler = new SocketsHttpHandler();
            if (from != null)
            {
                handler.ConnectCallback = async (context, token) =>
                {
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    socket.Bind(new IPEndPoint(from, 0));
                    await socket.ConnectAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, token);
                    return new NetworkStream(socket, ownsSocket: true);
                };
            }

            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
            using var response = await client.GetAsync($"http://127.0.0.1:{Port}/request?clients={clients}");
            var body = await response.Content.ReadAsStringAsync();
            var ids = response.IsSuccessStatusCode ? JsonSerializer.Deserialize<short[]>(body)! : [];
            return ((int)response.StatusCode, ids);
        }

        public void Dispose()
        {
            _cts.Cancel();
            Tunnel.Dispose();
            try { _run.Wait(2000); } catch (AggregateException) { }
            Security.Dispose();
            _serverHttp.Dispose();
        }
    }

    private static bool Relays(V2 v2, Socket from, short fromId, Socket to, short toId)
    {
        Lab.Drain(to);
        from.SendTo(Lab.V2Packet(fromId, toId, 16), v2.EndPoint);
        return Lab.Receives(to);
    }

    [Fact]
    public async Task One_address_cannot_collect_slots_interval_after_interval()
    {
        // A one-second heartbeat resets the per-interval request counter quickly, the way a
        // patient requester experiences the real 60 s interval.
        using var v2 = new V2(o => o.MasterServer.AnnounceIntervalSeconds = 1);
        var requester = Lab.Address(0, 5, 1);
        var until = Environment.TickCount64 + 6000;

        while (Environment.TickCount64 < until)
        {
            await v2.RequestSlots(8, requester);
            await Task.Delay(100);
        }

        // IpLimit (4) requests of 8 slots is what one address may hold at a time.
        Assert.InRange(v2.Tunnel.ConnectedClients, 8, 32);

        // Other addresses are not affected by the one that is at its limit.
        var (status, ids) = await v2.RequestSlots(2, Lab.Address(0, 5, 2));
        Assert.Equal(200, status);
        Assert.Equal(2, ids.Length);
    }

    [Fact]
    public async Task Blacklisted_addresses_get_no_service_from_the_v2_tunnel()
    {
        using var v2 = new V2();
        var banned = Lab.Address(0, 6, 1);
        v2.Security.AddToBlacklist(banned);

        using var bannedSocket = Lab.Client(banned);
        using var otherSocket = Lab.Client(Lab.Address(0, 6, 2));
        Assert.True(Lab.GetsAnswer(otherSocket, v2.Port, Lab.V2Ping(), attempts: 3), "ping from an ordinary address");
        Assert.False(Lab.GetsAnswer(bannedSocket, v2.Port, Lab.V2Ping(), attempts: 2), "ping from a blacklisted address");

        var (status, _) = await v2.RequestSlots(2, banned);
        Assert.Equal(403, status);
    }

    [Fact]
    public async Task One_address_can_bind_one_game_worth_of_slots_and_no_more()
    {
        using var v2 = new V2();
        var (_, first) = await v2.RequestSlots(8, Lab.Address(0, 7, 9));
        var (_, second) = await v2.RequestSlots(8, Lab.Address(0, 7, 9));
        var ids = first.Concat(second).ToArray();
        Assert.Equal(16, ids.Length);

        // Sixteen sockets behind one address, one slot each.
        var address = Lab.Address(0, 7, 1);
        var sockets = ids.Select(_ => Lab.Client(address)).ToArray();
        for (var i = 0; i < ids.Length; i++)
            sockets[i].SendTo(Lab.V2Packet(ids[i], 0), v2.EndPoint);

        Assert.True(await Lab.Eventually(() => v2.Tunnel.ReservedSlots >= 8, 2000), "eight slots bound");
        await Task.Delay(300);
        Assert.Equal(8, v2.Tunnel.ReservedSlots);

        // The eight that got in are a working game.
        Assert.True(Relays(v2, sockets[0], ids[0], sockets[1], ids[1]), "slot 0 -> slot 1");
        Assert.True(Relays(v2, sockets[7], ids[7], sockets[0], ids[0]), "slot 7 -> slot 0");

        foreach (var socket in sockets)
            socket.Dispose();
    }

    [Fact]
    public async Task Sweeping_the_id_space_does_not_capture_slots_before_their_players_arrive()
    {
        using var v2 = new V2();
        var (status, ids) = await v2.RequestSlots(2, Lab.Address(0, 8, 9));
        Assert.Equal(200, status);

        // Somebody who was not given the ids tries all of them, between the host's HTTP request
        // and the players' first packets.
        using (var scanner = Lab.Client(Lab.Address(0, 8, 1)))
        {
            var sent = 0;
            for (var id = short.MinValue; ; id++)
            {
                if (id != 0)
                {
                    scanner.SendTo(Lab.V2Packet(id, 0), v2.EndPoint);
                    if (++sent % 400 == 0)
                        await Task.Delay(4);
                }

                if (id == short.MaxValue)
                    break;
            }
        }

        await Task.Delay(500);

        using var alice = Lab.Client(Lab.Address(0, 8, 2));
        using var bob = Lab.Client(Lab.Address(0, 8, 3));
        alice.SendTo(Lab.V2Packet(ids[0], 0), v2.EndPoint);
        bob.SendTo(Lab.V2Packet(ids[1], 0), v2.EndPoint);
        await Task.Delay(200);

        Assert.True(Relays(v2, alice, ids[0], bob, ids[1]), "alice -> bob after a sweep of all ids");
        Assert.True(Relays(v2, bob, ids[1], alice, ids[0]), "bob -> alice after a sweep of all ids");
    }

    [Fact]
    public async Task A_full_probe_table_does_not_hide_a_sweep_from_one_address()
    {
        using var v2 = new V2();

        // More sources than the server tracks individually each send for one id that does not
        // exist - the way forged source addresses would - so the table of probing addresses is
        // full before the scanner starts.
        var filler = Lab.V2Packet(77, 0);
        for (var i = 0; i < 6000; i++)
        {
            Lab.SendOnce(Lab.Address(1, i / 250, 1 + i % 250), v2.Port, filler);
            if (i % 400 == 0)
                await Task.Delay(4);
        }

        await Task.Delay(300);

        // Without this the test would prove nothing: the scanner has to be an address the table
        // had no room for.
        Assert.True(v2.Tunnel.ProbeOverflowInUse, "the table of probing addresses is full");

        var (status, ids) = await v2.RequestSlots(2, Lab.Address(0, 10, 9));
        Assert.Equal(200, status);

        using (var scanner = Lab.Client(Lab.Address(0, 10, 1)))
        {
            var sent = 0;
            for (var id = short.MinValue; ; id++)
            {
                if (id != 0)
                {
                    scanner.SendTo(Lab.V2Packet(id, 0), v2.EndPoint);
                    if (++sent % 400 == 0)
                        await Task.Delay(4);
                }

                if (id == short.MaxValue)
                    break;
            }
        }

        await Task.Delay(500);

        using var alice = Lab.Client(Lab.Address(0, 10, 2));
        using var bob = Lab.Client(Lab.Address(0, 10, 3));
        alice.SendTo(Lab.V2Packet(ids[0], 0), v2.EndPoint);
        bob.SendTo(Lab.V2Packet(ids[1], 0), v2.EndPoint);
        await Task.Delay(200);

        Assert.True(Relays(v2, alice, ids[0], bob, ids[1]), "alice -> bob after a sweep behind a full table");
        Assert.True(Relays(v2, bob, ids[1], alice, ids[0]), "bob -> alice after a sweep behind a full table");
    }

    [Fact]
    public async Task A_client_repeating_one_stale_id_is_not_treated_as_a_sweep()
    {
        using var v2 = new V2();
        var address = Lab.Address(0, 9, 1);
        using var player = Lab.Client(address);
        using var peer = Lab.Client(Lab.Address(0, 9, 2));

        // Keeps sending for a slot that no longer exists - e.g. after the server was restarted.
        for (var i = 0; i < 500; i++)
            player.SendTo(Lab.V2Packet(12345, 0, 8), v2.EndPoint);
        await Task.Delay(300);

        var (_, ids) = await v2.RequestSlots(2, address);
        player.SendTo(Lab.V2Packet(ids[0], 0), v2.EndPoint);
        peer.SendTo(Lab.V2Packet(ids[1], 0), v2.EndPoint);
        await Task.Delay(200);

        Assert.True(Relays(v2, player, ids[0], peer, ids[1]), "player -> peer");
        Assert.True(Relays(v2, peer, ids[1], player, ids[0]), "peer -> player");
    }
}
