using System.Net;
using System.Net.Sockets;
using CnCNetServer.Configuration;
using CnCNetServer.Security;
using Serilog;

namespace CnCNetServer.Tests;

/// <summary>
/// Helpers for tests that run the real listeners on loopback. The tunnels refuse 127.0.0.1 as a
/// remote address, so clients bind to other addresses of 127.0.0.0/8 - which also gives every test
/// as many distinct "source IPs" as it wants without forging anything.
/// </summary>
internal static class Lab
{
    public static readonly ILogger Logger = new LoggerConfiguration().CreateLogger();
    public static readonly IPAddress Server = IPAddress.Parse("127.0.0.1");

    public static ServiceOptions Options(Action<ServiceOptions>? configure = null)
    {
        var options = new ServiceOptions();
        options.MasterServer.Enabled = false;
        options.Security.ExternalBlacklistUrls = [];
        options.Server.MaxClients = 250;
        options.Server.ClientTimeout = 60;
        options.TunnelV3.Port = FreePort();
        options.TunnelV2.Port = FreePort();
        options.TunnelV2.IpLimit = 4;
        configure?.Invoke(options);
        return options;
    }

    public static int FreePort()
    {
        using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)udp.LocalEndPoint!).Port;
    }

    /// <summary>A loopback address that is not 127.0.0.1: 127.{a}.{b}.{c}.</summary>
    public static IPAddress Address(int a, int b, int c) => new([127, (byte)a, (byte)b, (byte)c]);

    public static Socket Client(IPAddress local, int receiveTimeoutMs = 300)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(local, 0));
        socket.ReceiveTimeout = receiveTimeoutMs;
        return socket;
    }

    public static void SendOnce(IPAddress local, int port, byte[] payload)
    {
        using var socket = Client(local);
        socket.SendTo(payload, new IPEndPoint(Server, port));
    }

    /// <summary>Sends <paramref name="payload"/> and reports whether anything came back.</summary>
    public static bool GetsAnswer(Socket socket, int port, byte[] payload, int attempts = 1)
    {
        var buffer = new byte[2048];
        for (var i = 0; i < attempts; i++)
        {
            socket.SendTo(payload, new IPEndPoint(Server, port));
            try
            {
                if (socket.Receive(buffer) > 0)
                    return true;
            }
            catch (SocketException)
            {
                // timed out, try again
            }
        }

        return false;
    }

    public static bool Receives(Socket socket)
    {
        try
        {
            return socket.Receive(new byte[2048]) > 0;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    public static void Drain(Socket socket)
    {
        var previous = socket.ReceiveTimeout;
        socket.ReceiveTimeout = 20;
        while (Receives(socket))
        {
        }

        socket.ReceiveTimeout = previous;
    }

    public static async Task<bool> Eventually(Func<bool> condition, int timeoutMs, int stepMs = 100)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (Environment.TickCount64 < deadline)
        {
            if (condition())
                return true;
            await Task.Delay(stepMs);
        }

        return condition();
    }

    // --- V3 wire format: [sender uint32 LE][receiver uint32 LE][payload] ---

    public static byte[] V3Ping()
    {
        var packet = new byte[50];
        Random.Shared.NextBytes(packet.AsSpan(8));
        return packet;
    }

    public static byte[] V3Registration(uint sender)
    {
        var packet = new byte[8];
        BitConverter.TryWriteBytes(packet.AsSpan(0), sender);
        return packet;
    }

    public static byte[] V3Data(uint sender, uint receiver, int payloadBytes = 16)
    {
        var packet = new byte[8 + payloadBytes];
        BitConverter.TryWriteBytes(packet.AsSpan(0), sender);
        BitConverter.TryWriteBytes(packet.AsSpan(4), receiver);
        packet.AsSpan(8).Fill(0x42);
        return packet;
    }

    // --- V2 wire format: [sender int16 BE][receiver int16 BE][payload] ---

    public static byte[] V2Packet(short sender, short receiver, int payloadBytes = 0)
    {
        var packet = new byte[4 + payloadBytes];
        packet[0] = (byte)(sender >> 8);
        packet[1] = (byte)sender;
        packet[2] = (byte)(receiver >> 8);
        packet[3] = (byte)receiver;
        packet.AsSpan(4).Fill(0x42);
        return packet;
    }

    public static byte[] V2Ping()
    {
        var packet = new byte[50];
        Random.Shared.NextBytes(packet.AsSpan(4));
        return packet;
    }

    // --- STUN: 48 bytes, id 26262 in network order at offset 0 ---

    public static byte[] StunRequest()
    {
        var packet = new byte[48];
        Random.Shared.NextBytes(packet);
        packet[0] = 26262 >> 8;
        packet[1] = 26262 & 0xFF;
        return packet;
    }
}
