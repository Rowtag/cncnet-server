using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using CnCNetServer.Security;
using CnCNetServer.Tunnels;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace CnCNetServer.Tests;

/// <summary>
/// Audit 02.12.2026, CN-9: the UDP maintenance command read a 32-byte hash out of packets it had
/// only checked for 29 bytes. Every such packet threw in the receive loop and was logged with a
/// stack trace - a way to fill the log by datagram.
/// </summary>
public class CommandPacketTests
{
    private sealed class ErrorCounter : ILogEventSink
    {
        public int Errors;

        public void Emit(LogEvent logEvent)
        {
            if (logEvent.Level >= LogEventLevel.Error)
                Interlocked.Increment(ref Errors);
        }
    }

    private static byte[] Command(byte command, byte[] hash, int length)
    {
        var packet = new byte[length];
        BitConverter.TryWriteBytes(packet.AsSpan(4), uint.MaxValue);
        packet[8] = command;
        hash.AsSpan(0, Math.Min(hash.Length, length - 9)).CopyTo(packet.AsSpan(9));
        return packet;
    }

    [Fact]
    public async Task Short_command_packets_are_dropped_quietly_and_a_valid_one_still_works()
    {
        const string password = "unit-test-only";
        var errors = new ErrorCounter();
        var logger = new LoggerConfiguration().WriteTo.Sink(errors).CreateLogger();
        var options = Lab.Options(o => o.Maintenance.Password = password);

        using var http = new HttpClient();
        using var security = new IpSecurityManager(options.Security, Lab.Logger);
        using var tunnel = new TunnelV3(options, security, logger, http);
        using var cts = new CancellationTokenSource();
        var run = tunnel.RunAsync(cts.Token);

        // The command path is only reachable with packet validation off, and only once the
        // 60 s command rate limit has passed; put the tunnel into that state.
        var validationBefore = TunnelV3PacketValidation.Enabled;
        TunnelV3PacketValidation.Enabled = false;
        typeof(TunnelV3).GetField("_lastCommandTicks", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(tunnel, 0L);

        try
        {
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(password));
            using var sender = Lab.Client(Lab.Address(0, 10, 1));
            var server = new System.Net.IPEndPoint(Lab.Server, options.TunnelV3.Port);

            for (var length = 29; length <= 40; length++)
                sender.SendTo(Command(0, hash, length), server);

            await Task.Delay(500);
            Assert.Equal(0, errors.Errors);
            Assert.False(tunnel.IsMaintenanceMode);

            sender.SendTo(Command(0, hash, 41), server);
            Assert.True(await Lab.Eventually(() => tunnel.IsMaintenanceMode, 2000), "valid command toggles maintenance mode");
        }
        finally
        {
            TunnelV3PacketValidation.Enabled = validationBefore;
            cts.Cancel();
            await run;
        }
    }
}
