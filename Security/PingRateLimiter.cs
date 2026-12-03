namespace CnCNetServer.Security;

/// <summary>
/// Which listener a ping or STUN request arrived on. Each scope has its own limiter, so a flood on
/// one port cannot use up the answers of another.
/// </summary>
public enum PingScope
{
    TunnelV3,
    TunnelV2,
    Stun,
}

/// <summary>
/// Limits how many ping (or STUN) requests are answered: per source address within a window, and
/// in total by a budget that refills continuously.
/// </summary>
/// <remarks>
/// The source address of a UDP datagram is not verified, so every limit here has to hold up against
/// forged addresses:
///
/// - The total is a budget of answers per time, not a cap on the number of addresses seen. A cap on
///   addresses stays exhausted for as long as the forged entries live, which is what let a few
///   thousand datagrams silence a server for minutes. A budget recovers at its refill rate the
///   moment a flood stops, and while one lasts a share of the genuine requests is still answered.
/// - The per-address table only gains an entry together with an answer, so the budget bounds its
///   size (to <c>2 x maxGlobal</c> per window) and it is emptied at the end of every window.
///   Nothing is kept beyond that, and nothing here is shared with connection tracking.
///
/// What this cannot do: tell a forged request from a genuine one. A flood well above the refill
/// rate still crowds out most genuine pings for as long as it lasts.
/// </remarks>
internal sealed class PingRateLimiter
{
    /// <summary>Length of the per-address window and the time in which the budget refills once.</summary>
    public const int DefaultWindowSeconds = 60;

    private readonly Lock _lock = new();
    private readonly Dictionary<uint, int> _answeredPerAddress = new();
    private readonly Func<long> _clockMilliseconds;
    private readonly long _windowMilliseconds;

    private long _windowStart;
    private long _lastRefill;
    private double _budget = -1; // filled on first use, when the configured limit is known

    public PingRateLimiter(int windowSeconds = DefaultWindowSeconds, Func<long>? clockMilliseconds = null)
    {
        _windowMilliseconds = Math.Max(1, windowSeconds) * 1000L;
        _clockMilliseconds = clockMilliseconds ?? (static () => Environment.TickCount64);
        _windowStart = _lastRefill = _clockMilliseconds();
    }

    /// <summary>Number of addresses answered in the current window.</summary>
    public int TrackedAddresses
    {
        get
        {
            lock (_lock)
                return _answeredPerAddress.Count;
        }
    }

    /// <summary>
    /// Decides whether a request from <paramref name="address"/> gets an answer, and counts it if so.
    /// </summary>
    /// <param name="maxPerAddress">Answers one address gets per window.</param>
    /// <param name="maxGlobal">Answers given in total per window, as a continuously refilled budget.</param>
    public bool TryAcquire(uint address, int maxPerAddress, int maxGlobal)
    {
        if (maxPerAddress <= 0 || maxGlobal <= 0)
            return false;

        lock (_lock)
        {
            var now = _clockMilliseconds();

            if (now - _windowStart >= _windowMilliseconds)
            {
                // Clear keeps the buckets, so a steady state allocates nothing here.
                _answeredPerAddress.Clear();
                _windowStart = now;
            }

            if (_budget < 0)
            {
                _budget = maxGlobal;
            }
            else
            {
                _budget = Math.Min(maxGlobal, _budget + (now - _lastRefill) * (double)maxGlobal / _windowMilliseconds);
            }

            _lastRefill = now;

            // The per-address check comes first and costs no budget: one noisy address is refused
            // without taking answers away from everybody else.
            _answeredPerAddress.TryGetValue(address, out var answered);
            if (answered >= maxPerAddress)
                return false;

            if (_budget < 1)
                return false;

            _budget -= 1;
            _answeredPerAddress[address] = answered + 1;
            return true;
        }
    }
}
