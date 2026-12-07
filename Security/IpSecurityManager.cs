using System.Collections.Concurrent;
using System.Net;
using CnCNetServer.Configuration;
using Serilog;

namespace CnCNetServer.Security;

/// <summary>
/// Manages IP-based security including rate limiting, blacklisting, and DDoS protection.
/// Thread-safe for concurrent access from multiple tunnel handlers.
/// </summary>
/// <remarks>
/// Every method a tunnel calls here sits on the per-packet path, so all of them are allocation-free
/// and none scale with the number of tracked IPs or blacklist entries. Addresses are keyed by their
/// numeric IPv4 form to keep that true - string keys would mean allocating and hashing a string for
/// every packet received.
/// </remarks>
public sealed class IpSecurityManager : IDisposable
{
    private readonly ILogger _logger;
    private readonly SecurityOptions _options;
    private readonly Timer _cleanupTimer;
    private readonly Timer _blacklistRefreshTimer;

    // Live sessions per IP, keyed by numeric IPv4 address. An entry exists exactly as long as the
    // address holds at least one session, so the table is bounded by the tunnels' client limits.
    // Deliberately a separate table from the ping limiters below: pings arrive from unverified
    // (forgeable) addresses in any number, and must never be able to fill or age this one.
    private readonly Dictionary<uint, int> _connections = new();
    private readonly Lock _connectionsLock = new();

    // Ping and STUN answers, one limiter per listener kind. See PingRateLimiter for the model.
    private readonly PingRateLimiter _tunnelV3Pings = new();
    private readonly PingRateLimiter _tunnelV2Pings = new();
    private readonly PingRateLimiter _stunRequests = new();

    // Local blacklist: IPs that exceeded limits.
    private readonly ConcurrentDictionary<uint, DateTime> _localBlacklist = new();

    // External blacklists, single addresses and CIDR networks alike, as one searchable range set.
    // Replaced wholesale on refresh; readers take the reference once and never see a partial swap.
    private volatile IpRangeSet _externalBlacklist = IpRangeSet.Empty;

    // Statistics
    private long _totalConnections;
    private long _blockedByLocalBlacklist;
    private long _blockedByExternalBlacklist;

    private const int CleanupIntervalSeconds = 60;
    private const int BlacklistRefreshIntervalHours = 1;

    // Widest network accepted from an external blacklist. The widest entry in the lists shipped
    // by default is 224.0.0.0/3 (multicast and reserved space, firehol level 1); anything wider
    // is a broken or hostile list - 0.0.0.0/0 would block every player.
    internal const int MinBlacklistPrefixLength = 3;

    // A refreshed blacklist covering more than this many addresses is not applied. The default
    // lists cover roughly a seventh of the IPv4 space, nearly all of it unroutable.
    internal const ulong MaxBlacklistCoverage = 1UL << 31;

    public IpSecurityManager(SecurityOptions options, ILogger logger)
    {
        _options = options;
        _logger = logger.ForContext<IpSecurityManager>();

        _cleanupTimer = new Timer(
            CleanupExpiredEntries,
            null,
            TimeSpan.FromSeconds(CleanupIntervalSeconds),
            TimeSpan.FromSeconds(CleanupIntervalSeconds));

        _blacklistRefreshTimer = new Timer(
            async _ => await RefreshExternalBlacklistsAsync(),
            null,
            TimeSpan.Zero,
            TimeSpan.FromHours(BlacklistRefreshIntervalHours));
    }

    /// <summary>
    /// Checks if an IP address is allowed to connect (not blacklisted).
    /// </summary>
    public bool IsConnectionAllowed(IPAddress address)
        => IpRangeSet.TryGetKey(address, out var key) ? IsConnectionAllowed(key) : true;

    /// <summary>
    /// Checks if an address, already in numeric form, is allowed to connect. Preferred on packet
    /// paths that have decoded the address themselves.
    /// </summary>
    public bool IsConnectionAllowed(uint address)
    {
        Interlocked.Increment(ref _totalConnections);

        // Check local blacklist
        if (_localBlacklist.TryGetValue(address, out var expiry))
        {
            if (DateTime.UtcNow < expiry)
            {
                Interlocked.Increment(ref _blockedByLocalBlacklist);
                return false;
            }

            _localBlacklist.TryRemove(address, out _);
        }

        // Check external blacklist (snapshot - safe for concurrent reads)
        if (_externalBlacklist.Contains(address))
        {
            Interlocked.Increment(ref _blockedByExternalBlacklist);
            return false;
        }

        return true;
    }

    /// <summary>
    /// Checks if a ping (or STUN) request from an IP is within rate limits, and counts it if so.
    /// </summary>
    /// <param name="scope">The listener the request arrived on; each has its own limits.</param>
    /// <param name="maxPerIp">Answers one address gets per minute.</param>
    /// <param name="maxGlobal">
    /// Answers given in total per minute, as a budget that refills continuously. It is not a cap
    /// on the number of addresses seen: forged source addresses must not be able to exhaust it
    /// for longer than the flood itself lasts.
    /// </param>
    public bool IsPingAllowed(PingScope scope, IPAddress address, int maxPerIp, int maxGlobal)
        => !IpRangeSet.TryGetKey(address, out var key) || IsPingAllowed(scope, key, maxPerIp, maxGlobal);

    /// <inheritdoc cref="IsPingAllowed(PingScope, IPAddress, int, int)"/>
    public bool IsPingAllowed(PingScope scope, uint address, int maxPerIp, int maxGlobal)
        => GetPingLimiter(scope).TryAcquire(address, maxPerIp, maxGlobal);

    private PingRateLimiter GetPingLimiter(PingScope scope) => scope switch
    {
        PingScope.TunnelV3 => _tunnelV3Pings,
        PingScope.TunnelV2 => _tunnelV2Pings,
        _ => _stunRequests,
    };

    /// <summary>
    /// Tracks a connection for rate limiting purposes. Returns false if the IP is already at
    /// <paramref name="maxConnectionsPerIp"/>, in which case nothing is tracked and the caller
    /// must not create a session.
    /// </summary>
    /// <remarks>
    /// A rejected attempt leaves no trace: the count is only raised for a session that is actually
    /// created, so every increment is matched by exactly one <see cref="ReleaseConnection(uint)"/>.
    /// </remarks>
    public bool TrackConnection(IPAddress address, int maxConnectionsPerIp)
        => !IpRangeSet.TryGetKey(address, out var key) || TrackConnection(key, maxConnectionsPerIp);

    /// <inheritdoc cref="TrackConnection(IPAddress, int)"/>
    public bool TrackConnection(uint address, int maxConnectionsPerIp)
    {
        lock (_connectionsLock)
        {
            _connections.TryGetValue(address, out var count);
            if (count >= maxConnectionsPerIp)
                return false;

            _connections[address] = count + 1;
            return true;
        }
    }

    /// <summary>
    /// Decrements the connection count for an IP when a client disconnects.
    /// </summary>
    public void ReleaseConnection(IPAddress address)
    {
        if (IpRangeSet.TryGetKey(address, out var key))
            ReleaseConnection(key);
    }

    /// <inheritdoc cref="ReleaseConnection(IPAddress)"/>
    public void ReleaseConnection(uint address)
    {
        lock (_connectionsLock)
        {
            if (!_connections.TryGetValue(address, out var count))
                return;

            // The entry goes with the last session. Keeping idle entries around would let a
            // stream of short-lived sessions from forged addresses grow the table without bound.
            if (count <= 1)
                _connections.Remove(address);
            else
                _connections[address] = count - 1;
        }
    }

    /// <summary>
    /// Adds an IP to the local blacklist.
    /// </summary>
    public void AddToBlacklist(IPAddress address)
    {
        if (!IpRangeSet.TryGetKey(address, out var key))
            return;

        var expiry = DateTime.UtcNow.AddHours(_options.IpBlacklistDurationHours);
        _localBlacklist[key] = expiry;
        _logger.Warning("IP {IP} added to local blacklist until {Expiry}", IpAnonymizer.Anonymize(address), expiry);
    }

    /// <summary>
    /// Gets all currently blocked IPs from the local blacklist.
    /// </summary>
    public IEnumerable<BlockedIpInfo> GetBlockedIps()
    {
        var now = DateTime.UtcNow;
        return _localBlacklist
            .Where(kvp => kvp.Value > now)
            .Select(kvp => new BlockedIpInfo
            {
                IpAddress = IpRangeSet.ToDisplayString(kvp.Key),
                ExpiresAt = kvp.Value,
                RemainingMinutes = (int)(kvp.Value - now).TotalMinutes
            })
            .OrderByDescending(x => x.RemainingMinutes);
    }

    /// <summary>
    /// Removes an IP from the local blacklist.
    /// </summary>
    public bool RemoveFromBlacklist(string ipAddress)
    {
        if (!IPAddress.TryParse(ipAddress, out var parsed) || !IpRangeSet.TryGetKey(parsed, out var key))
            return false;

        var removed = _localBlacklist.TryRemove(key, out _);
        if (removed)
            _logger.Warning("IP {IP} manually removed from local blacklist", IpAnonymizer.Anonymize(ipAddress));
        return removed;
    }

    /// <summary>
    /// Gets current security statistics.
    /// </summary>
    public SecurityStatistics GetStatistics()
    {
        var externalBlacklist = _externalBlacklist;

        // Addresses with a live session plus those answered a ping or STUN request this minute.
        // An address can be in more than one of these, so this is an upper bound, as before.
        int trackedIps;
        lock (_connectionsLock)
            trackedIps = _connections.Count;
        trackedIps += _tunnelV3Pings.TrackedAddresses + _tunnelV2Pings.TrackedAddresses + _stunRequests.TrackedAddresses;

        return new SecurityStatistics
        {
            TrackedIps = trackedIps,
            LocalBlacklistCount = _localBlacklist.Count,
            ExternalBlacklistCount = externalBlacklist.AddressCount + externalBlacklist.NetworkCount,
            TotalConnections = Interlocked.Read(ref _totalConnections),
            BlockedByLocalBlacklist = Interlocked.Read(ref _blockedByLocalBlacklist),
            BlockedByExternalBlacklist = Interlocked.Read(ref _blockedByExternalBlacklist)
        };
    }

    /// <summary>
    /// Refreshes external IP blacklists from configured URLs.
    /// Builds new collections atomically, then swaps – no downtime, no partial state.
    /// </summary>
    public async Task RefreshExternalBlacklistsAsync()
    {
        if (_options.ExternalBlacklistUrls.Length == 0)
            return;

        _logger.Information("Refreshing external IP blacklists...");

        // Build the new set – the old one remains fully active until the swap at the end.
        var ranges = new List<(uint Start, uint End)>();

        var totalIps = 0;
        var totalNetworks = 0;
        var successfulSources = 0;

        using var httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };

        foreach (var url in _options.ExternalBlacklistUrls)
        {
            try
            {
                var content = await httpClient.GetStringAsync(url);
                var (ips, networks, rejected) = ParseBlacklist(content, ranges);
                totalIps += ips;
                totalNetworks += networks;

                if (rejected > 0)
                {
                    _logger.Warning(
                        "Blacklist {Url}: ignored {Count} network(s) wider than /{Prefix}",
                        url, rejected, MinBlacklistPrefixLength);
                }

                // A source only counts when it yielded entries. An error page or an empty
                // answer with status 200 must not pass for a list, or the server would swap its
                // blacklist for nothing.
                if (ips + networks > 0)
                    successfulSources++;
                else
                    _logger.Warning("Blacklist {Url} answered without a single usable entry", url);
            }
            catch (Exception ex)
            {
                _logger.Warning("Failed to load blacklist from {Url}: {Error}", url, ex.Message);
            }
        }

        // Every source failed – keep what we already have rather than dropping protection.
        if (successfulSources == 0)
        {
            _logger.Warning("No external blacklist source delivered entries; keeping the previous list");
            return;
        }

        var newBlacklist = IpRangeSet.Build(ranges, totalIps, totalNetworks);

        // The lists come from third parties over the network. One that suddenly covers half the
        // internet would lock the players out, so it is not applied.
        if (newBlacklist.CoveredAddresses > MaxBlacklistCoverage)
        {
            _logger.Error(
                "External blacklists would block {Covered} addresses, more than half of IPv4; keeping the previous list",
                newBlacklist.CoveredAddresses);
            return;
        }

        // Atomic swap – readers instantly see the new complete list.
        _externalBlacklist = newBlacklist;

        _logger.Information(
            "External blacklist loaded: {IpCount} IPs, {NetworkCount} networks from {Success}/{Total} sources ({RangeCount} merged ranges)",
            totalIps, totalNetworks, successfulSources, _options.ExternalBlacklistUrls.Length, newBlacklist.RangeCount);
    }

    private static (int ips, int networks, int rejected) ParseBlacklist(string content, List<(uint Start, uint End)> ranges)
    {
        var ips = 0;
        var networks = 0;
        var rejected = 0;

        foreach (var line in content.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            // Lists annotate their entries ("1.10.16.0/20 ; SBL256894", "198.51.100.7 # scanner"):
            // only the part before the comment is the entry.
            var comment = line.IndexOfAny(['#', ';']);
            var trimmed = (comment >= 0 ? line[..comment] : line).Trim();
            if (trimmed.Length == 0)
                continue;

            if (trimmed.Contains('/'))
            {
                if (TryParseCidr(trimmed, out var start, out var end, out var tooWide))
                {
                    ranges.Add((start, end));
                    networks++;
                }
                else if (tooWide)
                {
                    rejected++;
                }
            }
            else if (IPAddress.TryParse(trimmed, out var address) && IpRangeSet.TryGetKey(address, out var key))
            {
                // A single address is just a one-entry range, so it shares the same lookup.
                ranges.Add((key, key));
                ips++;
            }
        }

        return (ips, networks, rejected);
    }

    /// <summary>
    /// Parses a CIDR block into the inclusive numeric range it covers.
    /// </summary>
    private static bool TryParseCidr(string cidr, out uint start, out uint end, out bool tooWide)
    {
        start = 0;
        end = 0;
        tooWide = false;

        var separator = cidr.IndexOf('/');
        if (separator < 0)
            return false;

        // Sliced rather than Split so parsing a blacklist of tens of thousands of lines does not
        // allocate an array per line.
        var addressPart = cidr.AsSpan(0, separator).Trim();
        var prefixPart = cidr.AsSpan(separator + 1).Trim();

        if (!IPAddress.TryParse(addressPart, out var address) || !IpRangeSet.TryGetKey(address, out var network))
            return false;

        if (!int.TryParse(prefixPart, out var prefixLength) || prefixLength < 0 || prefixLength > 32)
            return false;

        if (prefixLength < MinBlacklistPrefixLength)
        {
            tooWide = true;
            return false;
        }

        var mask = uint.MaxValue << (32 - prefixLength);
        start = network & mask;
        end = start | ~mask;
        return true;
    }

    private void CleanupExpiredEntries(object? state)
    {
        var now = DateTime.UtcNow;

        foreach (var kvp in _localBlacklist)
        {
            if (now >= kvp.Value)
                _localBlacklist.TryRemove(kvp.Key, out _);
        }
    }

    public void Dispose()
    {
        _cleanupTimer.Dispose();
        _blacklistRefreshTimer.Dispose();
    }
}

public sealed class SecurityStatistics
{
    public int TrackedIps { get; init; }
    public int LocalBlacklistCount { get; init; }
    public int ExternalBlacklistCount { get; init; }
    public long TotalConnections { get; init; }
    public long BlockedByLocalBlacklist { get; init; }
    public long BlockedByExternalBlacklist { get; init; }
}

public sealed class BlockedIpInfo
{
    public required string IpAddress { get; init; }
    public DateTime ExpiresAt { get; init; }
    public int RemainingMinutes { get; init; }
}
