namespace CnCNetServer.Security;

/// <summary>
/// Recognises IPv4 addresses that cannot belong to a player on the internet: the private
/// ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and link-local (169.254.0.0/16).
/// </summary>
/// <remarks>
/// A tunnel on a public address never receives a genuine packet from these ranges. A forged one
/// would make the server send relayed data into the operator's own network, so they are refused
/// as remote addresses unless <c>Security.AllowPrivateAddresses</c> is set - which a server needs
/// when it serves a LAN, or when its container runtime hides the real client addresses behind
/// a private gateway address (rootless Docker or Podman, for example).
/// </remarks>
internal static class PrivateAddress
{
    /// <summary>
    /// Whether <paramref name="address"/> (numeric form, first octet in the high byte, as produced
    /// by <see cref="IpRangeSet.TryGetKey"/>) lies in a private or link-local range.
    /// </summary>
    public static bool IsPrivate(uint address)
    {
        return (address & 0xFF000000) == 0x0A000000      // 10.0.0.0/8
            || (address & 0xFFF00000) == 0xAC100000      // 172.16.0.0/12
            || (address & 0xFFFF0000) == 0xC0A80000      // 192.168.0.0/16
            || (address & 0xFFFF0000) == 0xA9FE0000;     // 169.254.0.0/16
    }
}
