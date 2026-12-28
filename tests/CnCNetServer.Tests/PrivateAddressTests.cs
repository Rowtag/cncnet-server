using System.Net;
using CnCNetServer.Security;

namespace CnCNetServer.Tests;

/// <summary>
/// The tunnels refuse private and link-local source addresses unless the operator allows them.
/// The ranges have to be exact: one bit too wide and real players are turned away.
/// </summary>
public class PrivateAddressTests
{
    private static uint Key(string address)
    {
        Assert.True(IpRangeSet.TryGetKey(IPAddress.Parse(address), out var key));
        return key;
    }

    [Theory]
    [InlineData("10.0.0.0")]
    [InlineData("10.255.255.255")]
    [InlineData("172.16.0.0")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.0.0")]
    [InlineData("192.168.255.255")]
    [InlineData("169.254.0.1")]
    public void Private_and_link_local_addresses_are_recognised(string address)
    {
        Assert.True(PrivateAddress.IsPrivate(Key(address)), address);
    }

    [Theory]
    [InlineData("9.255.255.255")]
    [InlineData("11.0.0.0")]
    [InlineData("172.15.255.255")]
    [InlineData("172.32.0.0")]
    [InlineData("192.167.255.255")]
    [InlineData("192.169.0.0")]
    [InlineData("169.253.255.255")]
    [InlineData("169.255.0.0")]
    [InlineData("100.64.0.1")]
    [InlineData("127.0.0.2")]
    [InlineData("8.8.8.8")]
    [InlineData("203.0.113.7")]
    public void Addresses_next_to_the_private_ranges_are_not(string address)
    {
        Assert.False(PrivateAddress.IsPrivate(Key(address)), address);
    }

    [Fact]
    public void Private_addresses_are_refused_by_default()
    {
        Assert.False(new Configuration.ServiceOptions().Security.AllowPrivateAddresses);
    }
}
