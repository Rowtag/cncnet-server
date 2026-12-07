using System.Net;
using System.Text;
using CnCNetServer.Security;

namespace CnCNetServer.Tests;

/// <summary>
/// Audit 02.12.2026, CN-11: external blacklists are fetched from third parties every hour. A broken
/// or hostile list must not be able to block everybody or to wipe the list in use.
/// </summary>
public class BlacklistSanityTests : IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly string _url;
    private volatile string _content = "";

    public BlacklistSanityTests()
    {
        var port = Lab.FreePort();
        _url = $"http://127.0.0.1:{port}/list.txt";
        _listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        _listener.Start();
        _ = Task.Run(async () =>
        {
            while (_listener.IsListening)
            {
                try
                {
                    var context = await _listener.GetContextAsync();
                    var body = Encoding.UTF8.GetBytes(_content);
                    context.Response.ContentLength64 = body.Length;
                    await context.Response.OutputStream.WriteAsync(body);
                    context.Response.Close();
                }
                catch
                {
                    return;
                }
            }
        });
    }

    public void Dispose() => _listener.Close();

    private async Task<IpSecurityManager> ManagerWith(string content)
    {
        _content = content;
        var options = Lab.Options(o => o.Security.ExternalBlacklistUrls = [_url]);
        var manager = new IpSecurityManager(options.Security, Lab.Logger);
        await manager.RefreshExternalBlacklistsAsync();
        return manager;
    }

    private static bool Allowed(IpSecurityManager manager, string address)
        => manager.IsConnectionAllowed(IPAddress.Parse(address));

    [Fact]
    public async Task A_list_containing_the_whole_internet_blocks_only_its_real_entries()
    {
        using var manager = await ManagerWith("0.0.0.0/0\n0.0.0.0/1\n128.0.0.0/2\n203.0.113.7\n198.51.100.0/24\n");

        Assert.True(Allowed(manager, "8.8.8.8"), "an ordinary address stays allowed");
        Assert.True(Allowed(manager, "150.1.2.3"), "an ordinary address stays allowed");
        Assert.False(Allowed(manager, "203.0.113.7"), "listed address is blocked");
        Assert.False(Allowed(manager, "198.51.100.9"), "listed network is blocked");
    }

    [Fact]
    public async Task Entries_followed_by_a_comment_are_loaded()
    {
        // The format of the Spamhaus DROP list, plus the "#" variant other lists use.
        using var manager = await ManagerWith(
            "; Spamhaus DROP List\n; Last-Modified: today\n198.51.100.0/24 ; SBL256894\n203.0.113.7 # scanner\n192.0.2.0/24\t; SBL1\n");

        Assert.False(Allowed(manager, "198.51.100.9"), "network with a trailing comment is blocked");
        Assert.False(Allowed(manager, "203.0.113.7"), "address with a trailing comment is blocked");
        Assert.False(Allowed(manager, "192.0.2.200"), "tab before the comment");
        Assert.True(Allowed(manager, "8.8.8.8"), "an ordinary address stays allowed");
    }

    [Fact]
    public async Task The_widest_network_of_the_default_lists_is_still_accepted()
    {
        using var manager = await ManagerWith("224.0.0.0/3\n10.0.0.0/8\n");

        Assert.False(Allowed(manager, "224.1.2.3"));
        Assert.False(Allowed(manager, "10.9.8.7"));
        Assert.True(Allowed(manager, "8.8.8.8"));
    }

    [Fact]
    public async Task A_refresh_that_would_block_most_of_the_internet_is_not_applied()
    {
        using var manager = await ManagerWith("203.0.113.7\n");
        Assert.False(Allowed(manager, "203.0.113.7"));

        _content = string.Join('\n', Enumerable.Range(0, 8).Select(i => $"{i * 32}.0.0.0/3"));
        await manager.RefreshExternalBlacklistsAsync();

        Assert.True(Allowed(manager, "8.8.8.8"), "the oversized list was not applied");
        Assert.False(Allowed(manager, "203.0.113.7"), "the previous list is still in force");
    }

    [Fact]
    public async Task A_source_that_answers_without_entries_does_not_wipe_the_list()
    {
        using var manager = await ManagerWith("203.0.113.7\n");
        Assert.False(Allowed(manager, "203.0.113.7"));

        _content = "<html><body>Service temporarily unavailable</body></html>";
        await manager.RefreshExternalBlacklistsAsync();

        Assert.False(Allowed(manager, "203.0.113.7"), "the previous list is still in force");
    }
}
