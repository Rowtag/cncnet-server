using System.Text;
using CnCNetServer.Configuration;
using Microsoft.Extensions.Configuration;

namespace CnCNetServer.Tests;

/// <summary>
/// The configuration binder appends to an array that already has default values. The blacklist
/// URLs from the config file must replace the built-in ones, not join them.
/// </summary>
public class BlacklistUrlOptionsTests
{
    private static string[] UrlsFrom(string json)
        => AppConfiguration.BindOptions(new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)))
            .Build()).Security.ExternalBlacklistUrls;

    [Fact]
    public void Configured_urls_replace_the_defaults()
        => Assert.Equal(["https://example.org/a.txt"],
            UrlsFrom("""{ "Security": { "ExternalBlacklistUrls": [ "https://example.org/a.txt" ] } }"""));

    [Fact]
    public void An_empty_list_turns_the_external_blacklists_off()
        => Assert.Empty(UrlsFrom("""{ "Security": { "ExternalBlacklistUrls": [] } }"""));

    [Fact]
    public void Without_the_key_the_defaults_stay()
        => Assert.Equal(new ServiceOptions().Security.ExternalBlacklistUrls,
            UrlsFrom("""{ "Security": { "MaxPingsPerIp": 5 } }"""));
}
