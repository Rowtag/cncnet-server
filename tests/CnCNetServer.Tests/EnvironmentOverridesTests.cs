using System.Collections;
using CnCNetServer.Configuration;
using Microsoft.Extensions.Configuration;

namespace CnCNetServer.Tests;

/// <summary>
/// The compose file passes the two password variables even when no .env file exists. An empty
/// variable must not replace a value from appsettings.json.
/// </summary>
public class EnvironmentOverridesTests
{
    private static IConfigurationRoot Build(Hashtable environment)
        => new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Maintenance:Password"] = "from-file",
                ["Server:Name"] = "File Name",
            })
            .AddInMemoryCollection(AppConfiguration.EnvironmentOverrides(environment))
            .Build();

    [Fact]
    public void An_empty_variable_keeps_the_value_from_the_file()
    {
        var config = Build(new Hashtable { ["CNCNET_MAINTENANCE__PASSWORD"] = "" });

        Assert.Equal("from-file", config["Maintenance:Password"]);
    }

    [Fact]
    public void A_set_variable_overrides_the_file_and_nested_keys_use_two_underscores()
    {
        var config = Build(new Hashtable
        {
            ["CNCNET_MAINTENANCE__PASSWORD"] = "from-env",
            ["CNCNET_TUNNELV3__MATCHMAKING__ENABLED"] = "true",
            ["cncnet_server__name"] = "Env Name",
            ["OTHER_SERVER__NAME"] = "ignored",
        });

        Assert.Equal("from-env", config["Maintenance:Password"]);
        Assert.Equal("true", config["TunnelV3:Matchmaking:Enabled"]);
        Assert.Equal("Env Name", config["Server:Name"]);
    }

    private static ServiceOptions BindOverFile(string json, Hashtable environment)
    {
        var options = new ServiceOptions();
        new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json)))
            .AddInMemoryCollection(AppConfiguration.EnvironmentOverrides(environment))
            .Build()
            .Bind(options);
        return options;
    }

    [Fact]
    public void A_list_takes_one_variable_per_entry_with_the_index_as_the_last_part()
    {
        var options = BindOverFile("""{ "WebMonitor": { "Port": 1337, "TrustedProxies": [] } }""", new Hashtable
        {
            ["CNCNET_WEBMONITOR__TRUSTEDPROXIES__0"] = "192.168.237.0/29",
            ["CNCNET_WEBMONITOR__TRUSTEDPROXIES__1"] = "10.0.0.5",
        });

        Assert.Equal(["192.168.237.0/29", "10.0.0.5"], options.WebMonitor.TrustedProxies);
        Assert.Equal(1337, options.WebMonitor.Port);
    }

    [Fact]
    public void An_empty_list_in_the_file_stays_empty()
    {
        var options = BindOverFile("""{ "WebMonitor": { "TrustedProxies": [] } }""", new Hashtable());

        Assert.Empty(options.WebMonitor.TrustedProxies);
    }
}
