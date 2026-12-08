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
}
