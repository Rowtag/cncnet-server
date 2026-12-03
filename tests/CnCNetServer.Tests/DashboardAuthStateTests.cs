using CnCNetServer.Infrastructure;
using CnCNetServer.Security;

namespace CnCNetServer.Tests;

/// <summary>
/// Audit 02.12.2026, CN-10: the dashboard's session and failed-login tables must not grow forever.
/// </summary>
public class DashboardAuthStateTests
{
    [Fact]
    public async Task Expired_sessions_and_old_failed_logins_are_swept()
    {
        const string password = "unit-test-only";
        var options = Lab.Options(o =>
        {
            o.Maintenance.Password = password;
            o.WebMonitor.Port = Lab.FreePort();
        });

        using var security = new IpSecurityManager(options.Security, Lab.Logger);
        var dashboard = new StatusWebServer(options, security, null, null, Lab.Logger);
        using var cts = new CancellationTokenSource();
        var run = dashboard.RunAsync(cts.Token);
        await Task.Delay(300);

        using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
        using var client = new HttpClient(handler);
        var login = $"http://127.0.0.1:{options.WebMonitor.Port}/login";

        // What a monitoring job does: log in, read, forget the cookie. Five times.
        for (var i = 0; i < 5; i++)
        {
            using var ok = await client.PostAsync(login, new FormUrlEncodedContent(new Dictionary<string, string> { ["password"] = password }));
            Assert.Equal(System.Net.HttpStatusCode.Redirect, ok.StatusCode);
        }

        using var failed = await client.PostAsync(login, new FormUrlEncodedContent(new Dictionary<string, string> { ["password"] = "wrong" }));

        Assert.Equal(5, dashboard.SessionCount);
        Assert.Equal(1, dashboard.LoginAttemptCount);

        // Nothing is dropped while it is still valid ...
        dashboard.SweepAuthState(DateTime.UtcNow.AddMinutes(30), force: true);
        Assert.Equal(5, dashboard.SessionCount);
        Assert.Equal(1, dashboard.LoginAttemptCount);

        // ... and everything is once it has expired (sessions last 8 h).
        dashboard.SweepAuthState(DateTime.UtcNow.AddHours(9), force: true);
        Assert.Equal(0, dashboard.SessionCount);
        Assert.Equal(0, dashboard.LoginAttemptCount);

        cts.Cancel();
        await run;
    }
}
