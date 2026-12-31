using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using CnCNetServer.Configuration;
using CnCNetServer.Infrastructure;
using CnCNetServer.Security;
using CnCNetServer.Tunnels;

namespace CnCNetServer.Tests;

/// <summary>
/// Who may do what on the dashboard, checked over HTTP against the real listener: nothing can be
/// changed without a password, the login cannot be made to read without end, the session cookie
/// carries its protective attributes, and forwarded client addresses count only when a configured
/// proxy sent them.
/// </summary>
public class DashboardAccessTests
{
    private const string Password = "unit-test-only";

    /// <summary>A dashboard listening on loopback, and a client that follows no redirects and keeps no cookies.</summary>
    private sealed class Dashboard : IAsyncDisposable
    {
        private readonly IpSecurityManager _security;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _run;

        public ServiceOptions Options { get; }
        public StatusWebServer Server { get; }
        public HttpClient Client { get; }

        public Dashboard(Action<ServiceOptions> configure)
        {
            Options = Lab.Options(o =>
            {
                o.WebMonitor.Port = Lab.FreePort();
                configure(o);
            });

            _security = new IpSecurityManager(Options.Security, Lab.Logger);
            Server = new StatusWebServer(Options, _security, null, null, Lab.Logger);
            _run = Server.RunAsync(_cts.Token);
            Client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{Options.WebMonitor.Port}"),
            };
        }

        public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, params (string Name, string Value)[] headers)
        {
            using var request = new HttpRequestMessage(method, path);
            foreach (var (name, value) in headers)
                request.Headers.TryAddWithoutValidation(name, value);
            return await Client.SendAsync(request);
        }

        public async Task<HttpResponseMessage> LoginAsync(string password, params (string Name, string Value)[] headers)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/login")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["password"] = password }),
            };
            foreach (var (name, value) in headers)
                request.Headers.TryAddWithoutValidation(name, value);
            return await Client.SendAsync(request);
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            await _run;
            Client.Dispose();
            Server.Dispose();
            _security.Dispose();
            _cts.Dispose();
        }
    }

    private static string SetCookie(HttpResponseMessage response)
        => Assert.Single(response.Headers.GetValues("Set-Cookie"));

    /// <summary>The "session=..." pair of a Set-Cookie header, as a browser would send it back.</summary>
    private static string SessionPair(HttpResponseMessage response)
        => SetCookie(response).Split(';')[0];

    public static TheoryData<string> ControlRoutes => new()
    {
        "/maintenance/v3",
        "/maintenance/v2",
        "/toggle/v3validation",
        "/toggle/v3ddos",
        "/toggle/v2ddos",
        "/setlimit/v3/9",
        "/setlimit/v2/9",
        "/setrelaycopies/2",
        "/setblacklistduration/5",
        "/unblock/203.0.113.7",
        "/setname/Renamed",
    };

    [Theory]
    [MemberData(nameof(ControlRoutes))]
    public async Task Without_a_password_a_control_route_answers_403_and_changes_nothing(string route)
    {
        await using var dashboard = new Dashboard(o => o.Maintenance.Password = "");
        var options = dashboard.Options;
        var before = (options.TunnelV3.IpLimit, options.TunnelV2.IpLimit, options.Security.IpBlacklistDurationHours,
            options.TunnelV3.DDoSProtectionEnabled, options.TunnelV2.DDoSProtectionEnabled, TunnelV3PacketValidation.Enabled,
            options.Server.Name);

        // A made-up token must not help either: there is no session it could belong to.
        using var response = await dashboard.SendAsync(HttpMethod.Post, route, ("X-CSRF-Token", "anything"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("Maintenance.Password", await response.Content.ReadAsStringAsync());
        Assert.Equal(before, (options.TunnelV3.IpLimit, options.TunnelV2.IpLimit, options.Security.IpBlacklistDurationHours,
            options.TunnelV3.DDoSProtectionEnabled, options.TunnelV2.DDoSProtectionEnabled, TunnelV3PacketValidation.Enabled,
            options.Server.Name));
    }

    /// <summary>Logs in and returns the session cookie and the CSRF token of the dashboard page.</summary>
    private static async Task<((string Name, string Value) Cookie, (string Name, string Value) Csrf)> OperatorAsync(Dashboard dashboard)
    {
        using var login = await dashboard.LoginAsync(Password);
        var cookie = ("Cookie", SessionPair(login));
        using var page = await dashboard.SendAsync(HttpMethod.Get, "/", cookie);
        var csrf = Regex.Match(await page.Content.ReadAsStringAsync(), "const CSRF = '([^']+)'").Groups[1].Value;
        Assert.NotEmpty(csrf);
        return (cookie, ("X-CSRF-Token", csrf));
    }

    [Fact]
    public async Task The_operator_renames_the_running_server_and_status_and_page_show_the_new_name()
    {
        await using var dashboard = new Dashboard(o =>
        {
            o.Maintenance.Password = Password;
            o.Server.Name = "Old name";
        });
        var (cookie, csrf) = await OperatorAsync(dashboard);

        using var withoutToken = await dashboard.SendAsync(HttpMethod.Post, "/setname/Stolen", cookie);
        Assert.Equal(HttpStatusCode.Forbidden, withoutToken.StatusCode);
        Assert.Equal("Old name", dashboard.Options.Server.Name);

        const string wanted = "CnCNet Europe (Matchmaking) - Happy New Year / Zürich + 100%";
        using var renamed = await dashboard.SendAsync(HttpMethod.Post, "/setname/" + Uri.EscapeDataString(wanted), cookie, csrf);
        Assert.Equal(HttpStatusCode.OK, renamed.StatusCode);
        Assert.Equal(wanted, dashboard.Options.Server.Name);

        using var json = await dashboard.SendAsync(HttpMethod.Get, "/json", cookie);
        using var status = System.Text.Json.JsonDocument.Parse(await json.Content.ReadAsStringAsync());
        Assert.Equal(wanted, status.RootElement.GetProperty("server").GetProperty("name").GetString());

        using var page = await dashboard.SendAsync(HttpMethod.Get, "/", cookie);
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains("renameServer(this.dataset.name)", html);
        Assert.Contains(System.Web.HttpUtility.HtmlEncode(wanted) + " | Uptime", html);
    }

    [Theory]
    [InlineData("/setname/")]
    [InlineData("/setname/%20%20")]
    [InlineData("/setname/%3B%0A")]
    public async Task A_name_with_nothing_left_of_it_is_refused(string route)
    {
        await using var dashboard = new Dashboard(o =>
        {
            o.Maintenance.Password = Password;
            o.Server.Name = "Old name";
        });
        var (cookie, csrf) = await OperatorAsync(dashboard);

        using var response = await dashboard.SendAsync(HttpMethod.Post, route, cookie, csrf);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("Old name", dashboard.Options.Server.Name);
    }

    [Fact]
    public async Task A_new_name_loses_separators_and_control_characters_and_has_a_length_limit()
    {
        await using var dashboard = new Dashboard(o =>
        {
            o.Maintenance.Password = Password;
            o.Server.Name = "Old name";
        });
        var (cookie, csrf) = await OperatorAsync(dashboard);

        using var cleaned = await dashboard.SendAsync(HttpMethod.Post, "/setname/%20My%3BServer%0D%0A%20", cookie, csrf);
        Assert.Equal(HttpStatusCode.OK, cleaned.StatusCode);
        Assert.Equal("MyServer", dashboard.Options.Server.Name);

        var longest = new string('a', ServerOptions.MaxNameLength);
        using var atLimit = await dashboard.SendAsync(HttpMethod.Post, "/setname/" + longest, cookie, csrf);
        Assert.Equal(HttpStatusCode.OK, atLimit.StatusCode);
        Assert.Equal(longest, dashboard.Options.Server.Name);

        using var tooLong = await dashboard.SendAsync(HttpMethod.Post, "/setname/" + longest + "a", cookie, csrf);
        Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);
        Assert.Equal(longest, dashboard.Options.Server.Name);
    }

    [Fact]
    public async Task Without_a_password_the_status_stays_readable_and_the_page_offers_no_controls()
    {
        await using var dashboard = new Dashboard(o => o.Maintenance.Password = "");

        using var json = await dashboard.SendAsync(HttpMethod.Get, "/json");
        Assert.Equal(HttpStatusCode.OK, json.StatusCode);
        Assert.Contains("\"server\"", await json.Content.ReadAsStringAsync());

        using var page = await dashboard.SendAsync(HttpMethod.Get, "/");
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains("controls are disabled until <code>Maintenance.Password</code> is set", html);
        Assert.DoesNotContain("postAction", html);
        Assert.DoesNotContain("<button", html);
        Assert.DoesNotContain("<input", html);
        Assert.DoesNotContain("/logout", html);

        // There is nothing to log in to; the login page leads back to the status.
        using var login = await dashboard.LoginAsync("anything");
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.Equal(0, dashboard.Server.SessionCount);
        Assert.Equal(0, dashboard.Server.LoginAttemptCount);
    }

    [Fact]
    public async Task With_a_password_a_control_needs_the_session_and_its_csrf_token()
    {
        await using var dashboard = new Dashboard(o =>
        {
            o.Maintenance.Password = Password;
            o.TunnelV3.IpLimit = 8;
        });

        using var anonymous = await dashboard.SendAsync(HttpMethod.Post, "/setlimit/v3/9");
        Assert.Equal(HttpStatusCode.Redirect, anonymous.StatusCode);

        using var login = await dashboard.LoginAsync(Password);
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        var cookie = ("Cookie", SessionPair(login));

        using var page = await dashboard.SendAsync(HttpMethod.Get, "/", cookie);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains("postAction('/setlimit/v3/'", html);
        Assert.Contains($"CnCNet Tunnel Server v{Program.Version} |", html);
        var csrf = Regex.Match(html, "const CSRF = '([^']+)'").Groups[1].Value;
        Assert.NotEmpty(csrf);

        using var withoutToken = await dashboard.SendAsync(HttpMethod.Post, "/setlimit/v3/9", cookie);
        Assert.Equal(HttpStatusCode.Forbidden, withoutToken.StatusCode);
        Assert.Equal(8, dashboard.Options.TunnelV3.IpLimit);

        using var withToken = await dashboard.SendAsync(HttpMethod.Post, "/setlimit/v3/9", cookie, ("X-CSRF-Token", csrf));
        Assert.Equal(HttpStatusCode.OK, withToken.StatusCode);
        Assert.Equal(9, dashboard.Options.TunnelV3.IpLimit);
    }

    [Fact]
    public async Task The_session_cookie_is_HttpOnly_and_SameSite_Strict_and_logout_clears_it_the_same_way()
    {
        await using var dashboard = new Dashboard(o => o.Maintenance.Password = Password);

        // Nobody is a trusted proxy here, so claiming HTTPS changes nothing.
        using var login = await dashboard.LoginAsync(Password, ("X-Forwarded-Proto", "https"));
        var attributes = SetCookie(login).Split(';').Select(part => part.Trim()).ToArray();
        Assert.StartsWith("session=", attributes[0]);
        Assert.Contains("Path=/", attributes);
        Assert.Contains("HttpOnly", attributes);
        Assert.Contains("SameSite=Strict", attributes);
        Assert.DoesNotContain("Secure", attributes);
        Assert.Equal(1, dashboard.Server.SessionCount);

        using var logout = await dashboard.SendAsync(HttpMethod.Get, "/logout", ("Cookie", SessionPair(login)));
        var cleared = SetCookie(logout).Split(';').Select(part => part.Trim()).ToArray();
        Assert.Equal("session=", cleared[0]);
        Assert.Contains("Max-Age=0", cleared);
        Assert.Contains("Path=/", cleared);
        Assert.Contains("HttpOnly", cleared);
        Assert.Contains("SameSite=Strict", cleared);
        Assert.Equal(0, dashboard.Server.SessionCount);
    }

    [Fact]
    public async Task The_session_cookie_is_Secure_when_a_trusted_proxy_reports_https()
    {
        await using var dashboard = new Dashboard(o =>
        {
            o.Maintenance.Password = Password;
            o.WebMonitor.TrustedProxies = ["127.0.0.1"];
        });

        using var https = await dashboard.LoginAsync(Password, ("X-Forwarded-Proto", "https"));
        Assert.Contains("; Secure", SetCookie(https));
        Assert.Contains("; SameSite=Strict", SetCookie(https));

        using var http = await dashboard.LoginAsync(Password, ("X-Forwarded-Proto", "http"));
        Assert.DoesNotContain("Secure", SetCookie(http));
    }

    [Fact]
    public async Task A_trusted_proxy_makes_the_lockout_count_the_forwarded_address()
    {
        await using var dashboard = new Dashboard(o =>
        {
            o.Maintenance.Password = Password;
            // An entry that cannot be read is skipped; it must not take the others with it.
            o.WebMonitor.TrustedProxies = ["not-an-address", "127.0.0.0/8"];
        });

        // The proxy appends the address it saw; whatever stands to the left of it came from the client.
        for (var i = 0; i < 5; i++)
        {
            using var failed = await dashboard.LoginAsync("wrong", ("X-Forwarded-For", "198.51.100.9, 203.0.113.7"));
        }

        using var lockedOut = await dashboard.LoginAsync(Password, ("X-Forwarded-For", "203.0.113.7"));
        Assert.Equal(HttpStatusCode.OK, lockedOut.StatusCode);
        Assert.Contains("Too many failed attempts", await lockedOut.Content.ReadAsStringAsync());

        // Everybody else still gets in: another client behind the same proxy ...
        using var other = await dashboard.LoginAsync(Password, ("X-Forwarded-For", "203.0.113.7, 198.51.100.9"));
        Assert.Equal(HttpStatusCode.Redirect, other.StatusCode);

        // ... and a request that the proxy host sends itself.
        using var direct = await dashboard.LoginAsync(Password);
        Assert.Equal(HttpStatusCode.Redirect, direct.StatusCode);
    }

    [Fact]
    public async Task A_forwarded_address_from_an_untrusted_peer_is_ignored()
    {
        await using var dashboard = new Dashboard(o =>
        {
            o.Maintenance.Password = Password;
            o.WebMonitor.TrustedProxies = ["10.0.0.0/8"];
        });

        // A new claimed address with every attempt would otherwise never run into the lockout.
        for (var i = 0; i < 5; i++)
        {
            using var failed = await dashboard.LoginAsync("wrong", ("X-Forwarded-For", $"203.0.113.{i + 1}"));
        }

        Assert.Equal(1, dashboard.Server.LoginAttemptCount);

        using var lockedOut = await dashboard.LoginAsync(Password, ("X-Forwarded-For", "198.51.100.1"));
        Assert.Equal(HttpStatusCode.OK, lockedOut.StatusCode);
        Assert.Contains("Too many failed attempts", await lockedOut.Content.ReadAsStringAsync());
    }

    /// <summary>
    /// Opens a chunked login request, lets <paramref name="sendBody"/> write whatever it wants of
    /// the body - without ever finishing it - and returns the status line of the answer. Gives up
    /// after 20 seconds, so a server that waits for the rest fails the test and does not block it.
    /// </summary>
    private static async Task<string> StatusOfUnfinishedLoginAsync(int port, Func<NetworkStream, Task> sendBody)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        var stream = tcp.GetStream();

        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            "POST /login HTTP/1.1\r\n" +
            $"Host: 127.0.0.1:{port}\r\n" +
            "Content-Type: application/x-www-form-urlencoded\r\n" +
            "Transfer-Encoding: chunked\r\n\r\n"));
        await sendBody(stream);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var buffer = new byte[12];
        await stream.ReadExactlyAsync(buffer, timeout.Token);
        return Encoding.ASCII.GetString(buffer);
    }

    private static async Task WriteChunkAsync(NetworkStream stream, byte[] data)
    {
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"{data.Length:X}\r\n"));
        await stream.WriteAsync(data);
        await stream.WriteAsync("\r\n"u8.ToArray());
    }

    [Theory]
    [InlineData(4096, 302)]
    [InlineData(4097, 413)]
    public async Task A_login_body_with_a_length_is_accepted_up_to_the_limit_and_not_beyond(int bodyBytes, int expectedStatus)
    {
        await using var dashboard = new Dashboard(o => o.Maintenance.Password = Password);

        // The right password, padded with a second field to the exact size.
        var body = "password=" + Password + "&pad=";
        body += new string('x', bodyBytes - body.Length);
        using var content = new StringContent(body, Encoding.ASCII, "application/x-www-form-urlencoded");
        using var response = await dashboard.Client.PostAsync("/login", content);

        Assert.Equal(expectedStatus, (int)response.StatusCode);
        Assert.Equal(expectedStatus == 302 ? 1 : 0, dashboard.Server.SessionCount);
    }

    [Fact]
    public async Task A_post_without_a_length_carries_out_nothing()
    {
        await using var dashboard = new Dashboard(o =>
        {
            o.Maintenance.Password = Password;
            o.TunnelV3.IpLimit = 8;
        });

        using var login = await dashboard.LoginAsync(Password);
        var session = SessionPair(login);
        using var page = await dashboard.SendAsync(HttpMethod.Get, "/", ("Cookie", session));
        var csrf = Regex.Match(await page.Content.ReadAsStringAsync(), "const CSRF = '([^']+)'").Groups[1].Value;
        Assert.NotEmpty(csrf);

        // The listener answers a POST without a length itself. Even with a valid session and
        // token, the action must not be carried out behind that answer.
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, dashboard.Options.WebMonitor.Port);
        var stream = tcp.GetStream();
        var head = $"POST /setlimit/v3/9 HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {session}\r\nX-CSRF-Token: {csrf}\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
        var buffer = new byte[64];
        var read = await stream.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(300);

        Assert.StartsWith("HTTP/1.1 411", Encoding.ASCII.GetString(buffer, 0, read));
        Assert.Equal(8, dashboard.Options.TunnelV3.IpLimit);
    }

    [Fact]
    public async Task A_chunked_login_body_over_the_limit_is_answered_with_413()
    {
        await using var dashboard = new Dashboard(o => o.Maintenance.Password = Password);

        // No Content-Length to check, 4097 bytes in two chunks, and no final chunk.
        var status = await StatusOfUnfinishedLoginAsync(dashboard.Options.WebMonitor.Port, async stream =>
        {
            await WriteChunkAsync(stream, Encoding.ASCII.GetBytes("password=" + new string('x', 2039)));
            await WriteChunkAsync(stream, Encoding.ASCII.GetBytes(new string('x', 2049)));
        });

        Assert.Equal("HTTP/1.1 413", status);
        Assert.Equal(0, dashboard.Server.SessionCount);
    }

    [Fact]
    public async Task A_login_body_that_stops_arriving_is_given_up_on()
    {
        await using var dashboard = new Dashboard(o => o.Maintenance.Password = Password);

        var watch = Stopwatch.StartNew();
        var status = await StatusOfUnfinishedLoginAsync(dashboard.Options.WebMonitor.Port,
            stream => WriteChunkAsync(stream, Encoding.ASCII.GetBytes("password=")));

        Assert.Equal("HTTP/1.1 408", status);
        Assert.InRange(watch.Elapsed, TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(15));
    }
}
