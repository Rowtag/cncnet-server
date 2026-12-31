using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Web;
using CnCNetServer.Configuration;
using CnCNetServer.Logging;
using CnCNetServer.Security;
using CnCNetServer.Tunnels;
using Serilog;

namespace CnCNetServer.Infrastructure;

/// <summary>
/// Web-based monitoring dashboard for the CnCNet tunnel server.
///
/// Security measures implemented:
/// - Without Maintenance.Password the dashboard is read-only: status only, no controls
/// - Brute-force protection (5 attempts, 15 min lockout per IP)
/// - Session cookies with HttpOnly and SameSite=Strict, plus Secure behind an HTTPS proxy
/// - CSRF tokens on all state-changing POST requests
/// - POST body size limit (4 KB) and time limit on login
/// - All admin actions via POST (not GET) to prevent CSRF via img/link tags
/// - Forwarded client addresses are accepted from the configured proxies only
/// - HtmlEncode on all user-visible output
/// </summary>
public sealed class StatusWebServer : IDisposable
{
    private readonly HttpListener _listener;
    private readonly ILogger _logger;
    private readonly ServiceOptions _options;
    private readonly DateTime _startTime;
    private readonly CancellationTokenSource _cts = new();

    private readonly TunnelV3? _tunnelV3;
    private readonly TunnelV2? _tunnelV2;
    private readonly IpSecurityManager _securityManager;
    private readonly GeoResolver _geoResolver;

    // Brute-force protection: IP -> (failedAttempts, lockoutUntil)
    private readonly ConcurrentDictionary<string, (int Attempts, DateTime LockoutUntil)> _loginAttempts = new();
    private const int MaxLoginAttempts = 5;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    // Session management with CSRF token per session
    private readonly ConcurrentDictionary<string, SessionData> _sessions = new();
    private static readonly TimeSpan SessionDuration = TimeSpan.FromHours(8);

    // Max POST body size for login (4 KB)
    private const int MaxLoginBodyBytes = 4096;

    // The whole login form has to arrive within this time. A client that opens the request and
    // then sends nothing would otherwise keep the handler waiting for as long as it likes.
    private static readonly TimeSpan LoginBodyTimeout = TimeSpan.FromSeconds(5);

    // What ResolveClient reports for a request whose connection is already gone.
    private const string UnknownClient = "unknown";

    private const string ControlsDisabledMessage =
        "Dashboard controls are disabled until Maintenance.Password is set.";

    // Reverse proxies whose X-Forwarded-For and X-Forwarded-Proto headers are believed.
    private readonly List<IPNetwork> _trustedProxies = [];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private sealed record SessionData(DateTime Expiry, string CsrfToken);

    // Expired sessions and lockouts are swept at most this often, from the login handler.
    private static readonly TimeSpan AuthSweepInterval = TimeSpan.FromMinutes(1);
    private long _lastAuthSweepTicks;

    // A failed-login counter that has not led to a lockout is forgotten after this long.
    private static readonly TimeSpan LoginAttemptMemory = TimeSpan.FromHours(1);

    internal int SessionCount => _sessions.Count;
    internal int LoginAttemptCount => _loginAttempts.Count;

    public StatusWebServer(
        ServiceOptions options,
        IpSecurityManager securityManager,
        TunnelV3? tunnelV3,
        TunnelV2? tunnelV2,
        ILogger logger)
    {
        _options = options;
        _securityManager = securityManager;
        _tunnelV3 = tunnelV3;
        _tunnelV2 = tunnelV2;
        _logger = logger.ForContext<StatusWebServer>();
        _startTime = DateTime.UtcNow;
        _geoResolver = new GeoResolver(
            Environment.GetEnvironmentVariable("GEO_DB_PATH") ?? "/app/dbip-country-lite.mmdb");

        foreach (var entry in options.WebMonitor.TrustedProxies)
        {
            if (TryParseNetwork(entry, out var network))
                _trustedProxies.Add(network);
            else
                _logger.Warning("[WEB] Ignoring WebMonitor.TrustedProxies entry {Entry}: not an address or CIDR range", entry);
        }

        _listener = new HttpListener();
        _listener.IgnoreWriteExceptions = true;
    }

    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);

        _listener.Prefixes.Add($"http://*:{_options.WebMonitor.Port}/");
        _listener.Start();
        _logger.Information("Web monitor running on port {Port}", _options.WebMonitor.Port);
        if (_trustedProxies.Count > 0)
            _logger.Information("[WEB] Forwarded client addresses are accepted from {Proxies}", string.Join(", ", _trustedProxies));

        while (!linkedCts.Token.IsCancellationRequested)
        {
            try
            {
                var context = await _listener.GetContextAsync().WaitAsync(linkedCts.Token);

                // Fire-and-forget with exception logging
                _ = ProcessRequestAsync(context).ContinueWith(
                    t => _logger.Error(t.Exception, "[WEB] Unhandled request error"),
                    TaskContinuationOptions.OnlyOnFaulted);
            }
            catch (OperationCanceledException) { break; }
            catch (HttpListenerException ex) when (ex.ErrorCode == 995) { break; }
            catch (Exception ex) { _logger.Error(ex, "Web monitor error"); }
        }
    }

    /// <summary>
    /// Sets standard security headers on every HTTP response.
    /// </summary>
    private static void SetSecurityHeaders(HttpListenerResponse response)
    {
        response.AddHeader("X-Frame-Options", "DENY");
        response.AddHeader("X-Content-Type-Options", "nosniff");
        response.AddHeader("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'");
        response.AddHeader("Referrer-Policy", "no-referrer");
        response.AddHeader("X-XSS-Protection", "1; mode=block");
    }

    /// <summary>
    /// Parses one TrustedProxies entry: a single address ("172.20.0.2") or a range in CIDR
    /// notation ("172.20.0.0/29").
    /// </summary>
    private static bool TryParseNetwork(string? entry, out IPNetwork network)
    {
        network = default;
        if (string.IsNullOrWhiteSpace(entry))
            return false;

        entry = entry.Trim();
        if (entry.Contains('/'))
            return IPNetwork.TryParse(entry, out network);

        if (!IPAddress.TryParse(entry, out var address))
            return false;

        network = new IPNetwork(address, address.GetAddressBytes().Length * 8);
        return true;
    }

    /// <summary>
    /// Works out who sent the request and whether it reached the outside over HTTPS.
    ///
    /// Behind a reverse proxy every request arrives from the proxy's address. Taken at face value,
    /// five wrong passwords from anyone would lock every administrator out, and the log would name
    /// the proxy for every action. So when the TCP peer is one of the configured proxies, the
    /// client is the right-most X-Forwarded-For entry - the one that proxy appended itself;
    /// anything further left was supplied by the client - and "X-Forwarded-Proto: https" marks the
    /// request as HTTPS. From any other peer both headers are ignored, since anybody can send them.
    /// </summary>
    private (string ClientIp, bool IsHttps) ResolveClient(HttpListenerRequest request)
    {
        IPAddress? peer;
        try
        {
            peer = request.RemoteEndPoint?.Address;
        }
        catch (Exception ex) when (ex is NullReferenceException or ObjectDisposedException)
        {
            // The listener has already answered and closed this request itself (a POST without
            // a length, for one): there is no connection left to ask for its address.
            peer = null;
        }

        if (peer == null)
            return (UnknownClient, false);

        if (peer.IsIPv4MappedToIPv6)
            peer = peer.MapToIPv4();

        var trusted = false;
        foreach (var network in _trustedProxies)
        {
            if (network.Contains(peer))
            {
                trusted = true;
                break;
            }
        }

        if (!trusted)
            return (peer.ToString(), false);

        var isHttps = string.Equals(LastHeaderEntry(request.Headers["X-Forwarded-Proto"]), "https", StringComparison.OrdinalIgnoreCase);

        var forwarded = LastHeaderEntry(request.Headers["X-Forwarded-For"]);
        if (IPAddress.TryParse(forwarded, out var client))
        {
            if (client.IsIPv4MappedToIPv6)
                client = client.MapToIPv4();
            return (client.ToString(), isHttps);
        }

        return (peer.ToString(), isHttps);
    }

    private static string? LastHeaderEntry(string? header)
    {
        if (string.IsNullOrEmpty(header))
            return null;

        return header[(header.LastIndexOf(',') + 1)..].Trim();
    }

    private async Task ProcessRequestAsync(HttpListenerContext context)
    {
        var response = context.Response;
        var request = context.Request;
        var path = request.Url?.AbsolutePath ?? "/";
        var (clientIp, isHttps) = ResolveClient(request);

        // The listener has already answered and closed this request: nothing is left to serve,
        // and whatever it asked for must not be carried out behind an error the client was sent.
        if (clientIp == UnknownClient)
        {
            try { response.Abort(); } catch (Exception) { /* already gone */ }
            return;
        }

        try
        {
            SetSecurityHeaders(response);

            var requiresAuth = !string.IsNullOrEmpty(_options.Maintenance.Password);

            // Public routes (no auth needed)
            if (path.Equals("/login", StringComparison.OrdinalIgnoreCase))
            {
                // Without a password there is nothing to log in to.
                if (!requiresAuth)
                    response.Redirect("/");
                else if (request.HttpMethod == "POST")
                    await HandleLoginPostAsync(request, response, clientIp, isHttps);
                else
                    await SendLoginPageAsync(response);
                return;
            }

            if (path.Equals("/logout", StringComparison.OrdinalIgnoreCase))
            {
                HandleLogout(request, response, isHttps);
                return;
            }

            // Auth check for all other routes
            if (requiresAuth && !IsAuthenticated(request))
            {
                response.Redirect("/login");
                return;
            }

            // Read-only routes (GET)
            if (path.Equals("/json", StringComparison.OrdinalIgnoreCase))
            {
                await SendJsonResponseAsync(response);
                return;
            }

            // ── State-changing routes – POST only + CSRF validation ──────────
            if (request.HttpMethod != "POST")
            {
                // Dashboard root is GET
                if (path == "/" || path.Equals("/index", StringComparison.OrdinalIgnoreCase))
                {
                    await SendHtmlResponseAsync(request, response, requiresAuth);
                    return;
                }
                response.StatusCode = 405; // Method Not Allowed
                return;
            }

            // Without a password nobody can prove to be the operator, so the dashboard only shows
            // status. The server must still start unattended in that state, which is why this is
            // a read-only mode and not a refusal to start.
            if (!requiresAuth)
            {
                await SendPlainTextAsync(response, 403, ControlsDisabledMessage);
                return;
            }

            // Validate CSRF token on all POST requests
            if (!ValidateCsrf(request))
            {
                _logger.Warning("[WEB] CSRF validation failed from {IP} on {Path}", IpAnonymizer.Anonymize(clientIp), path);
                response.StatusCode = 403;
                return;
            }

            if (path.StartsWith("/maintenance/", StringComparison.OrdinalIgnoreCase))
                HandleMaintenanceRequest(path, response, clientIp);
            else if (path.StartsWith("/toggle/", StringComparison.OrdinalIgnoreCase))
                HandleToggleRequest(path, response, clientIp);
            else if (path.StartsWith("/setlimit/", StringComparison.OrdinalIgnoreCase))
                HandleSetLimitRequest(path, response, clientIp);
            else if (path.StartsWith("/setrelaycopies/", StringComparison.OrdinalIgnoreCase))
                HandleSetRelayCopiesRequest(path, response, clientIp);
            else if (path.StartsWith("/setblacklistduration/", StringComparison.OrdinalIgnoreCase))
                HandleSetBlacklistDurationRequest(path, response, clientIp);
            else if (path.StartsWith("/unblock/", StringComparison.OrdinalIgnoreCase))
                HandleUnblockRequest(path, response, clientIp);
            else if (path.StartsWith(SetNameRoute, StringComparison.OrdinalIgnoreCase))
                HandleSetNameRequest(path, response, clientIp);
            else
                await SendHtmlResponseAsync(request, response, requiresAuth);
        }
        catch (Exception ex)
        {
            _logger.Warning("Request error: {Error}", ex.Message);
        }
        finally
        {
            try { response.Close(); } catch { }
        }
    }

    #region Authentication & CSRF

    private bool IsAuthenticated(HttpListenerRequest request)
    {
        var cookie = request.Cookies["session"];
        if (cookie == null || string.IsNullOrEmpty(cookie.Value))
            return false;

        if (_sessions.TryGetValue(cookie.Value, out var session))
        {
            if (DateTime.UtcNow < session.Expiry)
                return true;
            _sessions.TryRemove(cookie.Value, out _);
        }
        return false;
    }

    private bool ValidateCsrf(HttpListenerRequest request)
    {
        // Without a password there are no sessions, so there is no token that could match.
        if (string.IsNullOrEmpty(_options.Maintenance.Password))
            return false;

        var cookie = request.Cookies["session"];
        if (cookie == null || string.IsNullOrEmpty(cookie.Value))
            return false;

        if (!_sessions.TryGetValue(cookie.Value, out var session))
            return false;

        var token = request.Headers["X-CSRF-Token"];
        // Constant-time comparison to prevent timing attacks
        return !string.IsNullOrEmpty(token) &&
               CryptographicOperations.FixedTimeEquals(
                   Encoding.UTF8.GetBytes(token),
                   Encoding.UTF8.GetBytes(session.CsrfToken));
    }

    private string? GetCsrfToken(HttpListenerRequest request)
    {
        var cookie = request.Cookies["session"];
        if (cookie == null || string.IsNullOrEmpty(cookie.Value))
            return null;
        return _sessions.TryGetValue(cookie.Value, out var session) ? session.CsrfToken : null;
    }

    private async Task HandleLoginPostAsync(HttpListenerRequest request, HttpListenerResponse response, string clientIp, bool isHttps)
    {
        // Check body size limit (prevent oversized POST)
        if (request.ContentLength64 > MaxLoginBodyBytes)
        {
            await RejectLoginBodyAsync(response, 413, "Request too large.");
            return;
        }

        SweepAuthState(DateTime.UtcNow);

        // Check brute-force lockout
        if (_loginAttempts.TryGetValue(clientIp, out var attempt) && DateTime.UtcNow < attempt.LockoutUntil)
        {
            var remaining = (int)(attempt.LockoutUntil - DateTime.UtcNow).TotalMinutes;
            await SendLoginPageAsync(response, $"Too many failed attempts. Try again in {remaining} minutes.");
            return;
        }

        var (body, bodyStatus) = await ReadLoginBodyAsync(request);
        if (body == null)
        {
            await RejectLoginBodyAsync(response, bodyStatus, bodyStatus == 413 ? "Request too large." : "Request timed out.");
            return;
        }

        var formData = HttpUtility.ParseQueryString(body);
        var password = formData["password"];

        if (!string.IsNullOrEmpty(password) &&
            CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(password),
                Encoding.UTF8.GetBytes(_options.Maintenance.Password)))
        {
            // Generate cryptographically secure session ID and CSRF token. The session ID is hex
            // so that it can go into the Set-Cookie header as it is.
            var sessionId = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            var csrfToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            _sessions[sessionId] = new SessionData(DateTime.UtcNow.Add(SessionDuration), csrfToken);

            _loginAttempts.TryRemove(clientIp, out _);

            SetSessionCookie(response, sessionId, isHttps);

            _logger.Information("[WEB] Successful login from {IP}", IpAnonymizer.Anonymize(clientIp));
            response.Redirect("/");
        }
        else
        {
            // Until a lockout is set, LockoutUntil carries the time of the last failure with the
            // lockout already "over" (a time in the past), so the sweep can age the entry out.
            var currentAttempts = _loginAttempts.AddOrUpdate(
                clientIp,
                _ => (1, DateTime.UtcNow.AddTicks(-1)),
                (_, existing) => (existing.Attempts + 1, DateTime.UtcNow.AddTicks(-1)));

            if (currentAttempts.Attempts >= MaxLoginAttempts)
            {
                _loginAttempts[clientIp] = (currentAttempts.Attempts, DateTime.UtcNow.Add(LockoutDuration));
                _logger.Warning("[WEB] IP {IP} locked out after {Attempts} failed login attempts", IpAnonymizer.Anonymize(clientIp), currentAttempts.Attempts);
                await SendLoginPageAsync(response, $"Too many failed attempts. Locked out for {(int)LockoutDuration.TotalMinutes} minutes.");
            }
            else
            {
                var remaining = MaxLoginAttempts - currentAttempts.Attempts;
                _logger.Warning("[WEB] Failed login from {IP} ({Attempts}/{Max})", IpAnonymizer.Anonymize(clientIp), currentAttempts.Attempts, MaxLoginAttempts);
                await SendLoginPageAsync(response, $"Invalid password. {remaining} attempt(s) remaining.");
            }
        }
    }

    /// <summary>
    /// Drops expired sessions and stale failed-login entries. Without it both tables only ever
    /// grew: a session was removed only if its cookie came back after expiry, and monitoring that
    /// logs in once a minute and throws the cookie away left one entry behind every time.
    /// </summary>
    internal void SweepAuthState(DateTime utcNow, bool force = false)
    {
        var last = Interlocked.Read(ref _lastAuthSweepTicks);
        if (!force && utcNow.Ticks - last < AuthSweepInterval.Ticks)
            return;

        if (Interlocked.CompareExchange(ref _lastAuthSweepTicks, utcNow.Ticks, last) != last)
            return;

        foreach (var (id, session) in _sessions)
        {
            if (utcNow >= session.Expiry)
                _sessions.TryRemove(id, out _);
        }

        foreach (var (ip, attempt) in _loginAttempts)
        {
            // LockoutUntil is either the end of a lockout or the time of the last failure.
            if (utcNow - attempt.LockoutUntil >= LoginAttemptMemory)
                _loginAttempts.TryRemove(ip, out _);
        }
    }

    /// <summary>
    /// Reads the login form, at most <see cref="MaxLoginBodyBytes"/> of it and for at most
    /// <see cref="LoginBodyTimeout"/>. The Content-Length header is no limit: a chunked request
    /// carries none and can go on forever, so the bytes are counted as they arrive.
    /// Returns the body, or null together with the status code to answer with.
    /// </summary>
    private static async Task<(string? Body, int StatusCode)> ReadLoginBodyAsync(HttpListenerRequest request)
    {
        // One byte more than allowed, to tell "exactly the limit" from "more than the limit".
        var buffer = new byte[MaxLoginBodyBytes + 1];
        var total = 0;
        using var deadline = new CancellationTokenSource(LoginBodyTimeout);

        while (total < buffer.Length)
        {
            // The listener's request stream does not observe a cancellation token, so the time
            // limit is put on the wait. A read that is abandoned here ends when the connection
            // is closed; its outcome is of no interest then.
            var pending = request.InputStream.ReadAsync(buffer, total, buffer.Length - total);
            int read;
            try
            {
                read = await pending.WaitAsync(deadline.Token);
            }
            catch (OperationCanceledException)
            {
                _ = pending.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                return (null, 408);
            }

            if (read <= 0)
                break;
            total += read;
        }

        if (total > MaxLoginBodyBytes)
            return (null, 413);

        return (request.ContentEncoding.GetString(buffer, 0, total), 200);
    }

    /// <summary>
    /// Answers a login whose body was refused. The connection is closed afterwards: the rest of
    /// the body is still on its way, and a kept-alive connection would have to read all of it
    /// before the next request.
    /// </summary>
    private async Task RejectLoginBodyAsync(HttpListenerResponse response, int statusCode, string message)
    {
        response.StatusCode = statusCode;
        response.KeepAlive = false;
        await SendLoginPageAsync(response, message);
    }

    /// <summary>
    /// Writes the session cookie. The header is built by hand because System.Net.Cookie has no
    /// SameSite property. HttpOnly keeps scripts away from the cookie, SameSite=Strict keeps the
    /// browser from sending it along with requests that other sites trigger, and Secure - set when
    /// the request came in over HTTPS - keeps it off plain HTTP connections.
    /// </summary>
    private static void SetSessionCookie(HttpListenerResponse response, string value, bool secure, bool expire = false)
    {
        var cookie = new StringBuilder("session=").Append(value).Append("; Path=/");
        if (expire)
            cookie.Append("; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
        cookie.Append("; HttpOnly; SameSite=Strict");
        if (secure)
            cookie.Append("; Secure");

        response.AppendHeader("Set-Cookie", cookie.ToString());
    }

    private void HandleLogout(HttpListenerRequest request, HttpListenerResponse response, bool isHttps)
    {
        var cookie = request.Cookies["session"];
        if (cookie != null && !string.IsNullOrEmpty(cookie.Value))
            _sessions.TryRemove(cookie.Value, out _);

        // Same attributes as at login, so the browser replaces that cookie and not another one.
        SetSessionCookie(response, "", isHttps, expire: true);
        response.Redirect("/login");
    }

    private async Task SendLoginPageAsync(HttpListenerResponse response, string? error = null)
    {
        var errorHtml = string.IsNullOrEmpty(error)
            ? ""
            : $"<div class=\"error\">{HttpUtility.HtmlEncode(error)}</div>";

        var html = $$"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>CnCNet Tunnel Server - Login</title>
                <style>
                    * { margin: 0; padding: 0; box-sizing: border-box; }
                    body { font-family: 'Segoe UI', sans-serif; background: #1a1a2e; color: #eee;
                           min-height: 100vh; display: flex; align-items: center; justify-content: center; }
                    .login-box { background: #16213e; border-radius: 12px; padding: 40px;
                                 border: 1px solid #0f3460; width: 100%; max-width: 400px; }
                    h1 { color: #00d4ff; font-size: 1.5rem; margin-bottom: 10px; text-align: center; }
                    .info { color: #888; font-size: 0.85rem; text-align: center; margin-bottom: 25px; }
                    .error { background: #ff444433; border: 1px solid #ff4444; color: #ff6666;
                             padding: 10px; border-radius: 6px; margin-bottom: 20px; font-size: 0.9rem; }
                    label { display: block; color: #888; margin-bottom: 8px; }
                    input[type="password"] { width: 100%; padding: 12px; border: 1px solid #0f3460;
                                            border-radius: 6px; background: #1a1a2e; color: #eee;
                                            font-size: 16px; margin-bottom: 20px; }
                    input[type="password"]:focus { outline: none; border-color: #00d4ff; }
                    button { width: 100%; padding: 12px; background: #00d4ff; color: #1a1a2e;
                             border: none; border-radius: 6px; font-size: 16px; font-weight: 600; cursor: pointer; }
                    button:hover { background: #00a8cc; }
                    .hint { color: #666; font-size: 0.75rem; text-align: center; margin-top: 20px; }
                </style>
            </head>
            <body>
                <div class="login-box">
                    <h1>CnCNet Tunnel Server</h1>
                    <div class="info">Enter the maintenance password to continue</div>
                    {{errorHtml}}
                    <form method="POST" action="/login">
                        <label for="password">Password</label>
                        <input type="password" id="password" name="password" required autofocus autocomplete="current-password">
                        <button type="submit">Login</button>
                    </form>
                    
                </div>
            </body>
            </html>
            """;

        var buffer = Encoding.UTF8.GetBytes(html);
        response.ContentType = "text/html; charset=utf-8";
        response.ContentLength64 = buffer.Length;
        await response.OutputStream.WriteAsync(buffer);
    }

    #endregion

    #region Request Handlers (all POST + CSRF validated)

    private void HandleMaintenanceRequest(string path, HttpListenerResponse response, string clientIp)
    {
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) { response.StatusCode = 400; return; }

        switch (parts[1].ToLowerInvariant())
        {
            case "v3":
                _tunnelV3?.ToggleMaintenanceMode();
                _logger.Warning("[AUDIT] {AdminIp} toggled V3 Maintenance: {Status}", IpAnonymizer.Anonymize(clientIp), _tunnelV3?.IsMaintenanceMode == true ? "ENABLED" : "DISABLED");
                break;
            case "v2":
                _tunnelV2?.ToggleMaintenanceMode();
                _logger.Warning("[AUDIT] {AdminIp} toggled V2 Maintenance: {Status}", IpAnonymizer.Anonymize(clientIp), _tunnelV2?.IsMaintenanceMode == true ? "ENABLED" : "DISABLED");
                break;
            default:
                response.StatusCode = 400; return;
        }
        response.StatusCode = 200;
    }

    private void HandleToggleRequest(string path, HttpListenerResponse response, string clientIp)
    {
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) { response.StatusCode = 400; return; }

        switch (parts[1].ToLowerInvariant())
        {
            case "v3validation":
                var prevV3Validation = TunnelV3PacketValidation.Enabled;
                TunnelV3PacketValidation.Enabled = !TunnelV3PacketValidation.Enabled;
                _logger.Warning("[AUDIT] {AdminIp} toggled V3 Packet Validation: {Old} → {New}", IpAnonymizer.Anonymize(clientIp), prevV3Validation ? "ON" : "OFF", TunnelV3PacketValidation.Enabled ? "ON" : "OFF");
                break;
            case "v3ddos":
                var prevV3DDoS = _options.TunnelV3.DDoSProtectionEnabled;
                _options.TunnelV3.DDoSProtectionEnabled = !_options.TunnelV3.DDoSProtectionEnabled;
                _logger.Warning("[AUDIT] {AdminIp} toggled V3 DDoS Protection: {Old} → {New}", IpAnonymizer.Anonymize(clientIp), prevV3DDoS ? "ON" : "OFF", _options.TunnelV3.DDoSProtectionEnabled ? "ON" : "OFF");
                break;
            case "v2ddos":
                var prevV2DDoS = _options.TunnelV2.DDoSProtectionEnabled;
                _options.TunnelV2.DDoSProtectionEnabled = !_options.TunnelV2.DDoSProtectionEnabled;
                _logger.Warning("[AUDIT] {AdminIp} toggled V2 DDoS Protection: {Old} → {New}", IpAnonymizer.Anonymize(clientIp), prevV2DDoS ? "ON" : "OFF", _options.TunnelV2.DDoSProtectionEnabled ? "ON" : "OFF");
                break;
            default:
                response.StatusCode = 400; return;
        }
        response.StatusCode = 200;
    }

    private void HandleSetLimitRequest(string path, HttpListenerResponse response, string clientIp)
    {
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3 || !int.TryParse(parts[2], out var value) || value < 1 || value > 40)
        {
            response.StatusCode = 400; return;
        }

        switch (parts[1].ToLowerInvariant())
        {
            case "v3": { var prev = _options.TunnelV3.IpLimit; _options.TunnelV3.IpLimit = value; _logger.Warning("[AUDIT] {AdminIp} changed V3 IP Limit: {Old} → {New}", IpAnonymizer.Anonymize(clientIp), prev, value); break; }
            case "v2": { var prev = _options.TunnelV2.IpLimit; _options.TunnelV2.IpLimit = value; _logger.Warning("[AUDIT] {AdminIp} changed V2 IP Limit: {Old} → {New}", IpAnonymizer.Anonymize(clientIp), prev, value); break; }
            default: response.StatusCode = 400; return;
        }
        response.StatusCode = 200;
    }

    private void HandleSetRelayCopiesRequest(string path, HttpListenerResponse response, string clientIp)
    {
        if (_tunnelV3 == null)
        {
            response.StatusCode = 404;
            return;
        }

        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !int.TryParse(parts[1], out var copies) || copies < 1 || copies > 3)
        {
            response.StatusCode = 400;
            return;
        }

        var previous = _tunnelV3.RelayPacketCopies;
        var current = _tunnelV3.SetRelayPacketCopies(copies);
        _logger.Warning(
            "[AUDIT] {AdminIp} changed V3 Packet Copies: {Old} -> {New}",
            IpAnonymizer.Anonymize(clientIp),
            previous,
            current);
        response.StatusCode = 200;
    }

    private void HandleSetBlacklistDurationRequest(string path, HttpListenerResponse response, string clientIp)
    {
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2 || !int.TryParse(parts[1], out var hours) || hours < 1 || hours > 168)
        {
            response.StatusCode = 400; return;
        }
        var prevDuration = _options.Security.IpBlacklistDurationHours;
        _options.Security.IpBlacklistDurationHours = hours;
        _logger.Warning("[AUDIT] {AdminIp} changed Blacklist Duration: {Old}h → {New}h", IpAnonymizer.Anonymize(clientIp), prevDuration, hours);
        response.StatusCode = 200;
    }

    private const string SetNameRoute = "/setname/";

    /// <summary>
    /// Renames the server while it runs. The tunnels read the name for every announcement, so the
    /// master server list shows the new one after the next heartbeat. Nothing is written to disk:
    /// a restart brings back the configured name.
    /// </summary>
    private void HandleSetNameRequest(string path, HttpListenerResponse response, string clientIp)
    {
        var name = ServerOptions.CleanName(Uri.UnescapeDataString(path[SetNameRoute.Length..]));
        if (name.Length == 0 || name.Length > ServerOptions.MaxNameLength)
        {
            response.StatusCode = 400; return;
        }

        var previous = _options.Server.Name;
        _options.Server.Name = name;
        _logger.Warning("[AUDIT] {AdminIp} changed Server Name: {Old} → {New}", IpAnonymizer.Anonymize(clientIp), previous, name);
        response.StatusCode = 200;
    }

    private void HandleUnblockRequest(string path, HttpListenerResponse response, string clientIp)
    {
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) { response.StatusCode = 400; return; }

        var ip = HttpUtility.UrlDecode(parts[1]);
        var removed = _securityManager.RemoveFromBlacklist(ip);
        if (removed)
            _logger.Warning("[AUDIT] {AdminIp} unblocked IP {IP}", IpAnonymizer.Anonymize(clientIp), IpAnonymizer.Anonymize(ip));
        response.StatusCode = removed ? 200 : 404;
    }

    #endregion

    #region Response Builders

    private async Task SendJsonResponseAsync(HttpListenerResponse response)
    {
        var status = BuildStatus();
        var json = JsonSerializer.Serialize(status, JsonOptions);
        var buffer = Encoding.UTF8.GetBytes(json);
        response.ContentType = "application/json; charset=utf-8";
        response.ContentLength64 = buffer.Length;
        await response.OutputStream.WriteAsync(buffer);
    }

    private static async Task SendPlainTextAsync(HttpListenerResponse response, int statusCode, string message)
    {
        var buffer = Encoding.UTF8.GetBytes(message);
        response.StatusCode = statusCode;
        response.ContentType = "text/plain; charset=utf-8";
        response.ContentLength64 = buffer.Length;
        await response.OutputStream.WriteAsync(buffer);
    }

    private async Task SendHtmlResponseAsync(HttpListenerRequest request, HttpListenerResponse response, bool requiresAuth)
    {
        var csrfToken = requiresAuth ? GetCsrfToken(request) ?? "" : "";
        var status = BuildStatus();
        var html = BuildHtmlDashboard(status, csrfToken, controlsEnabled: requiresAuth);
        var buffer = Encoding.UTF8.GetBytes(html);
        response.ContentType = "text/html; charset=utf-8";
        response.ContentLength64 = buffer.Length;
        await response.OutputStream.WriteAsync(buffer);
    }

    private ServerStatus BuildStatus()
    {
        var securityStats = _securityManager.GetStatistics();
        return new ServerStatus
        {
            Server = new ServerInfo
            {
                Name = _options.Server.Name,
                Uptime = FormatUptime(DateTime.UtcNow - _startTime),
                MaxClients = _options.Server.MaxClients
            },
            TunnelV3 = _tunnelV3 != null ? new TunnelInfo
            {
                Port = _options.TunnelV3.Port, Enabled = _options.TunnelV3.Enabled,
                ConnectedClients = _tunnelV3.ConnectedClients, ReservedSlots = 0,
                UniqueIps = _tunnelV3.UniqueIpCount, Maintenance = _tunnelV3.IsMaintenanceMode,
                Countries = _tunnelV3.GetCountryCounts(_geoResolver),
                // In the matchmaking role V3 has its own, much higher cap, so the panel must not
                // report progress against Server.MaxClients.
                MaxClients = _tunnelV3.MaxClients, Matchmaking = _tunnelV3.IsMatchmakingServer,
                RelayPacketCopies = _tunnelV3.RelayPacketCopies
            } : null,
            TunnelV2 = _tunnelV2 != null ? new TunnelInfo
            {
                Port = _options.TunnelV2.Port, Enabled = _options.TunnelV2.Enabled,
                ConnectedClients = _tunnelV2.ConnectedClients, ReservedSlots = _tunnelV2.ReservedSlots,
                UniqueIps = _tunnelV2.UniqueIpCount, Maintenance = _tunnelV2.IsMaintenanceMode,
                Countries = _tunnelV2.GetCountryCounts(_geoResolver),
                MaxClients = _options.Server.MaxClients
            } : null,
            Security = new SecurityInfo
            {
                V3PacketValidation = TunnelV3PacketValidation.Enabled,
                V3DDoSProtection = _options.TunnelV3.DDoSProtectionEnabled,
                V2DDoSProtection = _options.TunnelV2.DDoSProtectionEnabled,
                TrackedIps = securityStats.TrackedIps,
                LocalBlacklist = securityStats.LocalBlacklistCount,
                ExternalBlacklist = securityStats.ExternalBlacklistCount,
                ActiveConnections = securityStats.TotalConnections
            }
        };
    }

    // The three kinds of control on the dashboard. In read-only mode each one is rendered as the
    // plain value it would otherwise change, so the page shows the same state without offering
    // anything to click.

    private static string MaintenanceControl(bool controlsEnabled, string path, bool on)
    {
        var text = on ? "ON" : "OFF";
        return controlsEnabled
            ? $"<button class=\"maint-btn {(on ? "active" : "inactive")}\" onclick=\"postAction('{path}')\">{text}</button>"
            : $"<span class=\"stat-value {(on ? "status-maint" : "")}\">{text}</span>";
    }

    private static string ToggleControl(bool controlsEnabled, string path, bool on)
    {
        return controlsEnabled
            ? $"<label class=\"toggle-switch\"><input type=\"checkbox\" {(on ? "checked" : "")} onchange=\"postAction('{path}')\">\n" +
              "                        <span class=\"toggle-slider\"></span></label>"
            : $"<span class=\"stat-value {(on ? "status-ok" : "status-disabled")}\">{(on ? "ON" : "OFF")}</span>";
    }

    private static string RenameControl(bool controlsEnabled, string name)
    {
        return controlsEnabled
            ? $"<button class=\"maint-btn inactive\" data-name=\"{HttpUtility.HtmlAttributeEncode(name)}\" onclick=\"renameServer(this.dataset.name)\">Rename</button>"
            : "";
    }

    private static string NumberControl(bool controlsEnabled, string path, int value, int min, int max)
    {
        return controlsEnabled
            ? $"<input type=\"number\" class=\"limit-input\" value=\"{value}\" min=\"{min}\" max=\"{max}\"\n" +
              $"                               onkeydown=\"if(event.key==='Enter')postAction('{path}'+this.value)\">"
            : $"<span class=\"stat-value\">{value}</span>";
    }

    private string BuildHtmlDashboard(ServerStatus status, string csrfToken, bool controlsEnabled)
    {
        var sb = new StringBuilder();

        sb.AppendLine("""
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <meta http-equiv="refresh" content="5">
                <title>CnCNet Tunnel Server</title>
                <style>
                    * { margin: 0; padding: 0; box-sizing: border-box; }
                    body { font-family: 'Segoe UI', sans-serif; background: #1a1a2e; color: #eee;
                           min-height: 100vh; padding: 20px; }
                    .header { text-align: center; margin-bottom: 30px; }
                    .header h1 { color: #00d4ff; font-size: 2rem; margin-bottom: 5px; }
                    .header .info { color: #888; font-size: 0.9rem; }
                    .logout-btn { position: absolute; top: 20px; right: 20px; background: #0f3460;
                                  color: #888; border: 1px solid #0f3460; padding: 8px 16px;
                                  border-radius: 6px; cursor: pointer; text-decoration: none; }
                    .logout-btn:hover { background: #ff4444; color: #fff; border-color: #ff4444; }
                    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
                            gap: 20px; max-width: 1400px; margin: 0 auto; }
                    .card { background: #16213e; border-radius: 12px; padding: 20px; border: 1px solid #0f3460; }
                    .card.log-card { grid-column: span 3; }
                    @media (max-width: 1000px) { .card.log-card { grid-column: 1 / -1; } }
                    .card h2 { color: #00d4ff; font-size: 1.1rem; margin-bottom: 15px;
                               padding-bottom: 10px; border-bottom: 1px solid #0f3460; }
                    .stat { display: flex; justify-content: space-between; align-items: center;
                            padding: 8px 0; border-bottom: 1px solid #0f3460; }
                    .stat:last-child { border-bottom: none; }
                    .stat-label { color: #888; }
                    .stat-value { color: #00ff88; font-weight: 600; }
                    .status-ok { color: #00ff88; }
                    .status-maint { color: #ffaa00; }
                    .status-disabled { color: #ff4444; }
                    .warning { color: #ffaa00; }
                    .danger { color: #ff4444; }
                    .toggle-row { display: flex; justify-content: space-between; align-items: center;
                                  padding: 10px 0; border-bottom: 1px solid #0f3460; }
                    .toggle-row:last-child { border-bottom: none; }
                    .toggle-label { color: #888; }
                    .toggle-switch { position: relative; width: 50px; height: 26px; }
                    .toggle-switch input { opacity: 0; width: 0; height: 0; }
                    .toggle-slider { position: absolute; cursor: pointer; top: 0; left: 0; right: 0;
                                     bottom: 0; background-color: #ff4444; transition: .3s; border-radius: 26px; }
                    .toggle-slider:before { position: absolute; content: ""; height: 20px; width: 20px;
                                            left: 3px; bottom: 3px; background-color: white;
                                            transition: .3s; border-radius: 50%; }
                    input:checked + .toggle-slider { background-color: #00ff88; }
                    input:checked + .toggle-slider:before { transform: translateX(24px); }
                    .limit-input { width: 70px; padding: 5px 8px; border: 1px solid #0f3460;
                                   border-radius: 6px; background: #1a1a2e; color: #00ff88;
                                   font-size: 14px; font-weight: 600; text-align: center;
                                   -moz-appearance: textfield; }
                    .limit-input::-webkit-outer-spin-button,
                    .limit-input::-webkit-inner-spin-button { -webkit-appearance: none; margin: 0; }
                    .limit-input:focus { outline: none; border-color: #00d4ff; }
                    .log-container { max-height: 400px; overflow-y: auto; font-family: monospace;
                                     font-size: 12px; background: #0d1321; border-radius: 6px; padding: 10px; }
                    .log-entry { padding: 3px 0; border-bottom: 1px solid #1a1a2e; }
                    .log-time { color: #666; }
                    .log-info { color: #00d4ff; } .log-warning { color: #ffaa00; }
                    .log-error { color: #ff4444; } .log-fatal { color: #ff0000; font-weight: bold; }
                    .log-debug { color: #888; } .log-verbose { color: #666; }
                    .blocked-list { max-height: 200px; overflow-y: auto; }
                    .blocked-ip { display: flex; justify-content: space-between; align-items: center;
                                  padding: 8px 0; border-bottom: 1px solid #0f3460; }
                    .blocked-ip:last-child { border-bottom: none; }
                    .unblock-btn { background: #ff4444; color: #fff; border: none; padding: 4px 10px;
                                   border-radius: 4px; cursor: pointer; font-size: 12px; }
                    .unblock-btn:hover { background: #ff6666; }
                    .maint-btn { padding: 6px 12px; border: 1px solid #0f3460; border-radius: 6px;
                                 cursor: pointer; font-size: 12px; transition: all 0.3s; }
                    .maint-btn.active { background: #ffaa00; color: #1a1a2e; border-color: #ffaa00; }
                    .maint-btn.inactive { background: #16213e; color: #888; }
                    .notice { max-width: 1400px; margin: 0 auto 20px; padding: 12px 16px; border-radius: 6px;
                              border: 1px solid #ffaa00; color: #ffaa00; text-align: center; }
                    .footer { text-align: center; margin-top: 30px; color: #666; font-size: 0.8rem; }
                    .footer .signature { color: #ff6699; margin-top: 5px; }
                </style>
            </head>
            <body>
            """);

        if (controlsEnabled)
        {
            // CSRF token as a JS constant – used in all fetch() calls
            var escapedCsrf = HttpUtility.JavaScriptStringEncode(csrfToken);
            sb.AppendLine($"    <script>const CSRF = '{escapedCsrf}';</script>");

            sb.AppendLine("    <a href=\"/logout\" class=\"logout-btn\">Logout</a>");
        }

        sb.AppendLine($"""
                <div class="header">
                    <h1>CnCNet Tunnel Server</h1>
                    <div class="info">{HttpUtility.HtmlEncode(status.Server.Name)} | Uptime: {HttpUtility.HtmlEncode(status.Server.Uptime)} {RenameControl(controlsEnabled, status.Server.Name)}</div>
                </div>
            """);

        if (!controlsEnabled)
            sb.AppendLine("    <div class=\"notice\">Read-only: controls are disabled until <code>Maintenance.Password</code> is set.</div>");

        sb.AppendLine("    <div class=\"grid\">");

        // Tunnel V3 Card
        if (status.TunnelV3 != null)
        {
            var (v3Status, v3Icon, v3Class) = status.TunnelV3.Maintenance
                ? ("Maintenance", "&#128295;", "status-maint")
                : status.TunnelV3.Enabled ? ("Online", "&#9989;", "status-ok") : ("Offline", "&#10060;", "status-disabled");
            var v3Role = status.TunnelV3.Matchmaking ? " &mdash; Matchmaking" : string.Empty;

            sb.AppendLine($"""
                    <div class="card">
                        <h2>&#128225; Tunnel V3 (Port {status.TunnelV3.Port}){v3Role}</h2>
                        <div class="stat"><span class="stat-label">Status</span>
                            <span class="stat-value {v3Class}">{v3Icon} {v3Status}</span></div>
                        <div class="stat"><span class="stat-label">Connected Clients</span>
                            <span class="stat-value">{status.TunnelV3.ConnectedClients} / {status.TunnelV3.MaxClients}</span></div>
                        <div class="stat"><span class="stat-label">Unique IPs</span>
                            <span class="stat-value">{status.TunnelV3.UniqueIps}</span></div>
                        <div class="stat"><span class="stat-label">Maintenance Mode</span>
                            {MaintenanceControl(controlsEnabled, "/maintenance/v3", status.TunnelV3.Maintenance)}</div>
                    </div>
                """);
        }

        // Tunnel V2 Card
        if (status.TunnelV2 != null)
        {
            var (v2Status, v2Icon, v2Class) = status.TunnelV2.Maintenance
                ? ("Maintenance", "&#128295;", "status-maint")
                : status.TunnelV2.Enabled ? ("Online", "&#9989;", "status-ok") : ("Offline", "&#10060;", "status-disabled");

            sb.AppendLine($"""
                    <div class="card">
                        <h2>&#128225; Tunnel V2 (Port {status.TunnelV2.Port})</h2>
                        <div class="stat"><span class="stat-label">Status</span>
                            <span class="stat-value {v2Class}">{v2Icon} {v2Status}</span></div>
                        <div class="stat"><span class="stat-label">Reserved Slots</span>
                            <span class="stat-value">{status.TunnelV2.ReservedSlots} / {status.TunnelV2.MaxClients}</span></div>
                        <div class="stat"><span class="stat-label">Unique IPs</span>
                            <span class="stat-value">{status.TunnelV2.UniqueIps}</span></div>
                        <div class="stat"><span class="stat-label">Maintenance Mode</span>
                            {MaintenanceControl(controlsEnabled, "/maintenance/v2", status.TunnelV2.Maintenance)}</div>
                    </div>
                """);
        }

        // Security Card
        sb.AppendLine($"""
                <div class="card">
                    <h2>&#128737; Security</h2>
                    <div class="toggle-row"><span class="toggle-label">V3 Packet Validation</span>
                        {ToggleControl(controlsEnabled, "/toggle/v3validation", status.Security.V3PacketValidation)}</div>
                    <div class="toggle-row"><span class="toggle-label">V3 DDoS Protection</span>
                        {ToggleControl(controlsEnabled, "/toggle/v3ddos", status.Security.V3DDoSProtection)}</div>
                    <div class="toggle-row"><span class="toggle-label">V2 DDoS Protection</span>
                        {ToggleControl(controlsEnabled, "/toggle/v2ddos", status.Security.V2DDoSProtection)}</div>
                    <div class="stat"><span class="stat-label">Tracked IPs</span>
                        <span class="stat-value">{status.Security.TrackedIps}</span></div>
                    <div class="stat"><span class="stat-label">Local Blacklist</span>
                        <span class="stat-value {(status.Security.LocalBlacklist > 0 ? "warning" : "")}">{status.Security.LocalBlacklist}</span></div>
                    <div class="stat"><span class="stat-label">External Blacklist</span>
                        <span class="stat-value">{status.Security.ExternalBlacklist}</span></div>
                </div>
            """);

        // Configuration Card
        var relayPacketCopies = status.TunnelV3?.RelayPacketCopies ?? _options.TunnelV3.RelayPacketCopies;
        sb.AppendLine($"""
                <div class="card">
                    <h2>&#9881; Configuration</h2>
                    <div class="stat"><span class="stat-label">Max Clients</span>
                        <span class="stat-value">{_options.Server.MaxClients}</span></div>
                    <div class="stat"><span class="stat-label">IP Limit V3 (max 40)</span>
                        {NumberControl(controlsEnabled, "/setlimit/v3/", _options.TunnelV3.IpLimit, 1, 40)}</div>
                    <div class="stat"><span class="stat-label">V3 Packet Copies (1-3)</span>
                        {NumberControl(controlsEnabled, "/setrelaycopies/", relayPacketCopies, 1, 3)}</div>
                    <div class="stat"><span class="stat-label">IP Limit V2 (max 40)</span>
                        {NumberControl(controlsEnabled, "/setlimit/v2/", _options.TunnelV2.IpLimit, 1, 40)}</div>
                    <div class="stat"><span class="stat-label">Blacklist Duration (hours)</span>
                        {NumberControl(controlsEnabled, "/setblacklistduration/", _options.Security.IpBlacklistDurationHours, 1, 168)}</div>
                    <div class="stat"><span class="stat-label">Client Timeout</span>
                        <span class="stat-value">{_options.Server.ClientTimeout}s</span></div>
                    <div class="stat"><span class="stat-label">P2P/STUN</span>
                        <span class="stat-value {(_options.PeerToPeer.Enabled ? "status-ok" : "status-disabled")}">{(_options.PeerToPeer.Enabled ? "Enabled" : "Disabled")}</span></div>
                </div>
            """);

        // Blocked IPs Card
        var blockedIps = _securityManager.GetBlockedIps().ToList();
        sb.AppendLine("<div class=\"card\"><h2>&#128683; Blocked IPs (Local)</h2>");
        if (blockedIps.Count == 0)
        {
            sb.AppendLine("<div class=\"stat\"><span class=\"stat-label\">No IPs currently blocked</span></div>");
        }
        else
        {
            sb.AppendLine("<div class=\"blocked-list\">");
            foreach (var ip in blockedIps)
            {
                var unblockButton = controlsEnabled
                    ? $"<button class=\"unblock-btn\" onclick=\"postAction('/unblock/{HttpUtility.UrlEncode(ip.IpAddress)}')\">Unblock</button>"
                    : "";
                sb.AppendLine($"""
                            <div class="blocked-ip">
                                <span><span class="danger">{HttpUtility.HtmlEncode(ip.IpAddress)}</span>
                                <span class="stat-label">({ip.RemainingMinutes} min)</span></span>
                                {unblockButton}
                            </div>
                    """);
            }
            sb.AppendLine("</div>");
        }
        sb.AppendLine("</div>");

        // Log Card
        var logEntries = InMemoryLogSink.Instance.GetEntries().ToList();
        sb.AppendLine("""
                <div class="card log-card">
                    <h2>&#128196; Recent Log Messages (last 50)</h2>
                    <div class="log-container">
            """);
        if (logEntries.Count == 0)
        {
            sb.AppendLine("<div class=\"log-entry\">No log entries yet</div>");
        }
        else
        {
            foreach (var entry in logEntries)
            {
                sb.AppendLine($"""
                            <div class="log-entry">
                                <span class="log-time">[{entry.Timestamp:HH:mm:ss}]</span>
                                <span class="{HttpUtility.HtmlEncode(entry.LevelClass)}">[{HttpUtility.HtmlEncode(entry.Level)}]</span>
                                {HttpUtility.HtmlEncode(entry.Message)}
                            </div>
                    """);
            }
        }
        sb.AppendLine("    </div></div>");

        // Footer
        sb.AppendLine($"""
                </div>
                <div class="footer">
                    CnCNet Tunnel Server v{HttpUtility.HtmlEncode(Program.Version)} | Auto-refresh every 5 seconds
                    <div class="signature">made with love by Rowtag</div>
                </div>
            """);

        // CSRF-aware JavaScript
        if (controlsEnabled)
        {
            sb.AppendLine("""
                    <script>
                        // All state-changing actions are POST with CSRF token header
                        function postAction(path) {
                            fetch(path, {
                                method: 'POST',
                                headers: { 'X-CSRF-Token': CSRF }
                            }).then(r => {
                                if (!r.ok) alert('Action failed: ' + r.status);
                            }).catch(e => alert('Network error: ' + e));
                        }

                        // The new name lasts until the next restart; the configuration is not changed
                        function renameServer(current) {
                            const name = prompt('Server name (until the next restart)', current);
                            if (name !== null && name.trim() !== '')
                                postAction('/setname/' + encodeURIComponent(name.trim()));
                        }
                    </script>
                """);
        }

        sb.AppendLine("""
            </body>
            </html>
            """);

        return sb.ToString();
    }

    private static string FormatUptime(TimeSpan uptime)
    {
        if (uptime.TotalDays >= 1) return $"{(int)uptime.TotalDays}d {uptime.Hours}h {uptime.Minutes}m";
        if (uptime.TotalHours >= 1) return $"{uptime.Hours}h {uptime.Minutes}m {uptime.Seconds}s";
        return $"{uptime.Minutes}m {uptime.Seconds}s";
    }

    #endregion

    public void Dispose()
    {
        _cts.Cancel();
        _listener.Stop();
        _listener.Close();
        _cts.Dispose();
    }
}

#region Status Models

public sealed class ServerStatus
{
    public required ServerInfo Server { get; init; }
    public TunnelInfo? TunnelV3 { get; init; }
    public TunnelInfo? TunnelV2 { get; init; }
    public required SecurityInfo Security { get; init; }
}

public sealed class ServerInfo
{
    public required string Name { get; init; }
    public required string Uptime { get; init; }
    public int MaxClients { get; init; }
}

public sealed class TunnelInfo
{
    public int Port { get; init; }
    public bool Enabled { get; init; }
    public int ConnectedClients { get; init; }
    public int ReservedSlots { get; init; }
    public int UniqueIps { get; init; }

    /// <summary>
    /// The client limit for this tunnel specifically. Not always <see cref="ServerInfo.MaxClients"/>:
    /// a V3 tunnel in the matchmaking role carries its own, much higher limit.
    /// </summary>
    public int MaxClients { get; init; }

    /// <summary>Whether this tunnel is running in the matchmaking role.</summary>
    public bool Matchmaking { get; init; }
    public bool Maintenance { get; init; }
    public Dictionary<string, int>? Countries { get; init; }
    public int? RelayPacketCopies { get; init; }
}

public sealed class SecurityInfo
{
    public bool V3PacketValidation { get; init; }
    public bool V3DDoSProtection { get; init; }
    public bool V2DDoSProtection { get; init; }
    public int TrackedIps { get; init; }
    public int LocalBlacklist { get; init; }
    public int ExternalBlacklist { get; init; }
    public long ActiveConnections { get; init; }
}

#endregion
