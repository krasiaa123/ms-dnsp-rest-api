using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace DnsGateway.Api;

public sealed class ApiKeyHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder,
    GatewayOptions gateway) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "ApiKey", Header = "X-Api-Key";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(Header, out var value)) return Task.FromResult(AuthenticateResult.NoResult());
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value.ToString()));
        string? name = null;
        foreach (var key in gateway.ApiKeys)
            if (CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(key.Sha256))) name = key.Name;
        if (name is null) return Task.FromResult(AuthenticateResult.Fail("Unknown API key."));
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, "apikey:" + name)], SchemeName);
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
    }
}

/// <summary>Decides what a caller may do. Nothing is allowed unless a rule in Gateway:Access grants it.</summary>
public sealed class AccessPolicy(GatewayOptions options)
{
    public Permission For(ClaimsPrincipal user, string server, string zone)
    {
        var best = Permission.None;
        foreach (var rule in options.Access)
            if (rule.Permission > best && Any(rule.Servers, server) && Any(rule.Zones, zone) && rule.Principals.Any(p => Is(user, p)))
                best = rule.Permission;
        return best;
    }

    public bool CanSeeServer(ClaimsPrincipal user, string server) =>
        options.Access.Any(r => r.Permission > Permission.None && Any(r.Servers, server) && r.Principals.Any(p => Is(user, p)));

    public bool IsProtected(string zone) => Any(options.ProtectedZones, zone);

    private static bool Is(ClaimsPrincipal user, string principal)
    {
        if (string.Equals(user.Identity?.Name, principal, StringComparison.OrdinalIgnoreCase)) return true;
        // Group lookup is for Windows sign-in only, so an API key can never match a group name.
        return user.Identity?.AuthenticationType != ApiKeyHandler.SchemeName && user.IsInRole(principal);
    }

    internal static bool Any(string[] patterns, string value) => patterns.Any(p => Matches(p, value));

    internal static bool Matches(string pattern, string value) => pattern == "*" ||
        Regex.IsMatch(value, "^" + Regex.Escape(pattern.TrimEnd('.')).Replace("\\*", ".+") + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
}
