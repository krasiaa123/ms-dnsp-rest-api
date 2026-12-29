using System.Diagnostics;
using Microsoft.AspNetCore.Authentication;
#if WINDOWS_SERVICE
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.Extensions.Hosting.WindowsServices;
#endif

namespace DnsGateway.Api;

/// <summary>One build runs as a Windows Service, inside IIS, or as a console app. This finds out which, and adapts.</summary>
public static class Hosting
{
    public const string ServiceName = "MsDnsGateway";
    private const string ConfigVariable = "DNSGATEWAY_CONFIG";

    private static readonly bool InIis = OperatingSystem.IsWindows() && Process.GetCurrentProcess().ProcessName is "w3wp" or "iisexpress";
#if WINDOWS_SERVICE
    private static readonly bool IsService = WindowsServiceHelpers.IsWindowsService();
#else
    private const bool IsService = false;
#endif

    public static WebApplicationBuilder CreateBuilder(string[] args)
    {
        // A service starts in System32, so point it at its own folder.
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            Args = args, ContentRootPath = IsService ? AppContext.BaseDirectory : null
        });

        // Settings of an installed copy live outside the program folder, so an upgrade does not overwrite them.
        var config = Environment.GetEnvironmentVariable(ConfigVariable);
        if (string.IsNullOrEmpty(config) && (IsService || InIis))
            config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), ServiceName, "appsettings.json");
        if (!string.IsNullOrEmpty(config)) builder.Configuration.AddJsonFile(Path.GetFullPath(config), optional: false, reloadOnChange: false);

#if WINDOWS_SERVICE
        builder.Host.UseWindowsService(o => o.ServiceName = ServiceName);
#endif
        return builder;
    }

    /// <summary>IIS signs the caller in itself and registers "Windows". Elsewhere Kestrel does it with "Negotiate".</summary>
    public static string WindowsScheme()
    {
        if (InIis) return "Windows";
#if WINDOWS_SERVICE
        return NegotiateDefaults.AuthenticationScheme;
#else
        throw new InvalidOperationException("Windows sign-in outside IIS needs a Windows build with WindowsServiceSupport.");
#endif
    }

    public static void AddWindowsSignIn(AuthenticationBuilder authentication)
    {
#if WINDOWS_SERVICE
        if (!InIis) authentication.AddNegotiate();
#endif
    }
}
