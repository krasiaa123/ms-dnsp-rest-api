using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using DnsGateway.Api;
using Microsoft.AspNetCore.Authentication;
using MsDnsp;
using MsDnsp.Rpc;

if (args is ["new-key"])
{
    var key = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
    Console.WriteLine($"Key (give to the client, shown once): {key}");
    Console.WriteLine($"Sha256 (put in Gateway:ApiKeys):      {Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)))}");
    return;
}

var builder = Hosting.CreateBuilder(args);
var options = builder.Configuration.GetSection("Gateway").Get<GatewayOptions>() ?? new GatewayOptions();
options.Servers = new(options.Servers, StringComparer.OrdinalIgnoreCase);
options.Validate();

builder.Services.AddSingleton(options);
builder.Services.AddSingleton<AccessPolicy>();
builder.Services.AddSingleton<AuditLog>();
builder.Services.AddSingleton<DnsConnections>();
builder.Services.AddSingleton<Endpoints>();
builder.Services.AddProblemDetails();
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter(allowIntegerValues: false));
    o.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
    o.SerializerOptions.UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow;
});
var windowsScheme = options.WindowsAuthentication ? Hosting.WindowsScheme() : null;
var authentication = builder.Services.AddAuthentication("Select")
    .AddPolicyScheme("Select", null, o => o.ForwardDefaultSelector = c =>
        windowsScheme is not null && !c.Request.Headers.ContainsKey(ApiKeyHandler.Header) ? windowsScheme : ApiKeyHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, ApiKeyHandler>(ApiKeyHandler.SchemeName, null);
if (windowsScheme is not null) Hosting.AddWindowsSignIn(authentication);
builder.Services.AddAuthorization();

var app = builder.Build();
app.Services.GetRequiredService<AuditLog>();   // fail at startup, not at the first change, if the audit file cannot be opened

app.Use(async (c, next) =>
{
    try { await next(c); }
    catch (Exception e) when (!c.Response.HasStarted && !c.RequestAborted.IsCancellationRequested)
    {
        var (status, title, detail) = Explain(e);
        if (status == 500) app.Logger.LogError(e, "Unhandled error");
        await Results.Problem(detail, statusCode: status, title: title,
            extensions: e is DnsServerException d ? new Dictionary<string, object?> { ["win32"] = d.Code } : null).ExecuteAsync(c);
    }
    catch (OperationCanceledException) when (c.RequestAborted.IsCancellationRequested) { }
});
app.UseStatusCodePages();
app.Use(async (c, next) =>
{
    if (!options.AllowInsecureHttp && !c.Request.IsHttps && !(c.Connection.RemoteIpAddress is { } ip && IPAddress.IsLoopback(ip)))
        throw new ApiException(400, "HTTPS is required");
    await next(c);
});
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/healthz", () => Results.Ok(new { status = "ok" }));
app.MapGet("/openapi.yaml", () => Results.Stream(typeof(Endpoints).Assembly.GetManifestResourceStream("openapi.yaml")!, "application/yaml"));
if (options.Swagger) SwaggerPages.Map(app);
Endpoints.Map(app);
app.Run();

static (int, string, string?) Explain(Exception e) => e switch
{
    ApiException a => (a.Status, a.Message, a.Detail),
    ArgumentException a => (400, "Invalid request", a.Message),
    BadHttpRequestException b => (b.StatusCode, "Invalid request", b.InnerException?.Message ?? b.Message),
    DnsServerException d => (d.Code switch
    {
        DnsServerException.ZoneDoesNotExist or DnsServerException.RecordDoesNotExist or DnsServerException.NameDoesNotExist => 404,
        DnsServerException.ZoneAlreadyExists or DnsServerException.DsZoneAlreadyExists or DnsServerException.RecordAlreadyExists
            or DnsServerException.CnameCollision or DnsServerException.NodeIsCname => 409,
        DnsServerException.InvalidParameter or DnsServerException.InvalidName or DnsServerException.RecordFormat or DnsServerException.NameNotInZone => 400,
        _ => 502
    }, "The DNS server refused the request",
        d.Code == DnsServerException.AccessDenied ? "The gateway's own account lacks permission on the DNS server or zone." : d.Message),
    RpcFaultException f => (502, "The DNS server refused the call", f.IsAccessDenied ? "The gateway's own account lacks permission on the DNS server." : f.Message),
    DnsUnavailableException { OutcomeUnknown: true } u => (504, "The outcome is unknown", u.Message + " The change may have been applied: read the record or zone before you retry."),
    DnsUnavailableException u => (503, "DNS server unavailable", u.Message),
    _ => (500, "Internal error", null)
};
