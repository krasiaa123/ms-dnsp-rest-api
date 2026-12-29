namespace DnsGateway.Api;

/// <summary>Swagger UI at /swagger, from files built into the program. It loads nothing from the internet.</summary>
public static class SwaggerPages
{
    private static readonly Dictionary<string, string> Files = new()
    {
        ["index.html"] = "text/html; charset=utf-8", ["init.js"] = "text/javascript; charset=utf-8",
        ["swagger-ui-bundle.js"] = "text/javascript; charset=utf-8", ["swagger-ui.css"] = "text/css; charset=utf-8",
        ["favicon-32x32.png"] = "image/png"
    };

    public static void Map(IEndpointRouteBuilder app)
    {
        app.MapGet("/swagger/{file?}", (string? file, HttpContext c) =>
        {
            // The page uses relative links, so the address must end in a slash.
            if (file is null && !c.Request.Path.Value!.EndsWith('/')) return Results.Redirect($"{c.Request.PathBase}/swagger/");
            file ??= "index.html";
            if (!Files.TryGetValue(file, out var type)) return Results.NotFound();
            c.Response.Headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                + "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
            c.Response.Headers.XContentTypeOptions = "nosniff";
            return Results.Stream(typeof(SwaggerPages).Assembly.GetManifestResourceStream("swagger/" + file)!, type);
        });
    }
}
