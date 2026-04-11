using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;
using PasswApp.Models;
using PasswApp.Services;

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.ConfigureKestrel(options =>
{
    options.ConfigureHttpsDefaults(httpsOptions =>
    {
        httpsOptions.SslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13;
    });
});

builder.Services.AddOpenApi();
builder.Services.Configure<ArchiveStorageOptions>(builder.Configuration.GetSection("ArchiveStorage"));
builder.Services.Configure<AppLoginOptions>(builder.Configuration.GetSection("Authentication"));
builder.Services.Configure<AuthProtectionOptions>(builder.Configuration.GetSection("AuthSecurity"));
builder.Services.Configure<FormOptions>(options =>
{
    options.MultipartBodyLengthLimit = 1024L * 1024L * 1024L;
});
builder.Services.AddSingleton<AuthProtectionService>();
builder.Services.AddSingleton<AuthAuditWriter>();
builder.Services.AddMemoryCache();
builder.Services.AddSingleton<ITicketStore, MemoryCacheTicketStore>();
builder.Services.AddOptions<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme)
    .Configure<ITicketStore>((options, store) =>
    {
        options.SessionStore = store;
    });

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/login.html";
        options.AccessDeniedPath = "/login.html";
        options.Cookie.HttpOnly = true;
        options.Cookie.Name = "PasswApp.Auth";
        options.SlidingExpiration = true;
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;

    });
builder.Services.AddAuthorization();

var app = builder.Build();

var storageOptions = app.Services.GetRequiredService<IOptions<ArchiveStorageOptions>>().Value;
Directory.CreateDirectory(storageOptions.StoragePath);
var loginOptions = app.Services.GetRequiredService<IOptions<AppLoginOptions>>().Value;
if (string.IsNullOrWhiteSpace(loginOptions.Username) || string.IsNullOrWhiteSpace(loginOptions.Password))
{
    throw new InvalidOperationException("Authentication credentials must be configured in appsettings.");
}

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}
else
{
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

app.Use((context, next) =>
{
    context.Response.Headers.Append("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none';");
    context.Response.Headers.Append("X-Frame-Options", "DENY");
    context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    context.Response.Headers.Append("Referrer-Policy", "strict-origin-when-cross-origin");
    return next();
});
app.Use(async (context, next) =>
{
    context.Response.OnStarting(() =>
    {
        if (ShouldDisableCaching(context))
        {
            context.Response.Headers["Cache-Control"] = "no-store, no-cache, max-age=0";
            context.Response.Headers["Pragma"] = "no-cache";
            context.Response.Headers["Expires"] = "0";
        }

        return Task.CompletedTask;
    });

    await next();
});
app.Use(async (context, next) =>
{
    if (IsStateChangingApiRequest(context.Request) &&
        !IsTrustedSameOriginRequest(context.Request))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsJsonAsync(new { error = "Cross-site request rejected." });
        return;
    }

    await next();
});
app.Use(async (context, next) =>
{
    if (context.User.Identity?.IsAuthenticated == true || IsAnonymousPath(context.Request.Path))
    {
        await next();
        return;
    }

    if (context.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsJsonAsync(new { error = "Authentication required." });
        return;
    }

    context.Response.Redirect("/login.html");
});
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapPost("/api/auth/login", async (
    LoginRequest request,
    HttpContext httpContext,
    IOptions<AppLoginOptions> options,
    AuthProtectionService authProtectionService,
    AuthAuditWriter authAuditWriter) =>
{
    var nowUtc = DateTimeOffset.UtcNow;
    var clientIp = ResolveClientIp(httpContext);
    var clientKey = clientIp;
    var username = (request.Username ?? string.Empty).Trim();
    var requestPath = httpContext.Request.Path.Value ?? "/api/auth/login";
    var userAgent = httpContext.Request.Headers.UserAgent.ToString();

    var rateLimitDecision = authProtectionService.RegisterLoginAttempt(clientKey, nowUtc);
    if (!rateLimitDecision.IsAllowed)
    {
        var retryAfterSeconds = Math.Max(1, (int)Math.Ceiling(rateLimitDecision.RetryAfter.TotalSeconds));
        httpContext.Response.Headers["Retry-After"] = retryAfterSeconds.ToString(CultureInfo.InvariantCulture);

        await authAuditWriter.WriteAsync(new AuthAuditEntry(
            nowUtc,
            "login",
            "rate_limited",
            username,
            clientIp,
            requestPath,
            userAgent,
            $"Retry after {retryAfterSeconds} second(s)."));

        return Results.Json(
            new { error = "Too many login attempts. Try again later." },
            statusCode: StatusCodes.Status429TooManyRequests);
    }

    var credentialsMatch =
        string.Equals(username, options.Value.Username, StringComparison.Ordinal) &&
        string.Equals(request.Password, options.Value.Password, StringComparison.Ordinal);

    if (!credentialsMatch)
    {
        var delay = authProtectionService.RegisterFailedLogin(clientKey, nowUtc);

        await authAuditWriter.WriteAsync(new AuthAuditEntry(
            nowUtc,
            "login",
            "failed",
            username,
            clientIp,
            requestPath,
            userAgent,
            $"Invalid credentials. Response delayed by {delay.TotalMilliseconds:F0} ms."));

        if (delay > TimeSpan.Zero)
        {
            await Task.Delay(delay);
        }

        return Results.Json(
            new { error = "Invalid username or password." },
            statusCode: StatusCodes.Status401Unauthorized);
    }

    var claims = new List<Claim>
    {
        new(ClaimTypes.Name, options.Value.Username)
    };

    var principal = new ClaimsPrincipal(
        new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));

    await httpContext.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        principal,
        new AuthenticationProperties
        {
            IsPersistent = true,
            AllowRefresh = true,
            ExpiresUtc = DateTimeOffset.UtcNow.AddHours(8)
        });

    authProtectionService.RegisterSuccessfulLogin(clientKey);
    await authAuditWriter.WriteAsync(new AuthAuditEntry(
        DateTimeOffset.UtcNow,
        "login",
        "succeeded",
        options.Value.Username,
        clientIp,
        requestPath,
        userAgent,
        "Authentication cookie issued."));

    return Results.Ok(new { username = options.Value.Username });
})
.WithName("Login");

app.MapPost("/api/auth/logout", async (HttpContext httpContext, AuthAuditWriter authAuditWriter) =>
{
    await authAuditWriter.WriteAsync(new AuthAuditEntry(
        DateTimeOffset.UtcNow,
        "logout",
        "succeeded",
        httpContext.User.Identity?.Name ?? string.Empty,
        ResolveClientIp(httpContext),
        httpContext.Request.Path.Value ?? "/api/auth/logout",
        httpContext.Request.Headers.UserAgent.ToString(),
        "Authentication cookie cleared."));

    await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Ok();
})
.WithName("Logout")
.RequireAuthorization();

app.MapGet("/api/auth/status", (HttpContext httpContext) =>
{
    var isAuthenticated = httpContext.User.Identity?.IsAuthenticated == true;
    return Results.Ok(new
    {
        authenticated = isAuthenticated,
        username = isAuthenticated ? httpContext.User.Identity?.Name : null
    });
})
.WithName("AuthStatus");

app.MapPost("/api/archives/upload", async (HttpRequest request, IOptions<ArchiveStorageOptions> options) =>
{
    if (!request.HasFormContentType)
    {
        return Results.BadRequest(new { error = "Request must use multipart/form-data." });
    }

    var form = await request.ReadFormAsync();
    var uploadedFile = form.Files.GetFile("file") ?? form.Files.FirstOrDefault();

    if (uploadedFile is null || uploadedFile.Length == 0)
    {
        return Results.BadRequest(new { error = "No archive file was provided." });
    }

    var requestedName = string.IsNullOrWhiteSpace(uploadedFile.FileName)
        ? $"archive-{DateTime.UtcNow:yyyyMMddHHmmssfff}.enczip"
        : Path.GetFileName(uploadedFile.FileName);

    var sanitizedName = SanitizeArchiveName(requestedName);

    var normalizedName = sanitizedName.EndsWith(".enczip", StringComparison.OrdinalIgnoreCase)
        ? sanitizedName
        : Path.ChangeExtension(sanitizedName, ".enczip");

    var targetPath = Path.Combine(options.Value.StoragePath, normalizedName);

    await using (var output = File.Create(targetPath))
    {
        await uploadedFile.CopyToAsync(output);
    }

    var storedFile = new FileInfo(targetPath);
    return Results.Ok(new
    {
        name = normalizedName,
        size = storedFile.Length,
        uploadedAtUtc = storedFile.LastWriteTimeUtc
    });
})
.WithName("UploadArchive")
.RequireAuthorization();

app.MapGet("/api/archives", (IOptions<ArchiveStorageOptions> options) =>
{
    Directory.CreateDirectory(options.Value.StoragePath);

    var archives = new DirectoryInfo(options.Value.StoragePath)
        .EnumerateFiles("*.enczip", SearchOption.TopDirectoryOnly)
        .OrderByDescending(file => file.LastWriteTimeUtc)
        .Select(file => new
        {
            name = file.Name,
            size = file.Length,
            uploadedAtUtc = file.LastWriteTimeUtc
        });

    return Results.Ok(archives);
})
.WithName("ListArchives")
.RequireAuthorization();

app.MapGet("/api/archives/{archiveName}/download", (string archiveName, IOptions<ArchiveStorageOptions> options) =>
{
    var safeArchiveName = Path.GetFileName(archiveName);
    if (!string.Equals(safeArchiveName, archiveName, StringComparison.Ordinal))
    {
        return Results.BadRequest(new { error = "Invalid archive name." });
    }

    var archivePath = Path.Combine(options.Value.StoragePath, safeArchiveName);
    if (!File.Exists(archivePath))
    {
        return Results.NotFound(new { error = "Archive was not found." });
    }

    return Results.File(archivePath, "application/octet-stream", safeArchiveName, enableRangeProcessing: true);
})
.WithName("DownloadArchive")
.RequireAuthorization();

app.MapDelete("/api/archives/{archiveName}", (string archiveName, IOptions<ArchiveStorageOptions> options) =>
{
    var safeArchiveName = Path.GetFileName(archiveName);
    if (!string.Equals(safeArchiveName, archiveName, StringComparison.Ordinal))
    {
        return Results.BadRequest(new { error = "Invalid archive name." });
    }

    var archivePath = Path.Combine(options.Value.StoragePath, safeArchiveName);
    if (!File.Exists(archivePath))
    {
        return Results.NotFound(new { error = "Archive was not found." });
    }

    File.Delete(archivePath);
    return Results.Ok(new { name = safeArchiveName });
})
.WithName("DeleteArchive")
.RequireAuthorization();

app.MapFallbackToFile("index.html");

app.Run();

static string BuildUniqueArchiveName(string storagePath, string fileName)
{
    if (!File.Exists(Path.Combine(storagePath, fileName)))
    {
        return fileName;
    }

    var stem = Path.GetFileNameWithoutExtension(fileName);
    var extension = Path.GetExtension(fileName);
    return $"{stem}-{Guid.NewGuid():N}{extension}";
}

static string SanitizeArchiveName(string raw)
{
    var safe = System.Text.RegularExpressions.Regex.Replace(raw, @"[\\/:""*?<>|+%&#{}\[\]^~`]", "-");
    safe = System.Text.RegularExpressions.Regex.Replace(safe, @"\s+", "-");
    safe = safe.Trim('-', '.');

    if (string.IsNullOrWhiteSpace(safe))
    {
        safe = $"archive-{DateTime.UtcNow:yyyyMMddHHmmssfff}";
    }

    return safe;
}

static bool IsAnonymousPath(PathString requestPath)
{
    return requestPath.StartsWithSegments("/login.html", StringComparison.OrdinalIgnoreCase) ||
           requestPath.StartsWithSegments("/css", StringComparison.OrdinalIgnoreCase) ||
           requestPath.StartsWithSegments("/js", StringComparison.OrdinalIgnoreCase) ||
           requestPath.StartsWithSegments("/lib", StringComparison.OrdinalIgnoreCase) ||
           requestPath.StartsWithSegments("/favicon.ico", StringComparison.OrdinalIgnoreCase) ||
           requestPath.StartsWithSegments("/api/auth/login", StringComparison.OrdinalIgnoreCase) ||
           requestPath.StartsWithSegments("/api/auth/status", StringComparison.OrdinalIgnoreCase);
}

static bool ShouldDisableCaching(HttpContext httpContext)
{
    var requestPath = httpContext.Request.Path;
    if (requestPath.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
    {
        return true;
    }

    if (httpContext.User.Identity?.IsAuthenticated != true)
    {
        return false;
    }

    return IsHtmlResponse(httpContext.Response.ContentType);
}

static bool IsHtmlResponse(string? contentType)
{
    if (string.IsNullOrWhiteSpace(contentType))
    {
        return false;
    }

    return contentType.StartsWith("text/html", StringComparison.OrdinalIgnoreCase);
}

static bool IsStateChangingApiRequest(HttpRequest request)
{
    if (!request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
    {
        return false;
    }

    return HttpMethods.IsPost(request.Method) ||
           HttpMethods.IsPut(request.Method) ||
           HttpMethods.IsPatch(request.Method) ||
           HttpMethods.IsDelete(request.Method);
}

static bool IsTrustedSameOriginRequest(HttpRequest request)
{
    var expectedOrigin = $"{request.Scheme}://{request.Host.Value}";
    var originHeader = request.Headers.Origin.ToString();
    if (!string.IsNullOrWhiteSpace(originHeader))
    {
        return string.Equals(originHeader, expectedOrigin, StringComparison.OrdinalIgnoreCase);
    }

    var refererHeader = request.Headers.Referer.ToString();
    if (string.IsNullOrWhiteSpace(refererHeader))
    {
        return false;
    }

    if (!Uri.TryCreate(refererHeader, UriKind.Absolute, out var refererUri))
    {
        return false;
    }

    return string.Equals(refererUri.Scheme, request.Scheme, StringComparison.OrdinalIgnoreCase) &&
           string.Equals(refererUri.Authority, request.Host.Value, StringComparison.OrdinalIgnoreCase);
}

static string ResolveClientIp(HttpContext httpContext)
{
    var remoteIp = httpContext.Connection.RemoteIpAddress;
    if (remoteIp is null)
    {
        return "unknown";
    }

    return remoteIp.IsIPv4MappedToIPv6
        ? remoteIp.MapToIPv4().ToString()
        : remoteIp.ToString();
}

public sealed record LoginRequest(string Username, string Password);
