using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;
using PasswApp.Models;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();
builder.Services.Configure<ArchiveStorageOptions>(builder.Configuration.GetSection("ArchiveStorage"));
builder.Services.Configure<AppLoginOptions>(builder.Configuration.GetSection("Authentication"));
builder.Services.Configure<FormOptions>(options =>
{
    options.MultipartBodyLengthLimit = 1024L * 1024L * 1024L;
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
        options.Cookie.SameSite = SameSiteMode.Lax;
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

app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

app.Use((context, next) =>
{
    context.Response.Headers.Append("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://unpkg.com https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://unpkg.com; frame-ancestors 'none';");
    context.Response.Headers.Append("X-Frame-Options", "DENY");
    context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    context.Response.Headers.Append("Referrer-Policy", "strict-origin-when-cross-origin");
    return next();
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

app.MapPost("/api/auth/login", async (LoginRequest request, HttpContext httpContext, IOptions<AppLoginOptions> options) =>
{
    if (!string.Equals(request.Username, options.Value.Username, StringComparison.Ordinal) ||
        !string.Equals(request.Password, options.Value.Password, StringComparison.Ordinal))
    {
        return Results.Unauthorized();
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

    return Results.Ok(new { username = options.Value.Username });
})
.WithName("Login")
.DisableAntiforgery();

app.MapPost("/api/auth/logout", async (HttpContext httpContext) =>
{
    await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Ok();
})
.WithName("Logout")
.RequireAuthorization()
.DisableAntiforgery();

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

    var normalizedName = requestedName.EndsWith(".enczip", StringComparison.OrdinalIgnoreCase)
        ? requestedName
        : Path.ChangeExtension(requestedName, ".enczip");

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
.RequireAuthorization()
.DisableAntiforgery();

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

static bool IsAnonymousPath(PathString requestPath)
{
    return requestPath.StartsWithSegments("/login.html", StringComparison.OrdinalIgnoreCase) ||
           requestPath.StartsWithSegments("/api/auth/login", StringComparison.OrdinalIgnoreCase) ||
           requestPath.StartsWithSegments("/api/auth/status", StringComparison.OrdinalIgnoreCase);
}

public sealed record LoginRequest(string Username, string Password);
