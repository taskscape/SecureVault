using System.Text.Json;
using Microsoft.Extensions.Options;
using PasswApp.Models;

namespace PasswApp.Services;

public sealed class AuthAuditWriter
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web);

    private readonly AuthProtectionOptions _options;
    private readonly ILogger<AuthAuditWriter> _logger;
    private readonly SemaphoreSlim _ioLock = new(1, 1);

    private DateTimeOffset _lastCompactionUtc = DateTimeOffset.MinValue;

    public AuthAuditWriter(IOptions<AuthProtectionOptions> options, ILogger<AuthAuditWriter> logger)
    {
        _options = options.Value;
        _logger = logger;

        var directoryPath = Path.GetDirectoryName(_options.AuditLogPath);
        if (!string.IsNullOrWhiteSpace(directoryPath))
        {
            Directory.CreateDirectory(directoryPath);
        }
    }

    public async Task WriteAsync(AuthAuditEntry entry, CancellationToken cancellationToken = default)
    {
        var directoryPath = Path.GetDirectoryName(_options.AuditLogPath);
        if (!string.IsNullOrWhiteSpace(directoryPath))
        {
            Directory.CreateDirectory(directoryPath);
        }

        await _ioLock.WaitAsync(cancellationToken);
        try
        {
            var nowUtc = DateTimeOffset.UtcNow;
            if (nowUtc - _lastCompactionUtc >= _options.AuditCompactionInterval)
            {
                await CompactUnsafeAsync(nowUtc, cancellationToken);
            }

            await using var stream = new FileStream(_options.AuditLogPath, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, useAsync: true);
            await using var writer = new StreamWriter(stream);
            var payload = JsonSerializer.Serialize(entry, SerializerOptions);
            await writer.WriteLineAsync(payload);
            await writer.FlushAsync();
        }
        finally
        {
            _ioLock.Release();
        }

        _logger.LogInformation(
            "Auth audit event {EventType} {Outcome} for {Username} from {ClientIp}.",
            entry.EventType,
            entry.Outcome,
            entry.Username,
            entry.ClientIp);
    }

    private async Task CompactUnsafeAsync(DateTimeOffset nowUtc, CancellationToken cancellationToken)
    {
        _lastCompactionUtc = nowUtc;

        if (!File.Exists(_options.AuditLogPath))
        {
            return;
        }

        var retentionThresholdUtc = nowUtc - _options.AuditRetention;
        var tempPath = $"{_options.AuditLogPath}.tmp";

        {
            await using var sourceStream = new FileStream(_options.AuditLogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, useAsync: true);
            await using var reader = new StreamReader(sourceStream);
            await using var targetStream = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 4096, useAsync: true);
            await using var writer = new StreamWriter(targetStream);

            while (!reader.EndOfStream)
            {
                var line = await reader.ReadLineAsync();
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                if (ShouldRetain(line, retentionThresholdUtc))
                {
                    await writer.WriteLineAsync(line);
                }
            }

            await writer.FlushAsync();
        }

        File.Move(tempPath, _options.AuditLogPath, overwrite: true);
    }

    private static bool ShouldRetain(string line, DateTimeOffset retentionThresholdUtc)
    {
        try
        {
            using var document = JsonDocument.Parse(line);
            if (!document.RootElement.TryGetProperty("occurredAtUtc", out var timestampElement))
            {
                return true;
            }

            if (!timestampElement.TryGetDateTimeOffset(out var timestamp))
            {
                return true;
            }

            return timestamp >= retentionThresholdUtc;
        }
        catch (JsonException)
        {
            return true;
        }
    }
}

public sealed record AuthAuditEntry(
    DateTimeOffset OccurredAtUtc,
    string EventType,
    string Outcome,
    string Username,
    string ClientIp,
    string RequestPath,
    string UserAgent,
    string Detail);
