namespace PasswApp.Models;

public sealed class AuthProtectionOptions
{
    public int MaxAttemptsPerWindow { get; set; } = 10;

    public TimeSpan RateLimitWindow { get; set; } = TimeSpan.FromMinutes(5);

    public TimeSpan FailureResetWindow { get; set; } = TimeSpan.FromMinutes(15);

    public TimeSpan InitialFailureDelay { get; set; } = TimeSpan.FromSeconds(1);

    public TimeSpan MaxFailureDelay { get; set; } = TimeSpan.FromSeconds(15);

    public string AuditLogPath { get; set; } = @"C:\\PasswAuthAudit\\auth-audit.jsonl";

    public TimeSpan AuditRetention { get; set; } = TimeSpan.FromDays(365);

    public TimeSpan AuditCompactionInterval { get; set; } = TimeSpan.FromHours(24);
}
