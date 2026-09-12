using System.Security.Cryptography;
using System.Diagnostics;
using System.Net;
using System.Text.RegularExpressions;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using SecureVault.Models;
using SecureVault.Services;

namespace SecureVault.Tests;

public sealed partial class StorageSecurityTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "SecureVaultTests", Guid.NewGuid().ToString("N"));
    private string AppRoot => Path.Combine(_root, "app");
    private string DataRoot => Path.Combine(AppRoot, "App_Data");
    private string UsersPath => Path.Combine(DataRoot, "users.json");
    private string EntryPath(int id = 7) => Path.Combine(DataRoot, "entries", id.ToString("D4", System.Globalization.CultureInfo.InvariantCulture) + ".json");
    private string LegacyPath => Path.Combine(DataRoot, "entries.json");
    private string KeyPath => Path.Combine(_root, "keys.json");
    private readonly Dictionary<string, string> _keys = new() { ["first"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) };
    private readonly PasswordHasher<User> _hasher = new(Options.Create(new PasswordHasherOptions { IterationCount = 210_000 }));

    public StorageSecurityTests()
    {
        Directory.CreateDirectory(DataRoot);
        WriteKeys("first");
        WriteUsers(new User { Username = "alice", Password = "initial-secret", IsAdmin = true },
            new User { Username = "bob", Password = "other-secret" });
        File.WriteAllText(LegacyPath, JsonSerializer.Serialize(new[]
        {
            new Entry { Id = 7, Title = "Private title", Details = "current-vault-secret", CreatedBy = "alice",
                History = [new() { Details = "historical-vault-secret", ChangedBy = "alice", Title = "Old title" }] }
        }));
    }

    private IHostEnvironment Environment => new HostEnvironment { ContentRootPath = AppRoot };
    private VaultEncryption Encryption(string? path = null) => new(new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?> { ["Vault:KeyRingPath"] = path ?? KeyPath }).Build(), Environment);
    private JsonDataStore Store() => new(Environment, _hasher, Encryption());
    private void WriteKeys(string active) => File.WriteAllText(KeyPath, JsonSerializer.Serialize(new { ActiveKeyId = active, Keys = _keys }));
    private void WriteUsers(params User[] users) => File.WriteAllText(UsersPath, JsonSerializer.Serialize(users));
    private List<User> ReadUsers() => JsonSerializer.Deserialize<List<User>>(File.ReadAllText(UsersPath))!;
    private void GrantAdministrativeAccess(params string[] usernames)
    {
        var users = ReadUsers();
        foreach (var username in usernames)
        {
            var user = users.SingleOrDefault(u => string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));
            if (user == null)
                users.Add(new User { Username = username, Password = "test-password", IsAdmin = true });
            else
                user.IsAdmin = true;
        }
        WriteUsers(users.ToArray());
    }

    [Fact]
    public void FirstLoginRemovesPlaintextOnlyForAuthenticatedUserAndSurvivesRestart()
    {
        var before = File.ReadAllText(UsersPath);
        var store = Store();
        Assert.Equal(before, File.ReadAllText(UsersPath));
        Assert.True(store.ValidateUser("alice", "initial-secret"));
        var users = ReadUsers();
        Assert.Null(users[0].Password);
        Assert.Equal("other-secret", users[1].Password);
        Assert.True(users[0].IsAdmin);
        Assert.Equal(PasswordVerificationResult.Success, _hasher.VerifyHashedPassword(users[0], users[0].PasswordHash!, "initial-secret"));
        using var document = JsonDocument.Parse(File.ReadAllText(UsersPath));
        Assert.False(document.RootElement[0].TryGetProperty("Password", out _));
        Assert.DoesNotContain("initial-secret", File.ReadAllText(UsersPath));
        var migrated = File.ReadAllText(UsersPath);
        Assert.True(Store().ValidateUser("alice", "initial-secret"));
        Assert.False(Store().ValidateUser("alice", "wrong"));
        Assert.Equal(migrated, File.ReadAllText(UsersPath));
    }

    [Theory]
    [InlineData("alice", "wrong")]
    [InlineData("missing", "initial-secret")]
    [InlineData("ALICE", "initial-secret")]
    [InlineData("alice", "")]
    [InlineData("alice", " ")]
    public void FailedLoginDoesNotModifyUsers(string username, string password)
    {
        var store = Store();
        var before = File.ReadAllText(UsersPath);
        Assert.False(store.ValidateUser(username, password));
        Assert.Equal(before, File.ReadAllText(UsersPath));
    }

    [Fact]
    public void FailedLoginAuditRecordsAttemptMetadataButNotSubmittedPassword()
    {
        var store = Store();

        Assert.False(store.ValidateUser("alice", "wrong-password"));
        store.LogFailedLogin("alice", "203.0.113.7");

        var audit = JsonSerializer.Deserialize<List<AccessLogEntry>>(File.ReadAllText(Path.Combine(DataRoot, "access.json")))!;
        var failure = Assert.Single(audit, entry => entry.Action == "LoginFailure");
        Assert.Equal("alice", failure.User);
        Assert.Equal("SourceAddress=203.0.113.7", failure.Notes);
        Assert.DoesNotContain("wrong-password", File.ReadAllText(Path.Combine(DataRoot, "access.json")));
    }

    [Fact]
    public void HashIsAuthoritativeAndSuccessfulLoginRemovesStalePlaintext()
    {
        var user = new User { Username = "alice", Password = "stale-password" };
        user.PasswordHash = _hasher.HashPassword(user, "hash-password");
        WriteUsers(user);
        var store = Store();
        var before = File.ReadAllText(UsersPath);
        Assert.False(store.ValidateUser("alice", "stale-password"));
        Assert.Equal(before, File.ReadAllText(UsersPath));
        Assert.True(store.ValidateUser("alice", "hash-password"));
        Assert.Null(ReadUsers()[0].Password);
        Assert.Equal(user.PasswordHash, ReadUsers()[0].PasswordHash);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-base64!")]
    [InlineData("AQ==")]
    [InlineData("/w==")]
    public void InvalidHashNeverFallsBackToPlaintext(string hash)
    {
        WriteUsers(new User { Username = "alice", Password = "initial-secret", PasswordHash = hash });
        var store = Store();
        var before = File.ReadAllText(UsersPath);
        Assert.False(store.ValidateUser("alice", "initial-secret"));
        Assert.Equal(before, File.ReadAllText(UsersPath));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void MissingOrEmptyCredentialsCannotAuthenticate(string? password)
    {
        WriteUsers(new User { Username = "alice", Password = password });
        Assert.False(Store().ValidateUser("alice", ""));
    }

    [Fact]
    public void SamePasswordsHaveDifferentSaltsAndManualMetadataIsPreserved()
    {
        File.WriteAllText(UsersPath, """[{"username":"alice","password":"same","isAdmin":true,"Note":"keep"},{"Username":"bob","Password":"same"}]""");
        var store = Store();
        Assert.True(store.ValidateUser("alice", "same"));
        Assert.True(store.ValidateUser("bob", "same"));
        var users = ReadUsers();
        Assert.NotEqual(users[0].PasswordHash, users[1].PasswordHash);
        Assert.Equal("keep", users[0].AdditionalData!["Note"].GetString());
    }

    [Fact]
    public void WeakerIdentityHashUpgradesOnlyAfterSuccessfulVerification()
    {
        var user = new User { Username = "alice" };
        user.PasswordHash = new PasswordHasher<User>(Options.Create(new PasswordHasherOptions { IterationCount = 1_000 }))
            .HashPassword(user, "initial-secret");
        WriteUsers(user);
        var store = Store();
        Assert.False(store.ValidateUser("alice", "wrong"));
        Assert.Equal(user.PasswordHash, ReadUsers()[0].PasswordHash);
        Assert.True(store.ValidateUser("alice", "initial-secret"));
        Assert.NotEqual(user.PasswordHash, ReadUsers()[0].PasswordHash);
        Assert.Equal(PasswordVerificationResult.Success, _hasher.VerifyHashedPassword(user, ReadUsers()[0].PasswordHash!, "initial-secret"));
    }

    [Fact]
    public void CaseCollidingAccountsCannotAuthenticate()
    {
        WriteUsers(new User { Username = "alice", Password = "one" }, new User { Username = "ALICE", Password = "two", IsAdmin = true });
        Assert.False(Store().ValidateUser("alice", "one"));
        Assert.False(Store().ValidateUser("ALICE", "two"));
    }

    [Fact]
    public void ConcurrentFirstLoginsDoNotLoseOtherAccounts()
    {
        var store = Store();
        Parallel.Invoke(() => Assert.True(store.ValidateUser("alice", "initial-secret")),
            () => Assert.True(store.ValidateUser("bob", "other-secret")));
        Assert.All(ReadUsers(), u => { Assert.Null(u.Password); Assert.NotNull(u.PasswordHash); });
    }

    [Fact]
    public void FailedPasswordCommitDoesNotReportSuccessOrLeavePartialFile()
    {
        if (!OperatingSystem.IsWindows()) return; // Windows sharing modes deterministically deny replacement.
        var store = Store();
        var before = File.ReadAllText(UsersPath);
        using (var held = new FileStream(UsersPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.ThrowsAny<IOException>(() => store.ValidateUser("alice", "initial-secret"));
        Assert.Equal(before, File.ReadAllText(UsersPath));
        Assert.Empty(Directory.GetFiles(DataRoot, "*.tmp"));
        Assert.True(store.ValidateUser("alice", "initial-secret"));
    }

    [Fact]
    public void LegacyVaultAndHistoryAreEncryptedAndAllEntryOperationsRoundTrip()
    {
        var store = Store();
        Assert.Equal("current-vault-secret", store.GetEntry(7)!.Details);
        Assert.Equal("historical-vault-secret", store.GetEntry(7)!.History[0].Details);
        var unrelatedBefore = File.ReadAllText(EntryPath());
        var entry = store.AddEntry("New title", "new-vault-secret", "alice");
        var firstEnvelope = File.ReadAllText(EntryPath(entry.Id));
        Assert.True(store.UpdateEntry(entry.Id, "New title", "updated-vault-secret", "alice"));
        Assert.True(store.CreateAccessRequest("bob", entry.Id));
        var request = Assert.Single(store.GetPendingRequestsForOwner("alice"));
        Assert.True(store.ApproveRequest(request.Id, "alice"));
        var restarted = Store();
        Assert.Equal(2, restarted.GetEntries().Count);
        Assert.Equal("bob", restarted.GetEntry(entry.Id)!.Users);
        Assert.Equal(new[] { "new-vault-secret", "updated-vault-secret", "updated-vault-secret" }, restarted.GetEntry(entry.Id)!.History.Select(h => h.Details));
        Assert.Empty(restarted.GetPendingRequestsForOwner("alice"));
        Assert.Equal(unrelatedBefore, File.ReadAllText(EntryPath()));
        var allFiles = string.Join("\n", Directory.GetFiles(DataRoot, "*", SearchOption.AllDirectories).Select(File.ReadAllText));
        foreach (var secret in new[] { "current-vault-secret", "historical-vault-secret", "new-vault-secret", "updated-vault-secret" })
            Assert.DoesNotContain(secret, allFiles);
        Assert.NotEqual(JsonNode.Parse(firstEnvelope)!["Nonce"]!.ToString(), JsonNode.Parse(File.ReadAllText(EntryPath(entry.Id)))!["Nonce"]!.ToString());
        Assert.Empty(Directory.GetFiles(DataRoot, "*.tmp"));
    }

    [Fact]
    public void ReadAccessDoesNotGrantSecretModificationOrAccessAdministration()
    {
        var store = Store();
        Assert.True(store.UpdateEntry(7, "Private title", "current-vault-secret", "bob", "alice"));

        var sharedEntry = store.GetEntry(7)!;
        var bob = store.GetUser("bob");
        Assert.True(store.CanUserReadEntry(sharedEntry, bob));
        Assert.False(store.CanUserModifyEntry(sharedEntry, bob));
        Assert.False(store.CanUserAdministerEntryAccess(sharedEntry, bob));

        Assert.False(store.UpdateEntry(7, "Compromised title", "compromised-secret", "*", "bob"));
        var unchanged = store.GetEntry(7)!;
        Assert.Equal("Private title", unchanged.Title);
        Assert.Equal("current-vault-secret", unchanged.Details);
        Assert.Equal("bob", unchanged.Users);
    }

    [Fact]
    public void MissingHistoryAndOwnerMigrationsRemainEncrypted()
    {
        File.WriteAllText(LegacyPath, """[{"Id":1,"Title":"Legacy","Details":"legacy-secret"}]""");
        var entry = Store().GetEntry(1)!;
        Assert.Equal("alice", entry.CreatedBy);
        Assert.Equal("legacy-secret", Assert.Single(entry.History).Details);
        Assert.DoesNotContain("legacy-secret", File.ReadAllText(EntryPath(1)));
    }

    [Theory]
    [InlineData("Ciphertext")]
    [InlineData("Nonce")]
    [InlineData("Tag")]
    [InlineData("KeyId")]
    [InlineData("Format")]
    public void TamperingStopsStartupWithoutOverwritingVault(string field)
    {
        Store();
        var node = JsonNode.Parse(File.ReadAllText(EntryPath()))!;
        if (field is "KeyId" or "Format") node[field] = "unknown";
        else
        {
            var bytes = Convert.FromBase64String(node[field]!.GetValue<string>());
            bytes[0] ^= 1;
            node[field] = Convert.ToBase64String(bytes);
        }
        var tampered = node.ToJsonString();
        File.WriteAllText(EntryPath(), tampered);
        Assert.ThrowsAny<CryptographicException>(() => Store());
        Assert.Equal(tampered, File.ReadAllText(EntryPath()));
    }

    [Fact]
    public void WrongKeyAndLostKeyRingFailClosedWithoutDataLoss()
    {
        Store();
        var before = File.ReadAllText(EntryPath());
        _keys["first"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        WriteKeys("first");
        Assert.ThrowsAny<CryptographicException>(() => Store());
        File.Delete(KeyPath);
        Assert.Throws<FileNotFoundException>(() => Store());
        Assert.Equal(before, File.ReadAllText(EntryPath()));
    }

    [Fact]
    public void RotationReencryptsCurrentVaultAndRetainedKeyRestoresOldBackup()
    {
        Store();
        var backup = File.ReadAllText(EntryPath());
        _keys.Add("second", Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)));
        WriteKeys("second");
        Assert.Equal("current-vault-secret", Store().GetEntry(7)!.Details);
        Assert.Equal("second", JsonNode.Parse(File.ReadAllText(EntryPath()))!["KeyId"]!.ToString());
        File.WriteAllText(EntryPath(), backup);
        Assert.Equal("historical-vault-secret", Store().GetEntry(7)!.History[0].Details);
        _keys.Remove("first");
        WriteKeys("second");
        Assert.Equal("current-vault-secret", Store().GetEntry(7)!.Details);
        File.WriteAllText(EntryPath(), backup);
        Assert.ThrowsAny<CryptographicException>(() => Store());
        Assert.Equal(backup, File.ReadAllText(EntryPath()));
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{broken")]
    public void MalformedVaultIsNeverReplacedWithSeedData(string contents)
    {
        File.WriteAllText(LegacyPath, contents);
        Assert.ThrowsAny<Exception>(() => Store());
        Assert.Equal(contents, File.ReadAllText(LegacyPath));
    }

    [Fact]
    public void MissingVaultIsSeededWithCiphertextOnly()
    {
        File.Delete(LegacyPath);
        Assert.Single(Store().GetEntries());
        Assert.DoesNotContain("Replace this with real data.", File.ReadAllText(EntryPath(1)));
    }

    [Fact]
    public void KeysMustBeExternalAndExplicitlyConfigured()
    {
        Assert.Throws<InvalidOperationException>(() => Encryption(""));
        Assert.Throws<InvalidOperationException>(() => Encryption("keys.json"));
        Assert.Throws<InvalidOperationException>(() => Encryption(Path.Combine(DataRoot, "keys.json")));
        Assert.Throws<InvalidOperationException>(() => Encryption(Path.Combine(AppRoot, "wwwroot", "keys.json")));
    }

    [Fact]
    public void InvalidKeySizeFailsBeforePlaintextMigration()
    {
        var before = File.ReadAllText(LegacyPath);
        _keys["first"] = Convert.ToBase64String(new byte[16]);
        WriteKeys("first");
        Assert.Throws<InvalidOperationException>(() => Store());
        Assert.Equal(before, File.ReadAllText(LegacyPath));
    }

    [Fact]
    public async Task DeploymentSmokeTestEnforcesHttpsAndMigratesPasswordBeforeSecureSession()
    {
        const string certificatePassword = "test-certificate-password";
        var certificatePath = Path.Combine(_root, "https-test.pfx");
        using (var certificate = CreateTestCertificate())
            File.WriteAllBytes(certificatePath, certificate.Export(X509ContentType.Pfx, certificatePassword));

        var sharedEntry = JsonNode.Parse(File.ReadAllText(LegacyPath))!;
        sharedEntry[0]!["Users"] = "bob";
        File.WriteAllText(LegacyPath, sharedEntry.ToJsonString());

        for (var run = 0; run < 2; run++)
        {
            var start = new ProcessStartInfo("dotnet")
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
                CreateNoWindow = true, WorkingDirectory = AppRoot
            };
            start.ArgumentList.Add(typeof(JsonDataStore).Assembly.Location);
            start.ArgumentList.Add("--contentRoot");
            start.ArgumentList.Add(AppRoot);
            start.ArgumentList.Add("--urls");
            start.ArgumentList.Add("https://127.0.0.1:0;http://127.0.0.1:0");
            start.Environment["Vault__KeyRingPath"] = KeyPath;
            start.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
            start.Environment["ASPNETCORE_Kestrel__Certificates__Default__Path"] = certificatePath;
            start.Environment["ASPNETCORE_Kestrel__Certificates__Default__Password"] = certificatePassword;
            var httpListening = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var httpsListening = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var process = new Process { StartInfo = start, EnableRaisingEvents = true };
            process.OutputDataReceived += (_, e) =>
            {
                if (e.Data is not null && Regex.Match(e.Data, @"Now listening on: (https?://127\.0\.0\.1:\d+)") is { Success: true } match)
                {
                    if (match.Groups[1].Value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                        httpsListening.TrySetResult(match.Groups[1].Value);
                    else
                        httpListening.TrySetResult(match.Groups[1].Value);
                }
            };
            process.Exited += (_, _) =>
            {
                var exception = new InvalidOperationException("Web app exited before listening.");
                httpListening.TrySetException(exception);
                httpsListening.TrySetException(exception);
            };
            Assert.True(process.Start());
            process.BeginOutputReadLine();
            var errors = process.StandardError.ReadToEndAsync();
            try
            {
                var httpAddress = new Uri(await httpListening.Task.WaitAsync(TimeSpan.FromSeconds(30)));
                var httpsAddress = new Uri(await httpsListening.Task.WaitAsync(TimeSpan.FromSeconds(30)));
                using (var httpClient = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }))
                using (var httpResponse = await httpClient.GetAsync(new Uri(httpAddress, "/Account/Login")))
                {
                    Assert.InRange((int)httpResponse.StatusCode, 300, 399);
                    Assert.NotNull(httpResponse.Headers.Location);
                    Assert.Equal("https", httpResponse.Headers.Location!.Scheme);
                    Assert.Equal(httpsAddress.Port, httpResponse.Headers.Location.Port);
                }

                using var handler = new HttpClientHandler
                {
                    AllowAutoRedirect = false,
                    CookieContainer = new CookieContainer(),
                    ServerCertificateCustomValidationCallback = (_, _, _, _) => true
                };
                using var client = new HttpClient(handler) { BaseAddress = httpsAddress };
                client.DefaultRequestHeaders.Host = "securevault.example.test";
                using var loginPageResponse = await client.GetAsync("/Account/Login");
                Assert.Equal(HttpStatusCode.OK, loginPageResponse.StatusCode);
                Assert.True(loginPageResponse.Headers.Contains("Strict-Transport-Security"));
                var loginPage = await loginPageResponse.Content.ReadAsStringAsync();
                var tokenMatch = Regex.Match(loginPage, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
                Assert.True(tokenMatch.Success);
                var token = WebUtility.HtmlDecode(tokenMatch.Groups[1].Value);
                async Task<HttpResponseMessage> Login(string password) => await client.PostAsync("/Account/Login", new FormUrlEncodedContent(
                    new Dictionary<string, string> { ["Username"] = "alice", ["Password"] = password, ["__RequestVerificationToken"] = token }));
                var before = File.ReadAllText(UsersPath);
                using var failed = await Login("wrong-password");
                Assert.Equal(HttpStatusCode.OK, failed.StatusCode);
                Assert.Equal(before, File.ReadAllText(UsersPath));
                using var unauthorized = await client.GetAsync("/Entries/Details/7");
                Assert.Equal(HttpStatusCode.Redirect, unauthorized.StatusCode);
                using var success = await Login("initial-secret");
                Assert.Equal(HttpStatusCode.Redirect, success.StatusCode);
                var sessionCookie = Assert.Single(success.Headers.GetValues("Set-Cookie"),
                    cookie => cookie.StartsWith(".AspNetCore.Session=", StringComparison.OrdinalIgnoreCase));
                Assert.Matches("(?i)(?:^|;\\s*)httponly(?:;|$)", sessionCookie);
                Assert.Matches("(?i)(?:^|;\\s*)secure(?:;|$)", sessionCookie);
                Assert.Null(ReadUsers()[0].Password);
                var details = await client.GetStringAsync("/Entries/Details/7");
                Assert.Contains("current-vault-secret", details);
                Assert.Contains("historical-vault-secret", details);
                Assert.DoesNotContain("current-vault-secret", File.ReadAllText(EntryPath()));

                using var bobHandler = new HttpClientHandler
                {
                    AllowAutoRedirect = false,
                    CookieContainer = new CookieContainer(),
                    ServerCertificateCustomValidationCallback = (_, _, _, _) => true
                };
                using var bobClient = new HttpClient(bobHandler) { BaseAddress = httpsAddress };
                bobClient.DefaultRequestHeaders.Host = "securevault.example.test";
                var bobLoginPage = await bobClient.GetStringAsync("/Account/Login");
                var bobTokenMatch = Regex.Match(bobLoginPage, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
                Assert.True(bobTokenMatch.Success);
                var bobToken = WebUtility.HtmlDecode(bobTokenMatch.Groups[1].Value);
                using var bobLogin = await bobClient.PostAsync("/Account/Login", new FormUrlEncodedContent(
                    new Dictionary<string, string> { ["Username"] = "bob", ["Password"] = "other-secret", ["__RequestVerificationToken"] = bobToken }));
                Assert.Equal(HttpStatusCode.Redirect, bobLogin.StatusCode);

                var sharedDetails = await bobClient.GetStringAsync("/Entries/Details/7");
                Assert.Contains("current-vault-secret", sharedDetails);
                using var editPage = await bobClient.GetAsync("/Entries/Edit/7");
                Assert.Equal(HttpStatusCode.Forbidden, editPage.StatusCode);
                using var editAttempt = await bobClient.PostAsync("/Entries/Edit", new FormUrlEncodedContent(
                    new Dictionary<string, string>
                    {
                        ["Id"] = "7", ["Title"] = "Compromised title", ["Details"] = "compromised-secret",
                        ["Users"] = "*", ["__RequestVerificationToken"] = bobToken
                    }));
                Assert.Equal(HttpStatusCode.Forbidden, editAttempt.StatusCode);
                Assert.DoesNotContain("compromised-secret", await bobClient.GetStringAsync("/Entries/Details/7"));

                // The initial failed attempt plus the two successful logins used three permits.
                // Two more failed attempts are processed and audited; the next is throttled.
                using var fourthAttempt = await Login("wrong-password");
                Assert.Equal(HttpStatusCode.OK, fourthAttempt.StatusCode);
                using var fifthAttempt = await Login("wrong-password");
                Assert.Equal(HttpStatusCode.OK, fifthAttempt.StatusCode);
                using var throttledAttempt = await Login("wrong-password");
                Assert.Equal(HttpStatusCode.TooManyRequests, throttledAttempt.StatusCode);

                var audit = JsonSerializer.Deserialize<List<AccessLogEntry>>(File.ReadAllText(Path.Combine(DataRoot, "access.json")))!;
                Assert.Equal(3 * (run + 1), audit.Count(entry => entry.Action == "LoginFailure"));
                Assert.DoesNotContain("wrong-password", File.ReadAllText(Path.Combine(DataRoot, "access.json")));
            }
            finally
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
                await errors;
            }
        }
    }

    private static X509Certificate2 CreateTestCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private sealed class HostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Testing";
        public string ApplicationName { get; set; } = "SecureVault";
        public string ContentRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
