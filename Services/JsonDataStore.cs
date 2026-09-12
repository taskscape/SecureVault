using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using SecureVault.Models;

namespace SecureVault.Services;

public class JsonDataStore
{
    private readonly StoreFileLock _lock;
    private readonly string _usersPath;
    private readonly EntryFileStore _entries;
    private readonly string _accessPath;
    private readonly string _requestsPath;
    private readonly IPasswordHasher<User> _passwordHasher;

    private static readonly JsonSerializerOptions _readOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public JsonDataStore(IHostEnvironment env, IPasswordHasher<User> passwordHasher, VaultEncryption vaultEncryption)
    {
        _passwordHasher = passwordHasher;
        var dataDir = Path.Combine(env.ContentRootPath, "App_Data");
        Directory.CreateDirectory(dataDir);
        _lock = new StoreFileLock(Path.Combine(dataDir, ".store.lock"));
        _entries = new EntryFileStore(dataDir, vaultEncryption);

        _usersPath    = Path.Combine(dataDir, "users.json");
        _accessPath   = Path.Combine(dataDir, "access.json");
        _requestsPath = Path.Combine(dataDir, "requests.json");

        using (_lock.Acquire())
        {
            _entries.Initialize(CreateSeedEntries);
            EnsureSeedData();
            MigrateEntries();
            MigrateUsers();
            MigrateEntryOwners();
        }
    }

    // ── User helpers ──────────────────────────────────────────────────────────

    public bool ValidateUser(string username, string password)
    {
        using (_lock.Acquire())
        {
            var users = Load<List<User>>(_usersPath) ?? new List<User>();
            if (string.IsNullOrWhiteSpace(password)) return false;
            // Refuse ambiguous identities: downstream ACL lookup is case-insensitive.
            var matches = users.Where(u => string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase)).ToList();
            if (matches.Count != 1 || matches[0].Username != username) return false;
            var user = matches[0];

            if (user.PasswordHash != null)
            {
                PasswordVerificationResult result;
                try
                {
                    result = _passwordHasher.VerifyHashedPassword(user, user.PasswordHash, password);
                }
                catch (FormatException)
                {
                    return false;
                }

                if (result == PasswordVerificationResult.Failed) return false;
                if (result == PasswordVerificationResult.SuccessRehashNeeded || user.Password != null)
                {
                    if (result == PasswordVerificationResult.SuccessRehashNeeded)
                        user.PasswordHash = _passwordHasher.HashPassword(user, password);
                    user.Password = null;
                    Save(_usersPath, users);
                }
                return true;
            }

            if (string.IsNullOrWhiteSpace(user.Password) || !CryptographicOperations.FixedTimeEquals(
                    SHA256.HashData(Encoding.UTF8.GetBytes(user.Password)),
                    SHA256.HashData(Encoding.UTF8.GetBytes(password)))) return false;

            user.PasswordHash = _passwordHasher.HashPassword(user, password);
            user.Password = null;
            // Commit before returning success, so no session is issued if migration fails.
            Save(_usersPath, users);
            return true;
        }
    }

    public User? GetUser(string username)
    {
        using (_lock.Acquire())
        {
            var users = Load<List<User>>(_usersPath) ?? new List<User>();
            return users.FirstOrDefault(u =>
                string.Equals(u.Username, username, StringComparison.OrdinalIgnoreCase));
        }
    }

    // ── Access control ────────────────────────────────────────────────────────

    /// <summary>
    /// Returns true if <paramref name="currentUser"/> can read the entry's content.
    /// Admins and the entry owner always have access.
    /// Only "*" in the Users field grants access to everyone.
    /// Null/empty Users means private — owner and admins only.
    /// </summary>
    public bool CanUserReadEntry(Entry entry, User? currentUser)
    {
        if (currentUser == null) return false;

        if (string.Equals(entry.CreatedBy, currentUser.Username, StringComparison.OrdinalIgnoreCase))
            return true;

        if (currentUser.IsAdmin) return true;

        // null/empty Users = private (owner and admins only, already checked above)
        if (string.IsNullOrWhiteSpace(entry.Users)) return false;

        if (entry.Users.Trim() == "*") return true;

        var allowed = entry.Users
            .Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(u => u.Trim());
        return allowed.Any(u => string.Equals(u, currentUser.Username, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Returns true if <paramref name="currentUser"/> can change an entry's title or secret.
    /// Sharing an entry grants read access only; entry owners and administrators retain management access.
    /// </summary>
    public bool CanUserModifyEntry(Entry entry, User? currentUser) =>
        IsEntryOwnerOrAdministrator(entry, currentUser);

    /// <summary>
    /// Returns true if <paramref name="currentUser"/> can change who may read an entry.
    /// Sharing an entry never delegates administration of its access list.
    /// </summary>
    public bool CanUserAdministerEntryAccess(Entry entry, User? currentUser) =>
        IsEntryOwnerOrAdministrator(entry, currentUser);

    // ── Entry CRUD ────────────────────────────────────────────────────────────

    public IReadOnlyList<Entry> GetEntries()
    {
        using (_lock.Acquire())
        {
            return _entries.ReadAll();
        }
    }

    public Entry? GetEntry(int id)
    {
        using (_lock.Acquire())
        {
            return _entries.Read(id);
        }
    }

    public Entry AddEntry(string title, string details, string user)
    {
        return AddEntry(title, details, null, user);
    }

    public Entry AddEntry(string title, string details, string? users, string user)
    {
        using (_lock.Acquire())
        {
            var nextId = _entries.NextId();
            var now     = DateTime.UtcNow;
            var entry = new Entry
            {
                Id        = nextId,
                Title     = title,
                Details   = details,
                Users     = users,
                CreatedBy = user,
                History = new List<EntryHistoryRecord>
                {
                    new EntryHistoryRecord
                    {
                        ChangedAtUtc = now,
                        ChangedBy    = user,
                        Title        = title,
                        Details      = details,
                        Users        = users
                    }
                }
            };

            _entries.Save(entry);
            LogAccess(new AccessLogEntry
            {
                TimestampUtc = now,
                User         = user,
                Action       = "CreateEntry",
                EntryId      = entry.Id,
                EntryTitle   = entry.Title
            });

            return entry;
        }
    }

    public bool UpdateEntry(int id, string title, string details, string user)
    {
        return UpdateEntry(id, title, details, null, user);
    }

    public bool UpdateEntry(int id, string title, string details, string? users, string user)
    {
        using (_lock.Acquire())
        {
            var entry = _entries.Read(id);
            if (entry == null) return false;

            var usersList = Load<List<User>>(_usersPath) ?? new List<User>();
            var currentUser = usersList.FirstOrDefault(u =>
                string.Equals(u.Username, user, StringComparison.OrdinalIgnoreCase));
            if (!CanUserModifyEntry(entry, currentUser) ||
                !CanUserAdministerEntryAccess(entry, currentUser))
                return false;

            var now = DateTime.UtcNow;
            // Reloaded under the filesystem lock: stale forms cannot erase history.
            PreserveCurrentVersion(entry);
            entry.History.Add(new EntryHistoryRecord
            {
                ChangedAtUtc = now,
                ChangedBy    = user,
                Title        = title,
                Details      = details,
                Users        = users
            });

            entry.Title   = title;
            entry.Details = details;
            entry.Users   = users;
            _entries.Save(entry);
            LogAccess(new AccessLogEntry
            {
                TimestampUtc = now,
                User         = user,
                Action       = "UpdateEntry",
                EntryId      = entry.Id,
                EntryTitle   = entry.Title
            });

            return true;
        }
    }

    // ── Access requests ───────────────────────────────────────────────────────

    public bool HasPendingRequest(string requesterUsername, int entryId)
    {
        using (_lock.Acquire())
        {
            var requests = Load<List<AccessRequest>>(_requestsPath) ?? new List<AccessRequest>();
            return requests.Any(r =>
                string.Equals(r.RequestedBy, requesterUsername, StringComparison.OrdinalIgnoreCase) &&
                r.EntryId == entryId);
        }
    }

    /// <summary>Creates an access request. Returns false if one already exists.</summary>
    public bool CreateAccessRequest(string requesterUsername, int entryId)
    {
        using (_lock.Acquire())
        {
            var requests = Load<List<AccessRequest>>(_requestsPath) ?? new List<AccessRequest>();
            if (requests.Any(r =>
                string.Equals(r.RequestedBy, requesterUsername, StringComparison.OrdinalIgnoreCase) &&
                r.EntryId == entryId))
            {
                return false;
            }

            var nextId = requests.Count == 0 ? 1 : requests.Max(r => r.Id) + 1;
            requests.Add(new AccessRequest
            {
                Id              = nextId,
                RequestedBy     = requesterUsername,
                EntryId         = entryId,
                RequestedAtUtc  = DateTime.UtcNow
            });
            Save(_requestsPath, requests);
            return true;
        }
    }

    /// <summary>Returns all pending requests for entries owned by the given user.</summary>
    public IReadOnlyList<AccessRequest> GetPendingRequestsForOwner(string ownerUsername)
    {
        using (_lock.Acquire())
        {
            var requests = Load<List<AccessRequest>>(_requestsPath) ?? new List<AccessRequest>();
            var entries  = _entries.ReadAll();

            var ownedIds = entries
                .Where(e => string.Equals(e.CreatedBy, ownerUsername, StringComparison.OrdinalIgnoreCase))
                .Select(e => e.Id)
                .ToHashSet();

            return requests
                .Where(r => ownedIds.Contains(r.EntryId))
                .OrderByDescending(r => r.RequestedAtUtc)
                .ToList();
        }
    }

    public int GetPendingRequestCountForOwner(string ownerUsername)
    {
        return GetPendingRequestsForOwner(ownerUsername).Count;
    }

    /// <summary>
    /// Approves the request: adds the requester to the entry's Users list (if the list is
    /// restricted) and removes the request. Only the entry owner may approve.
    /// </summary>
    public bool ApproveRequest(int requestId, string currentUser)
    {
        using (_lock.Acquire())
        {
            var requests = Load<List<AccessRequest>>(_requestsPath) ?? new List<AccessRequest>();
            var request  = requests.FirstOrDefault(r => r.Id == requestId);
            if (request == null) return false;

            var entry = _entries.Read(request.EntryId);
            if (entry == null) return false;
            if (!string.Equals(entry.CreatedBy, currentUser, StringComparison.OrdinalIgnoreCase))
                return false;

            // If the entry is open to everyone ("*"), the requester already has access —
            // just remove the request. Otherwise (null/empty = private, or an explicit list),
            // add the requester to the Users field.
            if (entry.Users?.Trim() != "*")
            {
                var allowed = string.IsNullOrWhiteSpace(entry.Users)
                    ? new List<string>()
                    : entry.Users.Split(',', StringSplitOptions.RemoveEmptyEntries)
                                 .Select(u => u.Trim())
                                 .ToList();
                if (!allowed.Any(u => string.Equals(u, request.RequestedBy, StringComparison.OrdinalIgnoreCase)))
                {
                    PreserveCurrentVersion(entry);
                    allowed.Add(request.RequestedBy);
                    entry.Users = string.Join(", ", allowed);
                    entry.History.Add(Snapshot(entry, currentUser, DateTime.UtcNow));
                    _entries.Save(entry);
                }
            }

            requests.Remove(request);
            Save(_requestsPath, requests);
            return true;
        }
    }

    /// <summary>Declines the request (removes it without granting access). Owner only.</summary>
    public bool DeclineRequest(int requestId, string currentUser)
    {
        using (_lock.Acquire())
        {
            var requests = Load<List<AccessRequest>>(_requestsPath) ?? new List<AccessRequest>();
            var request  = requests.FirstOrDefault(r => r.Id == requestId);
            if (request == null) return false;

            var entry = _entries.Read(request.EntryId);
            if (entry == null) return false;
            if (!string.Equals(entry.CreatedBy, currentUser, StringComparison.OrdinalIgnoreCase))
                return false;

            requests.Remove(request);
            Save(_requestsPath, requests);
            return true;
        }
    }

    // ── Logging ───────────────────────────────────────────────────────────────

    public void LogLogin(string user)
    {
        using (_lock.Acquire())
        {
            LogAccess(new AccessLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                User         = user,
                Action       = "LoginSuccess"
            });
        }
    }

    /// <summary>
    /// Records an unsuccessful sign-in without retaining the submitted credential.
    /// Source addresses are audit metadata only and must not be treated as trusted identity.
    /// </summary>
    public void LogFailedLogin(string? username, string? sourceAddress)
    {
        using (_lock.Acquire())
        {
            LogAccess(new AccessLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                User = username ?? string.Empty,
                Action = "LoginFailure",
                Notes = $"SourceAddress={sourceAddress ?? "unknown"}"
            });
        }
    }

    public void LogEntryOpened(string user, Entry entry)
    {
        using (_lock.Acquire())
        {
            LogAccess(new AccessLogEntry
            {
                TimestampUtc = DateTime.UtcNow,
                User         = user,
                Action       = "OpenEntry",
                EntryId      = entry.Id,
                EntryTitle   = entry.Title
            });
        }
    }

    private void LogAccess(AccessLogEntry logEntry)
    {
        var logs = Load<List<AccessLogEntry>>(_accessPath) ?? new List<AccessLogEntry>();
        logs.Add(logEntry);
        Save(_accessPath, logs);
    }

    // ── Migrations ────────────────────────────────────────────────────────────

    private static EntryHistoryRecord Snapshot(Entry entry, string user, DateTime timestamp) => new()
    {
        ChangedAtUtc = timestamp, ChangedBy = user,
        Title = entry.Title, Details = entry.Details, Users = entry.Users
    };

    private static void PreserveCurrentVersion(Entry entry)
    {
        entry.History ??= new List<EntryHistoryRecord>();
        var last = entry.History.LastOrDefault();
        if (last == null || last.Title != entry.Title || last.Details != entry.Details || last.Users != entry.Users)
            entry.History.Add(Snapshot(entry, "(pre-history)", DateTime.MinValue));
    }

    private static bool IsEntryOwnerOrAdministrator(Entry entry, User? currentUser) =>
        currentUser != null &&
        (currentUser.IsAdmin || string.Equals(entry.CreatedBy, currentUser.Username, StringComparison.OrdinalIgnoreCase));

    private void MigrateEntries()
    {
        foreach (var entry in _entries.ReadAll())
        {
            if (entry.History == null || entry.History.Count == 0)
            {
                PreserveCurrentVersion(entry);
                _entries.Save(entry);
            }
        }
    }

    private void MigrateUsers()
    {
        if (!File.Exists(_usersPath)) return;
        var users = Load<List<User>>(_usersPath) ?? new List<User>();
        var adminUser = users.FirstOrDefault(u =>
            string.Equals(u.Username, "admin", StringComparison.OrdinalIgnoreCase));
        if (adminUser != null && !adminUser.IsAdmin)
        {
            adminUser.IsAdmin = true;
            Save(_usersPath, users);
        }
    }

    private void MigrateEntryOwners()
    {
        var entries = _entries.ReadAll();
        if (!entries.Any(e => string.IsNullOrEmpty(e.CreatedBy))) return;
        var users = Load<List<User>>(_usersPath) ?? new List<User>();
        var defaultOwner = users.FirstOrDefault(u => u.IsAdmin)?.Username ?? "admin";
        foreach (var entry in entries.Where(e => string.IsNullOrEmpty(e.CreatedBy)))
        {
            entry.CreatedBy = defaultOwner;
            _entries.Save(entry);
        }
    }

    private void EnsureSeedData()
    {
        // Users are managed exclusively via users.json; no automatic creation.
        if (!File.Exists(_accessPath)) Save(_accessPath, new List<AccessLogEntry>());
        if (!File.Exists(_requestsPath)) Save(_requestsPath, new List<AccessRequest>());
    }

    private static List<Entry> CreateSeedEntries()
    {
        var entry = new Entry
        {
            Id = 1, Title = "First Entry", Details = "Replace this with real data.", CreatedBy = "admin"
        };
        entry.History.Add(Snapshot(entry, "system", DateTime.UtcNow));
        return [entry];
    }

    private static T? Load<T>(string path)
    {
        if (!File.Exists(path)) return default;
        var json = File.ReadAllText(path);
        if (string.IsNullOrWhiteSpace(json)) return default;
        return JsonSerializer.Deserialize<T>(json, _readOptions);
    }

    private static void Save<T>(string path, T data)
    {
        var json = JsonSerializer.Serialize(data, new JsonSerializerOptions { WriteIndented = true });
        AtomicFile.WriteAllText(path, json);
    }
}
