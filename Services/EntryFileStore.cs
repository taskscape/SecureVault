using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureVault.Models;

namespace SecureVault.Services;

// All calls run under JsonDataStore's filesystem lock, including initialization.
internal sealed class EntryFileStore(string dataDirectory, VaultEncryption encryption)
{
    private readonly string _directory = Path.Combine(dataDirectory, "entries");
    private readonly string _staging = Path.Combine(dataDirectory, "entries.migrating");
    private readonly string _legacyPath = Path.Combine(dataDirectory, "entries.json");
    private const string LayoutFile = ".layout";
    private static readonly JsonSerializerOptions ReadOptions = new() { PropertyNameCaseInsensitive = true };

    public void Initialize(Func<List<Entry>> seed)
    {
        if (!Directory.Exists(_directory))
        {
            var source = File.Exists(_legacyPath) ? File.ReadAllText(_legacyPath) : null;
            var entries = source == null ? seed() : ReadLegacy(source);
            ValidateIds(entries);
            var layout = new Layout(1, source == null ? null : Fingerprint(source));
            Directory.CreateDirectory(_staging);
            var layoutPath = Path.Combine(_staging, LayoutFile);
            if (File.Exists(layoutPath))
            {
                if (ReadLayout(_staging) != layout)
                    throw new IOException("The migration source changed or is missing. Restore it before retrying migration.");
            }
            else
            {
                // An interrupted first marker write may leave only an unused temp file.
                if (Directory.EnumerateFileSystemEntries(_staging).Any(path => !File.Exists(path) || !path.EndsWith(".tmp", StringComparison.Ordinal)))
                    throw new IOException("Unrecognized migration staging data. Restore the migration source and staging directory together.");
                AtomicFile.WriteAllText(layoutPath, JsonSerializer.Serialize(layout));
            }

            // Retry only this unpublished staging area. The original remains intact.
            foreach (var entry in entries) Write(_staging, entry);
            VerifyCopy(_staging, entries);
            Directory.Move(_staging, _directory);
        }

        var published = ReadLayout(_directory);
        if (File.Exists(_legacyPath))
        {
            var source = File.ReadAllText(_legacyPath);
            if (published.SourceHash != Fingerprint(source))
                throw new IOException("Both legacy and individual entry files exist with different data. Restore a consistent backup.");
            // Covers a crash after publishing the directory but before removing the source.
            VerifyCopy(_directory, ReadLegacy(source));
            File.Delete(_legacyPath);
        }

        foreach (var id in Ids(_directory))
        {
            var path = EntryPath(_directory, id);
            var json = File.ReadAllText(path);
            var entry = Deserialize(encryption.DecryptEntry(id, json), id);
            if (!encryption.UsesActiveKey(json)) Save(entry);
        }
    }

    public List<Entry> ReadAll() => Ids(_directory).Select(id => Read(id)!).ToList();

    public Entry? Read(int id)
    {
        if (id <= 0) return null;
        var path = EntryPath(_directory, id);
        return File.Exists(path) ? Deserialize(encryption.DecryptEntry(id, File.ReadAllText(path)), id) : null;
    }

    public int NextId() => checked(Ids(_directory).DefaultIfEmpty(0).Max() + 1);
    public void Save(Entry entry) => Write(_directory, entry);

    private void Write(string directory, Entry entry)
    {
        if (entry.Id <= 0) throw new JsonException("Entry IDs must be positive.");
        AtomicFile.WriteAllText(EntryPath(directory, entry.Id), encryption.EncryptEntry(entry.Id, JsonSerializer.Serialize(entry)));
    }

    private List<Entry> ReadLegacy(string source)
    {
        using var document = JsonDocument.Parse(source);
        var json = document.RootElement.ValueKind == JsonValueKind.Array ? source : encryption.Decrypt(source);
        var entries = JsonSerializer.Deserialize<List<Entry>>(json, ReadOptions)
            ?? throw new JsonException("The legacy vault must contain an entries array.");
        ValidateIds(entries);
        return entries;
    }

    private static void ValidateIds(List<Entry> entries)
    {
        if (entries.Any(e => e == null || e.Id <= 0) || entries.Select(e => e.Id).Distinct().Count() != entries.Count)
            throw new JsonException("The vault contains invalid or duplicate entry IDs; migration has not replaced it.");
    }

    private void VerifyCopy(string directory, List<Entry> source)
    {
        if (!Ids(directory).SequenceEqual(source.Select(e => e.Id).Order()))
            throw new IOException("Migrated entry files do not match the original vault.");
        foreach (var entry in source)
        {
            var copy = Deserialize(encryption.DecryptEntry(entry.Id, File.ReadAllText(EntryPath(directory, entry.Id))), entry.Id);
            if (JsonSerializer.Serialize(copy) != JsonSerializer.Serialize(entry))
                throw new IOException("An entry failed migration verification. The original vault was preserved.");
        }
    }

    private static Entry Deserialize(string json, int id)
    {
        var entry = JsonSerializer.Deserialize<Entry>(json, ReadOptions);
        if (entry == null || entry.Id != id) throw new JsonException("Entry content does not match its file ID.");
        return entry;
    }

    private static List<int> Ids(string directory)
    {
        return Directory.EnumerateFiles(directory, "*.json").Select(path =>
        {
            if (!int.TryParse(Path.GetFileNameWithoutExtension(path), NumberStyles.None, CultureInfo.InvariantCulture, out var id)
                || id <= 0 || Path.GetFileName(path) != FileName(id))
                throw new IOException("An entry file has an invalid name: " + Path.GetFileName(path));
            return id;
        }).Order().ToList();
    }

    private static string FileName(int id) => id.ToString("D4", CultureInfo.InvariantCulture) + ".json";
    private static string EntryPath(string directory, int id) => Path.Combine(directory, FileName(id));
    private static string Fingerprint(string source) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(source)));
    private static Layout ReadLayout(string directory)
    {
        var layout = JsonSerializer.Deserialize<Layout>(File.ReadAllText(Path.Combine(directory, LayoutFile)));
        if (layout == null || layout.Version != 1) throw new IOException("Unrecognized entry storage layout.");
        return layout;
    }
    private sealed record Layout(int Version, string? SourceHash);
}
