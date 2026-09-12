using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecureVault.Services;

/// <summary>Versioned AES-256-GCM envelopes with an externally provisioned key ring.</summary>
public sealed class VaultEncryption
{
    private const string Format = "SecureVault.AES256GCM.v1";
    private readonly string _activeKeyId;
    private readonly Dictionary<string, byte[]> _keys;

    public VaultEncryption(IConfiguration configuration, IHostEnvironment environment)
    {
        var configuredPath = configuration["Vault:KeyRingPath"];
        if (string.IsNullOrWhiteSpace(configuredPath) || !Path.IsPathFullyQualified(configuredPath))
            throw new InvalidOperationException("Set Vault:KeyRingPath to an absolute key-ring file path outside the application directory.");

        var path = Path.GetFullPath(configuredPath);
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(environment.ContentRootPath));
        var relative = Path.GetRelativePath(root, path);
        if (!Path.IsPathRooted(relative) && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new InvalidOperationException("The vault key ring must be outside the application directory (including App_Data and wwwroot).");

        var ring = JsonSerializer.Deserialize<KeyRing>(File.ReadAllText(path))
            ?? throw new InvalidOperationException("The vault key ring is empty.");
        if (string.IsNullOrWhiteSpace(ring.ActiveKeyId) || ring.Keys == null || !ring.Keys.ContainsKey(ring.ActiveKeyId))
            throw new InvalidOperationException("The vault key ring must contain its active key.");

        _activeKeyId = ring.ActiveKeyId;
        _keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var pair in ring.Keys)
        {
            var key = Convert.FromBase64String(pair.Value);
            if (string.IsNullOrWhiteSpace(pair.Key) || key.Length != 32)
                throw new InvalidOperationException("Each vault key must have an ID and contain exactly 32 random bytes encoded as Base64.");
            _keys.Add(pair.Key, key);
        }
    }

    public string Encrypt(string plaintext) => Encrypt(plaintext, "entries");

    internal string EncryptEntry(int id, string plaintext) => Encrypt(plaintext, EntryPurpose(id));
    internal string DecryptEntry(int id, string json) => Decrypt(json, EntryPurpose(id));

    private static string EntryPurpose(int id) => "entry:" + id.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private string Encrypt(string plaintext, string purpose)
    {
        var bytes = Encoding.UTF8.GetBytes(plaintext);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[bytes.Length];
        var tag = new byte[16];
        try
        {
            using var aes = new AesGcm(_keys[_activeKeyId], tag.Length);
            aes.Encrypt(nonce, bytes, ciphertext, tag, AssociatedData(_activeKeyId, purpose));
            return JsonSerializer.Serialize(new Envelope(Format, _activeKeyId, nonce, ciphertext, tag));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public string Decrypt(string json) => Decrypt(json, "entries");

    private string Decrypt(string json, string purpose)
    {
        var envelope = ReadEnvelope(json);
        if (!_keys.TryGetValue(envelope.KeyId, out var key))
            throw new CryptographicException("The vault encryption key is unavailable. Restore the required key ring.");
        var plaintext = new byte[envelope.Ciphertext.Length];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(envelope.Nonce, envelope.Ciphertext, envelope.Tag, plaintext, AssociatedData(envelope.KeyId, purpose));
            return Encoding.UTF8.GetString(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public bool UsesActiveKey(string json) => ReadEnvelope(json).KeyId == _activeKeyId;

    private static byte[] AssociatedData(string keyId, string purpose) => Encoding.UTF8.GetBytes(Format + ":" + purpose + ":" + keyId);

    private static Envelope ReadEnvelope(string json)
    {
        var envelope = JsonSerializer.Deserialize<Envelope>(json);
        if (envelope == null || envelope.Format != Format || string.IsNullOrEmpty(envelope.KeyId) ||
            envelope.Nonce?.Length != 12 || envelope.Tag?.Length != 16 || envelope.Ciphertext == null)
            throw new CryptographicException("Invalid encrypted vault envelope.");
        return envelope;
    }

    private sealed record Envelope(string Format, string KeyId, byte[] Nonce, byte[] Ciphertext, byte[] Tag);
    private sealed record KeyRing(string ActiveKeyId, Dictionary<string, string> Keys);
}
