using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecureVault.Models;

public class User
{
    public string Username { get; set; } = "";
    // Provisioning only. Removed from the file after successful authentication.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Password { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PasswordHash { get; set; }
    public bool IsAdmin { get; set; }

    [JsonExtensionData]
    public Dictionary<string, JsonElement>? AdditionalData { get; set; }
}
