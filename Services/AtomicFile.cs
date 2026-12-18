using System.Text;

namespace SecureVault.Services;

internal static class AtomicFile
{
    public static void WriteAllText(string path, string contents)
    {
        var temporaryPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                var bytes = Encoding.UTF8.GetBytes(contents);
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }

            // Same-directory replacement preserves the old file if the write fails.
            // Do not retain a backup containing bootstrap passwords or plaintext vault data.
            if (!File.Exists(path)) File.Move(temporaryPath, path);
            else if (OperatingSystem.IsWindows())
            {
                // Use a single rename on Windows. ReplaceFile can lose the destination
                // if interrupted between removing the old name and publishing the new one.
                try { File.Move(temporaryPath, path, overwrite: true); }
                catch (UnauthorizedAccessException ex)
                {
                    throw new IOException("Unable to replace the vault file.", ex);
                }
            }
            else File.Replace(temporaryPath, path, null);
        }
        finally
        {
            if (File.Exists(temporaryPath)) File.Delete(temporaryPath);
        }
    }
}
