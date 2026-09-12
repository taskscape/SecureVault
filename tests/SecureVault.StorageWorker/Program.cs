using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using SecureVault.Models;
using SecureVault.Services;

namespace SecureVault.StorageWorker;

public static class WorkerProgram
{
    public static void Main(string[] args)
    {
        var mode = args[2];
        if (mode == "hold")
        {
            using var held = new FileStream(Path.Combine(args[0], "App_Data", ".store.lock"),
                FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            Console.WriteLine("READY");
            Console.ReadLine();
            return;
        }

        Console.WriteLine("READY");
        Console.ReadLine();
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { ContentRootPath = args[0] });
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["Vault:KeyRingPath"] = args[1] });
        var encryption = new VaultEncryption(builder.Configuration, builder.Environment);
        var store = new JsonDataStore(builder.Environment, new PasswordHasher<User>(), encryption);
        var actor = args[3];
        var count = int.Parse(args[4]);
        for (var i = 0; i < count; i++)
        {
            var value = actor + "-" + i;
            if (mode == "update")
            {
                if (!store.UpdateEntry(7, value, value, "alice, bob", actor))
                    throw new InvalidOperationException("Test entry is missing.");
            }
            else if (mode == "create") store.AddEntry(value, value, actor);
            else throw new InvalidOperationException("Unknown worker operation.");
            Console.WriteLine("SAVED:" + i);
        }
    }
}
