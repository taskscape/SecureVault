using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using SecureVault.Models;
using SecureVault.StorageWorker;

namespace SecureVault.Tests;

public sealed partial class StorageSecurityTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MigrationFromPlaintextOrEncryptedArrayPreservesIdsAndHistory(bool encrypted)
    {
        var source = File.ReadAllText(LegacyPath);
        if (encrypted) File.WriteAllText(LegacyPath, Encryption().Encrypt(source));
        var store = Store();
        Assert.Equal(7, Assert.Single(store.GetEntries()).Id);
        Assert.Equal("current-vault-secret", store.GetEntry(7)!.Details);
        Assert.Equal("historical-vault-secret", store.GetEntry(7)!.History[0].Details);
        Assert.False(File.Exists(LegacyPath));
        Assert.Equal("0007.json", Path.GetFileName(Assert.Single(Directory.GetFiles(Path.Combine(DataRoot, "entries"), "*.json"))));
        Assert.False(Directory.Exists(Path.Combine(DataRoot, "entries.migrating")));
        var before = File.ReadAllText(EntryPath());
        Store();
        Assert.Equal(before, File.ReadAllText(EntryPath()));
    }

    [Fact]
    public void EmptyLegacyVaultStaysEmptyAcrossRestarts()
    {
        File.WriteAllText(LegacyPath, "[]");
        Assert.Empty(Store().GetEntries());
        Assert.Empty(Store().GetEntries());
        Assert.Equal(1, Store().AddEntry("First", "data", "alice").Id);
    }

    [Theory]
    [InlineData("[{\"Id\":7},{\"Id\":7}]")]
    [InlineData("[{\"Id\":0}]")]
    [InlineData("[{\"Id\":-1}]")]
    [InlineData("[null]")]
    public void InvalidIdsPreventMigrationBeforeAnyEntryIsPublished(string source)
    {
        File.WriteAllText(LegacyPath, source);
        Assert.Throws<JsonException>(() => Store());
        Assert.Equal(source, File.ReadAllText(LegacyPath));
        Assert.False(Directory.Exists(Path.Combine(DataRoot, "entries")));
    }

    [Fact]
    public void SequenceBeyondFourDigitsUsesSafeUniqueNames()
    {
        File.WriteAllText(LegacyPath, """[{"Id":9999,"Title":"Existing","CreatedBy":"alice"}]""");
        var store = Store();
        Assert.Equal(10000, store.AddEntry("Next", "data", "alice").Id);
        Assert.True(File.Exists(EntryPath(9999)));
        Assert.True(File.Exists(EntryPath(10000)));
        Assert.Equal(new[] { 9999, 10000 }, Store().GetEntries().Select(e => e.Id));
    }

    [Fact]
    public void SwappingEncryptedFilesBetweenEntryIdsIsRejected()
    {
        var store = Store();
        var other = store.AddEntry("Other", "other-secret", "alice");
        File.WriteAllText(EntryPath(other.Id), File.ReadAllText(EntryPath()));
        Assert.ThrowsAny<CryptographicException>(() => store.GetEntry(other.Id));
        Assert.Equal("current-vault-secret", store.GetEntry(7)!.Details);
    }

    [Fact]
    public void DamagedUnrelatedEntryDoesNotPreventSavingHealthyEntry()
    {
        var store = Store();
        var other = store.AddEntry("Other", "other-secret", "alice");
        File.WriteAllText(EntryPath(other.Id), "damaged");
        Assert.True(store.UpdateEntry(7, "Healthy", "healthy-new-secret", "alice"));
        Assert.Equal("healthy-new-secret", store.GetEntry(7)!.Details);
        Assert.Equal("damaged", File.ReadAllText(EntryPath(other.Id)));
        Assert.ThrowsAny<Exception>(() => store.GetEntry(other.Id));
    }

    [Fact]
    public void StaleEditsAcrossStoreInstancesKeepBothUsersVersionsAndLastSaveWins()
    {
        var aliceStore = Store();
        var bobStore = Store();
        var stale = bobStore.GetEntry(7)!;
        Assert.True(aliceStore.UpdateEntry(7, "Alice title", "alice-change", "alice, bob", "alice"));
        Assert.True(bobStore.UpdateEntry(7, stale.Title, "bob-change", "alice, bob", "alice"));
        var current = Store().GetEntry(7)!;
        Assert.Equal("bob-change", current.Details);
        Assert.Equal(stale.Title, current.Title);
        Assert.Equal(new[] { "historical-vault-secret", "current-vault-secret", "alice-change", "bob-change" },
            current.History.Select(h => h.Details));
        Assert.Equal(new[] { "alice", "alice" }, current.History.TakeLast(2).Select(h => h.ChangedBy));
    }

    [Fact]
    public void FailedEntryReplacementLeavesCurrentAndHistoryIntactAndCanBeRetried()
    {
        if (!OperatingSystem.IsWindows()) return;
        var store = Store();
        var before = File.ReadAllText(EntryPath());
        using (var held = new FileStream(EntryPath(), FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.ThrowsAny<IOException>(() => store.UpdateEntry(7, "Rejected", "rejected-version", "alice"));
        Assert.Equal(before, File.ReadAllText(EntryPath()));
        Assert.DoesNotContain(store.GetEntry(7)!.History, h => h.Details == "rejected-version");
        Assert.Empty(Directory.GetFiles(Path.Combine(DataRoot, "entries"), "*.tmp"));
        Assert.True(store.UpdateEntry(7, "Retry", "accepted-version", "alice"));
        Assert.Equal("accepted-version", Store().GetEntry(7)!.Details);
    }

    [Fact]
    public void InterruptedMigrationAfterPublicationResumesWithoutDuplicatingHistory()
    {
        if (!OperatingSystem.IsWindows()) return;
        var source = File.ReadAllText(LegacyPath);
        using (var held = new FileStream(LegacyPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.ThrowsAny<IOException>(() => Store());
        Assert.True(File.Exists(EntryPath()));
        Assert.Equal(source, File.ReadAllText(LegacyPath));
        var current = Store().GetEntry(7)!;
        Assert.Single(current.History);
        Assert.False(File.Exists(LegacyPath));
    }

    [Fact]
    public void InterruptedStagingKeepsOriginalAndResumesWithoutPublishingPartialVault()
    {
        var source = File.ReadAllText(LegacyPath);
        // Force an actual disk operation failure after the durable migration marker.
        var staging = Path.Combine(DataRoot, "entries.migrating");
        // Create the marker via a failed source deletion, then return to the pre-publication state.
        if (!OperatingSystem.IsWindows()) return;
        using (var held = new FileStream(LegacyPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.ThrowsAny<IOException>(() => Store());
        Directory.Move(Path.Combine(DataRoot, "entries"), staging);
        File.Delete(Path.Combine(staging, "0007.json"));
        Directory.CreateDirectory(Path.Combine(staging, "0007.json"));
        Assert.ThrowsAny<IOException>(() => Store());
        Assert.Equal(source, File.ReadAllText(LegacyPath));
        Assert.False(Directory.Exists(Path.Combine(DataRoot, "entries")));
        Directory.Delete(Path.Combine(staging, "0007.json"));
        Assert.Equal("current-vault-secret", Store().GetEntry(7)!.Details);
        Assert.False(File.Exists(LegacyPath));
    }

    [Fact]
    public void RestoredLegacyFileCannotOverwriteNewerIndividualEntries()
    {
        var source = File.ReadAllText(LegacyPath);
        var store = Store();
        store.UpdateEntry(7, "Changed", "newer-version", "alice");
        var newer = File.ReadAllText(EntryPath());
        File.WriteAllText(LegacyPath, source);
        Assert.Throws<IOException>(() => Store());
        Assert.Equal(source, File.ReadAllText(LegacyPath));
        Assert.Equal(newer, File.ReadAllText(EntryPath()));
    }

    [Fact]
    public async Task SeparateProcessesPreserveEveryUpdateAndAllocateDistinctIds()
    {
        GrantAdministrativeAccess("bob", "last");
        // Workers start together against the unmigrated vault, exercising startup coordination too.
        using var alice = await StartWorker("update", "alice", 20);
        using var bob = await StartWorker("update", "bob", 20);
        await Task.WhenAll(alice.Run(), bob.Run());
        var current = Store().GetEntry(7)!;
        Assert.Equal(42, current.History.Count); // historical, original current, and 40 submitted versions
        foreach (var actor in new[] { "alice", "bob" })
            Assert.Equal(Enumerable.Range(0, 20).Select(i => actor + "-" + i),
                current.History.Where(h => h.Details.StartsWith(actor + "-", StringComparison.Ordinal)).Select(h => h.Details));
        Assert.Equal(current.History.Last().Details, current.Details);
        using var last = await StartWorker("update", "last", 1);
        await last.Run();
        Assert.Equal("last-0", Store().GetEntry(7)!.Details);
        Assert.Equal(43, Store().GetEntry(7)!.History.Count);

        using var createA = await StartWorker("create", "alice", 12);
        using var createB = await StartWorker("create", "bob", 12);
        await Task.WhenAll(createA.Run(), createB.Run());
        var all = Store().GetEntries();
        Assert.Equal(25, all.Count);
        Assert.Equal(25, all.Select(e => e.Id).Distinct().Count());
        Assert.Equal(Enumerable.Range(7, 25), all.Select(e => e.Id));
        using var audit = JsonDocument.Parse(File.ReadAllText(Path.Combine(DataRoot, "access.json")));
        Assert.Equal(65, audit.RootElement.GetArrayLength());
    }

    [Fact]
    public async Task TerminatedLockOwnerReleasesWaitingWriterWithoutDeletingLockFile()
    {
        var store = Store();
        using var holder = await StartWorker("hold", "holder", 0);
        var save = Task.Run(() => store.UpdateEntry(7, "After crash", "after-crash", "alice"));
        await Task.Delay(200);
        Assert.False(save.IsCompleted);
        holder.Stop();
        Assert.True(await save.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.True(File.Exists(Path.Combine(DataRoot, ".store.lock")));
        Assert.Equal("after-crash", Store().GetEntry(7)!.Details);
    }

    private async Task<Worker> StartWorker(string mode, string actor, int count)
    {
        var start = new ProcessStartInfo("dotnet")
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, CreateNoWindow = true
        };
        foreach (var argument in new[] { typeof(WorkerProgram).Assembly.Location, AppRoot, KeyPath, mode, actor, count.ToString() })
            start.ArgumentList.Add(argument);
        var worker = new Worker(Process.Start(start)!);
        try
        {
            Assert.Equal("READY", await worker.Process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20)));
            return worker;
        }
        catch { worker.Dispose(); throw; }
    }

    [Fact]
    public async Task TerminationDuringRepeatedSavesLeavesAReadableEntryAndPreservesAcknowledgedVersions()
    {
        GrantAdministrativeAccess("writer");
        Store();
        using var writer = await StartWorker("update", "writer", 1000);
        await writer.Process.StandardInput.WriteLineAsync("GO");
        for (var i = 0; i < 5; i++)
            Assert.Equal("SAVED:" + i, await writer.Process.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)));
        writer.Stop();
        await writer.Process.WaitForExitAsync();
        var current = Store().GetEntry(7)!;
        Assert.Equal(current.History.Last().Details, current.Details);
        for (var i = 0; i < 5; i++) Assert.Contains(current.History, h => h.Details == "writer-" + i);
        Assert.Equal(current.History.Count, current.History.Select(h => h.Details).Distinct().Count());
    }

    [Fact]
    public void ConcurrentApprovalAndEditBothRemainInHistory()
    {
        var first = Store();
        var second = Store();
        first.CreateAccessRequest("bob", 7);
        var request = Assert.Single(first.GetPendingRequestsForOwner("alice"));
        Parallel.Invoke(
            () => Assert.True(first.ApproveRequest(request.Id, "alice")),
            () => Assert.True(second.UpdateEntry(7, "Edited", "edited-details", "alice", "alice")));
        var current = Store().GetEntry(7)!;
        Assert.Equal(4, current.History.Count);
        Assert.Contains(current.History, h => h.Users?.Contains("bob", StringComparison.Ordinal) == true);
        Assert.Contains(current.History, h => h.Details == "edited-details");
        Assert.Equal(current.History.Last().Details, current.Details);
        Assert.Equal(current.History.Last().Users, current.Users);
        Assert.Empty(first.GetPendingRequestsForOwner("alice"));
    }

    private sealed class Worker(Process process) : IDisposable
    {
        public Process Process { get; } = process;
        private readonly Task<string> _errors = process.StandardError.ReadToEndAsync();
        public async Task Run()
        {
            await Process.StandardInput.WriteLineAsync("GO");
            var output = Process.StandardOutput.ReadToEndAsync();
            await Process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
            Assert.True(Process.ExitCode == 0, await _errors);
            await output;
        }
        public void Stop() { if (!Process.HasExited) Process.Kill(entireProcessTree: true); }
        public void Dispose()
        {
            Stop();
            Process.WaitForExit(5000);
            Process.Dispose();
        }
    }
}
