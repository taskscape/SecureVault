using System.Diagnostics;

namespace SecureVault.Services;

/// <summary>Reentrant, synchronous store transaction lock shared by cooperating processes.</summary>
internal sealed class StoreFileLock(string path)
{
    private readonly object _gate = new();
    private FileStream? _file;
    private int _depth;

    public IDisposable Acquire()
    {
        Monitor.Enter(_gate);
        try
        {
            if (_depth == 0)
            {
                var timer = Stopwatch.StartNew();
                while (true)
                {
                    try
                    {
                        // The persistent lock file must never be replaced or deleted.
                        // The OS releases the handle if its owning process terminates.
                        _file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                        break;
                    }
                    catch (IOException ex) when ((ex.HResult & 0xffff) is 11 or 32 or 33)
                    {
                        if (timer.Elapsed >= TimeSpan.FromSeconds(30))
                            throw new TimeoutException("The vault is busy. Retry the operation; no data was changed.", ex);
                        Thread.Sleep(25);
                    }
                }
            }
            _depth++;
            return new Lease(this);
        }
        catch
        {
            Monitor.Exit(_gate);
            throw;
        }
    }

    private void Release()
    {
        try
        {
            if (--_depth == 0)
            {
                _file!.Dispose();
                _file = null;
            }
        }
        finally { Monitor.Exit(_gate); }
    }

    private sealed class Lease(StoreFileLock owner) : IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            owner.Release();
        }
    }
}
