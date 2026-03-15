using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using PasswApp.Models;

namespace PasswApp.Services;

public sealed class AuthProtectionService
{
    private readonly AuthProtectionOptions _options;
    private readonly ConcurrentDictionary<string, SlidingWindowState> _attemptWindows = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, FailureState> _failureStates = new(StringComparer.OrdinalIgnoreCase);

    public AuthProtectionService(IOptions<AuthProtectionOptions> options)
    {
        _options = options.Value;
    }

    public LoginRateLimitDecision RegisterLoginAttempt(string clientKey, DateTimeOffset nowUtc)
    {
        var state = _attemptWindows.GetOrAdd(clientKey, _ => new SlidingWindowState());
        var windowStartUtc = nowUtc - _options.RateLimitWindow;

        lock (state.SyncRoot)
        {
            while (state.AttemptsUtc.Count > 0 && state.AttemptsUtc.Peek() < windowStartUtc)
            {
                state.AttemptsUtc.Dequeue();
            }

            if (state.AttemptsUtc.Count >= _options.MaxAttemptsPerWindow)
            {
                var retryAfter = state.AttemptsUtc.Peek().Add(_options.RateLimitWindow) - nowUtc;
                if (retryAfter < TimeSpan.FromSeconds(1))
                {
                    retryAfter = TimeSpan.FromSeconds(1);
                }

                return new LoginRateLimitDecision(false, retryAfter);
            }

            state.AttemptsUtc.Enqueue(nowUtc);
            return LoginRateLimitDecision.AllowedDecision;
        }
    }

    public TimeSpan RegisterFailedLogin(string clientKey, DateTimeOffset nowUtc)
    {
        var state = _failureStates.GetOrAdd(clientKey, _ => new FailureState());

        lock (state.SyncRoot)
        {
            if (state.LastFailureUtc is null || nowUtc - state.LastFailureUtc.Value > _options.FailureResetWindow)
            {
                state.ConsecutiveFailures = 0;
            }

            state.ConsecutiveFailures += 1;
            state.LastFailureUtc = nowUtc;

            var exponentialFactor = Math.Max(0, state.ConsecutiveFailures - 1);
            var delayMilliseconds = _options.InitialFailureDelay.TotalMilliseconds * Math.Pow(2, exponentialFactor);
            var boundedDelay = TimeSpan.FromMilliseconds(Math.Min(delayMilliseconds, _options.MaxFailureDelay.TotalMilliseconds));
            return boundedDelay < TimeSpan.Zero ? TimeSpan.Zero : boundedDelay;
        }
    }

    public void RegisterSuccessfulLogin(string clientKey)
    {
        _failureStates.TryRemove(clientKey, out _);
    }

    private sealed class SlidingWindowState
    {
        public object SyncRoot { get; } = new();

        public Queue<DateTimeOffset> AttemptsUtc { get; } = new();
    }

    private sealed class FailureState
    {
        public object SyncRoot { get; } = new();

        public int ConsecutiveFailures { get; set; }

        public DateTimeOffset? LastFailureUtc { get; set; }
    }
}

public sealed record LoginRateLimitDecision(bool IsAllowed, TimeSpan RetryAfter)
{
    public static LoginRateLimitDecision AllowedDecision { get; } = new(true, TimeSpan.Zero);
}
