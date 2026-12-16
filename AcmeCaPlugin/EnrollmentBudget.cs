// Copyright 2025 Keyfactor
// Licensed under the Apache License, Version 2.0
using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;

namespace Keyfactor.Extensions.CAPlugin.Acme
{
    /// <summary>
    /// Thrown when an enrollment would exceed its configured time budget.
    /// </summary>
    public class EnrollmentBudgetExceededException : TimeoutException
    {
        public EnrollmentBudgetExceededException(string message) : base(message) { }
    }

    /// <summary>
    /// Tracks the time used by one enrollment against an optional limit
    /// (<c>EnrollmentTimeBudgetSeconds</c>). Every wait in the enrollment goes through
    /// <see cref="DelayAsync"/>, so the enrollment fails with a clear message naming the
    /// step, instead of being cut off by the caller's own timeout.
    /// </summary>
    public sealed class EnrollmentBudget
    {
        private readonly Stopwatch _clock;
        private readonly Func<TimeSpan, CancellationToken, Task> _delay;

        /// <summary>The limit, or null when the enrollment has no time budget.</summary>
        public TimeSpan? Limit { get; }

        public TimeSpan Elapsed => _clock.Elapsed;

        /// <param name="limit">Time limit, or null for none.</param>
        /// <param name="clock">Clock already running since the enrollment started; a new one is started when null.</param>
        /// <param name="delay">Delay implementation; tests pass a fake. Defaults to <see cref="Task.Delay(TimeSpan, CancellationToken)"/>.</param>
        public EnrollmentBudget(TimeSpan? limit, Stopwatch clock = null, Func<TimeSpan, CancellationToken, Task> delay = null)
        {
            Limit = limit;
            _clock = clock ?? Stopwatch.StartNew();
            _delay = delay ?? ((t, ct) => Task.Delay(t, ct));
        }

        /// <summary>An unlimited budget.</summary>
        public static EnrollmentBudget Unlimited() => new EnrollmentBudget(null);

        /// <summary>Throws if the budget is already used up.</summary>
        public void EnsureRemaining(string step)
        {
            if (Limit is TimeSpan limit && _clock.Elapsed >= limit)
                throw Exceeded(step, limit, TimeSpan.Zero);
        }

        /// <summary>
        /// Waits for <paramref name="duration"/>, or throws without waiting if the wait would
        /// end after the budget runs out.
        /// </summary>
        public async Task DelayAsync(TimeSpan duration, string step, CancellationToken cancellationToken = default)
        {
            if (duration <= TimeSpan.Zero)
            {
                EnsureRemaining(step);
                return;
            }

            if (Limit is TimeSpan limit && _clock.Elapsed + duration > limit)
                throw Exceeded(step, limit, duration);

            await _delay(duration, cancellationToken);
        }

        private EnrollmentBudgetExceededException Exceeded(string step, TimeSpan limit, TimeSpan wait)
        {
            var waitText = wait > TimeSpan.Zero ? $" (a further {wait.TotalSeconds:0}s wait was needed)" : string.Empty;
            return new EnrollmentBudgetExceededException(
                $"Enrollment time budget of {limit.TotalSeconds:0}s exhausted at step '{step}' after {_clock.Elapsed.TotalSeconds:0}s{waitText}. " +
                "Increase EnrollmentTimeBudgetSeconds, or reduce the DNS verification or polling settings.");
        }
    }
}
