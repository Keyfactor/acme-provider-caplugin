using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.Acme.Clients.DNS
{
    /// <summary>What one DNS server answered for the challenge record.</summary>
    public enum DnsCheckOutcome
    {
        /// <summary>The expected value was in the TXT answer.</summary>
        Found,
        /// <summary>The server answered, but without the expected value.</summary>
        Absent,
        /// <summary>The server gave no usable answer.</summary>
        Error
    }

    /// <summary>One server's result in one verification attempt.</summary>
    public sealed class DnsServerCheck
    {
        public DnsServerCheck(IPEndPoint server, DnsCheckOutcome outcome, string error = null)
        {
            Server = server;
            Outcome = outcome;
            Error = error;
        }

        public IPEndPoint Server { get; }
        public DnsCheckOutcome Outcome { get; }
        public string Error { get; }

        public override string ToString() => $"{Server}={Outcome.ToString().ToLowerInvariant()}";
    }

    /// <summary>One verification attempt across all selected servers.</summary>
    public sealed class DnsVerificationAttempt
    {
        public DnsVerificationAttempt(int number, IReadOnlyList<DnsServerCheck> checks, int required)
        {
            Number = number;
            Checks = checks;
            Required = required;
        }

        public int Number { get; }
        public IReadOnlyList<DnsServerCheck> Checks { get; }
        public int Required { get; }
        public int FoundCount => Checks.Count(c => c.Outcome == DnsCheckOutcome.Found);
        public bool Succeeded => FoundCount >= Required;

        public string Summary => $"{FoundCount}/{Checks.Count} found (need {Required}): {string.Join(", ", Checks)}";
    }

    /// <summary>The result of waiting for a challenge record to become visible.</summary>
    public sealed class DnsVerificationResult
    {
        public DnsVerificationResult(bool succeeded, IReadOnlyList<DnsVerificationAttempt> attempts)
        {
            Succeeded = succeeded;
            Attempts = attempts;
        }

        public bool Succeeded { get; }
        public IReadOnlyList<DnsVerificationAttempt> Attempts { get; }
        public DnsVerificationAttempt LastAttempt => Attempts.Count > 0 ? Attempts[Attempts.Count - 1] : null;
    }

    /// <summary>
    /// Confirms that a challenge TXT record is visible in DNS before the challenge is submitted.
    /// Every validator goes through this check; which servers are asked is decided by
    /// <see cref="DnsServerSelector"/>.
    /// </summary>
    public class DnsVerificationHelper
    {
        /// <summary>How many public resolvers must agree when no servers are configured.</summary>
        public const int RequiredPublicResolvers = 3;

        private readonly ILogger _logger;
        private readonly DnsServerSelection _selection;
        private readonly int _attempts;
        private readonly TimeSpan _interval;
        private readonly IDnsQueryClient _dns;

        /// <param name="logger">Logger instance.</param>
        /// <param name="selection">Servers to query.</param>
        /// <param name="attempts">Maximum number of attempts (at least 1).</param>
        /// <param name="interval">Wait between attempts.</param>
        /// <param name="dns">DNS query client; tests pass a fake.</param>
        public DnsVerificationHelper(ILogger logger, DnsServerSelection selection, int attempts, TimeSpan interval, IDnsQueryClient dns = null)
        {
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
            _selection = selection ?? throw new ArgumentNullException(nameof(selection));
            if (_selection.Servers.Count == 0)
                throw new ArgumentException("At least one DNS server is required.", nameof(selection));
            _attempts = Math.Max(1, attempts);
            _interval = interval < TimeSpan.Zero ? TimeSpan.Zero : interval;
            _dns = dns ?? new DnsClientQueryClient();
        }

        /// <summary>
        /// Number of servers that must return the value: all of them when configured,
        /// otherwise <see cref="RequiredPublicResolvers"/> (or all, if fewer are available).
        /// </summary>
        public int RequiredServers => _selection.IsConfigured
            ? _selection.Servers.Count
            : Math.Min(RequiredPublicResolvers, _selection.Servers.Count);

        /// <summary>
        /// Polls the selected servers until the exact TXT value is visible on enough of them, or
        /// the attempts run out.
        /// </summary>
        /// <param name="recordName">Record name (the CNAME-resolved target, if delegated).</param>
        /// <param name="expectedValue">The exact challenge value (case-sensitive).</param>
        /// <param name="budget">Enrollment time budget for the waits between attempts.</param>
        /// <param name="onAttempt">Called after each attempt, for flow logging.</param>
        public async Task<DnsVerificationResult> WaitForTxtRecordAsync(
            string recordName,
            string expectedValue,
            EnrollmentBudget budget,
            Action<DnsVerificationAttempt> onAttempt = null,
            CancellationToken cancellationToken = default)
        {
            budget ??= EnrollmentBudget.Unlimited();
            var attempts = new List<DnsVerificationAttempt>();
            var required = RequiredServers;

            _logger.LogInformation(
                "Verifying TXT record {RecordName} on {Servers} (need {Required}, up to {Attempts} attempt(s) every {Interval}s)",
                recordName, _selection.Description, required, _attempts, _interval.TotalSeconds);

            for (var number = 1; number <= _attempts; number++)
            {
                budget.EnsureRemaining($"DnsCheck:{recordName}#{number}");

                var checks = new List<DnsServerCheck>();
                foreach (var server in _selection.Servers)
                {
                    checks.Add(await CheckServerAsync(server, recordName, expectedValue, cancellationToken));
                }

                var attempt = new DnsVerificationAttempt(number, checks, required);
                attempts.Add(attempt);
                onAttempt?.Invoke(attempt);

                _logger.LogDebug("DNS verification attempt {Attempt}/{MaxAttempts} for {RecordName}: {Summary}",
                    number, _attempts, recordName, attempt.Summary);

                if (attempt.Succeeded)
                {
                    _logger.LogInformation("TXT record {RecordName} verified after {Attempt} attempt(s): {Summary}",
                        recordName, number, attempt.Summary);
                    return new DnsVerificationResult(true, attempts);
                }

                if (number < _attempts)
                    await budget.DelayAsync(_interval, $"DnsCheck:{recordName}#{number + 1}", cancellationToken);
            }

            var waited = _interval.TotalSeconds * (_attempts - 1);
            _logger.LogWarning(
                "TXT record {RecordName} was not visible after {Attempts} attempt(s) over {Seconds}s. Last result: {Summary}",
                recordName, _attempts, waited, attempts[attempts.Count - 1].Summary);

            return new DnsVerificationResult(false, attempts);
        }

        private async Task<DnsServerCheck> CheckServerAsync(IPEndPoint server, string recordName, string expectedValue, CancellationToken cancellationToken)
        {
            try
            {
                var values = await _dns.QueryTxtAsync(server, recordName, cancellationToken);

                // ACME challenge values are base64url, so the comparison must be case-sensitive.
                var found = values.Any(v => string.Equals(v, expectedValue, StringComparison.Ordinal));

                _logger.LogTrace("DNS server {Server} returned {Count} TXT value(s) for {RecordName}; expected value found: {Found}",
                    server, values.Count, recordName, found);

                return new DnsServerCheck(server, found ? DnsCheckOutcome.Found : DnsCheckOutcome.Absent);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("DNS query to {Server} for {RecordName} failed: {Error}", server, recordName, ex.Message);
                return new DnsServerCheck(server, DnsCheckOutcome.Error, ex.Message);
            }
        }

        /// <summary>
        /// Gets the authoritative DNS servers for a domain, using the system resolver. Used only
        /// for diagnostics when public resolvers are in use.
        /// </summary>
        public async Task<List<IPAddress>> GetAuthoritativeDnsServersAsync(string domain)
        {
            var servers = await _dns.GetAuthoritativeServersAsync(domain);
            if (servers.Count == 0)
                _logger.LogDebug("No authoritative DNS servers found for {Domain}", domain);
            return servers.ToList();
        }
    }
}
