using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.Acme.Clients.DNS;

namespace Keyfactor.Extensions.CAPlugin.Acme.Tests.Fakes
{
    /// <summary>
    /// In-memory DNS data shared by <see cref="FakeDnsQueryClient"/> and
    /// <see cref="ZoneDomainValidator"/>, so a staged record becomes "visible" in DNS.
    /// </summary>
    public sealed class FakeDnsZone
    {
        private readonly ConcurrentDictionary<string, List<string>> _txt = new(StringComparer.OrdinalIgnoreCase);
        public ConcurrentDictionary<string, string> Cnames { get; } = new(StringComparer.OrdinalIgnoreCase);

        public void AddTxt(string name, string value)
        {
            var list = _txt.GetOrAdd(DnsNames.Normalize(name), _ => new List<string>());
            lock (list) list.Add(value);
        }

        public void RemoveTxt(string name) => _txt.TryRemove(DnsNames.Normalize(name), out _);

        public IReadOnlyList<string> GetTxt(string name)
        {
            if (!_txt.TryGetValue(DnsNames.Normalize(name), out var list))
                return Array.Empty<string>();
            lock (list) return list.ToList();
        }
    }

    /// <summary>
    /// Fake <see cref="IDnsQueryClient"/>. By default every server answers from the zone.
    /// <see cref="Behaviour"/> can override the answer per server and query.
    /// </summary>
    public sealed class FakeDnsQueryClient : IDnsQueryClient
    {
        private readonly FakeDnsZone _zone;

        public FakeDnsQueryClient(FakeDnsZone zone) => _zone = zone;

        /// <summary>Every TXT query, in order.</summary>
        public ConcurrentQueue<(IPEndPoint Server, string Name)> TxtQueries { get; } = new();

        /// <summary>Every CNAME query, in order.</summary>
        public ConcurrentQueue<(IPEndPoint Server, string Name)> CnameQueries { get; } = new();

        /// <summary>
        /// Optional override: given (server, name, number of TXT queries so far for that server),
        /// return the TXT values, return null to answer from the zone, or throw to simulate an error.
        /// </summary>
        public Func<IPEndPoint, string, int, IReadOnlyList<string>> Behaviour { get; set; }

        private readonly ConcurrentDictionary<string, int> _counts = new();

        public Task<IReadOnlyList<string>> QueryTxtAsync(IPEndPoint server, string name, CancellationToken cancellationToken = default)
        {
            TxtQueries.Enqueue((server, name));
            var n = _counts.AddOrUpdate(server.ToString(), 1, (_, c) => c + 1);
            var overridden = Behaviour?.Invoke(server, name, n);
            return Task.FromResult(overridden ?? _zone.GetTxt(name));
        }

        public Task<string> QueryCnameAsync(IPEndPoint server, string name, CancellationToken cancellationToken = default)
        {
            CnameQueries.Enqueue((server, name));
            return Task.FromResult(_zone.Cnames.TryGetValue(DnsNames.Normalize(name), out var target) ? target : null);
        }

        public Task<IReadOnlyList<IPAddress>> GetAuthoritativeServersAsync(string domain, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<IPAddress>>(Array.Empty<IPAddress>());
    }

    /// <summary>
    /// Domain validator that writes to a <see cref="FakeDnsZone"/>. Its type name deliberately
    /// contains neither "rfc2136" nor "infoblox", to prove routing no longer depends on it.
    /// </summary>
    public class ZoneDomainValidator : IDomainValidator
    {
        private readonly FakeDnsZone _zone;

        public ZoneDomainValidator(FakeDnsZone zone) => _zone = zone;

        public bool StageSucceeds { get; set; } = true;
        /// <summary>When false, staging "succeeds" but the record never appears in DNS.</summary>
        public bool PublishToDns { get; set; } = true;
        public bool ThrowOnCleanup { get; set; }
        /// <summary>Called at cleanup time, e.g. to capture server state.</summary>
        public Action OnCleanup { get; set; }

        public List<(string Name, string Value)> Staged { get; } = new();
        public List<string> CleanedUp { get; } = new();

        public void Initialize(IDomainValidatorConfigProvider configProvider) { }

        public Task<DomainValidationResult> StageValidation(string recordName, string recordValue, CancellationToken cancellationToken)
        {
            Staged.Add((recordName, recordValue));
            if (StageSucceeds && PublishToDns)
                _zone.AddTxt(recordName, recordValue);
            return Task.FromResult(new DomainValidationResult
            {
                Success = StageSucceeds,
                ErrorMessage = StageSucceeds ? null : "stub staging failure"
            });
        }

        public Task<DomainValidationResult> CleanupValidation(string recordName, CancellationToken cancellationToken)
        {
            CleanedUp.Add(recordName);
            OnCleanup?.Invoke();
            if (ThrowOnCleanup)
                throw new InvalidOperationException("stub cleanup failure");
            _zone.RemoveTxt(recordName);
            return Task.FromResult(new DomainValidationResult { Success = true });
        }

        public Task ValidateConfiguration(Dictionary<string, object> config) => Task.CompletedTask;

        public Dictionary<string, PropertyConfigInfo> GetDomainValidatorAnnotations() => new();

        public string GetValidationType() => "dns-01";
    }

    /// <summary>
    /// Same as <see cref="ZoneDomainValidator"/>, but with "Infoblox" in its type name. Before
    /// 2.1.0 that name alone made the plugin skip DNS verification.
    /// </summary>
    public sealed class InfobloxNamedZoneValidator : ZoneDomainValidator
    {
        public InfobloxNamedZoneValidator(FakeDnsZone zone) : base(zone) { }
    }

    /// <summary>Delay function that records the requested waits and returns immediately.</summary>
    public sealed class RecordingDelay
    {
        public List<TimeSpan> Waits { get; } = new();

        public Task Delay(TimeSpan duration, CancellationToken cancellationToken)
        {
            lock (Waits) Waits.Add(duration);
            return Task.CompletedTask;
        }

        public TimeSpan Total
        {
            get { lock (Waits) return TimeSpan.FromTicks(Waits.Sum(w => w.Ticks)); }
        }
    }
}
