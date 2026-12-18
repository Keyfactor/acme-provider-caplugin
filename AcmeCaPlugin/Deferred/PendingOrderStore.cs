using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using Newtonsoft.Json.Converters;

namespace Keyfactor.Extensions.CAPlugin.Acme.Deferred
{
    internal enum PendingOrderState
    {
        Created,
        Validating,
        Finalizing,
        Issued,
        Failed
    }

    /// <summary>A challenge record that was staged for a pending order.</summary>
    internal sealed class PendingStagedRecord
    {
        public string Domain { get; set; }
        public string RecordName { get; set; }

        /// <summary>The name the DNS validator was resolved on (domain, or CNAME target).</summary>
        public string ValidatorLookupName { get; set; }
    }

    /// <summary>
    /// Everything needed to finish an ACME order after <c>Enroll</c> has returned, and to report
    /// it through <c>Synchronize</c>. Holds public data only: no private keys, no challenge values.
    /// </summary>
    internal sealed class PendingOrderEntry
    {
        public int Version { get; set; } = 1;
        public string CaRequestId { get; set; }
        public string OrderUrl { get; set; }
        public string DirectoryUrl { get; set; }

        /// <summary>Base64 DER of the CSR the order is finalized with.</summary>
        public string Csr { get; set; }

        public string ProductId { get; set; }
        public string Subject { get; set; }
        public List<string> Identifiers { get; set; } = new List<string>();
        public DateTime CreatedAt { get; set; }

        /// <summary>After this, an unfinished order is marked failed.</summary>
        public DateTime Deadline { get; set; }

        /// <summary>
        /// True once <c>Enroll</c> has returned a pending status for this order. Only these are
        /// reported by sync; others are finished (or abandoned) by the original enrollment.
        /// </summary>
        public bool Pending { get; set; }

        [JsonConverter(typeof(StringEnumConverter))]
        public PendingOrderState State { get; set; }

        public List<PendingStagedRecord> StagedRecords { get; set; } = new List<PendingStagedRecord>();
        public string CertificatePem { get; set; }
        public string Error { get; set; }
        public DateTime? CompletedAt { get; set; }
        public DateTime? ReportedAt { get; set; }
        public string LastUpdatedBy { get; set; }

        [JsonIgnore]
        public bool IsFinal => State == PendingOrderState.Issued || State == PendingOrderState.Failed;
    }

    /// <summary>
    /// File-based store for pending orders, safe to share between Gateway replicas.
    ///
    /// Layout: <c>&lt;root&gt;/PendingOrders/&lt;directory-host&gt;/&lt;caRequestId&gt;.json</c>, with a
    /// <c>.lease</c> file next to each entry while some process is working on it.
    ///
    /// - Writes go to a temp file in the same directory and are renamed over the entry, so a
    ///   reader never sees a half-written file. Rename within one directory is atomic on local
    ///   disks and on NFS, which backs most ReadWriteMany Kubernetes volumes.
    /// - Leases use exclusive file creation and an expiry time instead of OS file locks, which
    ///   are unreliable on network filesystems. A replica that dies stops renewing its leases and
    ///   another replica's sync can take over once they expire. This assumes replica clocks agree
    ///   to within a small fraction of the lease duration (NTP).
    /// </summary>
    internal sealed class PendingOrderStore
    {
        public static readonly TimeSpan DefaultLeaseDuration = TimeSpan.FromMinutes(2);

        private static readonly JsonSerializerSettings JsonSettings = new JsonSerializerSettings
        {
            Formatting = Formatting.Indented,
            DateTimeZoneHandling = DateTimeZoneHandling.Utc
        };

        private readonly ILogger _logger;
        private readonly Func<DateTime> _utcNow;

        public PendingOrderStore(ILogger logger, string storageRoot, string directoryUrl, string ownerId,
            Func<DateTime> utcNow = null)
        {
            _logger = logger;
            _utcNow = utcNow ?? (() => DateTime.UtcNow);
            OwnerId = ownerId;
            Directory = Path.Combine(storageRoot, "PendingOrders", HostKey(directoryUrl));
        }

        /// <summary>Identifies this process in lease files: instance (pod) name, PID and a random suffix.</summary>
        public string OwnerId { get; }

        public string Directory { get; }

        public DateTime UtcNow => _utcNow();

        internal static string HostKey(string directoryUrl) =>
            new Uri(directoryUrl).Host.Replace(".", "-").ToLowerInvariant();

        internal static string NewOwnerId() =>
            $"{PluginStorage.InstanceName}/{Environment.ProcessId}/{Guid.NewGuid().ToString("N").Substring(0, 8)}";

        /// <summary>
        /// Creates the directory and writes and removes a probe file. Read-only root filesystems
        /// (common in Kubernetes) fail here, before any order depends on the store.
        /// </summary>
        public bool TryEnsureWritable(out string error)
        {
            try
            {
                System.IO.Directory.CreateDirectory(Directory);
                var probe = Path.Combine(Directory, $".probe-{Guid.NewGuid():N}");
                File.WriteAllText(probe, "probe");
                File.Delete(probe);
                error = null;
                return true;
            }
            catch (Exception ex)
            {
                error = $"{ex.GetType().Name}: {ex.Message}";
                return false;
            }
        }

        private static bool IsValidId(string id) =>
            !string.IsNullOrWhiteSpace(id) && id.All(c => char.IsLetterOrDigit(c) || c == '-' || c == '_');

        private string EntryPath(string id)
        {
            // CA request IDs are hex hashes; reject anything else so an ID can't escape the directory.
            if (!IsValidId(id))
                throw new ArgumentException($"Invalid CA request ID '{id}'", nameof(id));
            return Path.Combine(Directory, id + ".json");
        }

        private string LeasePath(string id) => Path.ChangeExtension(EntryPath(id), ".lease");

        public void Save(PendingOrderEntry entry)
        {
            entry.LastUpdatedBy = OwnerId;
            var path = EntryPath(entry.CaRequestId);
            System.IO.Directory.CreateDirectory(Directory);
            var temp = Path.Combine(Directory, $".{entry.CaRequestId}.{Guid.NewGuid():N}.tmp");
            File.WriteAllText(temp, JsonConvert.SerializeObject(entry, JsonSettings));
            ReplaceWithRetry(temp, path);
        }

        /// <summary>
        /// Renames <paramref name="temp"/> over <paramref name="path"/>. On Windows the replace fails
        /// while another handle has the target open without delete sharing (antivirus, backup, or
        /// another replica reading over SMB), so retry briefly before giving up.
        /// </summary>
        private static void ReplaceWithRetry(string temp, string path)
        {
            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    File.Move(temp, path, overwrite: true);
                    return;
                }
                catch (Exception ex) when ((ex is IOException || ex is UnauthorizedAccessException) && attempt < 10)
                {
                    System.Threading.Thread.Sleep(20 * attempt);
                }
                catch
                {
                    try { File.Delete(temp); } catch { }
                    throw;
                }
            }
        }

        /// <summary>Reads a file while allowing it to be replaced or deleted at the same time.</summary>
        private static string ReadShared(string path)
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd();
        }

        /// <summary>Loads an entry; null if it doesn't exist or can't be read (logged, never deleted).</summary>
        public PendingOrderEntry TryLoad(string id)
        {
            string path;
            try { path = EntryPath(id); }
            catch (ArgumentException) { return null; }

            if (!File.Exists(path))
                return null;
            try
            {
                return JsonConvert.DeserializeObject<PendingOrderEntry>(ReadShared(path), JsonSettings);
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Pending order file {Path} could not be read and was skipped. Inspect or remove it by hand.", path);
                return null;
            }
        }

        public IReadOnlyList<string> ListIds()
        {
            if (!System.IO.Directory.Exists(Directory))
                return Array.Empty<string>();
            return System.IO.Directory.EnumerateFiles(Directory, "*.json")
                .Select(Path.GetFileNameWithoutExtension)
                .Where(IsValidId)
                .OrderBy(id => id, StringComparer.Ordinal)
                .ToList();
        }

        public void Delete(string id)
        {
            TryDelete(EntryPath(id));
            TryDelete(LeasePath(id));
        }

        private void TryDelete(string path)
        {
            try { File.Delete(path); }
            catch (Exception ex) { _logger.LogWarning(ex, "Could not delete {Path}", path); }
        }

        /// <summary>
        /// Takes the lease on an entry, or returns null if another process holds an unexpired one.
        /// The caller must dispose the lease when done.
        /// </summary>
        public PendingOrderLease TryAcquireLease(string id, TimeSpan? duration = null)
        {
            var leasePath = LeasePath(id);
            var length = duration ?? DefaultLeaseDuration;
            System.IO.Directory.CreateDirectory(Directory);

            if (TryCreateLeaseFile(leasePath, length))
                return new PendingOrderLease(this, id, leasePath, length);

            var current = ReadLease(leasePath);
            if (current != null && current.Owner == OwnerId)
            {
                WriteLease(leasePath, length);
                return new PendingOrderLease(this, id, leasePath, length);
            }
            if (current != null && current.ExpiresAt > UtcNow)
                return null;

            // Expired (or unreadable): move it aside, then create ours. Renaming takes the stale
            // file away from every other contender at once; only one of them can then win the
            // exclusive create. A contender that read the old lease just before we replaced it
            // could still move ours aside -- the re-read below narrows that window, and the worst
            // case is two replicas advancing the same order, which ACME tolerates (duplicate polls,
            // a rejected second finalize).
            var again = ReadLease(leasePath);
            if (again != null && again.ExpiresAt > UtcNow && again.Owner != current?.Owner)
                return null;
            var aside = leasePath + $".{Guid.NewGuid():N}.stale";
            try { File.Move(leasePath, aside); }
            catch (FileNotFoundException) { }
            catch (IOException) { return null; }
            TryDelete(aside);

            if (TryCreateLeaseFile(leasePath, length))
            {
                _logger.LogInformation("Took over expired lease on pending order {Id} (previous owner {Owner})",
                    id, current?.Owner ?? "<unreadable>");
                return new PendingOrderLease(this, id, leasePath, length);
            }
            return null;
        }

        private sealed class LeaseInfo
        {
            public string Owner { get; set; }
            public DateTime ExpiresAt { get; set; }
        }

        private bool TryCreateLeaseFile(string path, TimeSpan length)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                using var writer = new StreamWriter(stream);
                writer.Write(JsonConvert.SerializeObject(new LeaseInfo { Owner = OwnerId, ExpiresAt = UtcNow + length }, JsonSettings));
                return true;
            }
            catch (IOException) when (File.Exists(path))
            {
                return false;
            }
        }

        private LeaseInfo ReadLease(string path)
        {
            try
            {
                return File.Exists(path)
                    ? JsonConvert.DeserializeObject<LeaseInfo>(ReadShared(path), JsonSettings)
                    : null;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private void WriteLease(string path, TimeSpan length)
        {
            var temp = path + $".{Guid.NewGuid():N}.tmp";
            File.WriteAllText(temp, JsonConvert.SerializeObject(new LeaseInfo { Owner = OwnerId, ExpiresAt = UtcNow + length }, JsonSettings));
            ReplaceWithRetry(temp, path);
        }

        /// <summary>Extends a lease we hold. Returns false if another process has taken it.</summary>
        internal bool Renew(string leasePath, TimeSpan length)
        {
            var current = ReadLease(leasePath);
            if (current == null || current.Owner != OwnerId)
                return false;
            WriteLease(leasePath, length);
            return true;
        }

        internal void Release(string leasePath)
        {
            var current = ReadLease(leasePath);
            if (current != null && current.Owner == OwnerId)
                TryDelete(leasePath);
        }

        /// <summary>True if some process other than this one holds an unexpired lease.</summary>
        public bool IsLeasedByOther(string id)
        {
            var current = ReadLease(LeasePath(id));
            return current != null && current.Owner != OwnerId && current.ExpiresAt > UtcNow;
        }
    }

    /// <summary>A held lease on a pending order. Renews itself in the background until disposed.</summary>
    internal sealed class PendingOrderLease : IDisposable
    {
        private readonly PendingOrderStore _store;
        private readonly string _path;
        private readonly TimeSpan _length;
        private System.Threading.Timer _timer;
        private int _disposed;

        internal PendingOrderLease(PendingOrderStore store, string id, string path, TimeSpan length)
        {
            _store = store;
            _path = path;
            _length = length;
            Id = id;
        }

        public string Id { get; }

        /// <summary>False once a renewal found that another process had taken the lease.</summary>
        public bool StillHeld { get; private set; } = true;

        /// <summary>Starts renewing the lease every third of its length, for long-running work.</summary>
        public PendingOrderLease KeepAlive()
        {
            var period = TimeSpan.FromTicks(Math.Max(TimeSpan.FromSeconds(1).Ticks, _length.Ticks / 3));
            _timer = new System.Threading.Timer(_ =>
            {
                try
                {
                    if (StillHeld && !_store.Renew(_path, _length))
                        StillHeld = false;
                }
                catch
                {
                    // Transient storage error: try again next period.
                }
            }, null, period, period);
            return this;
        }

        public void Dispose()
        {
            if (System.Threading.Interlocked.Exchange(ref _disposed, 1) == 1)
                return;
            _timer?.Dispose();
            try { _store.Release(_path); } catch { }
        }
    }
}
