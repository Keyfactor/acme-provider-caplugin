using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.Acme.Deferred;
using Keyfactor.Extensions.CAPlugin.Acme.Tests.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;
using EndEntityStatus = Keyfactor.PKI.Enums.EJBCA.EndEntityStatus;

namespace Keyfactor.Extensions.CAPlugin.Acme.Tests
{
    /// <summary>Deferred issuance: pending enrollments finished in the background and delivered by sync.</summary>
    public class DeferredIssuanceTests : IDisposable
    {
        private readonly string _tempDir;
        private readonly FakeDnsZone _zone = new FakeDnsZone();
        private readonly FakeDnsQueryClient _dns;

        // Blocks the enrollment's waits until released, so the foreground times out first.
        private readonly TaskCompletionSource<bool> _gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        public DeferredIssuanceTests()
        {
            _tempDir = Path.Combine(Path.GetTempPath(), "DeferredIssuanceTests_" + Guid.NewGuid());
            Directory.CreateDirectory(_tempDir);
            _dns = new FakeDnsQueryClient(_zone);
        }

        public void Dispose()
        {
            _gate.TrySetResult(true);
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }

        #region Helpers

        private sealed class KeyedCsr
        {
            public string CsrPem;
            public byte[] CsrDer;
            public byte[] MatchingCertificate;
        }

        /// <summary>A CSR plus a self-signed certificate for the same key, as the CA would issue.</summary>
        private static KeyedCsr NewCsr(string cn = "example.com")
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var der = request.CreateSigningRequest();
            using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(30));
            return new KeyedCsr
            {
                CsrDer = der,
                CsrPem = "-----BEGIN CERTIFICATE REQUEST-----\n" + Convert.ToBase64String(der) + "\n-----END CERTIFICATE REQUEST-----\n",
                MatchingCertificate = System.Text.Encoding.ASCII.GetBytes(cert.ExportCertificatePem())
            };
        }

        private Dictionary<string, object> ConnectionData(FakeAcmeServer server, params (string Key, object Value)[] extra)
        {
            var data = new Dictionary<string, object>
            {
                ["Enabled"] = true,
                ["DirectoryUrl"] = server.DirectoryUrl,
                ["Email"] = "test@example.com",
                ["DnsPropagationDelaySeconds"] = 0,
                ["AccountStoragePath"] = _tempDir,
                ["DnsVerificationServer"] = "10.0.0.5"
            };
            foreach (var (k, v) in extra)
                data[k] = v;
            return data;
        }

        private AcmeCaPlugin CreatePlugin(Dictionary<string, object> connectionData, IDomainValidator validator, bool blockWaits)
        {
            var factory = new Mock<IDomainValidatorFactory>();
            factory.Setup(f => f.ResolveDomainValidator(It.IsAny<string>(), "dns-01")).Returns(validator);
            var plugin = new AcmeCaPlugin(factory.Object);
            var configProvider = new Mock<IAnyCAPluginConfigProvider>();
            configProvider.Setup(c => c.CAConnectionData).Returns(connectionData);
            plugin.Initialize(configProvider.Object, new Mock<ICertificateDataReader>().Object);

            plugin.DnsQueryClient = _dns;
            plugin.HostResolver = host => Task.FromResult(new[] { IPAddress.Parse("10.9.9.9") });
            if (blockWaits)
            {
                // Every wait in the enrollment blocks until the gate opens; the pending timer fires at once.
                plugin.DelayFunc = (d, ct) => _gate.Task;
                plugin.PendingDelay = d => Task.CompletedTask;
            }
            else
            {
                plugin.DelayFunc = (d, ct) => Task.CompletedTask;
            }
            return plugin;
        }

        private static Task<EnrollmentResult> Enroll(AcmeCaPlugin plugin, KeyedCsr csr) =>
            plugin.Enroll(csr.CsrPem, "CN=example.com", null, new EnrollmentProductInfo { ProductID = "acme-product" },
                RequestFormat.PKCS10, EnrollmentType.New);

        private PendingOrderStore Store(FakeAcmeServer server) =>
            new PendingOrderStore(NullLogger.Instance, _tempDir, server.DirectoryUrl, "test-reader");

        private static async Task<PendingOrderEntry> WaitForFinal(PendingOrderStore store, string id)
        {
            for (var i = 0; i < 200; i++)
            {
                var entry = store.TryLoad(id);
                // The worker also removes its lease when it is done.
                if (entry != null && entry.IsFinal && !File.Exists(Path.Combine(store.Directory, id + ".lease")))
                    return entry;
                await Task.Delay(50);
            }
            throw new TimeoutException($"Order {id} did not finish");
        }

        private static async Task<List<AnyCAPluginCertificate>> Sync(AcmeCaPlugin plugin, DateTime? lastSync = null, bool fullSync = false)
        {
            var buffer = new BlockingCollection<AnyCAPluginCertificate>();
            await plugin.Synchronize(buffer, lastSync, fullSync, CancellationToken.None);
            buffer.CompleteAdding();
            return buffer.ToList();
        }

        #endregion

        #region Enroll

        [Fact]
        public async Task Enroll_FinishesInTime_ReturnsCertificateAndLeavesNoStoreEntry()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer { AuthzStatus = "pending", CertificateBytes = csr.MatchingCertificate };
            var plugin = CreatePlugin(ConnectionData(server), new ZoneDomainValidator(_zone), blockWaits: false);

            var result = await Enroll(plugin, csr);

            Assert.Equal((int)EndEntityStatus.GENERATED, result.Status);
            Assert.Contains("DeferredIssuance", result.StatusMessage);
            Assert.Empty(Store(server).ListIds());
        }

        [Fact]
        public async Task Enroll_SlowOrder_ReturnsPending_ThenSyncDeliversCertificate()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer { AuthzStatus = "pending", CertificateBytes = csr.MatchingCertificate };
            var validator = new ZoneDomainValidator(_zone);
            var plugin = CreatePlugin(ConnectionData(server), validator, blockWaits: true);

            var result = await Enroll(plugin, csr);

            Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
            Assert.False(string.IsNullOrEmpty(result.CARequestID));
            Assert.Null(result.Certificate);
            Assert.Contains("returned as pending", result.StatusMessage);
            Assert.Contains("delivered by the next CA sync", result.StatusMessage);

            var store = Store(server);
            var stored = store.TryLoad(result.CARequestID);
            Assert.True(stored.Pending);
            Assert.False(stored.IsFinal);
            Assert.Equal("acme-product", stored.ProductId);
            Assert.Equal(Convert.ToBase64String(csr.CsrDer), stored.Csr);

            // Nothing to deliver while the worker is still running.
            Assert.Empty(await Sync(plugin));
            Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, (await plugin.GetSingleRecord(result.CARequestID)).Status);

            _gate.SetResult(true);
            var entry = await WaitForFinal(store, result.CARequestID);
            Assert.Equal(PendingOrderState.Issued, entry.State);
            Assert.Single(validator.CleanedUp);

            var records = await Sync(plugin);
            var record = Assert.Single(records);
            Assert.Equal(result.CARequestID, record.CARequestID);
            Assert.Equal((int)EndEntityStatus.GENERATED, record.Status);
            Assert.Equal("acme-product", record.ProductID);
            Assert.StartsWith("-----BEGIN CERTIFICATE-----", record.Certificate);

            var single = await plugin.GetSingleRecord(result.CARequestID);
            Assert.Equal((int)EndEntityStatus.GENERATED, single.Status);
            Assert.Equal(record.Certificate, single.Certificate);

            // Not repeated outside the incremental window, but repeated on a full sync.
            Assert.Empty(await Sync(plugin, lastSync: DateTime.UtcNow.AddHours(3)));
            Assert.Single(await Sync(plugin, lastSync: DateTime.UtcNow.AddHours(3), fullSync: true));
        }

        [Fact]
        public async Task Enroll_PendingThenChallengeInvalid_SyncReportsFailureOnce()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer
            {
                AuthzStatus = "pending",
                ChallengeStatus = "invalid",
                ChallengeErrorDetail = "No TXT record found",
                CertificateBytes = csr.MatchingCertificate
            };
            var validator = new ZoneDomainValidator(_zone);
            var plugin = CreatePlugin(ConnectionData(server), validator, blockWaits: true);

            var result = await Enroll(plugin, csr);
            Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);

            _gate.SetResult(true);
            var entry = await WaitForFinal(Store(server), result.CARequestID);
            Assert.Equal(PendingOrderState.Failed, entry.State);
            Assert.Contains("The CA rejected the challenge", entry.Error);
            Assert.Single(validator.CleanedUp);

            var record = Assert.Single(await Sync(plugin));
            Assert.Equal((int)EndEntityStatus.FAILED, record.Status);
            Assert.Empty(await Sync(plugin));
            Assert.Equal((int)EndEntityStatus.FAILED, (await plugin.GetSingleRecord(result.CARequestID)).Status);
        }

        [Fact]
        public async Task Enroll_PendingAfterZero_WaitsForCertificateAsBefore()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer { AuthzStatus = "pending", CertificateBytes = csr.MatchingCertificate };
            var plugin = CreatePlugin(ConnectionData(server, ("PendingAfterSeconds", 0)), new ZoneDomainValidator(_zone), blockWaits: false);

            var result = await Enroll(plugin, csr);

            Assert.Equal((int)EndEntityStatus.GENERATED, result.Status);
            Assert.DoesNotContain("DeferredIssuance", result.StatusMessage);
            Assert.False(Directory.Exists(Path.Combine(_tempDir, "PendingOrders", PendingOrderStore.HostKey(server.DirectoryUrl)))
                && Store(server).ListIds().Any());
        }

        [Fact]
        public void Initialize_PendingAfterAtCommandTimeout_IsRejected()
        {
            using var server = new FakeAcmeServer();
            var ex = Assert.ThrowsAny<Exception>(() =>
                CreatePlugin(ConnectionData(server, ("PendingAfterSeconds", 100)), new ZoneDomainValidator(_zone), blockWaits: false));
            Assert.Contains("PendingAfterSeconds must be less than 100", ex.Message);
        }

        #endregion

        #region Sync: resume and housekeeping

        private PendingOrderEntry SeedEntry(FakeAcmeServer server, KeyedCsr csr, Action<PendingOrderEntry> configure = null)
        {
            var orderUrl = server.BaseUrl + "order/1";
            var id = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(orderUrl))).Substring(0, 40).ToLowerInvariant();
            var entry = new PendingOrderEntry
            {
                CaRequestId = id,
                OrderUrl = orderUrl,
                DirectoryUrl = server.DirectoryUrl,
                Csr = Convert.ToBase64String(csr.CsrDer),
                ProductId = "acme-product",
                Subject = "CN=example.com",
                Identifiers = new List<string> { "example.com" },
                CreatedAt = DateTime.UtcNow.AddMinutes(-5),
                Deadline = DateTime.UtcNow.AddMinutes(55),
                Pending = true,
                State = PendingOrderState.Validating
            };
            configure?.Invoke(entry);
            Store(server).Save(entry);
            return entry;
        }

        [Fact]
        public async Task Sync_OrderWhoseWorkerWasLost_IsResumedAndDelivered()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer { OrderStatus = "ready", CertificateBytes = csr.MatchingCertificate };
            var validator = new ZoneDomainValidator(_zone);
            // As if the pod restarted after staging a record.
            var entry = SeedEntry(server, csr, e => e.StagedRecords.Add(new PendingStagedRecord
            {
                Domain = "example.com",
                RecordName = "_acme-challenge.example.com",
                ValidatorLookupName = "example.com"
            }));
            var plugin = CreatePlugin(ConnectionData(server), validator, blockWaits: false);

            var record = Assert.Single(await Sync(plugin));

            Assert.Equal(entry.CaRequestId, record.CARequestID);
            Assert.Equal((int)EndEntityStatus.GENERATED, record.Status);
            Assert.Contains("_acme-challenge.example.com", validator.CleanedUp);
            var stored = Store(server).TryLoad(entry.CaRequestId);
            Assert.Equal(PendingOrderState.Issued, stored.State);
            Assert.Empty(stored.StagedRecords);
            Assert.NotNull(stored.ReportedAt);
        }

        [Fact]
        public async Task Sync_CertificateForADifferentKey_IsNotDelivered()
        {
            var csr = NewCsr();
            var other = NewCsr();
            using var server = new FakeAcmeServer { OrderStatus = "ready", CertificateBytes = other.MatchingCertificate };
            var entry = SeedEntry(server, csr);
            var plugin = CreatePlugin(ConnectionData(server), new ZoneDomainValidator(_zone), blockWaits: false);

            var record = Assert.Single(await Sync(plugin));

            Assert.Equal((int)EndEntityStatus.FAILED, record.Status);
            Assert.Null(record.Certificate);
            Assert.Contains("does not match the CSR", Store(server).TryLoad(entry.CaRequestId).Error);
        }

        [Fact]
        public async Task Sync_PastDeadline_FailsAndCleansUp()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer { OrderStatus = "pending" };
            var validator = new ZoneDomainValidator(_zone);
            SeedEntry(server, csr, e =>
            {
                e.Deadline = DateTime.UtcNow.AddMinutes(-1);
                e.StagedRecords.Add(new PendingStagedRecord { Domain = "example.com", RecordName = "_acme-challenge.example.com", ValidatorLookupName = "example.com" });
            });
            var plugin = CreatePlugin(ConnectionData(server), validator, blockWaits: false);

            var record = Assert.Single(await Sync(plugin));

            Assert.Equal((int)EndEntityStatus.FAILED, record.Status);
            Assert.Contains("_acme-challenge.example.com", validator.CleanedUp);
            Assert.Equal(0, server.NewOrderCallCount);
        }

        [Fact]
        public async Task Sync_OrderUrlOnAnotherHost_IsNotUsed()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer();
            var entry = SeedEntry(server, csr, e => e.OrderUrl = "https://attacker.example/order/1");
            var plugin = CreatePlugin(ConnectionData(server), new ZoneDomainValidator(_zone), blockWaits: false);

            var record = Assert.Single(await Sync(plugin));

            Assert.Equal((int)EndEntityStatus.FAILED, record.Status);
            Assert.Contains("not on the configured ACME server", Store(server).TryLoad(entry.CaRequestId).Error);
        }

        [Fact]
        public async Task Sync_EntryThatNeverWentPending_IsRemovedAfterGrace()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer();
            var validator = new ZoneDomainValidator(_zone);
            var entry = SeedEntry(server, csr, e =>
            {
                e.Pending = false;
                e.CreatedAt = DateTime.UtcNow.AddMinutes(-10);
                e.StagedRecords.Add(new PendingStagedRecord { Domain = "example.com", RecordName = "_acme-challenge.example.com", ValidatorLookupName = "example.com" });
            });
            var plugin = CreatePlugin(ConnectionData(server), validator, blockWaits: false);

            Assert.Empty(await Sync(plugin));

            Assert.Null(Store(server).TryLoad(entry.CaRequestId));
            Assert.Contains("_acme-challenge.example.com", validator.CleanedUp);
        }

        [Fact]
        public async Task Sync_ReportedEntriesPastRetention_AreRemoved()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer();
            var entry = SeedEntry(server, csr, e =>
            {
                e.State = PendingOrderState.Failed;
                e.CompletedAt = DateTime.UtcNow.AddDays(-9);
                e.ReportedAt = DateTime.UtcNow.AddDays(-8);
            });
            var plugin = CreatePlugin(ConnectionData(server), new ZoneDomainValidator(_zone), blockWaits: false);

            Assert.Empty(await Sync(plugin));
            Assert.Null(Store(server).TryLoad(entry.CaRequestId));
        }

        [Fact]
        public async Task Sync_EntryLeasedByAnotherReplica_IsSkipped()
        {
            var csr = NewCsr();
            using var server = new FakeAcmeServer { OrderStatus = "ready", CertificateBytes = csr.MatchingCertificate };
            var entry = SeedEntry(server, csr);
            using var otherReplica = new PendingOrderStore(NullLogger.Instance, _tempDir, server.DirectoryUrl, "other-pod/1/abc")
                .TryAcquireLease(entry.CaRequestId);
            var plugin = CreatePlugin(ConnectionData(server), new ZoneDomainValidator(_zone), blockWaits: false);

            Assert.Empty(await Sync(plugin));
            Assert.Equal(PendingOrderState.Validating, Store(server).TryLoad(entry.CaRequestId).State);
        }

        [Fact]
        public async Task GetSingleRecord_UnknownId_ReturnsFailed()
        {
            using var server = new FakeAcmeServer();
            var plugin = CreatePlugin(ConnectionData(server), new ZoneDomainValidator(_zone), blockWaits: false);

            var record = await plugin.GetSingleRecord("0123456789abcdef");
            Assert.Equal((int)EndEntityStatus.FAILED, record.Status);
        }

        #endregion
    }

    public class PendingOrderStoreTests : IDisposable
    {
        private readonly string _root = Path.Combine(Path.GetTempPath(), "PendingOrderStoreTests_" + Guid.NewGuid());
        private DateTime _now = new DateTime(2026, 12, 18, 10, 0, 0, DateTimeKind.Utc);

        public void Dispose()
        {
            try { Directory.Delete(_root, recursive: true); } catch { }
        }

        private PendingOrderStore Store(string owner) =>
            new PendingOrderStore(NullLogger.Instance, _root, "https://acme.example.com/directory", owner, () => _now);

        [Fact]
        public void SaveAndLoad_RoundTrips_AndWritesNoTempFiles()
        {
            var store = Store("a");
            store.Save(new PendingOrderEntry { CaRequestId = "abc123", State = PendingOrderState.Issued, CertificatePem = "pem" });

            var loaded = store.TryLoad("abc123");
            Assert.Equal(PendingOrderState.Issued, loaded.State);
            Assert.Equal("pem", loaded.CertificatePem);
            Assert.Equal("a", loaded.LastUpdatedBy);
            Assert.Equal(new[] { "abc123" }, store.ListIds());
            Assert.Empty(Directory.GetFiles(store.Directory, "*.tmp"));
            Assert.EndsWith(Path.Combine("PendingOrders", "acme-example-com"), store.Directory);
        }

        [Fact]
        public void TryLoad_CorruptFile_ReturnsNullAndKeepsTheFile()
        {
            var store = Store("a");
            Directory.CreateDirectory(store.Directory);
            var path = Path.Combine(store.Directory, "abc123.json");
            File.WriteAllText(path, "{ not json");

            Assert.Null(store.TryLoad("abc123"));
            Assert.True(File.Exists(path));
        }

        [Fact]
        public void Ids_ThatCouldEscapeTheDirectory_AreRejected()
        {
            var store = Store("a");
            Assert.Null(store.TryLoad("../../etc/passwd"));
            Assert.Throws<ArgumentException>(() => store.Save(new PendingOrderEntry { CaRequestId = "..\\x" }));
        }

        [Fact]
        public void Lease_IsExclusiveUntilReleasedOrExpired()
        {
            var a = Store("pod-a");
            var b = Store("pod-b");

            var leaseA = a.TryAcquireLease("abc123", TimeSpan.FromMinutes(2));
            Assert.NotNull(leaseA);
            Assert.Null(b.TryAcquireLease("abc123"));
            Assert.True(b.IsLeasedByOther("abc123"));
            Assert.False(a.IsLeasedByOther("abc123"));

            leaseA.Dispose();
            var leaseB = b.TryAcquireLease("abc123");
            Assert.NotNull(leaseB);

            // pod-b dies without releasing; after expiry pod-a can take over.
            Assert.Null(a.TryAcquireLease("abc123"));
            _now = _now.AddMinutes(3);
            Assert.NotNull(a.TryAcquireLease("abc123"));
        }

        [Fact]
        public void TryEnsureWritable_PathIsAFile_ReportsTheError()
        {
            Directory.CreateDirectory(_root);
            var file = Path.Combine(_root, "not-a-directory");
            File.WriteAllText(file, "x");
            var store = new PendingOrderStore(NullLogger.Instance, file, "https://acme.example.com/directory", "a");

            Assert.False(store.TryEnsureWritable(out var error));
            Assert.False(string.IsNullOrEmpty(error));
        }
    }

    public class PluginStorageTests
    {
        private static Func<string, string> Env(params (string Name, string Value)[] vars)
        {
            var d = vars.ToDictionary(v => v.Name, v => v.Value);
            return name => d.TryGetValue(name, out var v) ? v : null;
        }

        [Fact]
        public void ResolveBasePath_SettingWins_ThenEnvironmentVariable_ThenDefault()
        {
            var env = Env((PluginStorage.StoragePathEnvVar, "/mnt/acme"));

            Assert.Equal(("/data/acme", PluginStorage.PathSource.Setting), PluginStorage.ResolveBasePath(" /data/acme ", env));
            Assert.Equal(("/mnt/acme", PluginStorage.PathSource.EnvironmentVariable), PluginStorage.ResolveBasePath(null, env));

            var (path, source) = PluginStorage.ResolveBasePath(null, Env());
            Assert.Equal(PluginStorage.PathSource.Default, source);
            Assert.EndsWith("AcmeAccounts", path);
        }

        [Fact]
        public void EphemeralStorageWarning_InKubernetesOnDefaultPath_NamesThePodAndTheFix()
        {
            var env = Env(("KUBERNETES_SERVICE_HOST", "10.0.0.1"), ("HOSTNAME", "anyca-gateway-7d9f-abcde"));

            var warning = PluginStorage.EphemeralStorageWarning("/app/AcmeAccounts", PluginStorage.PathSource.Default, env);

            Assert.Contains("Kubernetes pod 'anyca-gateway-7d9f-abcde'", warning);
            Assert.Contains("ReadWriteMany", warning);
            Assert.Contains(PluginStorage.StoragePathEnvVar, warning);
        }

        [Fact]
        public void EphemeralStorageWarning_NoneWhenPathIsConfiguredOrNotInAContainer()
        {
            var k8s = Env(("KUBERNETES_SERVICE_HOST", "10.0.0.1"));
            Assert.Null(PluginStorage.EphemeralStorageWarning("/mnt/acme", PluginStorage.PathSource.EnvironmentVariable, k8s));
            Assert.Null(PluginStorage.EphemeralStorageWarning("/mnt/acme", PluginStorage.PathSource.Setting, k8s));
            Assert.Null(PluginStorage.EphemeralStorageWarning(@"C:\Users\x\AppData\Roaming\AcmeAccounts", PluginStorage.PathSource.Default, Env()));
            Assert.NotNull(PluginStorage.EphemeralStorageWarning("/app/AcmeAccounts", PluginStorage.PathSource.Default,
                Env(("DOTNET_RUNNING_IN_CONTAINER", "true"))));
        }
    }
}
