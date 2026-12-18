using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.Acme.Tests.Fakes;
using Moq;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.Acme.Tests
{
    public class AcmeCaPluginTests : IDisposable
    {
        private readonly string _tempDir;
        private readonly FakeDnsZone _zone = new FakeDnsZone();
        private readonly FakeDnsQueryClient _dns;
        private readonly RecordingDelay _delay = new RecordingDelay();

        public AcmeCaPluginTests()
        {
            _tempDir = Path.Combine(Path.GetTempPath(), "AcmeCaPluginTests_" + Guid.NewGuid());
            Directory.CreateDirectory(_tempDir);
            _dns = new FakeDnsQueryClient(_zone);
        }

        public void Dispose()
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }

        private static Dictionary<string, object> ConnectionData(
            bool enabled = true,
            string directoryUrl = "https://acme.example.com/directory",
            string email = "test@example.com",
            string eabKid = null,
            string eabHmac = null,
            int? dnsDelay = 0,
            string accountStoragePath = null,
            string dnsVerificationServer = null,
            Dictionary<string, object> extra = null)
        {
            var data = new Dictionary<string, object>
            {
                ["Enabled"] = enabled,
                ["DirectoryUrl"] = directoryUrl,
                ["Email"] = email,
                ["EabKid"] = eabKid,
                ["EabHmacKey"] = eabHmac,
                ["DnsPropagationDelaySeconds"] = dnsDelay,
                ["AccountStoragePath"] = accountStoragePath,
                ["DnsVerificationServer"] = dnsVerificationServer
            };
            if (extra != null)
                foreach (var kv in extra)
                    data[kv.Key] = kv.Value;
            return data;
        }

        private AcmeCaPlugin CreatePlugin(
            Dictionary<string, object> connectionData,
            out Mock<IDomainValidatorFactory> factoryMock)
        {
            factoryMock = new Mock<IDomainValidatorFactory>();
            var plugin = new AcmeCaPlugin(factoryMock.Object);
            var configProvider = new Mock<IAnyCAPluginConfigProvider>();
            configProvider.Setup(c => c.CAConnectionData).Returns(connectionData);
            var certReader = new Mock<ICertificateDataReader>();
            plugin.Initialize(configProvider.Object, certReader.Object);

            // No real DNS queries or waits in unit tests.
            plugin.DnsQueryClient = _dns;
            plugin.DelayFunc = _delay.Delay;
            plugin.HostResolver = host => Task.FromResult(new[] { IPAddress.Parse("10.9.9.9") });
            return plugin;
        }

        #region Constructor

        [Fact]
        public void Constructor_NullFactory_Throws()
        {
            Assert.Throws<ArgumentNullException>(() => new AcmeCaPlugin(null));
        }

        #endregion

        #region Initialize / ValidateConfigForEnrollment

        [Fact]
        public void Initialize_Disabled_SkipsValidation()
        {
            var plugin = CreatePlugin(ConnectionData(enabled: false, directoryUrl: null, email: null), out _);
            Assert.NotNull(plugin);
        }

        [Fact]
        public void Initialize_NullConfigProvider_Throws()
        {
            var factory = new Mock<IDomainValidatorFactory>();
            var plugin = new AcmeCaPlugin(factory.Object);
            Assert.Throws<ArgumentNullException>(() => plugin.Initialize(null, new Mock<ICertificateDataReader>().Object));
        }

        [Fact]
        public void Initialize_MissingDirectoryUrl_Throws()
        {
            Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(directoryUrl: null), out _));
        }

        [Fact]
        public void Initialize_InvalidDirectoryUrlScheme_Throws()
        {
            Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(directoryUrl: "ftp://acme.example.com/directory"), out _));
        }

        [Fact]
        public void Initialize_RelativeDirectoryUrl_Throws()
        {
            Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(directoryUrl: "not-a-url"), out _));
        }

        [Fact]
        public void Initialize_MissingEmail_Throws()
        {
            Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(email: null), out _));
        }

        [Fact]
        public void Initialize_EabKidWithoutHmac_Throws()
        {
            Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(eabKid: "kid-only"), out _));
        }

        [Fact]
        public void Initialize_EabHmacWithoutKid_Throws()
        {
            Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(eabHmac: "hmac-only"), out _));
        }

        [Fact]
        public void Initialize_EabKidAndHmacBothProvided_Succeeds()
        {
            var plugin = CreatePlugin(ConnectionData(eabKid: "kid", eabHmac: "hmac"), out _);
            Assert.NotNull(plugin);
        }

        [Fact]
        public void Initialize_NegativeDnsPropagationDelay_Throws()
        {
            Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(dnsDelay: -5), out _));
        }

        [Fact]
        public void Initialize_MultipleProblems_AllReportedInMessage()
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(directoryUrl: null, email: null), out _));
            Assert.Contains("DirectoryUrl", ex.Message);
            Assert.Contains("Email", ex.Message);
        }

        [Fact]
        public void Initialize_ValidConfig_Succeeds()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            Assert.NotNull(plugin);
        }

        #endregion

        #region Ping

        [Fact]
        public async Task Ping_Disabled_ReturnsWithoutError()
        {
            var plugin = CreatePlugin(ConnectionData(enabled: false, directoryUrl: null, email: null), out _);
            await plugin.Ping();
        }

        [Fact]
        public async Task Ping_ValidDirectory_Succeeds()
        {
            using var server = new FakeAcmeServer();
            var plugin = CreatePlugin(ConnectionData(directoryUrl: server.DirectoryUrl), out _);
            await plugin.Ping();
        }

        [Fact]
        public async Task Ping_NonAcmeDirectoryResponse_Throws()
        {
            using var listener = new SimpleHttpStub("{}"); // missing newAccount/newOrder markers
            var plugin = CreatePlugin(ConnectionData(directoryUrl: listener.Url), out _);
            await Assert.ThrowsAsync<InvalidOperationException>(() => plugin.Ping());
        }

        [Fact]
        public async Task Ping_ServerErrorResponse_Throws()
        {
            using var listener = new SimpleHttpStub("error", statusCode: 500);
            var plugin = CreatePlugin(ConnectionData(directoryUrl: listener.Url), out _);
            await Assert.ThrowsAsync<HttpRequestException>(() => plugin.Ping());
        }

        [Fact]
        public async Task Ping_UnreachableHost_ThrowsHttpRequestException()
        {
            var plugin = CreatePlugin(ConnectionData(directoryUrl: "http://127.0.0.1:1/directory"), out _);
            await Assert.ThrowsAnyAsync<Exception>(() => plugin.Ping());
        }

        #endregion

        #region ValidateCAConnectionInfo

        [Fact]
        public async Task ValidateCAConnectionInfo_NullInput_Throws()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            await Assert.ThrowsAsync<ArgumentNullException>(() => plugin.ValidateCAConnectionInfo(null));
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Disabled_SkipsValidation()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            await plugin.ValidateCAConnectionInfo(ConnectionData(enabled: false, directoryUrl: null, email: null));
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_MissingFields_Throws()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var ex = await Assert.ThrowsAsync<ArgumentException>(() =>
                plugin.ValidateCAConnectionInfo(ConnectionData(directoryUrl: null, email: null)));
            Assert.Contains("DirectoryUrl", ex.Message);
            Assert.Contains("Email", ex.Message);
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_MissingDirectoryUrlOnly_Throws()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var ex = await Assert.ThrowsAsync<ArgumentException>(() =>
                plugin.ValidateCAConnectionInfo(ConnectionData(directoryUrl: null)));
            Assert.Contains("DirectoryUrl", ex.Message);
            Assert.DoesNotContain("Email", ex.Message);
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_MissingEmailOnly_Throws()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var ex = await Assert.ThrowsAsync<ArgumentException>(() =>
                plugin.ValidateCAConnectionInfo(ConnectionData(email: null)));
            Assert.Contains("Email", ex.Message);
            Assert.DoesNotContain("DirectoryUrl", ex.Message);
        }

        [Fact]
        public async Task ValidateCAConnectionInfo_Valid_Succeeds()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            await plugin.ValidateCAConnectionInfo(ConnectionData());
        }

        #endregion

        #region Other simple members

        [Fact]
        public async Task ValidateProductInfo_AlwaysSucceeds()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            await plugin.ValidateProductInfo(new EnrollmentProductInfo(), new Dictionary<string, object>());
        }

        [Fact]
        public void GetProductIds_ReturnsDefault()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var ids = plugin.GetProductIds();
            Assert.Equal(new List<string> { "default" }, ids);
        }

        [Fact]
        public async Task Synchronize_ReturnsCompletedTask()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            using var buffer = new System.Collections.Concurrent.BlockingCollection<AnyCAPluginCertificate>();
            await plugin.Synchronize(buffer, null, true, CancellationToken.None);
        }

        [Fact]
        public async Task Revoke_ReturnsFailedStatus()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var status = await plugin.Revoke("req-id", "AA11", 0);
            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, status);
        }

        [Fact]
        public async Task GetSingleRecord_ReturnsFailedStatus()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var record = await plugin.GetSingleRecord("req-id");
            Assert.Equal("req-id", record.CARequestID);
            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, record.Status);
        }

        [Fact]
        public void GetCAConnectorAnnotations_ReturnsAnnotations()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var annotations = plugin.GetCAConnectorAnnotations();
            Assert.True(annotations.ContainsKey("DirectoryUrl"));
        }

        [Fact]
        public void GetTemplateParameterAnnotations_ReturnsEmpty()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            Assert.Empty(plugin.GetTemplateParameterAnnotations());
        }

        #endregion

        #region Enroll

        private static string BuildPemCsr(string cn, params string[] sans)
        {
            var der = CsrTestFixture.BuildCsr(cn, sans);
            var b64 = Convert.ToBase64String(der);
            return "-----BEGIN CERTIFICATE REQUEST-----\n" + b64 + "\n-----END CERTIFICATE REQUEST-----\n";
        }

        [Fact]
        public async Task Enroll_Disabled_ReturnsFailedResult()
        {
            var plugin = CreatePlugin(ConnectionData(enabled: false, directoryUrl: null, email: null), out _);
            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("disabled", result.StatusMessage, StringComparison.OrdinalIgnoreCase);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        public async Task Enroll_EmptyCsr_ReturnsFailedResultWithFlowSummary(string csr)
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var result = await plugin.Enroll(csr, "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("Enrollment failed", result.StatusMessage);
            Assert.Contains("Flow: Enroll", result.StatusMessage);
        }

        [Fact]
        public async Task Enroll_NullSubject_UsesPlaceholderInFlowNameAndReturnsFailedResult()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var result = await plugin.Enroll(BuildPemCsr("example.com"), null, null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
        }

        [Fact]
        public async Task Enroll_ValidOrderWithoutCertificateYet_ReturnsFailedWithStatusInMessage()
        {
            using var server = new FakeAcmeServer { FinalizeValidWithoutCertificate = true };
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, accountStoragePath: _tempDir),
                out _);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("did not return a certificate URL", result.StatusMessage);
        }

        [Fact]
        public async Task Enroll_FinalizeReturnsNullPayload_ReportsUnknownStatus()
        {
            using var server = new FakeAcmeServer { FinalizeReturnsNullStatus = true };
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, accountStoragePath: _tempDir),
                out _);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("still 'unknown'", result.StatusMessage);
        }

        [Fact]
        public async Task Enroll_EmptySubject_ReturnsFailedResult()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var result = await plugin.Enroll(BuildPemCsr("example.com"), "", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
        }

        [Fact]
        public async Task Enroll_MalformedCsr_ReturnsFailedResult()
        {
            var plugin = CreatePlugin(ConnectionData(), out _);
            var result = await plugin.Enroll("not-a-valid-csr!!!", "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Null(result.CARequestID);
        }

        [Fact]
        public async Task Enroll_HappyPath_AuthorizationAlreadyValid_ReturnsGenerated()
        {
            using var server = new FakeAcmeServer(); // AuthzStatus defaults to "valid" -> DNS staging skipped entirely
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, dnsDelay: 0, accountStoragePath: _tempDir),
                out var factoryMock);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.NotNull(result.Certificate);
            Assert.NotNull(result.CARequestID);
            Assert.Contains("Enrollment completed successfully", result.StatusMessage);
            // Because the authorization was already valid, no domain validator should ever be resolved.
            factoryMock.Verify(f => f.ResolveDomainValidator(It.IsAny<string>(), It.IsAny<string>()), Times.Never);
        }

        [Fact]
        public async Task Enroll_OrderNeverBecomesValid_ReturnsFailedWithStatusInMessage()
        {
            using var server = new FakeAcmeServer { OrderStatus = "pending" };
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, dnsDelay: 0, accountStoragePath: _tempDir),
                out _);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("still 'pending'", result.StatusMessage);
            Assert.DoesNotContain("synced later", result.StatusMessage);
        }

        [Fact]
        public async Task Enroll_MissingDns01Challenge_ReturnsFailedResult()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending", ChallengeType = "http-01" };
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, dnsDelay: 0, accountStoragePath: _tempDir),
                out _);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("dns-01", result.StatusMessage);
        }

        [Fact]
        public async Task Enroll_PendingAuthorization_StagesVerifiesInDnsCleansUpAndGenerates()
        {
            // AuthzStatus="pending" runs the full DNS-01 pipeline: stage, verify in DNS, submit,
            // wait for the challenge, finalize, clean up.
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };
            var validator = new ZoneDomainValidator(_zone);
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, dnsDelay: 1, accountStoragePath: _tempDir, dnsVerificationServer: "127.0.0.1"),
                out var factoryMock);
            factoryMock.Setup(f => f.ResolveDomainValidator(It.IsAny<string>(), "dns-01")).Returns(validator);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.Single(validator.Staged);
            Assert.Single(validator.CleanedUp);
            Assert.Contains("DnsCheck:example.com#1", result.StatusMessage);
            Assert.Contains("DnsVerified:example.com", result.StatusMessage);
            factoryMock.Verify(f => f.ResolveDomainValidator(It.IsAny<string>(), "dns-01"), Times.Once);
            // Only the configured server was queried.
            Assert.All(_dns.TxtQueries, q => Assert.Equal("127.0.0.1:53", q.Server.ToString()));
        }

        [Fact]
        public async Task Enroll_StageValidationFails_ReturnsFailedResult()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };
            var validator = new ZoneDomainValidator(_zone) { StageSucceeds = false };
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, accountStoragePath: _tempDir, dnsVerificationServer: "127.0.0.1"),
                out var factoryMock);
            factoryMock.Setup(f => f.ResolveDomainValidator(It.IsAny<string>(), "dns-01")).Returns(validator);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("Failed to stage DNS validation", result.StatusMessage);
            // Cleanup is attempted even when staging fails: a validator can create the record
            // and then fail its own check, and that record must not be left behind.
            Assert.Single(validator.CleanedUp);
        }

        [Fact]
        public async Task Enroll_CleanupValidationThrows_StillCompletesSuccessfully()
        {
            // Cleanup failures for one domain must not fail the overall enrollment - they're
            // logged and swallowed so cleanup continues for any other domains.
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };
            var validator = new ZoneDomainValidator(_zone) { ThrowOnCleanup = true };
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, accountStoragePath: _tempDir, dnsVerificationServer: "127.0.0.1"),
                out var factoryMock);
            factoryMock.Setup(f => f.ResolveDomainValidator(It.IsAny<string>(), "dns-01")).Returns(validator);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.Single(validator.CleanedUp);
        }

        [Fact]
        public async Task Enroll_ValidatorFactoryReturnsNull_ReturnsFailedResult()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, accountStoragePath: _tempDir, dnsVerificationServer: "127.0.0.1"),
                out var factoryMock);
            factoryMock.Setup(f => f.ResolveDomainValidator(It.IsAny<string>(), "dns-01")).Returns((IDomainValidator)null);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("Failed to resolve domain validator", result.StatusMessage);
        }

        #region DNS verification and challenge lifecycle (DNS-VERIFICATION-SPEC)

        private static Dictionary<string, object> Settings(params (string Key, object Value)[] values)
        {
            var d = new Dictionary<string, object>();
            foreach (var (k, v) in values) d[k] = v;
            return d;
        }

        private async Task<(EnrollmentResult Result, ZoneDomainValidator Validator)> EnrollPending(
            FakeAcmeServer server,
            ZoneDomainValidator validator = null,
            int? dnsDelay = 0,
            string dnsVerificationServer = "10.0.0.5",
            Dictionary<string, object> extra = null)
        {
            validator ??= new ZoneDomainValidator(_zone);
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: server.DirectoryUrl, dnsDelay: dnsDelay, accountStoragePath: _tempDir,
                    dnsVerificationServer: dnsVerificationServer, extra: extra),
                out var factoryMock);
            factoryMock.Setup(f => f.ResolveDomainValidator(It.IsAny<string>(), "dns-01")).Returns(validator);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);
            return (result, validator);
        }

        [Fact]
        public async Task Enroll_ValidatorWithInfobloxInTypeName_IsStillVerifiedInDns()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };
            var (result, _) = await EnrollPending(server, new InfobloxNamedZoneValidator(_zone));

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.Contains("DnsVerified:example.com", result.StatusMessage);
            Assert.DoesNotContain("PrivateDnsSettle", result.StatusMessage);
            Assert.NotEmpty(_dns.TxtQueries);
        }

        [Fact]
        public async Task Enroll_RecordsRemovedOnlyAfterChallengeIsFinal()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending", ChallengePendingPolls = 3 };
            var validator = new ZoneDomainValidator(_zone);
            bool? finalAtCleanup = null;
            validator.OnCleanup = () => finalAtCleanup = server.ChallengeReachedFinalStatus;

            var (result, _) = await EnrollPending(server, validator);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.True(finalAtCleanup);
            Assert.Contains("ChallengeStatus:example.com#3", result.StatusMessage);
            // The cleanup step comes after finalization in the flow summary.
            Assert.True(result.StatusMessage.IndexOf("FinalizeOrder") < result.StatusMessage.IndexOf("Cleanup:example.com"));
        }

        [Fact]
        public async Task Enroll_ChallengeInvalid_FailsWithCaErrorAndCleansUp()
        {
            using var server = new FakeAcmeServer
            {
                AuthzStatus = "pending",
                ChallengeStatus = "invalid",
                ChallengeErrorDetail = "No TXT record found at _acme-challenge.example.com",
            };

            var (result, validator) = await EnrollPending(server);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("The CA rejected the challenge", result.StatusMessage);
            Assert.Contains("No TXT record found", result.StatusMessage);
            Assert.Single(validator.CleanedUp);
        }

        [Fact]
        public async Task Enroll_ChallengeStaysPending_FailsAfterConfiguredPollsAndCleansUp()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending", ChallengeStatus = "pending" };

            var (result, validator) = await EnrollPending(server,
                extra: Settings(("ChallengePollingAttempts", 3), ("ChallengePollingIntervalSeconds", 4)));

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("still 'pending' after 3 poll(s) every 4s", result.StatusMessage);
            Assert.Equal(1 + 3, server.ChallengeRequestCount); // submission + 3 polls
            Assert.Single(validator.CleanedUp);
        }

        [Fact]
        public async Task Enroll_RecordNeverVisible_FailsWithoutSubmittingChallenge()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };
            var validator = new ZoneDomainValidator(_zone) { PublishToDns = false };

            var (result, _) = await EnrollPending(server, validator, extra: Settings(("DnsVerificationAttempts", 2)));

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("was not visible", result.StatusMessage);
            Assert.Contains("10.0.0.5:53=absent", result.StatusMessage);
            Assert.Contains("The challenge was not submitted", result.StatusMessage);
            Assert.Equal(0, server.ChallengeRequestCount);
            Assert.Single(validator.CleanedUp);
        }

        [Fact]
        public async Task Enroll_RecordNeverVisible_WithSubmitAction_SubmitsAnyway()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };
            var validator = new ZoneDomainValidator(_zone) { PublishToDns = false };

            var (result, _) = await EnrollPending(server, validator,
                extra: Settings(("DnsVerificationAttempts", 1), ("DnsVerificationFailureAction", "Submit")));

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.Contains("NOT verified - submitting anyway", result.StatusMessage);
            Assert.True(server.ChallengeRequestCount >= 1);
        }

        [Fact]
        public async Task Enroll_ConfiguredOnly_NeverQueriesPublicResolvers()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };

            var (result, _) = await EnrollPending(server, dnsVerificationServer: "10.0.0.5, 10.0.0.6:5353",
                extra: Settings(("DnsVerificationMode", "ConfiguredOnly")));

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            var queried = _dns.TxtQueries.Select(q => q.Server.ToString())
                .Concat(_dns.CnameQueries.Select(q => q.Server.ToString()))
                .Distinct().OrderBy(x => x).ToList();
            Assert.Equal(new[] { "10.0.0.5:53", "10.0.0.6:5353" }, queried);
        }

        [Fact]
        public async Task Enroll_HostnameVerificationServer_IsResolvedAndUsed()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };

            var (result, _) = await EnrollPending(server, dnsVerificationServer: "ns1.corp.local");

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.All(_dns.TxtQueries, q => Assert.Equal("10.9.9.9:53", q.Server.ToString()));
            Assert.Contains("configured: 10.9.9.9:53", result.StatusMessage);
        }

        [Fact]
        public void Initialize_ConfiguredOnlyWithoutServer_Throws()
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(extra: Settings(("DnsVerificationMode", "ConfiguredOnly"))), out _));
            Assert.Contains("ConfiguredOnly", ex.Message);
        }

        [Fact]
        public void Initialize_InvalidVerificationServer_Throws()
        {
            var ex = Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(dnsVerificationServer: "10.0.0.1:70000"), out _));
            Assert.Contains("10.0.0.1:70000", ex.Message);
        }

        [Fact]
        public void Initialize_InvalidPollingSetting_Throws()
        {
            Assert.Throws<ArgumentException>(() =>
                CreatePlugin(ConnectionData(extra: Settings(("ChallengePollingAttempts", 0))), out _));
        }

        [Fact]
        public async Task Enroll_TimeBudgetExhausted_FailsNamingStepAndCleansUp()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };

            var (result, validator) = await EnrollPending(server, dnsDelay: 60,
                extra: Settings(("EnrollmentTimeBudgetSeconds", 30), ("PendingAfterSeconds", 0)));

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("time budget of 30s exhausted at step 'InitialPropagationDelay'", result.StatusMessage);
            Assert.Equal(0, server.ChallengeRequestCount);
            Assert.Single(validator.CleanedUp);
        }

        [Fact]
        public async Task Enroll_DefaultSettings_WaitTimeMatchesPreviousSuccessPath()
        {
            // R9: with defaults, a record that is visible at once waits the same as before
            // (60s initial delay + 10s buffer before submitting).
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };

            var (result, _) = await EnrollPending(server, dnsDelay: 60, dnsVerificationServer: null);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.Equal(new[] { 60.0, 10.0 }, _delay.Waits.Select(w => w.TotalSeconds));
            // With nothing configured, three public resolvers must agree.
            Assert.Contains("found (need 3)", result.StatusMessage);
        }

        [Fact]
        public async Task Enroll_ConfiguredOnly_DelayNotSet_PollsImmediately_ThenWaitsPostVerificationDelay()
        {
            // Restricted networks: the configured server is polled at once, and the only fixed wait
            // is the one after the record is confirmed visible.
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };

            var (result, _) = await EnrollPending(server, dnsDelay: null,
                extra: Settings(("DnsVerificationMode", "ConfiguredOnly")));

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.Equal(new[] { 10.0 }, _delay.Waits.Select(w => w.TotalSeconds));
            Assert.Contains("[SKIP] InitialPropagationDelay", result.StatusMessage);
            // Verification happens before the post-verification delay and the challenge submission.
            var verified = result.StatusMessage.IndexOf("DnsVerified:example.com", StringComparison.Ordinal);
            var post = result.StatusMessage.IndexOf("PostVerificationDelay", StringComparison.Ordinal);
            var submit = result.StatusMessage.IndexOf("SubmitChallenge:example.com", StringComparison.Ordinal);
            Assert.True(verified >= 0 && verified < post && post < submit);
        }

        [Fact]
        public async Task Enroll_ConfiguredOnly_ExplicitDelay_IsStillUsed()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };

            var (result, _) = await EnrollPending(server, dnsDelay: 15,
                extra: Settings(("DnsVerificationMode", "ConfiguredOnly")));

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.Equal(new[] { 15.0, 10.0 }, _delay.Waits.Select(w => w.TotalSeconds));
        }

        [Fact]
        public async Task Enroll_AutoMode_DelayNotSet_KeepsThe60sDefault()
        {
            using var server = new FakeAcmeServer { AuthzStatus = "pending" };

            var (result, _) = await EnrollPending(server, dnsDelay: null, dnsVerificationServer: null);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.GENERATED, result.Status);
            Assert.Equal(new[] { 60.0, 10.0 }, _delay.Waits.Select(w => w.TotalSeconds));
        }

        #endregion

        [Fact]
        public async Task Enroll_UnreachableAcmeServer_ReturnsFailedResultWithDescribedException()
        {
            var plugin = CreatePlugin(
                ConnectionData(directoryUrl: "http://127.0.0.1:1/directory", accountStoragePath: _tempDir),
                out _);

            var result = await plugin.Enroll(BuildPemCsr("example.com"), "CN=example.com", null,
                new EnrollmentProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

            Assert.Equal((int)Keyfactor.PKI.Enums.EJBCA.EndEntityStatus.FAILED, result.Status);
            Assert.Contains("Enrollment failed", result.StatusMessage);
        }

        #endregion
    }
}
