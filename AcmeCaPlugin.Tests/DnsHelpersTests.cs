using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using Keyfactor.Extensions.CAPlugin.Acme.Clients.DNS;
using Keyfactor.Extensions.CAPlugin.Acme.Tests.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Keyfactor.Extensions.CAPlugin.Acme.Tests
{
    /// <summary>
    /// DNS server selection, TXT verification and CNAME resolution, using a fake DNS client.
    /// No test here sends a real DNS query.
    /// </summary>
    public class DnsHelpersTests
    {
        private static readonly IPEndPoint ServerA = new IPEndPoint(IPAddress.Parse("10.0.0.1"), 53);
        private static readonly IPEndPoint ServerB = new IPEndPoint(IPAddress.Parse("10.0.0.2"), 53);

        private static Task<IPAddress[]> NoHostResolution(string host) =>
            throw new InvalidOperationException($"unexpected hostname resolution for {host}");

        #region DnsServerSelector.ParseEntries

        [Theory]
        [InlineData("10.3.10.37", "10.3.10.37", null, 53)]
        [InlineData("10.3.10.37:5353", "10.3.10.37", null, 5353)]
        [InlineData("fd00::53", "fd00::53", null, 53)]
        [InlineData("[fd00::53]", "fd00::53", null, 53)]
        [InlineData("[fd00::53]:5353", "fd00::53", null, 5353)]
        [InlineData("ns1.corp.local", null, "ns1.corp.local", 53)]
        [InlineData("ns1.corp.local.", null, "ns1.corp.local", 53)]
        [InlineData("dns-server:5300", null, "dns-server", 5300)]
        public void ParseEntries_AcceptsSupportedForms(string raw, string address, string host, int port)
        {
            var entry = Assert.Single(DnsServerSelector.ParseEntries(raw));
            Assert.Equal(address, entry.Address?.ToString());
            Assert.Equal(host, entry.HostName);
            Assert.Equal(port, entry.Port);
        }

        [Fact]
        public void ParseEntries_CommaSeparatedListWithSpaces()
        {
            var entries = DnsServerSelector.ParseEntries(" 10.0.0.1 , ns1.corp.local:5353,, [fd00::1]:53 ");
            Assert.Equal(new[] { "10.0.0.1", "ns1.corp.local:5353", "[fd00::1]:53" }, entries.Select(e => e.Raw));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("  ")]
        [InlineData(" , ")]
        public void ParseEntries_Empty_ReturnsNoEntries(string raw)
        {
            Assert.Empty(DnsServerSelector.ParseEntries(raw));
        }

        [Theory]
        [InlineData("10.0.0.1:0")]
        [InlineData("10.0.0.1:65536")]
        [InlineData("10.0.0.1:abc")]
        [InlineData("[fd00::1")]
        [InlineData("[not-ip]:53")]
        [InlineData("[fd00::1]x")]
        [InlineData("bad host")]
        [InlineData("-bad.example.com")]
        [InlineData("host:53:54")]
        [InlineData("999.999.999.999")]
        public void ParseEntries_InvalidEntry_ThrowsNamingIt(string raw)
        {
            var ex = Assert.Throws<ArgumentException>(() => DnsServerSelector.ParseEntries("10.0.0.9, " + raw));
            Assert.Contains($"'{raw.Trim()}'", ex.Message);
        }

        #endregion

        #region DnsServerSelector.SelectAsync / Validate

        [Fact]
        public async Task SelectAsync_AutoWithNothingConfigured_UsesPublicResolvers()
        {
            var selection = await DnsServerSelector.SelectAsync(DnsVerificationMode.Auto, "", NoHostResolution);
            Assert.False(selection.IsConfigured);
            Assert.Equal(DnsServerSelector.PublicResolvers, selection.Servers);
        }

        [Fact]
        public async Task SelectAsync_AutoWithServers_UsesOnlyConfiguredServers()
        {
            var selection = await DnsServerSelector.SelectAsync(DnsVerificationMode.Auto, "10.0.0.1, 10.0.0.2:5353", NoHostResolution);
            Assert.True(selection.IsConfigured);
            Assert.Equal(new[] { "10.0.0.1:53", "10.0.0.2:5353" }, selection.Servers.Select(s => s.ToString()));
        }

        [Fact]
        public async Task SelectAsync_InvalidServerInAuto_ThrowsInsteadOfFallingBack()
        {
            // Before 2.1.0 an unparseable value silently fell back to public resolvers.
            await Assert.ThrowsAsync<ArgumentException>(() =>
                DnsServerSelector.SelectAsync(DnsVerificationMode.Auto, "not a server!", NoHostResolution));
        }

        [Fact]
        public async Task SelectAsync_Hostname_IsResolvedAndPortKept()
        {
            var selection = await DnsServerSelector.SelectAsync(DnsVerificationMode.ConfiguredOnly, "ns1.corp.local:5353",
                host => Task.FromResult(new[] { IPAddress.Parse("10.1.1.1"), IPAddress.Parse("10.1.1.2") }));

            Assert.True(selection.IsConfigured);
            Assert.Equal(new[] { "10.1.1.1:5353", "10.1.1.2:5353" }, selection.Servers.Select(s => s.ToString()));
        }

        [Fact]
        public async Task SelectAsync_HostnameThatDoesNotResolve_ThrowsNamingEntry()
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DnsServerSelector.SelectAsync(DnsVerificationMode.Auto, "ns1.corp.local",
                    host => Task.FromResult(Array.Empty<IPAddress>())));
            Assert.Contains("ns1.corp.local", ex.Message);
        }

        [Fact]
        public async Task SelectAsync_HostnameResolverThrows_ThrowsNamingEntry()
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                DnsServerSelector.SelectAsync(DnsVerificationMode.Auto, "ns1.corp.local",
                    host => throw new System.Net.Sockets.SocketException()));
            Assert.Contains("ns1.corp.local", ex.Message);
        }

        [Fact]
        public async Task SelectAsync_DuplicateServers_AreRemoved()
        {
            var selection = await DnsServerSelector.SelectAsync(DnsVerificationMode.Auto, "10.0.0.1, ns.local",
                host => Task.FromResult(new[] { IPAddress.Parse("10.0.0.1") }));
            Assert.Single(selection.Servers);
        }

        [Fact]
        public async Task SelectAsync_ConfiguredOnlyWithNothingConfigured_Throws()
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                DnsServerSelector.SelectAsync(DnsVerificationMode.ConfiguredOnly, null, NoHostResolution));
        }

        [Fact]
        public async Task SelectAsync_PublicMode_IgnoresConfiguredServers()
        {
            var selection = await DnsServerSelector.SelectAsync(DnsVerificationMode.Public, "10.0.0.1", NoHostResolution);
            Assert.False(selection.IsConfigured);
            Assert.Equal(DnsServerSelector.PublicResolvers, selection.Servers);
        }

        [Fact]
        public void Validate_ReportsConfiguredOnlyWithoutServers_AndBadEntries()
        {
            Assert.Single(DnsServerSelector.Validate(DnsVerificationMode.ConfiguredOnly, ""));
            Assert.Single(DnsServerSelector.Validate(DnsVerificationMode.Auto, "10.0.0.1:99999"));
            Assert.Empty(DnsServerSelector.Validate(DnsVerificationMode.ConfiguredOnly, "ns1.corp.local"));
            Assert.Empty(DnsServerSelector.Validate(DnsVerificationMode.Auto, ""));
        }

        #endregion

        #region DnsVerificationHelper

        private static DnsVerificationHelper Verifier(FakeDnsQueryClient dns, bool configured, int attempts = 3, params IPEndPoint[] servers)
        {
            var selection = new DnsServerSelection(servers.Length > 0 ? servers : new[] { ServerA }, configured);
            return new DnsVerificationHelper(NullLogger.Instance, selection, attempts, TimeSpan.FromSeconds(5), dns);
        }

        private static EnrollmentBudget NoWait(RecordingDelay delay) => new EnrollmentBudget(null, null, delay.Delay);

        [Fact]
        public async Task Verify_RecordPresent_SucceedsOnFirstAttemptWithoutWaiting()
        {
            var zone = new FakeDnsZone();
            zone.AddTxt("_acme-challenge.example.com", "abc123");
            var delay = new RecordingDelay();

            var result = await Verifier(new FakeDnsQueryClient(zone), configured: true)
                .WaitForTxtRecordAsync("_acme-challenge.example.com.", "abc123", NoWait(delay));

            Assert.True(result.Succeeded);
            Assert.Single(result.Attempts);
            Assert.Empty(delay.Waits);
        }

        [Fact]
        public async Task Verify_ValueMustMatchExactly_CaseSensitive()
        {
            var zone = new FakeDnsZone();
            zone.AddTxt("_acme-challenge.example.com", "ABC123");
            zone.AddTxt("_acme-challenge.example.com", "other-value");

            var result = await Verifier(new FakeDnsQueryClient(zone), configured: true, attempts: 2)
                .WaitForTxtRecordAsync("_acme-challenge.example.com", "abc123", NoWait(new RecordingDelay()));

            Assert.False(result.Succeeded);
            Assert.All(result.Attempts.SelectMany(a => a.Checks), c => Assert.Equal(DnsCheckOutcome.Absent, c.Outcome));
        }

        [Fact]
        public async Task Verify_RecordAppearsOnThirdAttempt_WaitsIntervalBetweenAttempts()
        {
            var zone = new FakeDnsZone();
            var dns = new FakeDnsQueryClient(zone)
            {
                Behaviour = (server, name, n) => n >= 3 ? new[] { "abc123" } : Array.Empty<string>()
            };
            var delay = new RecordingDelay();

            var attempts = new List<DnsVerificationAttempt>();
            var result = await Verifier(dns, configured: true, attempts: 6)
                .WaitForTxtRecordAsync("_acme-challenge.example.com", "abc123", NoWait(delay), attempts.Add);

            Assert.True(result.Succeeded);
            Assert.Equal(3, result.Attempts.Count);
            Assert.Equal(3, attempts.Count);
            Assert.Equal(new[] { TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5) }, delay.Waits);
        }

        [Fact]
        public async Task Verify_NeverVisible_StopsAfterConfiguredAttempts()
        {
            var dns = new FakeDnsQueryClient(new FakeDnsZone());
            var delay = new RecordingDelay();

            var result = await Verifier(dns, configured: true, attempts: 4)
                .WaitForTxtRecordAsync("_acme-challenge.example.com", "abc123", NoWait(delay));

            Assert.False(result.Succeeded);
            Assert.Equal(4, result.Attempts.Count);
            Assert.Equal(3, delay.Waits.Count); // no wait after the last attempt
        }

        [Fact]
        public async Task Verify_ConfiguredServers_AllMustReturnValue()
        {
            var dns = new FakeDnsQueryClient(new FakeDnsZone())
            {
                // Server A has the record; server B never does.
                Behaviour = (server, name, n) => server.Equals(ServerA) ? new[] { "abc123" } : Array.Empty<string>()
            };

            var result = await Verifier(dns, configured: true, attempts: 2, ServerA, ServerB)
                .WaitForTxtRecordAsync("_acme-challenge.example.com", "abc123", NoWait(new RecordingDelay()));

            Assert.False(result.Succeeded);
            Assert.Equal(2, result.LastAttempt.Required);
            Assert.Equal(1, result.LastAttempt.FoundCount);
        }

        [Fact]
        public async Task Verify_PublicResolvers_ThreeOfSixAreEnough()
        {
            var servers = DnsServerSelector.PublicResolvers.ToArray();
            var dns = new FakeDnsQueryClient(new FakeDnsZone())
            {
                Behaviour = (server, name, n) => Array.IndexOf(servers, server) < 3 ? new[] { "abc123" } : Array.Empty<string>()
            };
            var selection = new DnsServerSelection(servers, isConfigured: false);
            var verifier = new DnsVerificationHelper(NullLogger.Instance, selection, 1, TimeSpan.Zero, dns);

            var result = await verifier.WaitForTxtRecordAsync("_acme-challenge.example.com", "abc123", NoWait(new RecordingDelay()));

            Assert.True(result.Succeeded);
            Assert.Equal(3, verifier.RequiredServers);
        }

        [Fact]
        public async Task Verify_ServerError_IsRecordedAndDoesNotCountAsFound()
        {
            var dns = new FakeDnsQueryClient(new FakeDnsZone())
            {
                Behaviour = (server, name, n) => throw new DnsQueryException("SERVFAIL")
            };

            var result = await Verifier(dns, configured: true, attempts: 1)
                .WaitForTxtRecordAsync("_acme-challenge.example.com", "abc123", NoWait(new RecordingDelay()));

            Assert.False(result.Succeeded);
            var check = Assert.Single(result.LastAttempt.Checks);
            Assert.Equal(DnsCheckOutcome.Error, check.Outcome);
            Assert.Contains("SERVFAIL", check.Error);
        }

        [Fact]
        public async Task Verify_OnlyConfiguredServersAreQueried()
        {
            var zone = new FakeDnsZone();
            zone.AddTxt("_acme-challenge.example.com", "abc123");
            var dns = new FakeDnsQueryClient(zone);

            await Verifier(dns, configured: true, attempts: 1, ServerA, ServerB)
                .WaitForTxtRecordAsync("_acme-challenge.example.com", "abc123", NoWait(new RecordingDelay()));

            Assert.All(dns.TxtQueries, q => Assert.Contains(q.Server, new[] { ServerA, ServerB }));
            Assert.DoesNotContain(dns.TxtQueries, q => DnsServerSelector.PublicResolvers.Contains(q.Server));
        }

        [Fact]
        public async Task Verify_BudgetTooSmallForNextInterval_ThrowsBudgetExceeded()
        {
            var dns = new FakeDnsQueryClient(new FakeDnsZone());
            var budget = new EnrollmentBudget(TimeSpan.FromSeconds(3), null, new RecordingDelay().Delay);

            var ex = await Assert.ThrowsAsync<EnrollmentBudgetExceededException>(() =>
                Verifier(dns, configured: true, attempts: 3)
                    .WaitForTxtRecordAsync("_acme-challenge.example.com", "abc123", budget));
            Assert.Contains("DnsCheck:", ex.Message);
        }

        [Fact]
        public void Verifier_NoServers_Throws()
        {
            Assert.Throws<ArgumentException>(() => new DnsVerificationHelper(NullLogger.Instance,
                new DnsServerSelection(Array.Empty<IPEndPoint>(), true), 1, TimeSpan.Zero));
        }

        #endregion

        #region CnameResolver

        [Fact]
        public async Task CnameResolver_NullOrEmpty_ReturnedUnchanged()
        {
            var resolver = new CnameResolver(NullLogger.Instance, new DnsServerSelection(new[] { ServerA }, true), new FakeDnsQueryClient(new FakeDnsZone()));
            Assert.Null(await resolver.ResolveChallengeTargetAsync(null));
            Assert.Equal(string.Empty, await resolver.ResolveChallengeTargetAsync(string.Empty));
        }

        [Fact]
        public async Task CnameResolver_FollowsChainUsingSelectedServers()
        {
            var zone = new FakeDnsZone();
            zone.Cnames["_acme-challenge.www.example.com"] = "hop.example.com.";
            zone.Cnames["hop.example.com"] = "val.validation.net.";
            var dns = new FakeDnsQueryClient(zone);
            var resolver = new CnameResolver(NullLogger.Instance, new DnsServerSelection(new[] { ServerA }, true), dns);

            var target = await resolver.ResolveChallengeTargetAsync("_acme-challenge.www.example.com");

            Assert.Equal("val.validation.net", target);
            Assert.All(dns.CnameQueries, q => Assert.Equal(ServerA, q.Server));
        }

        [Fact]
        public async Task CnameResolver_NoDelegation_ReturnsOriginal()
        {
            var resolver = new CnameResolver(NullLogger.Instance, new DnsServerSelection(new[] { ServerA }, true), new FakeDnsQueryClient(new FakeDnsZone()));
            Assert.Equal("_acme-challenge.example.com", await resolver.ResolveChallengeTargetAsync("_acme-challenge.example.com."));
        }

        [Fact]
        public async Task CnameResolver_Loop_StopsAtLastGoodName()
        {
            var zone = new FakeDnsZone();
            zone.Cnames["a.example.com"] = "b.example.com";
            zone.Cnames["b.example.com"] = "a.example.com";
            var resolver = new CnameResolver(NullLogger.Instance, new DnsServerSelection(new[] { ServerA }, true), new FakeDnsQueryClient(zone));

            Assert.Equal("b.example.com", await resolver.ResolveChallengeTargetAsync("a.example.com"));
        }

        #endregion

        #region EnrollmentSettings

        [Fact]
        public void Settings_Defaults_WhenNothingSet()
        {
            var s = EnrollmentSettings.FromConfig(new AcmeClientConfig());
            Assert.Equal(DnsVerificationMode.Auto, s.DnsVerificationMode);
            Assert.Equal(DnsVerificationFailureAction.Fail, s.DnsVerificationFailureAction);
            Assert.Equal(TimeSpan.FromSeconds(60), s.InitialPropagationDelay);
            Assert.Equal(6, s.DnsVerificationAttempts);
            Assert.Equal(TimeSpan.FromSeconds(5), s.DnsVerificationInterval);
            Assert.Equal(TimeSpan.FromSeconds(10), s.PostVerificationDelay);
            Assert.Equal(15, s.ChallengePollingAttempts);
            Assert.Equal(TimeSpan.FromSeconds(2), s.ChallengePollingInterval);
            Assert.Equal(30, s.OrderPollingAttempts);
            Assert.Equal(TimeSpan.FromSeconds(2), s.OrderPollingInterval);
            Assert.Null(s.EnrollmentTimeBudget);
            Assert.Empty(EnrollmentSettings.Validate(new AcmeClientConfig()));
        }

        [Fact]
        public void Settings_ParsedCaseInsensitively()
        {
            var s = EnrollmentSettings.FromConfig(new AcmeClientConfig
            {
                DnsVerificationMode = "configuredonly",
                DnsVerificationFailureAction = "SUBMIT",
                DnsVerificationAttempts = 2,
                PostVerificationDelaySeconds = 0,
                EnrollmentTimeBudgetSeconds = 90,
            });
            Assert.Equal(DnsVerificationMode.ConfiguredOnly, s.DnsVerificationMode);
            Assert.Equal(DnsVerificationFailureAction.Submit, s.DnsVerificationFailureAction);
            Assert.Equal(2, s.DnsVerificationAttempts);
            Assert.Equal(TimeSpan.Zero, s.PostVerificationDelay);
            Assert.Equal(TimeSpan.FromSeconds(90), s.EnrollmentTimeBudget);
        }

        [Fact]
        public void Settings_Validate_ReportsEachBadValue()
        {
            var problems = EnrollmentSettings.Validate(new AcmeClientConfig
            {
                DnsVerificationMode = "Sometimes",
                DnsVerificationFailureAction = "1",
                DnsVerificationAttempts = 0,
                ChallengePollingIntervalSeconds = -1,
                EnrollmentTimeBudgetSeconds = -5,
            });
            Assert.Equal(5, problems.Count);
            Assert.Contains(problems, p => p.Contains("DnsVerificationMode"));
            Assert.Contains(problems, p => p.Contains("DnsVerificationFailureAction"));
            Assert.Contains(problems, p => p.Contains("DnsVerificationAttempts"));
            Assert.Contains(problems, p => p.Contains("ChallengePollingIntervalSeconds"));
            Assert.Contains(problems, p => p.Contains("EnrollmentTimeBudgetSeconds"));
        }

        [Fact]
        public void Settings_JsonFromGateway_EmptyStringsMeanDefault()
        {
            var json = @"{ ""DnsVerificationAttempts"": """", ""DnsVerificationIntervalSeconds"": ""7"", ""EnrollmentTimeBudgetSeconds"": 0, ""DnsVerificationMode"": """" }";
            var config = Newtonsoft.Json.JsonConvert.DeserializeObject<AcmeClientConfig>(json);
            var s = EnrollmentSettings.FromConfig(config);
            Assert.Equal(6, s.DnsVerificationAttempts);
            Assert.Equal(TimeSpan.FromSeconds(7), s.DnsVerificationInterval);
            Assert.Null(s.EnrollmentTimeBudget);
            Assert.Equal(DnsVerificationMode.Auto, s.DnsVerificationMode);
        }

        [Theory]
        [InlineData(null, 60)]
        [InlineData("Auto", 60)]
        [InlineData("Public", 60)]
        [InlineData("ConfiguredOnly", 0)]
        [InlineData("configuredonly", 0)]
        public void Settings_InitialPropagationDelay_DefaultDependsOnMode(string mode, int expectedSeconds)
        {
            var s = EnrollmentSettings.FromConfig(new AcmeClientConfig { DnsVerificationMode = mode });
            Assert.Equal(TimeSpan.FromSeconds(expectedSeconds), s.InitialPropagationDelay);
        }

        [Theory]
        [InlineData("ConfiguredOnly", 60)]
        [InlineData("ConfiguredOnly", 15)]
        [InlineData("Auto", 0)]
        [InlineData("Public", 5)]
        public void Settings_InitialPropagationDelay_ExplicitValueAlwaysWins(string mode, int seconds)
        {
            var s = EnrollmentSettings.FromConfig(new AcmeClientConfig { DnsVerificationMode = mode, DnsPropagationDelaySeconds = seconds });
            Assert.Equal(TimeSpan.FromSeconds(seconds), s.InitialPropagationDelay);
        }

        [Fact]
        public void Settings_InitialPropagationDelay_NegativeIsReported_AndFallsBackToDefault()
        {
            var config = new AcmeClientConfig { DnsVerificationMode = "ConfiguredOnly", DnsPropagationDelaySeconds = -1 };

            Assert.Contains(EnrollmentSettings.Validate(config), p => p.Contains("DnsPropagationDelaySeconds") && p.Contains("-1"));
            Assert.Equal(TimeSpan.Zero, EnrollmentSettings.FromConfig(config).InitialPropagationDelay);
        }

        [Theory]
        [InlineData(@"{ ""DnsPropagationDelaySeconds"": """", ""DnsVerificationMode"": ""ConfiguredOnly"" }", 0)]
        [InlineData(@"{ ""DnsPropagationDelaySeconds"": """", ""DnsVerificationMode"": ""Auto"" }", 60)]
        [InlineData(@"{ ""DnsVerificationMode"": ""ConfiguredOnly"" }", 0)]
        [InlineData(@"{ ""DnsPropagationDelaySeconds"": ""60"", ""DnsVerificationMode"": ""ConfiguredOnly"" }", 60)]
        [InlineData(@"{ ""DnsPropagationDelaySeconds"": 60, ""DnsVerificationMode"": ""ConfiguredOnly"" }", 60)]
        [InlineData(@"{ }", 60)]
        public void Settings_JsonFromGateway_PropagationDelay(string json, int expectedSeconds)
        {
            // An existing CA saved before this change stores "60" or 60 and keeps it; only an empty
            // or missing value takes the mode-dependent default.
            var config = Newtonsoft.Json.JsonConvert.DeserializeObject<AcmeClientConfig>(json);
            Assert.Equal(TimeSpan.FromSeconds(expectedSeconds), EnrollmentSettings.FromConfig(config).InitialPropagationDelay);
        }

        #endregion

        #region EnrollmentBudget

        [Fact]
        public async Task Budget_Unlimited_AlwaysWaits()
        {
            var delay = new RecordingDelay();
            var budget = new EnrollmentBudget(null, null, delay.Delay);
            await budget.DelayAsync(TimeSpan.FromHours(1), "step");
            Assert.Single(delay.Waits);
        }

        [Fact]
        public async Task Budget_WaitPastLimit_ThrowsWithoutWaitingAndNamesStep()
        {
            var delay = new RecordingDelay();
            var budget = new EnrollmentBudget(TimeSpan.FromSeconds(30), null, delay.Delay);

            var ex = await Assert.ThrowsAsync<EnrollmentBudgetExceededException>(() =>
                budget.DelayAsync(TimeSpan.FromSeconds(31), "PostVerificationDelay"));

            Assert.Empty(delay.Waits);
            Assert.Contains("PostVerificationDelay", ex.Message);
            Assert.Contains("30s", ex.Message);
        }

        #endregion
    }
}
