// Copyright 2025 Keyfactor
// Licensed under the Apache License, Version 2.0
using ACMESharp.Authorizations;
using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.Acme.Clients.Acme;
using Keyfactor.Extensions.CAPlugin.Acme.Clients.DNS;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums.EJBCA;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Pkcs;
using System.Security.Cryptography;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Keyfactor.Extensions.CAPlugin.Acme
{
    /// <summary>
    /// HTTP message handler that logs all requests and responses for debugging ACME communication
    /// </summary>
    public class LoggingHandler : DelegatingHandler
    {
        public LoggingHandler(HttpMessageHandler innerHandler) : base(innerHandler) { }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // Add consistent user agent for all ACME requests
            request.Headers.UserAgent.TryParseAdd("KeyfactorAcmePlugin/1.0");

            // Log request details for debugging (consider removing in production for security)
            var body = request.Content != null ? await request.Content.ReadAsStringAsync() : "<empty>";
            Console.WriteLine($"REQUEST: {request.Method} {request.RequestUri}");
            Console.WriteLine($"HEADERS: {request.Headers}");
            Console.WriteLine($"BODY: {body}");

            var response = await base.SendAsync(request, cancellationToken);

            // Log response details for debugging
            Console.WriteLine($"RESPONSE: {response.StatusCode}");
            var respContent = await response.Content.ReadAsStringAsync();
            Console.WriteLine($"RESPONSE BODY: {respContent}");

            return response;
        }
    }

    /// <summary>
    /// Keyfactor CA Plugin implementation for ACME (Automatic Certificate Management Environment) protocol
    /// Handles certificate enrollment via ACME-compliant Certificate Authorities like Let's Encrypt
    /// </summary>
    public class AcmeCaPlugin : IAnyCAPlugin
    {
        private static readonly ILogger _logger = LogHandler.GetClassLogger<AcmeCaPlugin>();
        private IAnyCAPluginConfigProvider Config { get; set; }
        private readonly IDomainValidatorFactory _validatorFactory;
        private AcmeClientConfig _config;

        // Test hooks (internal; set only by the unit tests). Null means the real implementation.
        internal IDnsQueryClient DnsQueryClient { get; set; }
        internal Func<string, Task<System.Net.IPAddress[]>> HostResolver { get; set; }
        internal Func<TimeSpan, CancellationToken, Task> DelayFunc { get; set; }

        // Constants for better maintainability
        private const string DEFAULT_PRODUCT_ID = "default";
        private const string DNS_CHALLENGE_TYPE = "dns-01";
        private const int DNS_PROPAGATION_DELAY_SECONDS = 30;
        private const string USER_AGENT = "KeyfactorAcmePlugin/1.0";

        /// <summary>
        /// Constructor requires domain validator factory for plugin-based DNS providers
        /// </summary>
        /// <param name="validatorFactory">Factory to resolve domain validators from plugins (Required)</param>
        public AcmeCaPlugin(IDomainValidatorFactory validatorFactory)
        {
            _validatorFactory = validatorFactory ?? throw new ArgumentNullException(nameof(validatorFactory),
                "IDomainValidatorFactory is required. DNS providers are now externalized as plugins.");
        }

        /// <summary>
        /// Initialize the plugin with configuration and certificate data reader
        /// </summary>
        public void Initialize(IAnyCAPluginConfigProvider configProvider, ICertificateDataReader certificateDataReader)
        {
            _logger.MethodEntry();
            Config = configProvider ?? throw new ArgumentNullException(nameof(configProvider));

            _config = GetConfig();
            _logger.LogTrace("Enabled: {Enabled}", _config.Enabled);

            if (!_config.Enabled)
            {
                _logger.LogWarning("The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping config validation...");
                _logger.MethodExit();
                return;
            }

            // Validate that factory is available - validators will be resolved per-domain during enrollment
            if (_validatorFactory == null)
            {
                var errorMsg = "IDomainValidatorFactory is required. DNS providers are now loaded as external plugins. " +
                    "Ensure the Keyfactor platform is configured to inject the factory.";
                _logger.LogError(errorMsg);
                throw new InvalidOperationException(errorMsg);
            }

            ValidateConfigForEnrollment(_config);

            _logger.LogInformation("IDomainValidatorFactory available - domain validators will be resolved per-domain during enrollment");

            _logger.MethodExit();
        }

        /// <summary>
        /// Fail-fast configuration sanity checks that run at Initialize time (when the connector is Enabled)
        /// so operators see problems during save instead of on first enrollment attempt.
        /// </summary>
        private static void ValidateConfigForEnrollment(AcmeClientConfig config)
        {
            var problems = new List<string>();

            if (string.IsNullOrWhiteSpace(config.DirectoryUrl))
            {
                problems.Add($"{nameof(AcmeClientConfig.DirectoryUrl)} is required.");
            }
            else if (!Uri.TryCreate(config.DirectoryUrl, UriKind.Absolute, out var uri) ||
                     (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            {
                problems.Add($"{nameof(AcmeClientConfig.DirectoryUrl)} must be an absolute http(s) URL (got '{config.DirectoryUrl}').");
            }

            if (string.IsNullOrWhiteSpace(config.Email))
            {
                problems.Add($"{nameof(AcmeClientConfig.Email)} is required for ACME account registration.");
            }

            // EAB credentials must be supplied as a pair (or not at all)
            var hasKid = !string.IsNullOrWhiteSpace(config.EabKid);
            var hasHmac = !string.IsNullOrWhiteSpace(config.EabHmacKey);
            if (hasKid != hasHmac)
            {
                problems.Add($"{nameof(AcmeClientConfig.EabKid)} and {nameof(AcmeClientConfig.EabHmacKey)} must both be provided together, or neither.");
            }

            if (config.DnsPropagationDelaySeconds < 0)
            {
                problems.Add($"{nameof(AcmeClientConfig.DnsPropagationDelaySeconds)} must be >= 0 (got {config.DnsPropagationDelaySeconds}).");
            }

            problems.AddRange(ValidateDnsSettings(config));

            if (problems.Count > 0)
            {
                var joined = string.Join(" ", problems);
                _logger.LogError("Configuration validation failed: {Problems}", joined);
                throw new ArgumentException($"ACME CA connector configuration is invalid: {joined}");
            }
        }

        /// <summary>
        /// Checks the DNS verification and polling settings, including the syntax of
        /// DnsVerificationServer (hostnames are resolved later, at enrollment).
        /// </summary>
        private static List<string> ValidateDnsSettings(AcmeClientConfig config)
        {
            var problems = EnrollmentSettings.Validate(config);
            var mode = EnrollmentSettings.FromConfig(config).DnsVerificationMode;
            problems.AddRange(DnsServerSelector.Validate(mode, config.DnsVerificationServer));
            return problems;
        }

        /// <summary>
        /// Simple implementation of IDomainValidatorConfigProvider to pass configuration to plugins
        /// </summary>
        private class DomainValidatorConfigProvider : IDomainValidatorConfigProvider
        {
            public Dictionary<string, object> DomainValidationConfiguration { get; }

            public DomainValidatorConfigProvider(Dictionary<string, object> config)
            {
                DomainValidationConfiguration = config ?? new Dictionary<string, object>();
            }
        }

        /// <summary>
        /// Health check method - currently no-op for ACME
        /// </summary>
        /// <summary>
        /// Health check method - pings the ACME directory endpoint to verify connectivity
        /// </summary>
        public async Task Ping()
        {
            _logger.MethodEntry();
            if (!_config.Enabled)
            {
                _logger.LogWarning("The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping connectivity test...");
                _logger.MethodExit();
                return;
            }

            HttpClient httpClient = null;
            try
            {
                var config = GetConfig();

                // Create HTTP client for ping operation
                var handler = new HttpClientHandler();
                httpClient = new HttpClient(handler)
                {
                    Timeout = TimeSpan.FromSeconds(30) // Set reasonable timeout for ping
                };
                httpClient.DefaultRequestHeaders.UserAgent.TryParseAdd(USER_AGENT);

                _logger.LogInformation("Pinging ACME directory at: {DirectoryUrl}", config.DirectoryUrl);

                // Attempt to fetch the ACME directory
                var response = await httpClient.GetAsync(config.DirectoryUrl);

                if (response.IsSuccessStatusCode)
                {
                    var content = await response.Content.ReadAsStringAsync();

                    // Verify it's a valid ACME directory by checking for required endpoints
                    if (content.Contains("newAccount") && content.Contains("newOrder"))
                    {
                        _logger.LogInformation("ACME directory ping successful - valid directory response received");
                    }
                    else
                    {
                        _logger.LogWarning("ACME directory responded but may not be a valid ACME directory");
                        throw new InvalidOperationException("Directory response does not contain required ACME endpoints");
                    }
                }
                else
                {
                    var errorContent = await response.Content.ReadAsStringAsync();
                    _logger.LogError("ACME directory ping failed with status: {StatusCode}, Content: {Content}",
                        response.StatusCode, errorContent);
                    throw new HttpRequestException($"Directory ping failed: {response.StatusCode} - {response.ReasonPhrase}");
                }
            }
            catch (TaskCanceledException ex) when (ex.InnerException is TimeoutException)
            {
                _logger.LogError("ACME directory ping timed out");
                throw new TimeoutException("ACME directory ping timed out", ex);
            }
            catch (HttpRequestException ex)
            {
                _logger.LogError(ex, "HTTP error during ACME directory ping");
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error during ACME directory ping");
                throw;
            }
            finally
            {
                httpClient?.Dispose();
                _logger.MethodExit();
            }
        }

        /// <summary>
        /// Validates required connection information for ACME CA
        /// </summary>
        public Task ValidateCAConnectionInfo(Dictionary<string, object> connectionInfo)
        {
            _logger.MethodEntry();

            if (connectionInfo == null)
                throw new ArgumentNullException(nameof(connectionInfo));

            var rawData = JsonConvert.SerializeObject(connectionInfo);
            var config = JsonConvert.DeserializeObject<AcmeClientConfig>(rawData);

            if (config != null && !config.Enabled)
            {
                _logger.LogWarning("The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping config validation...");
                _logger.MethodExit();
                return Task.CompletedTask;
            }

            // Validate required configuration fields
            var missingFields = new List<string>();
            if (string.IsNullOrWhiteSpace(config?.DirectoryUrl))
                missingFields.Add(nameof(AcmeClientConfig.DirectoryUrl));
            if (string.IsNullOrWhiteSpace(config?.Email))
                missingFields.Add(nameof(AcmeClientConfig.Email));

            if (missingFields.Count > 0)
                throw new ArgumentException($"Missing required fields: {string.Join(", ", missingFields)}");

            var dnsProblems = ValidateDnsSettings(config);
            if (dnsProblems.Count > 0)
                throw new ArgumentException($"ACME CA connector configuration is invalid: {string.Join(" ", dnsProblems)}");

            _logger.MethodExit();
            return Task.CompletedTask;
        }

        /// <summary>
        /// Validates product information - currently no validation needed for ACME
        /// </summary>
        public Task ValidateProductInfo(EnrollmentProductInfo productInfo, Dictionary<string, object> connectionInfo)
        {
            _logger.MethodEntry();
            _logger.MethodExit();
            return Task.CompletedTask;
        }

        /// <summary>
        /// Returns available product IDs - ACME typically has one default product
        /// </summary>
        public List<string> GetProductIds()
        {
            _logger.MethodEntry();
            _logger.MethodExit();
            return new List<string> { DEFAULT_PRODUCT_ID };
        }

        /// <summary>
        /// Synchronization not supported by ACME protocol as certificates are managed externally
        /// </summary>
        public Task Synchronize(
            System.Collections.Concurrent.BlockingCollection<AnyCAPluginCertificate> blockingBuffer,
            DateTime? lastSync,
            bool fullSync,
            CancellationToken cancelToken)
        {
            _logger.MethodEntry();
            _logger.MethodEntry();
            _logger.LogWarning("Certificate sync is not supported by standard ACME protocol");
            _logger.MethodExit();
            return Task.CompletedTask;
        }



        /// <summary>
        /// Main certificate enrollment method using ACME protocol
        /// </summary>
        public async Task<EnrollmentResult> Enroll(
            string csr,
            string subject,
            Dictionary<string, string[]> san,
            EnrollmentProductInfo productInfo,
            RequestFormat requestFormat,
            EnrollmentType enrollmentType)
        {
            _logger.MethodEntry();

            var enrollClock = System.Diagnostics.Stopwatch.StartNew();
            using var flow = new FlowLogger(_logger, $"Enroll:{subject ?? "<null-subject>"}");
            HttpClient httpClient = null;
            string orderIdentifier = null;

            try
            {
                if (!_config.Enabled)
                {
                    flow.Fail("EnabledCheck", "CA connector is disabled");
                    _logger.LogWarning("The CA is currently in the Disabled state. It must be Enabled to perform operations. Enrollment rejected.");
                    return new EnrollmentResult
                    {
                        Status = (int)EndEntityStatus.FAILED,
                        StatusMessage = $"CA connector is disabled. Enable it in the CA configuration to perform enrollments.\n\n{flow.GetSummary()}"
                    };
                }

                flow.Step("ValidateInput", () =>
                {
                    if (string.IsNullOrWhiteSpace(csr))
                        throw new ArgumentException("CSR cannot be null or empty", nameof(csr));
                    if (string.IsNullOrWhiteSpace(subject))
                        throw new ArgumentException("Subject cannot be null or empty", nameof(subject));
                }, detail: subject);

                csr = flow.Step("FormatCsr", () => FormatCsrToSingleLine(csr));

                var config = flow.Step("LoadConfig", () => GetConfig(), detail: _config.DirectoryUrl);
                var settings = EnrollmentSettings.FromConfig(config);
                var budget = new EnrollmentBudget(settings.EnrollmentTimeBudget, enrollClock, DelayFunc);
                if (settings.EnrollmentTimeBudget is TimeSpan limit)
                    flow.Step("TimeBudget", detail: $"{limit.TotalSeconds:0}s");

                httpClient = flow.Step("CreateHttpClient", () =>
                {
                    var handler = new LoggingHandler(new HttpClientHandler());
                    var c = new HttpClient(handler);
                    c.DefaultRequestHeaders.UserAgent.TryParseAdd(USER_AGENT);
                    return c;
                });

                var (protocolClient, accountDetails, signer) = await flow.StepAsync("InitAcmeAccount",
                    async () =>
                    {
                        var clientManager = new AcmeClientManager(_logger, config, httpClient);
                        return await clientManager.CreateClientAsync();
                    },
                    detail: config.DirectoryUrl);

                var acmeClient = flow.Step("CreateAcmeClient", () => new AcmeClient(_logger, config, httpClient, protocolClient.Directory,
                    new Clients.Acme.Account(accountDetails, signer)));

                var csrBytes = flow.Step("DecodeCsr", () => Convert.FromBase64String(csr));

                var identifiers = flow.Step("ExtractDomainsFromCsr", () => ExtractDomainsFromCsr(csrBytes),
                    detail: $"will be populated per-step");

                var order = await flow.StepAsync("CreateOrder",
                    async () => await acmeClient.CreateOrderAsync(identifiers, null),
                    detail: $"{identifiers.Count} identifier(s)");

                _logger.LogInformation("Order created. OrderUrl: {OrderUrl}, Status: {Status}",
                    order.OrderUrl, order.Payload?.Status);

                orderIdentifier = flow.Step("ExtractOrderIdentifier", () => ExtractOrderIdentifier(order.OrderUrl));

                // Records stay in DNS until the challenges are final and the order is finalized,
                // and are removed on every path, including failures.
                var staged = new List<StagedRecord>();
                try
                {
                    await ProcessAuthorizations(acmeClient, order, config, settings, budget, flow, staged);

                    order = await flow.StepAsync("FinalizeOrder",
                        async () => await acmeClient.FinalizeOrderAsync(order, csrBytes, budget),
                        detail: order.OrderUrl);
                }
                finally
                {
                    await CleanupStagedRecords(staged, flow);
                }

                if (order.Payload?.Status == "valid" && !string.IsNullOrEmpty(order.Payload.Certificate))
                {
                    var certBytes = await flow.StepAsync("DownloadCertificate",
                        async () => await acmeClient.GetCertificateAsync(order));

                    var certPem = flow.Step("EncodeCertificateToPem", () => EncodeToPem(certBytes, "CERTIFICATE"),
                        detail: $"{certBytes?.Length ?? 0} bytes");

                    _logger.LogInformation("✅ Enrollment completed successfully. OrderUrl: {OrderUrl}, CARequestID: {OrderId}, Status: GENERATED",
                        order.OrderUrl, orderIdentifier);

                    return new EnrollmentResult
                    {
                        CARequestID = orderIdentifier,
                        Certificate = certPem,
                        Status = (int)EndEntityStatus.GENERATED,
                        StatusMessage = $"Enrollment completed successfully for {subject}.\n\n{flow.GetSummary()}"
                    };
                }
                else
                {
                    var status = order.Payload?.Status ?? "unknown";
                    var waited = settings.OrderPollingAttempts * settings.OrderPollingInterval.TotalSeconds;
                    flow.Fail("CertificateNotReady", $"Order status: {status}");
                    // This plugin issues synchronously: Synchronize and GetSingleRecord are not
                    // supported, so an order that isn't ready now will not be picked up later.
                    _logger.LogWarning("Order not ready after waiting about {Seconds}s; the enrollment has failed and will not be retried automatically. OrderUrl: {OrderUrl}, CARequestID: {OrderId}, Status: {Status}",
                        waited, order.OrderUrl, orderIdentifier, status);
                    var reason = status == AcmeClient.OrderValid
                        ? "The order is valid, but the CA did not return a certificate URL, so no certificate was retrieved."
                        : $"The order was still '{status}' after waiting about {waited:0}s, so no certificate was issued.";
                    return new EnrollmentResult
                    {
                        CARequestID = orderIdentifier,
                        Status = (int)EndEntityStatus.FAILED,
                        StatusMessage = $"{reason} " +
                            $"Retry the enrollment, or increase OrderPollingAttempts or OrderPollingIntervalSeconds if the CA needs longer.\n\n{flow.GetSummary()}"
                    };
                }
            }
            catch (Exception ex)
            {
                var detail = DescribeException(ex);
                _logger.LogError(ex, "❌ Enrollment failed for subject: {Subject}", subject);
                return new EnrollmentResult
                {
                    CARequestID = orderIdentifier,
                    Status = (int)EndEntityStatus.FAILED,
                    StatusMessage = $"Enrollment failed: {detail}\n\n{flow.GetSummary()}"
                };
            }
            finally
            {
                httpClient?.Dispose();
                _logger.MethodExit();
            }
        }

        /// <summary>
        /// Unwraps aggregate/inner exceptions and produces a concise, operator-friendly description.
        /// Prefers the innermost meaningful message; surfaces HTTP status where present; trims long bodies.
        /// </summary>
        internal static string DescribeException(Exception ex)
        {
            if (ex == null) return "Unknown error";

            // Walk through AggregateException layers
            while (ex is AggregateException agg && agg.InnerExceptions.Count == 1)
            {
                ex = agg.InnerExceptions[0];
            }
            if (ex is AggregateException aggMulti)
            {
                var inners = aggMulti.InnerExceptions.Select(e => DescribeException(e));
                return "Multiple errors: " + string.Join(" | ", inners);
            }

            // Walk through TargetInvocationException / wrappers that only carry an inner
            while (ex.InnerException != null && (
                ex is System.Reflection.TargetInvocationException ||
                ex.GetType() == typeof(Exception)))
            {
                ex = ex.InnerException;
            }

            var message = ex.Message ?? ex.GetType().Name;

            // Attach HTTP status/body context if this is an HttpRequestException (or wraps one)
            var http = ex as HttpRequestException ?? ex.InnerException as HttpRequestException;
            if (http != null)
            {
                var httpMsg = http.Message ?? "";
                if (!ReferenceEquals(http, ex))
                    message = $"{message} [{httpMsg}]";
            }

            // Trim anything excessively long so the breadcrumb summary stays readable
            const int maxLen = 400;
            if (message.Length > maxLen)
                message = message.Substring(0, maxLen) + "…";

            return $"{ex.GetType().Name}: {message}";
        }



        /// <summary>
        /// Generates a fixed-length SHA256 hash of the ACME order URL for database storage.
        /// Produces a consistent 40-char hex string regardless of URL length or ACME CA format.
        /// The full order URL is logged separately during enrollment for traceability.
        /// </summary>
        private static string ExtractOrderIdentifier(string orderUrl)
        {
            if (string.IsNullOrWhiteSpace(orderUrl))
                return orderUrl;

            using (var sha256 = SHA256.Create())
            {
                var hashBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(orderUrl));
                // Take first 20 bytes (40 hex chars) — fits in DB column and is collision-safe
                var sb = new StringBuilder(40);
                for (int i = 0; i < 20; i++)
                {
                    sb.Append(hashBytes[i].ToString("x2"));
                }
                return sb.ToString();
            }
        }

        /// <summary>
        /// Extracts the domain name from X.509 subject string
        /// </summary>
        /// <param name="subject">Subject string in format "CN=domain.com" or similar</param>
        /// <returns>Clean domain name</returns>
        private static string ExtractDomainFromSubject(string subject)
        {
            if (string.IsNullOrWhiteSpace(subject))
                throw new ArgumentException("Subject cannot be null or empty", nameof(subject));

            // Match CN=value (capturing everything until comma or end of string)
            var match = Regex.Match(subject, @"CN=([^,]+)", RegexOptions.IgnoreCase);
            if (match.Success)
            {
                return match.Groups[1].Value.Trim();
            }

            throw new ArgumentException($"Could not extract CN from subject: {subject}", nameof(subject));
        }

        /// <summary>
        /// Extracts all DNS names (CN + SANs) directly from the CSR.
        /// This ensures the ACME order authorizes exactly what's in the CSR.
        /// </summary>
        /// <param name="csrBytes">DER-encoded CSR bytes</param>
        /// <returns>List of ACME identifiers for all domains in the CSR</returns>
        private List<Identifier> ExtractDomainsFromCsr(byte[] csrBytes)
        {
            var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                // Parse the CSR using BouncyCastle
                var pkcs10 = new Pkcs10CertificationRequest(csrBytes);
                var csrInfo = pkcs10.GetCertificationRequestInfo();

                // Extract CN from subject
                var subject = csrInfo.Subject;
                var cnValues = subject.GetValueList(X509Name.CN);
                if (cnValues != null && cnValues.Count > 0)
                {
                    var cn = cnValues[0]?.ToString();
                    if (!string.IsNullOrWhiteSpace(cn))
                    {
                        domains.Add(cn);
                        _logger.LogDebug("Extracted CN from CSR: {Domain}", cn);
                    }
                }

                // Extract SANs from CSR attributes
                var attributes = csrInfo.Attributes;
                if (attributes != null)
                {
                    foreach (var attr in attributes)
                    {
                        var attribute = Org.BouncyCastle.Asn1.Pkcs.AttributePkcs.GetInstance(attr);
                        if (attribute.AttrType.Equals(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest))
                        {
                            // This attribute contains extension requests
                            var extensions = X509Extensions.GetInstance(attribute.AttrValues[0]);
                            var sanExtension = extensions.GetExtension(X509Extensions.SubjectAlternativeName);

                            if (sanExtension != null)
                            {
                                var sanNames = GeneralNames.GetInstance(sanExtension.GetParsedValue());
                                foreach (var name in sanNames.GetNames())
                                {
                                    // TagNo 2 = dNSName
                                    if (name.TagNo == GeneralName.DnsName)
                                    {
                                        var dnsName = name.Name.ToString();
                                        if (!string.IsNullOrWhiteSpace(dnsName))
                                        {
                                            domains.Add(dnsName);
                                            _logger.LogDebug("Extracted SAN from CSR: {Domain}", dnsName);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to parse CSR for domain extraction");
                throw new InvalidOperationException("Failed to parse CSR to extract domains", ex);
            }

            if (domains.Count == 0)
            {
                _logger.LogError("No DNS names found in CSR. CSR may be malformed or missing CN/SANs.");
                throw new InvalidOperationException("No DNS names found in CSR (neither CN nor SANs)");
            }

            var identifiers = domains.Select(d => new Identifier { Type = "dns", Value = d }).ToList();
            _logger.LogInformation("CSR domain extraction complete. Creating ACME order for {Count} domain(s): [{Domains}]",
                identifiers.Count, string.Join(", ", domains));

            return identifiers;
        }

        /// <summary>
        /// A challenge record this enrollment staged (or attempted to stage), so it can be
        /// removed when the enrollment ends.
        /// </summary>
        private sealed class StagedRecord
        {
            public StagedRecord(string domain, string recordName, IDomainValidator validator)
            {
                Domain = domain;
                RecordName = recordName;
                Validator = validator;
            }

            public string Domain { get; }
            public string RecordName { get; }
            public IDomainValidator Validator { get; }
        }

        /// <summary>
        /// A staged challenge waiting to be verified and submitted.
        /// </summary>
        private sealed class PendingChallenge
        {
            public Authorization Authorization { get; set; }
            public Challenge Challenge { get; set; }
            public Dns01ChallengeValidationDetails Validation { get; set; }
            public IDomainValidator Validator { get; set; }
            public string RecordName { get; set; }
            public string Domain => Authorization.Identifier.Value;
        }

        /// <summary>
        /// Stages a DNS-01 record for every pending authorization, confirms each record is visible
        /// on the selected DNS servers, submits the challenges and waits until each one is valid.
        /// Records are added to <paramref name="staged"/> as they are staged; the caller removes
        /// them after the order is finalized, or on failure.
        /// </summary>
        private async Task ProcessAuthorizations(
            AcmeClient acmeClient,
            OrderDetails order,
            AcmeClientConfig config,
            EnrollmentSettings settings,
            EnrollmentBudget budget,
            FlowLogger flow,
            List<StagedRecord> staged)
        {
            if (order?.Payload is not Order payload || payload.Authorizations == null)
            {
                throw new InvalidOperationException("Missing or invalid authorization list in order payload.");
            }

            // One server list for CNAME resolution and TXT verification, chosen by
            // DnsVerificationMode. A configured value that can't be used fails here; it never
            // falls back to public resolvers silently.
            DnsServerSelection selection;
            try
            {
                selection = await DnsServerSelector.SelectAsync(settings.DnsVerificationMode, config.DnsVerificationServer, HostResolver);
            }
            catch (Exception ex)
            {
                flow.Fail("SelectDnsServers", DescribeException(ex));
                throw;
            }
            flow.Step("SelectDnsServers", detail: $"{settings.DnsVerificationMode} - {selection.Description}");

            var dnsVerifier = new DnsVerificationHelper(_logger, selection, settings.DnsVerificationAttempts, settings.DnsVerificationInterval, DnsQueryClient);
            var cnameResolver = new CnameResolver(_logger, selection, DnsQueryClient);
            var pendingChallenges = new List<PendingChallenge>();

            flow.Branch("StageDnsRecords");
            try
            {
                foreach (var authzUrl in payload.Authorizations)
                {
                    var authz = await acmeClient.GetAuthorizationAsync(authzUrl);
                    var domain = authz.Identifier.Value;

                    if (authz.Status == "valid")
                    {
                        flow.Skip($"Stage:{domain}", "authorization already valid (cached)");
                        _logger.LogInformation("Using cached authorization for {Domain}", domain);
                        continue;
                    }

                    var challenge = authz.Challenges.FirstOrDefault(c => c.Type == DNS_CHALLENGE_TYPE);
                    if (challenge == null)
                    {
                        flow.Fail($"Stage:{domain}", $"{DNS_CHALLENGE_TYPE} challenge not available");
                        throw new InvalidOperationException($"{DNS_CHALLENGE_TYPE} challenge not available for {domain}");
                    }

                    var validation = acmeClient.DecodeChallengeValidation(authz, challenge) as Dns01ChallengeValidationDetails;
                    if (validation == null)
                    {
                        flow.Fail($"Stage:{domain}", $"failed to decode {DNS_CHALLENGE_TYPE} challenge");
                        throw new InvalidOperationException($"Failed to decode {DNS_CHALLENGE_TYPE} challenge validation details for {domain}");
                    }

                    // Follow any chain of CNAME delegations to find the name the TXT record must
                    // actually be created on. A CNAME cannot coexist with a TXT record at the same
                    // name (RFC 1034), so a delegated challenge name is resolved to its terminal
                    // target. Returns the original name unchanged when no delegation exists. The
                    // resolved name is then used to select the DNS provider plugin, so a challenge
                    // delegated into a zone on a different provider is routed to the plugin that
                    // owns that zone.
                    var recordName = await flow.StepAsync($"ResolveCname:{domain}",
                        async () => await cnameResolver.ResolveChallengeTargetAsync(validation.DnsRecordName),
                        detail: $"from {validation.DnsRecordName}");

                    // Decide which name to resolve the DNS provider plugin against. The framework
                    // matches validators against the (wildcard) domain patterns configured per
                    // provider, keyed on the certificate/zone name (e.g. *.keyfactor.ssl4saas.com)
                    // -- NOT the _acme-challenge record name. So:
                    //   * No delegation  -> resolve on the cert domain (www.example.com), exactly
                    //                       as before delegation support existed.
                    //   * CNAME delegated -> resolve on the terminal target (host.validation-zone),
                    //                       so the provider that owns the delegation zone is chosen.
                    // Note the resolver returns the original name unchanged when no CNAME exists,
                    // and that original name still carries the _acme-challenge prefix, which would
                    // not match the configured wildcard -- hence the explicit branch here.
                    bool isDelegated = !string.Equals(
                        recordName?.TrimEnd('.'),
                        validation.DnsRecordName?.TrimEnd('.'),
                        StringComparison.OrdinalIgnoreCase);
                    var validatorLookupName = isDelegated ? recordName : domain;

                    var domainValidator = flow.Step($"ResolveValidator:{domain}",
                        () =>
                        {
                            var v = _validatorFactory.ResolveDomainValidator(validatorLookupName, DNS_CHALLENGE_TYPE);
                            if (v == null)
                            {
                                throw new InvalidOperationException(
                                    $"Failed to resolve domain validator for '{validatorLookupName}' (challenge for '{domain}'). " +
                                    "Ensure the appropriate DNS provider plugin is deployed and configured for the zone that hosts the (possibly CNAME-delegated) challenge record.");
                            }
                            return v;
                        });

                    _logger.LogInformation("Using domain validator: {ValidatorType} resolved on {LookupName} (record: {RecordName}, domain: {Domain}, delegated: {Delegated})",
                        domainValidator.GetType().Name, validatorLookupName, recordName, domain, isDelegated);

                    // Track the record before staging: a validator may create the record and
                    // then fail its own check, and the record must still be removed.
                    staged.Add(new StagedRecord(domain, recordName, domainValidator));

                    await flow.StepAsync($"StageValidation:{domain}",
                        async () =>
                        {
                            var result = await domainValidator.StageValidation(
                                recordName,
                                validation.DnsRecordValue,
                                CancellationToken.None);

                            if (!result.Success)
                                throw new InvalidOperationException($"Failed to stage DNS validation for {domain}: {result.ErrorMessage}");
                        },
                        detail: $"{recordName} via {domainValidator.GetType().Name}");

                    pendingChallenges.Add(new PendingChallenge
                    {
                        Authorization = authz,
                        Challenge = challenge,
                        Validation = validation,
                        Validator = domainValidator,
                        RecordName = recordName,
                    });
                }
            }
            finally
            {
                flow.EndBranch();
            }

            if (pendingChallenges.Count == 0)
                return;

            if (config.DnsPropagationDelaySeconds > 0)
            {
                await flow.StepAsync("InitialPropagationDelay",
                    async () => await budget.DelayAsync(TimeSpan.FromSeconds(config.DnsPropagationDelaySeconds), "InitialPropagationDelay"),
                    detail: $"{config.DnsPropagationDelaySeconds}s");
            }

            flow.Branch("VerifyDnsRecords");
            try
            {
                foreach (var pending in pendingChallenges)
                {
                    await VerifyChallengeRecord(dnsVerifier, selection, settings, budget, flow, pending);
                }
            }
            finally
            {
                flow.EndBranch();
            }

            if (settings.PostVerificationDelay > TimeSpan.Zero)
            {
                await flow.StepAsync("PostVerificationDelay",
                    async () => await budget.DelayAsync(settings.PostVerificationDelay, "PostVerificationDelay"),
                    detail: $"{settings.PostVerificationDelay.TotalSeconds:0}s");
            }

            flow.Branch("SubmitChallenges");
            try
            {
                // Submit every challenge first, then wait for each: the CA validates them in
                // parallel, so the total wait is roughly the slowest challenge, not the sum.
                var submitted = new List<(PendingChallenge Pending, Challenge Challenge)>();
                foreach (var pending in pendingChallenges)
                {
                    var result = await flow.StepAsync($"SubmitChallenge:{pending.Domain}",
                        async () => await acmeClient.AnswerChallengeAsync(pending.Challenge),
                        detail: $"{pending.RecordName}={Abbreviate(pending.Validation.DnsRecordValue)}");
                    submitted.Add((pending, result));
                }

                foreach (var (pending, challenge) in submitted)
                {
                    var domain = pending.Domain;
                    await flow.StepAsync($"AwaitChallenge:{domain}",
                        async () => await acmeClient.WaitForChallengeAsync(challenge, budget,
                            (poll, status) => flow.Step($"ChallengeStatus:{domain}#{poll}", detail: status)),
                        detail: $"up to {settings.ChallengePollingAttempts} x {settings.ChallengePollingInterval.TotalSeconds:0}s");
                }
            }
            finally
            {
                flow.EndBranch();
            }
        }

        /// <summary>
        /// Waits until one challenge record is visible on the selected DNS servers. Fails the
        /// enrollment if it never is, unless DnsVerificationFailureAction is Submit.
        /// </summary>
        private async Task VerifyChallengeRecord(
            DnsVerificationHelper dnsVerifier,
            DnsServerSelection selection,
            EnrollmentSettings settings,
            EnrollmentBudget budget,
            FlowLogger flow,
            PendingChallenge pending)
        {
            var domain = pending.Domain;
            var recordName = pending.RecordName;

            if (!selection.IsConfigured)
            {
                // Diagnostic only: helps spot delegation problems when public resolvers are used.
                var authServers = await flow.StepAsync($"GetAuthoritativeDns:{domain}",
                    async () => await dnsVerifier.GetAuthoritativeDnsServersAsync(recordName));
                if (!authServers.Any())
                {
                    _logger.LogWarning("Could not find authoritative DNS servers for {RecordName}. This may indicate DNS delegation issues.", recordName);
                }
            }

            var result = await dnsVerifier.WaitForTxtRecordAsync(
                recordName,
                pending.Validation.DnsRecordValue,
                budget,
                attempt => flow.Step($"DnsCheck:{domain}#{attempt.Number}", detail: attempt.Summary));

            if (result.Succeeded)
            {
                flow.Step($"DnsVerified:{domain}", detail: $"{recordName} after {result.Attempts.Count} attempt(s)");
                return;
            }

            var last = result.LastAttempt;
            var reason = $"TXT record {recordName} was not visible on {last?.Summary ?? selection.Description} " +
                         $"after {result.Attempts.Count} attempt(s) every {settings.DnsVerificationInterval.TotalSeconds:0}s.";

            if (settings.DnsVerificationFailureAction == DnsVerificationFailureAction.Submit)
            {
                flow.Step($"DnsVerified:{domain}", detail: "NOT verified - submitting anyway (DnsVerificationFailureAction=Submit)");
                _logger.LogWarning("{Reason} Submitting the challenge anyway because DnsVerificationFailureAction is Submit.", reason);
                return;
            }

            flow.Fail($"DnsVerified:{domain}", reason);
            _logger.LogError("{Reason} Check that the DNS provider plugin wrote the record to the zone these servers answer for, " +
                "or increase DnsVerificationAttempts or DnsVerificationIntervalSeconds.", reason);
            throw new InvalidOperationException(
                $"{reason} The challenge was not submitted. Check that the record exists in the zone these servers answer for, " +
                "or increase DnsVerificationAttempts or DnsVerificationIntervalSeconds. " +
                "Set DnsVerificationFailureAction to Submit to submit unverified challenges.");
        }

        /// <summary>
        /// Removes the challenge records this enrollment staged. Runs after the challenges are
        /// final and the order is finalized, and on every failure path. A failure to remove one
        /// record is logged and doesn't stop the others.
        /// </summary>
        private async Task CleanupStagedRecords(List<StagedRecord> staged, FlowLogger flow)
        {
            if (staged == null || staged.Count == 0)
                return;

            // A certificate for example.com and *.example.com stages two records at the same
            // name; remove each name once per validator.
            var unique = staged
                .GroupBy(r => (r.Validator, Name: r.RecordName.ToLowerInvariant()))
                .Select(g => g.First())
                .ToList();

            flow.Branch("CleanupDnsRecords");
            try
            {
                foreach (var record in unique)
                {
                    try
                    {
                        var result = await record.Validator.CleanupValidation(record.RecordName, CancellationToken.None);
                        if (result != null && !result.Success)
                        {
                            flow.Fail($"Cleanup:{record.Domain}", result.ErrorMessage ?? "validator reported failure");
                            _logger.LogWarning("DNS validator reported a failure cleaning up {RecordName} for {Domain}: {Error}",
                                record.RecordName, record.Domain, result.ErrorMessage);
                            continue;
                        }

                        flow.Step($"Cleanup:{record.Domain}", detail: record.RecordName);
                        _logger.LogInformation("Cleaned up DNS record {RecordName} for domain {Domain}",
                            record.RecordName, record.Domain);
                    }
                    catch (Exception ex)
                    {
                        flow.Fail($"Cleanup:{record.Domain}", DescribeException(ex));
                        _logger.LogWarning(ex, "Failed to cleanup DNS record {RecordName} for domain {Domain}",
                            record.RecordName, record.Domain);
                    }
                }
            }
            finally
            {
                flow.EndBranch();
            }
        }

        /// <summary>Shortens a challenge value for logs.</summary>
        private static string Abbreviate(string value) =>
            string.IsNullOrEmpty(value) || value.Length <= 8 ? value : value.Substring(0, 8) + "…";

        /// <summary>
        /// Encodes binary data to PEM format with specified label
        /// </summary>
        /// <param name="data">Binary data to encode</param>
        /// <param name="label">PEM label (e.g., "CERTIFICATE")</param>
        /// <returns>PEM formatted string</returns>
        private static string EncodeToPem(byte[] data, string label)
        {
            if (data == null || data.Length == 0)
                throw new ArgumentException("Data cannot be null or empty", nameof(data));
            if (string.IsNullOrWhiteSpace(label))
                throw new ArgumentException("Label cannot be null or empty", nameof(label));

            var builder = new StringBuilder();
            builder.AppendLine($"-----BEGIN {label}-----");
            builder.AppendLine(Convert.ToBase64String(data, Base64FormattingOptions.InsertLineBreaks));
            builder.AppendLine($"-----END {label}-----");
            return builder.ToString();
        }

        /// <summary>
        /// Certificate revocation not supported by standard ACME protocol
        /// </summary>
        public Task<int> Revoke(string caRequestID, string hexSerialNumber, uint revocationReason)
        {
            _logger.MethodEntry();
            _logger.LogWarning("Certificate revocation is not supported by standard ACME protocol");
            _logger.MethodExit();
            return Task.FromResult((int)EndEntityStatus.FAILED);
        }

        /// <summary>
        /// Individual certificate record retrieval not supported by standard ACME protocol
        /// </summary>
        public Task<AnyCAPluginCertificate> GetSingleRecord(string caRequestID)
        {
            _logger.MethodEntry();
            _logger.LogWarning("Individual certificate record retrieval is not supported by standard ACME protocol");
            _logger.MethodExit();
            return Task.FromResult(new AnyCAPluginCertificate
            {
                CARequestID = caRequestID,
                Status = (int)EndEntityStatus.FAILED
            });
        }

        /// <summary>
        /// Returns CA connector configuration annotations
        /// </summary>
        public Dictionary<string, PropertyConfigInfo> GetCAConnectorAnnotations()
        {
            _logger.MethodEntry();
            var annotations = AcmeCaPluginConfig.GetPluginAnnotations();
            _logger.MethodExit();
            return annotations;
        }

        /// <summary>
        /// Returns template parameter annotations - none needed for ACME
        /// </summary>
        public Dictionary<string, PropertyConfigInfo> GetTemplateParameterAnnotations()
        {
            _logger.MethodEntry();
            _logger.MethodExit();
            return new Dictionary<string, PropertyConfigInfo>();
        }

        /// <summary>
        /// Converts a PEM CSR with headers to a compact single-line Base64 CSR.
        /// </summary>
        /// <param name="pemCsr">PEM formatted CSR including BEGIN and END lines.</param>
        /// <returns>Single-line Base64 CSR string.</returns>
        public static string FormatCsrToSingleLine(string pemCsr)
        {
            if (string.IsNullOrWhiteSpace(pemCsr))
                throw new ArgumentException("CSR input is null or empty.", nameof(pemCsr));

            // Remove header/footer and all line breaks
            var cleaned = Regex.Replace(pemCsr,
                "-----BEGIN CERTIFICATE REQUEST-----|-----END CERTIFICATE REQUEST-----|\\s+",
                string.Empty);

            // Decode to binary to validate it's valid base64
            byte[] derBytes = Convert.FromBase64String(cleaned);

            // Re-encode as single-line Base64 (optional: strip padding or line length limits)
            string singleLine = Convert.ToBase64String(derBytes);

            return singleLine;
        }

        /// <summary>
        /// Deserializes configuration from connection data
        /// </summary>
        /// <returns>Typed ACME client configuration</returns>
        private AcmeClientConfig GetConfig()
        {
            if (Config?.CAConnectionData == null)
                throw new InvalidOperationException("CA connection data is not configured");

            var raw = JsonConvert.SerializeObject(Config.CAConnectionData);
            var config = JsonConvert.DeserializeObject<AcmeClientConfig>(raw);

            if (config == null)
                throw new InvalidOperationException("Failed to deserialize ACME client configuration");

            return config;
        }
    }
}