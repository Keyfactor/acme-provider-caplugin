// Copyright 2025 Keyfactor
// Licensed under the Apache License, Version 2.0
using ACMESharp.Protocol;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.Acme.Clients.Acme;
using Keyfactor.Extensions.CAPlugin.Acme.Deferred;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums.EJBCA;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Pkcs;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Keyfactor.Extensions.CAPlugin.Acme
{
    /// <summary>
    /// Enrollment, sync and single-record lookup, including deferred issuance: an enrollment that
    /// isn't finished after PendingAfterSeconds is returned to the Gateway as pending, finished in
    /// the background, and delivered by <see cref="Synchronize"/>. See DEFERRED-ISSUANCE-SPEC.md.
    /// </summary>
    public partial class AcmeCaPlugin
    {
        /// <summary>Status returned for an enrollment that will be completed by sync.</summary>
        internal const int PendingStatus = (int)EndEntityStatus.EXTERNALVALIDATION;

        /// <summary>Most pending orders resumed (advanced against the CA) in one sync run.</summary>
        internal const int MaxResumedPerSync = 10;

        /// <summary>
        /// An entry that never went pending belongs to an enrollment whose process stopped during
        /// the foreground wait, so Command saw a failure. After this long it is cleaned up.
        /// </summary>
        private static readonly TimeSpan AbandonedEntryGrace =
            TimeSpan.FromSeconds(EnrollmentSettings.CommandEnrollTimeoutSeconds) + TimeSpan.FromMinutes(2);

        /// <summary>Identifies this process in lease files (instance/pod name, PID, random suffix).</summary>
        private static readonly string ProcessOwnerId = PendingOrderStore.NewOwnerId();

        /// <summary>CA request IDs with a background worker running in this process.</summary>
        private static readonly ConcurrentDictionary<string, byte> LiveWorkers = new ConcurrentDictionary<string, byte>();

        // Test hooks. Null means the real implementation.
        internal Func<TimeSpan, Task> PendingDelay { get; set; }
        internal Func<DateTime> UtcNowFunc { get; set; }

        private DateTime UtcNow => UtcNowFunc?.Invoke() ?? DateTime.UtcNow;

        private PendingOrderStore _store;
        private string _storeKey;
        private string _storeUnavailableReason;
        private readonly object _storeLock = new object();

        #region Store

        private void InitializePendingStore(AcmeClientConfig config)
        {
            var settings = EnrollmentSettings.FromConfig(config);
            if (settings.PendingAfter != null && settings.EnrollmentTimeBudget != null)
            {
                _logger.LogWarning("EnrollmentTimeBudgetSeconds is ignored while PendingAfterSeconds is on: enrollments return pending after {After}s and keep trying for up to {Timeout} minutes.",
                    settings.PendingAfter.Value.TotalSeconds, settings.PendingOrderTimeout.TotalMinutes);
            }
            GetPendingStore(config);
        }

        /// <summary>
        /// The pending order store for this CA, created on first use. Null when storage can't be
        /// written; deferred issuance is then off and enrollments wait for the certificate.
        /// </summary>
        private PendingOrderStore GetPendingStore(AcmeClientConfig config)
        {
            if (string.IsNullOrWhiteSpace(config?.DirectoryUrl) ||
                !Uri.TryCreate(config.DirectoryUrl, UriKind.Absolute, out _))
                return null;

            var (root, source) = PluginStorage.ResolveBasePath(config.AccountStoragePath);
            var key = $"{root}|{config.DirectoryUrl}";

            lock (_storeLock)
            {
                if (_storeKey == key)
                    return _store;

                _storeKey = key;
                _store = null;
                _storeUnavailableReason = null;

                var warning = PluginStorage.EphemeralStorageWarning(root, source);
                if (warning != null)
                    _logger.LogWarning("{Warning}", warning);

                var store = new PendingOrderStore(_logger, root, config.DirectoryUrl, ProcessOwnerId, () => UtcNow);
                if (store.TryEnsureWritable(out var error))
                {
                    _store = store;
                    _logger.LogInformation("Pending order storage: {Directory} (from {Source}; instance {Instance})",
                        store.Directory, source, PluginStorage.InstanceName);
                }
                else
                {
                    _storeUnavailableReason = $"pending order storage '{store.Directory}' is not writable ({error})";
                    _logger.LogError("Deferred issuance is unavailable: {Reason}. Enrollments will wait for the certificate, and fail if it takes longer than the caller's timeout. Set AccountStoragePath or {EnvVar} to a writable (in Kubernetes, persistent) volume.",
                        _storeUnavailableReason, PluginStorage.StoragePathEnvVar);
                }
                return _store;
            }
        }

        #endregion

        #region Enroll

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
            var flow = new FlowLogger(_logger, $"Enroll:{subject ?? "<null-subject>"}");
            HttpClient httpClient = null;
            string orderIdentifier = null;
            var handedOff = false;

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

                PendingOrderStore store = null;
                if (settings.PendingAfter != null)
                {
                    store = GetPendingStore(config);
                    if (store == null)
                        flow.Skip("DeferredIssuance", _storeUnavailableReason ?? "pending order storage is unavailable");
                }
                var deferred = store != null;

                EnrollmentBudget budget;
                if (deferred)
                {
                    budget = new EnrollmentBudget(settings.PendingOrderTimeout, enrollClock, DelayFunc);
                    flow.Step("DeferredIssuance",
                        detail: $"pending after {settings.PendingAfter.Value.TotalSeconds:0}s, background limit {settings.PendingOrderTimeout.TotalMinutes:0} min");
                }
                else
                {
                    budget = new EnrollmentBudget(settings.EnrollmentTimeBudget, enrollClock, DelayFunc);
                    if (settings.EnrollmentTimeBudget is TimeSpan limit)
                        flow.Step("TimeBudget", detail: $"{limit.TotalSeconds:0}s");
                }

                httpClient = flow.Step("CreateHttpClient", CreateHttpClient);
                var acmeClient = await CreateAcmeClientAsync(config, httpClient, flow);

                var csrBytes = flow.Step("DecodeCsr", () => Convert.FromBase64String(csr));

                var identifiers = flow.Step("ExtractDomainsFromCsr", () => ExtractDomainsFromCsr(csrBytes),
                    detail: $"will be populated per-step");

                var order = await flow.StepAsync("CreateOrder",
                    async () => await acmeClient.CreateOrderAsync(identifiers, null),
                    detail: $"{identifiers.Count} identifier(s)");

                _logger.LogInformation("Order created. OrderUrl: {OrderUrl}, Status: {Status}",
                    order.OrderUrl, order.Payload?.Status);

                orderIdentifier = flow.Step("ExtractOrderIdentifier", () => ExtractOrderIdentifier(order.OrderUrl));

                var run = new OrderRun
                {
                    Client = acmeClient,
                    Config = config,
                    Settings = settings,
                    Budget = budget,
                    Flow = flow,
                    CsrBytes = csrBytes,
                    Order = order,
                    CaRequestId = orderIdentifier,
                    Subject = subject,
                    Logger = _logger
                };

                PendingOrderLease lease = null;
                if (deferred && string.IsNullOrEmpty(order.OrderUrl))
                {
                    // Without an order URL (some CAs omit the Location header) the order can't be
                    // looked up again, so it can't be finished later.
                    flow.Skip("DeferredIssuance", "the CA did not return an order URL, so the order can't be resumed later");
                    deferred = false;
                }
                if (deferred)
                {
                    lease = store.TryAcquireLease(orderIdentifier)?.KeepAlive();
                    if (lease == null)
                    {
                        flow.Skip("DeferredIssuance", "another process holds this order's lease");
                        deferred = false;
                    }
                }

                if (!deferred)
                {
                    var outcome = await RunOrderAsync(run);
                    return ToEnrollmentResult(outcome, run);
                }

                var now = UtcNow;
                run.Store = store;
                run.Entry = new PendingOrderEntry
                {
                    CaRequestId = orderIdentifier,
                    OrderUrl = order.OrderUrl,
                    DirectoryUrl = config.DirectoryUrl,
                    Csr = Convert.ToBase64String(csrBytes),
                    ProductId = productInfo?.ProductID,
                    Subject = subject,
                    Identifiers = identifiers.Select(i => i.Value).ToList(),
                    CreatedAt = now,
                    Deadline = now + (settings.PendingOrderTimeout - enrollClock.Elapsed),
                    State = PendingOrderState.Created
                };
                try
                {
                    run.Save();
                }
                catch (Exception ex)
                {
                    // Without a saved entry the order couldn't be delivered later; wait for it instead.
                    _logger.LogError(ex, "Could not save pending order {OrderId}; waiting for the certificate instead", orderIdentifier);
                    flow.Skip("DeferredIssuance", $"could not save the order to pending order storage ({ex.Message})");
                    lease.Dispose();
                    run.Store = null;
                    run.Entry = null;
                    return ToEnrollmentResult(await RunOrderAsync(run), run);
                }

                LiveWorkers[orderIdentifier] = 0;
                var worker = Task.Run(() => RunInBackgroundAsync(run, lease, httpClient));

                var remaining = settings.PendingAfter.Value - enrollClock.Elapsed;
                if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
                await Task.WhenAny(worker, (PendingDelay ?? (d => Task.Delay(d)))(remaining));

                lock (run.Sync)
                {
                    if (!run.WorkerDone)
                    {
                        run.Pending = true;
                        run.Entry.Pending = true;
                    }
                }

                if (!run.Pending)
                {
                    // Finished in time: return the result now, exactly as without deferral.
                    var outcome = await worker;
                    return ToEnrollmentResult(outcome, run);
                }

                // The worker now owns the HTTP client and the flow log, and reports through the store.
                handedOff = true;
                try
                {
                    run.Save();
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Could not mark order {OrderId} as pending in storage; the background worker will retry when it finishes.", orderIdentifier);
                }

                _logger.LogInformation("⏳ Enrollment for {Subject} returned as pending after {Seconds:0}s. CARequestID: {OrderId}, OrderUrl: {OrderUrl}",
                    subject, enrollClock.Elapsed.TotalSeconds, orderIdentifier, order.OrderUrl);

                return new EnrollmentResult
                {
                    CARequestID = orderIdentifier,
                    Status = PendingStatus,
                    StatusMessage =
                        $"The CA had not finished this request after {enrollClock.Elapsed.TotalSeconds:0}s, so it was returned as pending. " +
                        $"The Gateway keeps working on the order in the background for up to {settings.PendingOrderTimeout.TotalMinutes:0} minutes, " +
                        "and the certificate will be delivered by the next CA sync.\n\n" +
                        flow.GetSummary()
                };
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
                if (!handedOff)
                {
                    httpClient?.Dispose();
                    flow.Dispose();
                }
                _logger.MethodExit();
            }
        }

        private static HttpClient CreateHttpClient()
        {
            var handler = new LoggingHandler(new HttpClientHandler());
            var c = new HttpClient(handler);
            c.DefaultRequestHeaders.UserAgent.TryParseAdd(USER_AGENT);
            return c;
        }

        private async Task<AcmeClient> CreateAcmeClientAsync(AcmeClientConfig config, HttpClient httpClient, FlowLogger flow)
        {
            var (protocolClient, accountDetails, signer) = await flow.StepAsync("InitAcmeAccount",
                async () =>
                {
                    var clientManager = new AcmeClientManager(_logger, config, httpClient);
                    return await clientManager.CreateClientAsync();
                },
                detail: config.DirectoryUrl);

            return flow.Step("CreateAcmeClient", () => new AcmeClient(_logger, config, httpClient, protocolClient.Directory,
                new Clients.Acme.Account(accountDetails, signer)));
        }

        #endregion

        #region Order processing

        private enum OutcomeKind { Issued, Failed, NotReady }

        private sealed class OrderOutcome
        {
            public OutcomeKind Kind { get; set; }
            public string CertificatePem { get; set; }

            /// <summary>Operator-facing message, without the flow summary.</summary>
            public string Message { get; set; }
        }

        /// <summary>State shared by the foreground enrollment, its background worker and sync.</summary>
        private sealed class OrderRun
        {
            public AcmeClient Client;
            public AcmeClientConfig Config;
            public EnrollmentSettings Settings;
            public EnrollmentBudget Budget;
            public FlowLogger Flow;
            public byte[] CsrBytes;
            public OrderDetails Order;
            public string CaRequestId;
            public string Subject;

            // Deferred issuance only.
            public PendingOrderStore Store;
            public PendingOrderEntry Entry;
            public readonly object Sync = new object();
            public bool WorkerDone;
            public bool Pending;
            public Microsoft.Extensions.Logging.ILogger Logger;

            public void Save()
            {
                if (Store == null || Entry == null) return;
                lock (Sync) Store.Save(Entry);
            }

            /// <summary>
            /// Saves progress. A failure is logged, not thrown: the order itself is fine, and the
            /// final result is saved (and logged with the order URL if that fails too).
            /// </summary>
            public void SaveProgress()
            {
                try
                {
                    Save();
                }
                catch (Exception ex)
                {
                    Logger?.LogWarning(ex, "Could not save progress for pending order {OrderId}", CaRequestId);
                }
            }

            public void SetState(PendingOrderState state)
            {
                if (Entry == null) return;
                lock (Sync) Entry.State = state;
                SaveProgress();
            }

            public void RecordStaged(StagedRecord record)
            {
                if (Entry == null) return;
                lock (Sync)
                {
                    Entry.StagedRecords.Add(new PendingStagedRecord
                    {
                        Domain = record.Domain,
                        RecordName = record.RecordName,
                        ValidatorLookupName = record.ValidatorLookupName
                    });
                }
                SaveProgress();
            }

            public void ClearStaged()
            {
                if (Entry == null) return;
                lock (Sync) Entry.StagedRecords.Clear();
                SaveProgress();
            }
        }

        /// <summary>
        /// Takes an order from whatever state the CA reports to a certificate: validates pending
        /// authorizations, finalizes, waits while the CA is processing, and downloads. Exceptions
        /// propagate; DNS records it staged are always removed.
        /// </summary>
        private async Task<OrderOutcome> RunOrderAsync(OrderRun run)
        {
            var order = run.Order;
            var status = order.Payload?.Status;

            if (status == AcmeClient.OrderInvalid)
            {
                run.Flow.Fail("OrderStatus", "invalid");
                return new OrderOutcome
                {
                    Kind = OutcomeKind.Failed,
                    Message = "The CA marked the order invalid, so no certificate will be issued. Retry the enrollment."
                };
            }

            var staged = new List<StagedRecord>();
            try
            {
                if (status == AcmeClient.OrderProcessing)
                {
                    await run.Client.WaitForOrderStatusAsync(order, AcmeClient.OrderProcessing, run.Budget, negate: true);
                }
                else if (status != AcmeClient.OrderValid)
                {
                    run.SetState(PendingOrderState.Validating);
                    await ProcessAuthorizations(run.Client, order, run.Config, run.Settings, run.Budget, run.Flow, staged,
                        onStaged: run.RecordStaged);

                    run.SetState(PendingOrderState.Finalizing);
                    order = await run.Flow.StepAsync("FinalizeOrder",
                        async () => await run.Client.FinalizeOrderAsync(order, run.CsrBytes, run.Budget),
                        detail: order.OrderUrl);
                }
            }
            finally
            {
                await CleanupStagedRecords(staged, run.Flow);
                if (staged.Count > 0)
                    run.ClearStaged();
            }
            run.Order = order;

            if (order.Payload?.Status == AcmeClient.OrderValid && !string.IsNullOrEmpty(order.Payload.Certificate))
            {
                var certBytes = await run.Flow.StepAsync("DownloadCertificate",
                    async () => await run.Client.GetCertificateAsync(order));

                var certPem = run.Flow.Step("EncodeCertificateToPem", () => EncodeToPem(certBytes, "CERTIFICATE"),
                    detail: $"{certBytes?.Length ?? 0} bytes");

                _logger.LogInformation("✅ Enrollment completed successfully. OrderUrl: {OrderUrl}, CARequestID: {OrderId}, Status: GENERATED",
                    order.OrderUrl, run.CaRequestId);

                return new OrderOutcome
                {
                    Kind = OutcomeKind.Issued,
                    CertificatePem = certPem,
                    Message = $"Enrollment completed successfully for {run.Subject}."
                };
            }

            var finalStatus = order.Payload?.Status ?? "unknown";
            var waited = run.Settings.OrderPollingAttempts * run.Settings.OrderPollingInterval.TotalSeconds;
            run.Flow.Fail("CertificateNotReady", $"Order status: {finalStatus}");
            _logger.LogWarning("Order not ready after waiting about {Seconds}s. OrderUrl: {OrderUrl}, CARequestID: {OrderId}, Status: {Status}",
                waited, order.OrderUrl, run.CaRequestId, finalStatus);

            if (finalStatus == AcmeClient.OrderInvalid)
            {
                return new OrderOutcome
                {
                    Kind = OutcomeKind.Failed,
                    Message = "The CA marked the order invalid, so no certificate will be issued. Retry the enrollment."
                };
            }

            var reason = finalStatus == AcmeClient.OrderValid
                ? "The order is valid, but the CA did not return a certificate URL, so no certificate was retrieved."
                : $"The order was still '{finalStatus}' after waiting about {waited:0}s, so no certificate was issued.";
            return new OrderOutcome
            {
                // A valid order without a certificate URL won't change; anything else may still finish.
                Kind = finalStatus == AcmeClient.OrderValid ? OutcomeKind.Failed : OutcomeKind.NotReady,
                Message = $"{reason} Retry the enrollment, or increase OrderPollingAttempts or OrderPollingIntervalSeconds if the CA needs longer."
            };
        }

        private static EnrollmentResult ToEnrollmentResult(OrderOutcome outcome, OrderRun run) => new EnrollmentResult
        {
            CARequestID = run.CaRequestId,
            Certificate = outcome.Kind == OutcomeKind.Issued ? outcome.CertificatePem : null,
            Status = outcome.Kind == OutcomeKind.Issued ? (int)EndEntityStatus.GENERATED : (int)EndEntityStatus.FAILED,
            StatusMessage = $"{outcome.Message}\n\n{run.Flow.GetSummary()}"
        };

        /// <summary>Records a finished (or not-yet-finished) outcome on the store entry.</summary>
        private void ApplyOutcome(PendingOrderEntry entry, OrderOutcome outcome)
        {
            switch (outcome.Kind)
            {
                case OutcomeKind.Issued:
                    entry.State = PendingOrderState.Issued;
                    entry.CertificatePem = outcome.CertificatePem;
                    entry.Error = null;
                    entry.CompletedAt = UtcNow;
                    break;
                case OutcomeKind.Failed:
                    entry.State = PendingOrderState.Failed;
                    entry.Error = outcome.Message;
                    entry.CompletedAt = UtcNow;
                    break;
                default:
                    // Still working at the CA: leave it for sync to resume, until the deadline.
                    if (UtcNow >= entry.Deadline)
                    {
                        entry.State = PendingOrderState.Failed;
                        entry.Error = $"The order did not complete within PendingOrderTimeoutMinutes. {outcome.Message}";
                        entry.CompletedAt = UtcNow;
                    }
                    else
                    {
                        entry.Error = outcome.Message;
                    }
                    break;
            }
        }

        /// <summary>
        /// Runs the order to completion after Enroll has started waiting. If Enroll has already
        /// returned pending, the result goes to the store for sync to deliver; otherwise Enroll
        /// returns it and the store entry is removed.
        /// </summary>
        private async Task<OrderOutcome> RunInBackgroundAsync(OrderRun run, PendingOrderLease lease, HttpClient httpClient)
        {
            OrderOutcome outcome;
            try
            {
                outcome = await RunOrderAsync(run);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Order {OrderId} for {Subject} failed", run.CaRequestId, run.Subject);
                outcome = new OrderOutcome { Kind = OutcomeKind.Failed, Message = $"Enrollment failed: {DescribeException(ex)}" };
            }

            bool pending;
            lock (run.Sync)
            {
                run.WorkerDone = true;
                pending = run.Pending;
                ApplyOutcome(run.Entry, outcome);
            }

            try
            {
                if (pending)
                    run.Save();
                else
                    run.Store.Delete(run.CaRequestId);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Could not save the result of pending order {OrderId} (OrderUrl: {OrderUrl}). State: {State}. The order can be resumed by sync if the entry is still in storage.",
                    run.CaRequestId, run.Order?.OrderUrl, run.Entry.State);
            }
            finally
            {
                LiveWorkers.TryRemove(run.CaRequestId, out _);
                lease.Dispose();
            }

            if (pending)
            {
                _logger.LogInformation("Pending order {OrderId} for {Subject} finished in the background: {State}. {Message}\n{Summary}",
                    run.CaRequestId, run.Subject, run.Entry.State, outcome.Message, run.Flow.GetSummary());
                httpClient?.Dispose();
                run.Flow.Dispose();
            }

            // When Enroll was still waiting, it maps NotReady to FAILED, as without deferral.
            return outcome;
        }

        #endregion

        #region Synchronize

        /// <summary>
        /// Delivers certificates for enrollments that were returned as pending, and finishes pending
        /// orders whose background worker was lost (for example a pod restart). Certificates issued
        /// directly by Enroll are already in the Gateway and are not returned here.
        /// </summary>
        public async Task Synchronize(
            BlockingCollection<AnyCAPluginCertificate> blockingBuffer,
            DateTime? lastSync,
            bool fullSync,
            CancellationToken cancelToken)
        {
            _logger.MethodEntry();
            try
            {
                var config = GetConfig();
                if (!config.Enabled)
                {
                    _logger.LogDebug("CA is disabled; skipping pending order sync");
                    return;
                }

                var store = GetPendingStore(config);
                if (store == null)
                {
                    _logger.LogDebug("No pending order storage; nothing to sync. {Reason}", _storeUnavailableReason);
                    return;
                }

                var settings = EnrollmentSettings.FromConfig(config);
                int delivered = 0, failed = 0, resumed = 0, skipped = 0, removed = 0;

                foreach (var id in store.ListIds())
                {
                    if (cancelToken.IsCancellationRequested)
                        break;

                    if (LiveWorkers.ContainsKey(id) || store.IsLeasedByOther(id))
                    {
                        skipped++;
                        continue;
                    }

                    using var lease = store.TryAcquireLease(id);
                    if (lease == null)
                    {
                        skipped++;
                        continue;
                    }

                    var entry = store.TryLoad(id);
                    if (entry == null)
                        continue;

                    try
                    {
                        if (!entry.Pending)
                        {
                            if (UtcNow - entry.CreatedAt > AbandonedEntryGrace)
                            {
                                _logger.LogWarning("Removing order {OrderId} for {Subject}: its enrollment stopped before returning (the process likely restarted), so the requester saw a failure.",
                                    id, entry.Subject);
                                await CleanupEntryRecordsAsync(entry, null);
                                store.Delete(id);
                                removed++;
                            }
                            continue;
                        }

                        if (!entry.IsFinal)
                        {
                            if (resumed >= MaxResumedPerSync)
                            {
                                skipped++;
                                continue;
                            }
                            resumed++;
                            lease.KeepAlive();
                            await ResumeAsync(entry, config, settings, store);
                        }

                        if (entry.IsFinal)
                        {
                            var result = Deliver(entry, blockingBuffer, lastSync, fullSync);
                            if (result == true) delivered++;
                            else if (result == false) failed++;

                            if (entry.ReportedAt is DateTime reported && UtcNow - reported > settings.PendingRetention)
                            {
                                store.Delete(id);
                                removed++;
                                continue;
                            }
                            store.Save(entry);
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, "Error syncing pending order {OrderId}; it will be retried on the next sync", id);
                    }
                }

                _logger.LogInformation("Pending order sync: {Delivered} certificate(s) delivered, {Failed} failure(s) reported, {Resumed} order(s) resumed, {Skipped} skipped, {Removed} removed",
                    delivered, failed, resumed, skipped, removed);
            }
            finally
            {
                _logger.MethodExit();
            }
        }

        /// <summary>
        /// Adds the entry's record to the sync buffer if it is due. Returns true for a delivered
        /// certificate, false for a reported failure, null when nothing was added.
        /// </summary>
        private bool? Deliver(PendingOrderEntry entry, BlockingCollection<AnyCAPluginCertificate> buffer, DateTime? lastSync, bool fullSync)
        {
            if (entry.State == PendingOrderState.Issued)
            {
                // Repeat recent certificates on incremental syncs so a missed sync doesn't lose one.
                var due = fullSync || entry.ReportedAt == null || lastSync == null ||
                          entry.CompletedAt >= lastSync.Value.ToUniversalTime() - TimeSpan.FromHours(1);
                if (!due)
                    return null;

                if (!CertificateMatchesCsr(entry, out var mismatch))
                {
                    _logger.LogError("Pending order {OrderId}: {Reason}. The certificate was not delivered.", entry.CaRequestId, mismatch);
                    entry.State = PendingOrderState.Failed;
                    entry.Error = mismatch;
                }
                else
                {
                    buffer.Add(new AnyCAPluginCertificate
                    {
                        CARequestID = entry.CaRequestId,
                        Certificate = entry.CertificatePem,
                        Status = (int)EndEntityStatus.GENERATED,
                        ProductID = entry.ProductId
                    });
                    entry.ReportedAt ??= UtcNow;
                    return true;
                }
            }

            if (entry.State == PendingOrderState.Failed && entry.ReportedAt == null)
            {
                buffer.Add(new AnyCAPluginCertificate
                {
                    CARequestID = entry.CaRequestId,
                    Status = (int)EndEntityStatus.FAILED,
                    ProductID = entry.ProductId
                });
                entry.ReportedAt = UtcNow;
                _logger.LogWarning("Pending order {OrderId} for {Subject} failed: {Error}", entry.CaRequestId, entry.Subject, entry.Error);
                return false;
            }
            return null;
        }

        /// <summary>
        /// Advances a pending order whose worker is gone. Updates the entry in place; the caller saves it.
        /// </summary>
        private async Task ResumeAsync(PendingOrderEntry entry, AcmeClientConfig config, EnrollmentSettings settings, PendingOrderStore store)
        {
            using var flow = new FlowLogger(_logger, $"ResumePendingOrder:{entry.CaRequestId}");
            using var httpClient = CreateHttpClient();
            var run = new OrderRun
            {
                Config = config,
                Settings = settings,
                Flow = flow,
                CaRequestId = entry.CaRequestId,
                Subject = entry.Subject,
                Store = store,
                Entry = entry,
                Pending = true,
                Logger = _logger
            };

            try
            {
                if (UtcNow >= entry.Deadline)
                {
                    await CleanupEntryRecordsAsync(entry, flow);
                    ApplyOutcome(entry, new OrderOutcome { Kind = OutcomeKind.Failed, Message = "The order did not complete within PendingOrderTimeoutMinutes." });
                    return;
                }

                if (!OrderUrlMatchesDirectory(entry.OrderUrl, config.DirectoryUrl))
                {
                    ApplyOutcome(entry, new OrderOutcome
                    {
                        Kind = OutcomeKind.Failed,
                        Message = $"The stored order URL '{entry.OrderUrl}' is not on the configured ACME server '{config.DirectoryUrl}', so it was not used."
                    });
                    return;
                }

                // Records the lost worker staged may still be in DNS; remove them before re-staging.
                await CleanupEntryRecordsAsync(entry, flow);
                store.Save(entry);

                run.Client = await CreateAcmeClientAsync(config, httpClient, flow);
                run.CsrBytes = Convert.FromBase64String(entry.Csr);

                try
                {
                    run.Order = await flow.StepAsync("GetOrder", async () => await run.Client.GetOrderDetailsAsync(entry.OrderUrl),
                        detail: entry.OrderUrl);
                }
                catch (Exception ex)
                {
                    // Possibly a transient CA outage: keep the order for the next sync.
                    entry.Error = $"Could not read the order from the CA: {DescribeException(ex)}";
                    _logger.LogWarning("Pending order {OrderId}: {Error}. Retrying on the next sync.", entry.CaRequestId, entry.Error);
                    return;
                }

                run.Budget = new EnrollmentBudget(entry.Deadline - UtcNow, null, DelayFunc);
                var outcome = await RunOrderAsync(run);
                ApplyOutcome(entry, outcome);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Resuming pending order {OrderId} failed", entry.CaRequestId);
                ApplyOutcome(entry, new OrderOutcome { Kind = OutcomeKind.Failed, Message = $"Enrollment failed: {DescribeException(ex)}" });
            }
            finally
            {
                _logger.LogInformation("Resumed pending order {OrderId} for {Subject}: {State}\n{Summary}",
                    entry.CaRequestId, entry.Subject, entry.State, flow.GetSummary());
            }
        }

        /// <summary>Removes DNS records an earlier worker staged for this entry, then forgets them.</summary>
        private async Task CleanupEntryRecordsAsync(PendingOrderEntry entry, FlowLogger flow)
        {
            if (entry.StagedRecords == null || entry.StagedRecords.Count == 0)
                return;

            var ownFlow = flow == null;
            flow ??= new FlowLogger(_logger, $"CleanupPendingOrder:{entry.CaRequestId}");
            try
            {
                var records = new List<StagedRecord>();
                foreach (var r in entry.StagedRecords)
                {
                    IDomainValidator validator = null;
                    try { validator = _validatorFactory.ResolveDomainValidator(r.ValidatorLookupName, DNS_CHALLENGE_TYPE); }
                    catch (Exception ex) { _logger.LogWarning(ex, "Could not resolve the DNS validator for {Name}", r.ValidatorLookupName); }

                    if (validator == null)
                    {
                        flow.Fail($"Cleanup:{r.Domain}", $"no DNS validator for '{r.ValidatorLookupName}'; {r.RecordName} may need removing by hand");
                        continue;
                    }
                    records.Add(new StagedRecord(r.Domain, r.RecordName, validator, r.ValidatorLookupName));
                }
                await CleanupStagedRecords(records, flow);
                entry.StagedRecords.Clear();
            }
            finally
            {
                if (ownFlow) flow.Dispose();
            }
        }

        private static bool OrderUrlMatchesDirectory(string orderUrl, string directoryUrl) =>
            Uri.TryCreate(orderUrl, UriKind.Absolute, out var order) &&
            Uri.TryCreate(directoryUrl, UriKind.Absolute, out var directory) &&
            string.Equals(order.Scheme, directory.Scheme, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(order.Authority, directory.Authority, StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// True if the stored certificate's public key is the CSR's public key, which ties the
        /// certificate to the private key the requester holds.
        /// </summary>
        internal static bool CertificateMatchesCsr(PendingOrderEntry entry, out string reason)
        {
            try
            {
                var csrKey = new Pkcs10CertificationRequest(Convert.FromBase64String(entry.Csr))
                    .GetCertificationRequestInfo().SubjectPublicKeyInfo.GetDerEncoded();

                var certificate = ParseCertificate(entry.CertificatePem);
                if (certificate == null)
                {
                    reason = "the stored certificate could not be parsed";
                    return false;
                }

                var certKey = certificate.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded();
                if (!csrKey.SequenceEqual(certKey))
                {
                    reason = "the certificate's public key does not match the CSR";
                    return false;
                }

                reason = null;
                return true;
            }
            catch (Exception ex)
            {
                reason = $"the certificate could not be checked against the CSR ({ex.Message})";
                return false;
            }
        }

        /// <summary>
        /// Reads the first certificate from the PEM produced by <c>EncodeToPem</c>. The CA's download
        /// is wrapped as-is, so the inner bytes may be DER or a PEM chain; BouncyCastle reads both.
        /// </summary>
        private static Org.BouncyCastle.X509.X509Certificate ParseCertificate(string pem)
        {
            if (string.IsNullOrWhiteSpace(pem))
                return null;

            const string begin = "-----BEGIN CERTIFICATE-----";
            const string end = "-----END CERTIFICATE-----";
            var start = pem.IndexOf(begin, StringComparison.Ordinal);
            var stop = pem.IndexOf(end, StringComparison.Ordinal);
            if (start < 0 || stop < start)
                return null;

            var body = pem.Substring(start + begin.Length, stop - start - begin.Length);
            var inner = Convert.FromBase64String(string.Concat(body.Where(c => !char.IsWhiteSpace(c))));
            return new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(inner);
        }

        #endregion

        #region GetSingleRecord

        /// <summary>
        /// Returns the state of an enrollment that was returned as pending. Other request IDs are
        /// not tracked by this plugin and return FAILED, as before.
        /// </summary>
        public Task<AnyCAPluginCertificate> GetSingleRecord(string caRequestID)
        {
            _logger.MethodEntry();
            try
            {
                var store = GetPendingStore(GetConfig());
                var entry = store?.TryLoad(caRequestID);
                if (entry == null || !entry.Pending)
                {
                    _logger.LogWarning("CARequestID {Id} is not a pending ACME order; single-record lookup is only supported for pending enrollments", caRequestID);
                    return Task.FromResult(new AnyCAPluginCertificate { CARequestID = caRequestID, Status = (int)EndEntityStatus.FAILED });
                }

                if (entry.State == PendingOrderState.Issued)
                {
                    if (CertificateMatchesCsr(entry, out var mismatch))
                    {
                        return Task.FromResult(new AnyCAPluginCertificate
                        {
                            CARequestID = caRequestID,
                            Certificate = entry.CertificatePem,
                            Status = (int)EndEntityStatus.GENERATED,
                            ProductID = entry.ProductId
                        });
                    }
                    _logger.LogError("Pending order {OrderId}: {Reason}. The certificate was not returned.", caRequestID, mismatch);
                    return Task.FromResult(new AnyCAPluginCertificate { CARequestID = caRequestID, Status = (int)EndEntityStatus.FAILED, ProductID = entry.ProductId });
                }

                return Task.FromResult(new AnyCAPluginCertificate
                {
                    CARequestID = caRequestID,
                    Status = entry.State == PendingOrderState.Failed ? (int)EndEntityStatus.FAILED : PendingStatus,
                    ProductID = entry.ProductId
                });
            }
            finally
            {
                _logger.MethodExit();
            }
        }

        #endregion
    }
}
