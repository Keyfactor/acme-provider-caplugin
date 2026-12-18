// Copyright 2025 Keyfactor
// Licensed under the Apache License, Version 2.0
using System;
using System.Collections.Generic;

namespace Keyfactor.Extensions.CAPlugin.Acme
{
    /// <summary>
    /// Which DNS servers are used to verify challenge records and resolve CNAME delegation.
    /// </summary>
    public enum DnsVerificationMode
    {
        /// <summary>Use <c>DnsVerificationServer</c> when it is set, otherwise public resolvers.</summary>
        Auto,

        /// <summary>Use only <c>DnsVerificationServer</c>; never contact public resolvers.</summary>
        ConfiguredOnly,

        /// <summary>Always use public resolvers, ignoring <c>DnsVerificationServer</c>.</summary>
        Public
    }

    /// <summary>
    /// What to do when a challenge record could not be confirmed in DNS.
    /// </summary>
    public enum DnsVerificationFailureAction
    {
        /// <summary>Fail the enrollment without submitting the challenge.</summary>
        Fail,

        /// <summary>Submit the challenge anyway (behaviour before 2.1.0).</summary>
        Submit
    }

    /// <summary>
    /// Effective DNS verification and polling settings, with defaults applied to values the
    /// operator left empty. Built from <see cref="AcmeClientConfig"/>.
    /// </summary>
    public sealed class EnrollmentSettings
    {
        /// <summary>Initial propagation delay when none is configured, in Auto and Public modes.</summary>
        public const int DefaultDnsPropagationDelaySeconds = 60;
        /// <summary>
        /// Initial propagation delay when none is configured, in ConfiguredOnly mode. The configured
        /// servers are polled until they return the record, so a fixed wait first only adds time.
        /// </summary>
        public const int DefaultConfiguredOnlyDnsPropagationDelaySeconds = 0;
        public const int DefaultDnsVerificationAttempts = 6;
        public const int DefaultDnsVerificationIntervalSeconds = 5;
        public const int DefaultPostVerificationDelaySeconds = 10;
        public const int DefaultChallengePollingAttempts = 15;
        public const int DefaultChallengePollingIntervalSeconds = 2;
        public const int DefaultOrderPollingAttempts = 30;
        public const int DefaultOrderPollingIntervalSeconds = 2;
        public const int DefaultPendingAfterSeconds = 70;
        public const int DefaultPendingOrderTimeoutMinutes = 60;
        public const int DefaultPendingRetentionDays = 7;
        /// <summary>Keyfactor Command's HttpClient timeout for a Gateway enrollment call.</summary>
        public const int CommandEnrollTimeoutSeconds = 100;

        public DnsVerificationMode DnsVerificationMode { get; private set; } = DnsVerificationMode.Auto;
        public DnsVerificationFailureAction DnsVerificationFailureAction { get; private set; } = DnsVerificationFailureAction.Fail;
        /// <summary>Fixed wait after the records are created and before verification starts.</summary>
        public TimeSpan InitialPropagationDelay { get; private set; } = TimeSpan.FromSeconds(DefaultDnsPropagationDelaySeconds);
        public int DnsVerificationAttempts { get; private set; } = DefaultDnsVerificationAttempts;
        public TimeSpan DnsVerificationInterval { get; private set; } = TimeSpan.FromSeconds(DefaultDnsVerificationIntervalSeconds);
        public TimeSpan PostVerificationDelay { get; private set; } = TimeSpan.FromSeconds(DefaultPostVerificationDelaySeconds);
        public int ChallengePollingAttempts { get; private set; } = DefaultChallengePollingAttempts;
        public TimeSpan ChallengePollingInterval { get; private set; } = TimeSpan.FromSeconds(DefaultChallengePollingIntervalSeconds);
        public int OrderPollingAttempts { get; private set; } = DefaultOrderPollingAttempts;
        public TimeSpan OrderPollingInterval { get; private set; } = TimeSpan.FromSeconds(DefaultOrderPollingIntervalSeconds);

        /// <summary>Total time allowed for one enrollment, or null for no limit.</summary>
        public TimeSpan? EnrollmentTimeBudget { get; private set; }

        /// <summary>
        /// How long Enroll works on an order before returning it as pending and finishing it in the
        /// background; null when deferred issuance is off.
        /// </summary>
        public TimeSpan? PendingAfter { get; private set; } = TimeSpan.FromSeconds(DefaultPendingAfterSeconds);

        /// <summary>How long a pending order may keep trying, counted from the enrollment.</summary>
        public TimeSpan PendingOrderTimeout { get; private set; } = TimeSpan.FromMinutes(DefaultPendingOrderTimeoutMinutes);

        /// <summary>How long a finished pending order stays in the store after it was first reported.</summary>
        public TimeSpan PendingRetention { get; private set; } = TimeSpan.FromDays(DefaultPendingRetentionDays);

        /// <summary>
        /// Builds settings from the connector configuration. Invalid values are reported by
        /// <see cref="Validate"/>; here they fall back to defaults so that a bad value never
        /// produces a negative delay or zero attempts at runtime.
        /// </summary>
        public static EnrollmentSettings FromConfig(AcmeClientConfig config)
        {
            if (config == null) throw new ArgumentNullException(nameof(config));

            var s = new EnrollmentSettings();

            if (TryParseEnum<DnsVerificationMode>(config.DnsVerificationMode, out var mode))
                s.DnsVerificationMode = mode;
            if (TryParseEnum<DnsVerificationFailureAction>(config.DnsVerificationFailureAction, out var action))
                s.DnsVerificationFailureAction = action;

            s.InitialPropagationDelay = TimeSpan.FromSeconds(NonNegative(config.DnsPropagationDelaySeconds,
                s.DnsVerificationMode == DnsVerificationMode.ConfiguredOnly
                    ? DefaultConfiguredOnlyDnsPropagationDelaySeconds
                    : DefaultDnsPropagationDelaySeconds));
            s.DnsVerificationAttempts = Positive(config.DnsVerificationAttempts, DefaultDnsVerificationAttempts);
            s.DnsVerificationInterval = TimeSpan.FromSeconds(NonNegative(config.DnsVerificationIntervalSeconds, DefaultDnsVerificationIntervalSeconds));
            s.PostVerificationDelay = TimeSpan.FromSeconds(NonNegative(config.PostVerificationDelaySeconds, DefaultPostVerificationDelaySeconds));
            s.ChallengePollingAttempts = Positive(config.ChallengePollingAttempts, DefaultChallengePollingAttempts);
            s.ChallengePollingInterval = TimeSpan.FromSeconds(NonNegative(config.ChallengePollingIntervalSeconds, DefaultChallengePollingIntervalSeconds));
            s.OrderPollingAttempts = Positive(config.OrderPollingAttempts, DefaultOrderPollingAttempts);
            s.OrderPollingInterval = TimeSpan.FromSeconds(NonNegative(config.OrderPollingIntervalSeconds, DefaultOrderPollingIntervalSeconds));

            if (config.EnrollmentTimeBudgetSeconds is int budget && budget > 0)
                s.EnrollmentTimeBudget = TimeSpan.FromSeconds(budget);

            var pendingAfter = config.PendingAfterSeconds is int pa && pa >= 0 && pa < CommandEnrollTimeoutSeconds
                ? pa
                : DefaultPendingAfterSeconds;
            s.PendingAfter = pendingAfter == 0 ? (TimeSpan?)null : TimeSpan.FromSeconds(pendingAfter);
            s.PendingOrderTimeout = TimeSpan.FromMinutes(Positive(config.PendingOrderTimeoutMinutes, DefaultPendingOrderTimeoutMinutes));
            s.PendingRetention = TimeSpan.FromDays(Positive(config.PendingRetentionDays, DefaultPendingRetentionDays));

            return s;
        }

        /// <summary>
        /// Returns a description of every invalid DNS verification or polling setting.
        /// An empty list means the settings are valid.
        /// </summary>
        public static List<string> Validate(AcmeClientConfig config)
        {
            var problems = new List<string>();
            if (config == null)
            {
                problems.Add("Configuration is missing.");
                return problems;
            }

            if (!string.IsNullOrWhiteSpace(config.DnsVerificationMode) &&
                !TryParseEnum<DnsVerificationMode>(config.DnsVerificationMode, out _))
            {
                problems.Add($"{nameof(AcmeClientConfig.DnsVerificationMode)} must be one of {string.Join(", ", Enum.GetNames(typeof(DnsVerificationMode)))} (got '{config.DnsVerificationMode}').");
            }

            if (!string.IsNullOrWhiteSpace(config.DnsVerificationFailureAction) &&
                !TryParseEnum<DnsVerificationFailureAction>(config.DnsVerificationFailureAction, out _))
            {
                problems.Add($"{nameof(AcmeClientConfig.DnsVerificationFailureAction)} must be one of {string.Join(", ", Enum.GetNames(typeof(DnsVerificationFailureAction)))} (got '{config.DnsVerificationFailureAction}').");
            }

            RequirePositive(problems, nameof(AcmeClientConfig.DnsVerificationAttempts), config.DnsVerificationAttempts);
            RequirePositive(problems, nameof(AcmeClientConfig.ChallengePollingAttempts), config.ChallengePollingAttempts);
            RequirePositive(problems, nameof(AcmeClientConfig.OrderPollingAttempts), config.OrderPollingAttempts);
            RequireNonNegative(problems, nameof(AcmeClientConfig.DnsPropagationDelaySeconds), config.DnsPropagationDelaySeconds);
            RequireNonNegative(problems, nameof(AcmeClientConfig.DnsVerificationIntervalSeconds), config.DnsVerificationIntervalSeconds);
            RequireNonNegative(problems, nameof(AcmeClientConfig.PostVerificationDelaySeconds), config.PostVerificationDelaySeconds);
            RequireNonNegative(problems, nameof(AcmeClientConfig.ChallengePollingIntervalSeconds), config.ChallengePollingIntervalSeconds);
            RequireNonNegative(problems, nameof(AcmeClientConfig.OrderPollingIntervalSeconds), config.OrderPollingIntervalSeconds);
            RequireNonNegative(problems, nameof(AcmeClientConfig.EnrollmentTimeBudgetSeconds), config.EnrollmentTimeBudgetSeconds);
            RequireNonNegative(problems, nameof(AcmeClientConfig.PendingAfterSeconds), config.PendingAfterSeconds);
            if (config.PendingAfterSeconds is int after && after >= CommandEnrollTimeoutSeconds)
                problems.Add($"{nameof(AcmeClientConfig.PendingAfterSeconds)} must be less than {CommandEnrollTimeoutSeconds}, Keyfactor Command's timeout for an enrollment call (got {after}). Use 0 to turn deferred issuance off.");
            RequirePositive(problems, nameof(AcmeClientConfig.PendingOrderTimeoutMinutes), config.PendingOrderTimeoutMinutes);
            RequirePositive(problems, nameof(AcmeClientConfig.PendingRetentionDays), config.PendingRetentionDays);

            return problems;
        }

        private static bool TryParseEnum<T>(string value, out T result) where T : struct
        {
            result = default;
            if (string.IsNullOrWhiteSpace(value))
                return false;
            // Reject numeric strings, which Enum.TryParse would otherwise accept.
            var trimmed = value.Trim();
            if (int.TryParse(trimmed, out _))
                return false;
            return Enum.TryParse(trimmed, ignoreCase: true, out result) && Enum.IsDefined(typeof(T), result);
        }

        private static int Positive(int? value, int fallback) => value is int v && v > 0 ? v : fallback;

        private static int NonNegative(int? value, int fallback) => value is int v && v >= 0 ? v : fallback;

        private static void RequirePositive(List<string> problems, string name, int? value)
        {
            if (value is int v && v < 1)
                problems.Add($"{name} must be at least 1 (got {v}).");
        }

        private static void RequireNonNegative(List<string> problems, string name, int? value)
        {
            if (value is int v && v < 0)
                problems.Add($"{name} must be >= 0 (got {v}).");
        }
    }
}
