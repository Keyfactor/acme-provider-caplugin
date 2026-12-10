namespace Keyfactor.Extensions.CAPlugin.Acme
{
    public class AcmeClientConfig
    {
        public bool Enabled { get; set; } = true;
        public string DirectoryUrl { get; set; } = "https://acme-v02.api.letsencrypt.org/directory";
        public string Email { get; set; } = string.Empty;
        public string EabKid { get; set; } = null;
        public string EabHmacKey { get; set; } = null;
        public string SignerEncryptionPhrase{ get; set; } = null;

        // Container Deployment Support
        public string AccountStoragePath { get; set; } = null;

        // DNS Propagation Delay (in seconds) - wait this long after creating DNS records before checking propagation
        public int DnsPropagationDelaySeconds { get; set; } = 60;

        // DNS verification servers: comma-separated IPs, IP:port, [IPv6]:port or hostnames.
        // Used for TXT verification and CNAME resolution.
        public string DnsVerificationServer { get; set; } = null;

        // The settings below are nullable so an empty value from the Gateway means "use the
        // default". Defaults and validation live in EnrollmentSettings.

        // Auto | ConfiguredOnly | Public
        public string DnsVerificationMode { get; set; } = null;

        // Fail | Submit
        public string DnsVerificationFailureAction { get; set; } = null;

        public int? DnsVerificationAttempts { get; set; } = null;
        public int? DnsVerificationIntervalSeconds { get; set; } = null;
        public int? PostVerificationDelaySeconds { get; set; } = null;
        public int? ChallengePollingAttempts { get; set; } = null;
        public int? ChallengePollingIntervalSeconds { get; set; } = null;
        public int? OrderPollingAttempts { get; set; } = null;
        public int? OrderPollingIntervalSeconds { get; set; } = null;

        // 0 or empty = no limit
        public int? EnrollmentTimeBudgetSeconds { get; set; } = null;

    }
}
