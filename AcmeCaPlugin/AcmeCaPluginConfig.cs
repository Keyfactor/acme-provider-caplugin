using Keyfactor.AnyGateway.Extensions;
using System.Collections.Generic;

namespace Keyfactor.Extensions.CAPlugin.Acme
{
    public class AcmeCaPluginConfig
    {
        public static Dictionary<string, PropertyConfigInfo> GetPluginAnnotations()
        {
            return new Dictionary<string, PropertyConfigInfo>()
            {
                ["Enabled"] = new PropertyConfigInfo()
                {
                    Comments = "Enable or disable this CA connector. When disabled, all operations (ping, enroll, sync) are skipped.",
                    Hidden = false,
                    DefaultValue = "true",
                    Type = "Bool"
                },
                ["DirectoryUrl"] = new PropertyConfigInfo()
                {
                    Comments = "ACME directory URL (e.g. Let's Encrypt, ZeroSSL, etc.)",
                    Hidden = false,
                    DefaultValue = "https://acme-v02.api.letsencrypt.org/directory",
                    Type = "String"
                },
                ["Email"] = new PropertyConfigInfo()
                {
                    Comments = "Email for ACME account registration.",
                    Hidden = false,
                    DefaultValue = "",
                    Type = "String"
                },
                ["EabKid"] = new PropertyConfigInfo()
                {
                    Comments = "External Account Binding Key ID (optional)",
                    Hidden = false,
                    DefaultValue = "",
                    Type = "String"
                },
                ["EabHmacKey"] = new PropertyConfigInfo()
                {
                    Comments = "External Account Binding HMAC key (optional)",
                    Hidden = true,
                    DefaultValue = "",
                    Type = "Secret"
                },
                ["SignerEncryptionPhrase"] = new PropertyConfigInfo()
                {
                    Comments = "Used to encrypt singer information when account is saved to disk (optional)",
                    Hidden = true,
                    DefaultValue = "",
                    Type = "Secret"
                },
                // Container Deployment
                ["AccountStoragePath"] = new PropertyConfigInfo()
                {
                    Comments = "Path for ACME account storage. Defaults to %APPDATA%\\AcmeAccounts on Windows or ./AcmeAccounts in containers.",
                    Hidden = false,
                    DefaultValue = "",
                    Type = "String"
                },

                // DNS Propagation Settings
                ["DnsPropagationDelaySeconds"] = new PropertyConfigInfo()
                {
                    Comments = "Fixed wait in seconds after creating DNS records, before checking that they are visible. Leave empty for the default: 0 in ConfiguredOnly mode, where the configured servers are polled until they return the record, and 60 otherwise. Set 0 to skip the delay in any mode.",
                    Hidden = false,
                    DefaultValue = "",
                    Type = "Number"
                },

                // DNS Verification Settings
                ["DnsVerificationServer"] = new PropertyConfigInfo()
                {
                    Comments = "DNS server(s) used to verify challenge TXT records and resolve CNAME delegation. Comma-separated IPs, IP:port, [IPv6]:port or hostnames (e.g. 10.3.10.37, ns1.corp.local). When set, every server must return the record. Leave empty to use public resolvers (unless DnsVerificationMode is ConfiguredOnly).",
                    Hidden = false,
                    DefaultValue = "",
                    Type = "String"
                },
                ["DnsVerificationMode"] = new PropertyConfigInfo()
                {
                    Comments = "Auto: use DnsVerificationServer if set, otherwise public resolvers. ConfiguredOnly: use only DnsVerificationServer and never contact public resolvers (for restricted networks). Public: always use public resolvers.",
                    Hidden = false,
                    DefaultValue = "Auto",
                    Type = "String"
                },
                ["DnsVerificationAttempts"] = new PropertyConfigInfo()
                {
                    Comments = "Maximum number of times to check that a challenge TXT record is visible before giving up.",
                    Hidden = false,
                    DefaultValue = EnrollmentSettings.DefaultDnsVerificationAttempts.ToString(),
                    Type = "Number"
                },
                ["DnsVerificationIntervalSeconds"] = new PropertyConfigInfo()
                {
                    Comments = "Seconds between DNS verification checks.",
                    Hidden = false,
                    DefaultValue = EnrollmentSettings.DefaultDnsVerificationIntervalSeconds.ToString(),
                    Type = "Number"
                },
                ["PostVerificationDelaySeconds"] = new PropertyConfigInfo()
                {
                    Comments = "Seconds to wait after the TXT record is confirmed visible, before asking the CA to validate. Gives the CA's resolvers time to see the record.",
                    Hidden = false,
                    DefaultValue = EnrollmentSettings.DefaultPostVerificationDelaySeconds.ToString(),
                    Type = "Number"
                },
                ["DnsVerificationFailureAction"] = new PropertyConfigInfo()
                {
                    Comments = "What to do if the TXT record is never confirmed visible. Fail: fail the enrollment without submitting the challenge. Submit: submit the challenge anyway (use for split-horizon DNS where the verification server can't see the record).",
                    Hidden = false,
                    DefaultValue = "Fail",
                    Type = "String"
                },

                // Challenge and order polling
                ["ChallengePollingAttempts"] = new PropertyConfigInfo()
                {
                    Comments = "Maximum number of times to poll a submitted challenge for its result. TXT records are kept until the challenge is final.",
                    Hidden = false,
                    DefaultValue = EnrollmentSettings.DefaultChallengePollingAttempts.ToString(),
                    Type = "Number"
                },
                ["ChallengePollingIntervalSeconds"] = new PropertyConfigInfo()
                {
                    Comments = "Seconds between challenge status polls.",
                    Hidden = false,
                    DefaultValue = EnrollmentSettings.DefaultChallengePollingIntervalSeconds.ToString(),
                    Type = "Number"
                },
                ["OrderPollingAttempts"] = new PropertyConfigInfo()
                {
                    Comments = "Maximum number of times to poll the order while waiting for it to become ready and for the certificate to be issued.",
                    Hidden = false,
                    DefaultValue = EnrollmentSettings.DefaultOrderPollingAttempts.ToString(),
                    Type = "Number"
                },
                ["OrderPollingIntervalSeconds"] = new PropertyConfigInfo()
                {
                    Comments = "Seconds between order status polls.",
                    Hidden = false,
                    DefaultValue = EnrollmentSettings.DefaultOrderPollingIntervalSeconds.ToString(),
                    Type = "Number"
                },
                ["EnrollmentTimeBudgetSeconds"] = new PropertyConfigInfo()
                {
                    Comments = "Optional limit on the total time of one enrollment. When set, the enrollment fails with a message naming the step instead of being cut off by the caller's timeout (Command times out after 100 seconds). 0 = no limit.",
                    Hidden = false,
                    DefaultValue = "0",
                    Type = "Number"
                }

            };
        }

        public static Dictionary<string, PropertyConfigInfo> GetTemplateParameterAnnotations()
        {
            return new Dictionary<string, PropertyConfigInfo>();
        }
    }
}
