# v2.1.0
* DNS verification now applies to every DNS provider plugin, including Infoblox and RFC 2136: the plugin confirms the exact TXT value is visible on the verification server(s) before submitting the challenge
* `DnsVerificationServer` accepts multiple servers, ports and hostnames; an invalid value is an error instead of a silent fallback to public resolvers
* New `DnsVerificationMode` setting, including `ConfiguredOnly` for networks without access to public resolvers
* `DnsPropagationDelaySeconds` can be left empty. It then defaults to 0 in `ConfiguredOnly` mode, so the configured servers are polled at once instead of after a fixed 60 seconds; other modes keep 60. A value that is already set, including 60, is kept
* New settings for DNS verification attempts and interval, post-verification delay, failure action, challenge and order polling, and a total enrollment time budget
* The plugin now waits for each challenge to be valid or invalid, and fails with the CA's error when a challenge is invalid
* TXT records are removed only after the challenges are final and the order is finalized, and are also removed on failure
* DNS checks and challenge polls are recorded in the enrollment flow summary
* Fixed TXT values being compared case-insensitively
* Fixed the misleading "will be synced later" message when an order is not ready  

# v2.0.0
* Dns Plugin Support
* Cname Proxy Support 
  
# v1.3.0
* Containerization Changes for SaaS Environment
* Fixed URL CaId Length issue
 
 # v1.2.0
* Added RFC 2136 Dynamic DNS Provider Support (BIND with TSIG authentication)
* Added Infoblox DNS Provider Support
* Added configurable DNS verification server for private/local DNS zones
* Fixed issue with Multiple Sans in the CSR

# v1.1.0
* Infoblox NIOS DNS Provider Support Added 
  
 # v1.0.2
* Fix DNS issue when fields outside domain are in the subject
  
 # v1.0.1
* Added build for `.net8`

# v1.0.0
* Initial Release. Support for Acme.  Enroll and Revocation
