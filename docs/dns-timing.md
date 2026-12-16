# How a DNS-01 enrollment spends its time

[← Back to DNS Propagation Logic in the README](../README.md#-dns-propagation-logic)

An enrollment goes through five timed phases, numbered ① to ⑤ below and in the README's settings table.

- **Fixed waits (① and ③, yellow)** always take their full time.
- **Polling loops (②, ④ and ⑤, blue)** stop as soon as the thing they wait for has happened. Each loop has two settings: **attempts** is how many times it checks, and **interval** is how long it waits between checks.

All of these waits count against `EnrollmentTimeBudgetSeconds`. The TXT record is deleted at the end, whether the enrollment succeeds or fails.

| | Phase | Settings | Default | Longest wait |
|---|---|---|---|---|
| ① | Initial delay | `DnsPropagationDelaySeconds` | empty: 0 in `ConfiguredOnly`, 60 otherwise | the value, every time |
| ② | DNS check | `DnsVerificationAttempts`, `DnsVerificationIntervalSeconds` | 6, 5 s | (attempts − 1) × interval = 25 s per name; the first check runs at once |
| ③ | Post-verification delay | `PostVerificationDelaySeconds` | 10 s | the value, every time |
| ④ | Challenge polling | `ChallengePollingAttempts`, `ChallengePollingIntervalSeconds` | 15, 2 s | attempts × interval = 30 s per name |
| ⑤ | Order polling | `OrderPollingAttempts`, `OrderPollingIntervalSeconds` | 30, 2 s | attempts × interval, for each of two rounds: up to 2 × 60 s |

## Part 1: before the challenge is submitted (① to ③)

The plugin checks your DNS itself, using the verification servers chosen by `DnsVerificationMode` and `DnsVerificationServer`.

![Part 1 flowchart. After the order is created and the DNS plugin writes the TXT record: ① fixed wait DnsPropagationDelaySeconds. ② Is the exact TXT value on every verification server? If not yet, wait DnsVerificationIntervalSeconds and check again, up to DnsVerificationAttempts checks in all. If yes, go to ③. If it is still missing after the last check, DnsVerificationFailureAction decides: Fail (the default) ends the enrollment without submitting the challenge and deletes the TXT record; Submit goes on to ③. ③ fixed wait PostVerificationDelaySeconds, then submit the challenge and continue in part 2.](images/dns-timing-1-dns.png)

## Part 2: after the challenge is submitted (④ and ⑤)

The CA now checks DNS from its own resolvers. The plugin only asks the CA for the result.

![Part 2 flowchart. After the challenge is submitted: ④ wait ChallengePollingIntervalSeconds, then ask the CA whether the challenge is valid, up to ChallengePollingAttempts polls in all. Pending repeats the wait. Invalid, or still pending after the last poll, ends the enrollment with the CA's status. Valid goes to ⑤ order polling round 1, every OrderPollingIntervalSeconds up to OrderPollingAttempts, until the order is ready; then finalize by sending the CSR; then ⑤ round 2 with the same two settings until the certificate is issued. If either round runs out, the enrollment fails with order not ready. Once issued, the certificate is downloaded and the TXT record is deleted, which also happens on every failure.](images/dns-timing-2-ca.png)

What each phase waits for, and which error message means a setting should be raised, are in the README's table: [What each setting waits for, and when to change it](../README.md#what-each-setting-waits-for-and-when-to-change-it).

For a real enrollment measured against these phases, see [A captured enrollment, step by step](sample-enrollment-timing.md).

## Updating the diagrams

The images are drawn from [diagrams/dns-timing-1-dns.mmd](diagrams/dns-timing-1-dns.mmd) and [diagrams/dns-timing-2-ca.mmd](diagrams/dns-timing-2-ca.mmd). Each is kept about as wide as GitHub's page column, so it shows near full size. After editing one, render it again:

```text
npx -p @mermaid-js/mermaid-cli mmdc -i docs/diagrams/dns-timing-1-dns.mmd -o docs/images/dns-timing-1-dns.png -s 2 -b white -w 900
npx -p @mermaid-js/mermaid-cli mmdc -i docs/diagrams/dns-timing-2-ca.mmd -o docs/images/dns-timing-2-ca.png -s 2 -b white -w 900
```
