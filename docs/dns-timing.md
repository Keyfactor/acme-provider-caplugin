# How a DNS-01 enrollment spends its time

[← Back to DNS Propagation Logic in the README](../README.md#-dns-propagation-logic)

An enrollment goes through five timed phases, numbered ① to ⑤ below and in the README's settings table.

- **Fixed waits (① and ③, yellow)** always take their full time.
- **Polling loops (②, ④ and ⑤, blue)** stop as soon as the thing they wait for has happened. Each loop has two settings: **attempts** is how many times it checks, and **interval** is how long it waits between checks.

Every wait inside the yellow box counts against `EnrollmentTimeBudgetSeconds`. The TXT record is deleted at the end, whether the enrollment succeeds or fails.

![Flowchart of a DNS-01 enrollment: create the order and the TXT record; ① fixed wait DnsPropagationDelaySeconds; ② DNS check, repeated every DnsVerificationIntervalSeconds up to DnsVerificationAttempts times, with DnsVerificationFailureAction deciding what happens if the record never appears; ③ fixed wait PostVerificationDelaySeconds; submit the challenge; ④ challenge polling every ChallengePollingIntervalSeconds up to ChallengePollingAttempts times; ⑤ order polling in two rounds with OrderPollingIntervalSeconds and OrderPollingAttempts; download the certificate; delete the TXT record, which also runs on every failure.](images/dns-timing.png)

| | Phase | Settings | Default | Longest wait |
|---|---|---|---|---|
| ① | Initial delay | `DnsPropagationDelaySeconds` | empty: 0 in `ConfiguredOnly`, 60 otherwise | the value, every time |
| ② | DNS check | `DnsVerificationAttempts`, `DnsVerificationIntervalSeconds` | 6, 5 s | (attempts − 1) × interval = 25 s per name; the first check runs at once |
| ③ | Post-verification delay | `PostVerificationDelaySeconds` | 10 s | the value, every time |
| ④ | Challenge polling | `ChallengePollingAttempts`, `ChallengePollingIntervalSeconds` | 15, 2 s | attempts × interval = 30 s per name |
| ⑤ | Order polling | `OrderPollingAttempts`, `OrderPollingIntervalSeconds` | 30, 2 s | attempts × interval, for each of two rounds: up to 2 × 60 s |

What each phase waits for, and which error message means a setting should be raised, are in the README's table: [What each setting waits for, and when to change it](../README.md#what-each-setting-waits-for-and-when-to-change-it).

For a real enrollment measured against this flow, see [A captured enrollment, step by step](sample-enrollment-timing.md).

The diagram is drawn from [diagrams/dns-timing.mmd](diagrams/dns-timing.mmd). To update it, edit that file and render it again:

```text
npx -p @mermaid-js/mermaid-cli mmdc -i docs/diagrams/dns-timing.mmd -o docs/images/dns-timing.png -s 2 -b white -w 1100
```
