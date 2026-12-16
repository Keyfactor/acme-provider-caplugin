# A captured enrollment, step by step

[← Back to DNS Propagation Logic in the README](../README.md#-dns-propagation-logic) · [The timing flowchart](dns-timing.md)

This is one DNS-01 enrollment in a restricted-network setup, recorded with a packet capture on the Gateway's network and matched against the Gateway's log. It shows what each timing setting does on a real run.

- **Setup:** ACME CA plugin 2.1.0-rc.1 and the Infoblox NIOS DNS plugin 1.0.5-rc.2, on AnyCA Gateway REST 26.2.1, enrolling through Keyfactor Command against Let's Encrypt staging.
- **Result:** issued in **34.9 seconds**.
- Host names and addresses below are examples. The timings are from the real run.

## Settings

| Setting | Value |
|---|---|
| `DnsVerificationMode` | `ConfiguredOnly` |
| `DnsVerificationServer` | `ns1.example.internal`, a hostname, resolved by the Gateway to `10.0.0.53:53` |
| `DnsPropagationDelaySeconds` | empty, so **0** in this mode |
| `PostVerificationDelaySeconds` | empty, so the default **10** |
| `DnsVerificationAttempts` / `DnsVerificationIntervalSeconds` | empty, so the defaults **6** / **5 s** |
| Infoblox `Infoblox_Host` | `ns1.example.internal`, bare hostname (`https://` is assumed) |

## Every packet the Gateway sent, against time

![Timeline of the enrollment, in seconds after Command sent the request. Gateway lane: no initial delay, then a 10-second fixed wait from 11.9 s. Infoblox DNS lane: a CNAME query at 2.3 s answered "none" in 13 ms, and the TXT read-back at 11.9 s answered with the value in 14 ms, verified on check 1 of 6. Infoblox WAPI lane: six HTTPS calls between 2.4 and 11.9 s, each answered in 1.2 to 2.0 s, and one delete call at 31.9 s. Let's Encrypt lane: new order at 2.1 s, challenge submitted at 23.1 s, valid at 25.2 s, order ready at 27.5 s, issued at 31.9 s, on one kept-alive connection. Public resolvers lane: 0 packets.](images/sample-enrollment-timing.png)

Times are seconds after Command sent the request. The capture and the Gateway's log agree to within a few milliseconds.

## Step by step

| t (s) | Phase | Step | On the wire | In the Gateway log |
|---|---|---|---|---|
| 0.0 | | Command sends the CSR to the Gateway | | |
| 1.7 | | Connect to the ACME CA | One TLS connection to the CA, kept open throughout | |
| 2.1 | | Create the order | | `Order created … Status: pending` |
| 2.3 | | Look for a CNAME delegation | CNAME query to the configured server: no such name (13 ms) | `Using domain validator: InfobloxDomainValidator` |
| 2.4–11.9 | | Create the TXT record in Infoblox | 6 HTTPS calls to the WAPI, each on its own connection | `Created TXT record … view default, TTL 60s` |
| 11.9 | ① | Initial delay | none: 0 s in `ConfiguredOnly` | |
| 11.92 | ② | DNS check | TXT query to the configured server, answered with the exact value (14 ms) | `verified after 1 attempt(s): 1/1 found` |
| 11.9–23.1 | ③ | Post-verification delay, then submit the challenge | | `Challenge submitted, status: pending` |
| 25.2 | ④ | Challenge polling | | `Challenge … is valid` |
| 27.5–31.9 | ⑤ | Order polling, finalize, order polling | | `Order status polling completed. Final status: valid` |
| 31.9–33.2 | | Delete the TXT record | 1 HTTPS call to the WAPI | `Deleted TXT record …` |
| 33.4 | | Return the certificate | | `Enrollment completed successfully … Status: GENERATED` |
| 34.9 | | Command receives the certificate | | |

## Where the 34.9 seconds went

| Part | Seconds |
|---|---|
| Command hand-off, ACME account, new order | 2.1 |
| Find the Infoblox zone, create and read back the record (6 WAPI calls) | 9.8 |
| ② DNS check against the configured server | 0.03 |
| ③ Fixed wait after confirmation, then submit | 11.1 |
| ④ The CA validates the challenge | 2.1 |
| ⑤ Order ready, finalize, issue | 6.7 |
| Delete the TXT record (1 WAPI call) | 1.4 |
| Download and return to Command | 1.7 |

- **The largest part, ③, is a setting you choose.** `PostVerificationDelaySeconds` gives secondary servers and zone transfers time before the CA is asked to validate.
- **The second largest is the Infoblox appliance.** The network round trip was 14 ms, but each WAPI call took the appliance 1.2 to 2.0 s to answer, and it closed the connection after every response. Your appliance's speed sets this part.
- **② cost one query.** The record was visible on the first check, so the polling loop stopped at once; its 25-second maximum was never used.

## What the capture shows, and what it can't

- **Only the configured server was asked about the challenge.** Two DNS queries were sent for the challenge name, both to the configured server. None went to public resolvers.
- **Hostnames still use the Gateway's own resolver.** `ns1.example.internal`, the ACME CA's API host and its certificate-issuer hosts were resolved through the Gateway's normal system resolver. In a restricted network those names must resolve internally, or `DnsVerificationServer` can be given as an IP address.
- **HTTPS contents are encrypted.** For WAPI and CA traffic the capture shows timing and sizes. What each call did comes from the Gateway's log.
- **The CA's own check isn't visible.** The ACME CA validates from its own resolvers, directly against the zone's authoritative servers. `ConfiguredOnly` controls only the Gateway's checks, so the CA must still be able to reach a server that answers for the challenge zone.
