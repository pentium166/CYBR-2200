# Case Study

## 1. Scope, authorization and provenance
| Dataset | Role | Authorization and source | SHA-256 |
|---|---|---|---|
| `Wireshark-tutorial-filter-expressions-1-of-5.pcap` | Investigation | Public training data from [Unit 42](https://github.com/PaloAltoNetworks/Unit42-Wireshark-tutorials) (ISC license), linked and not republished | `194dea7c63543933f966cd5998bbe1ee19f37311f431895b4732598006027ef6` |
| `10.28.26 - Copy.pcapng` | Baseline | Analyst's own home network; kept private | `221ad7aa01ecde7898c2b558f74e95fe9e9f5c71601297ad1713d49b5eb2e4e1` |

The two datasets come from different networks and years. The baseline is a method comparison and a negative test, **not** a record of this host's normal behavior. Analysis was offline; nothing recovered from traffic was executed.

![Two capture points. The investigation capture appears to be taken on the LAN side of host 10.8.15.101; the baseline was taken on the analyst's own Windows Wi-Fi interface.](images/capture_points.png)

## 2. Inventory
| Item | Investigation | Baseline (from Milestone 1) |
|---|---|---|
| Frames | 2,659 | 1,853 |
| Frame bytes | 979,411 | 812,949 |
| Duration | 2,872.65 s | 38.757 s |
| Window (UTC) | 2023-08-15 23:11:12 to 23:59:05 | 2026-10-29 00:30:10 to 00:30:49 |
| Main host | 10.8.15.101 | 192.168.12.209 |

## 3. Protocol baseline
**Investigation capture** ([protocol hierarchy](evidence/protocol_hierarchy.txt), [IP conversations](evidence/ip_conversations.txt)). Denominator: 2,659 frames.

| Protocol | Frames | Bytes |
|---|---|---|
| TCP | 2,307 | 866,364 |
| of which TLS | 593 | 325,383 |
| of which HTTP | 100 | 25,495 |
| UDP | 320 | 111,407 |
| of which QUIC | 123 | 83,084 |
| of which DNS | 98 | 14,253 |

There are 97 TCP SYNs (49 to 194.55.224.9) and 47 TLS Client Hellos. The only plaintext HTTP besides the POSTs is one Windows connectivity check (frame 24). TLS server names seen are Microsoft, Bing and MSN services.

**Home baseline** (Milestone 1): IPv4 1,832 frames; TCP 1,547 (711,560 B); UDP 277 (99,915 B); ARP 21; DNS 84 messages; 30 TCP connection attempts; 30 TLS Client Hellos; 4 HTTP messages. Annotated TCP exchange: frames 254, 257, 258 (handshake), 259 (`GET /generate_204`), 263 (204 reply). DNS pairs: frames 62-63 (`google.com`) and 72-73 (`example.com`).

| Filter | Question | Count | Example frames |
|---|---|---|---|
| `dns` | DNS messages present? | 84 | 62, 63 |
| `tcp.port == 443` | Traffic on port 443? | 1,479 | 93, 96 |
| `http` | Any plaintext HTTP? | 4 | match 259, 263; non-match 1 |
| `ip.addr == 192.168.12.209 && tcp.flags.syn == 1 && tcp.flags.ack == 0` | Connection attempts involving the client? | 30 | 93, 139 |
| `tls.handshake.type == 1` | TLS Client Hellos? | 30 | 96, 150, 537 |

`ip.addr` matches either direction; use `ip.src` to ask strictly about outbound attempts.

Encrypted traffic: in both captures only addresses, ports, sizes, timing and some handshake fields are visible for TLS and QUIC.

## 4. Investigation question
Does 10.8.15.101 send repeated, unencrypted HTTP POSTs to 194.55.224.9 consistent with published LokiBot behavior, and what scope and impact can be observed?

## 5. Normalized timeline
All times UTC. Machine-readable copy: [timeline.csv](evidence/timeline.csv).

| Time | Frame | Observation |
|---|---|---|
| 23:11:12.533 | 1-2 | DHCP request and ACK for DESKTOP-WIN11PC |
| 23:11:13.601 | 24 | Windows connectivity check |
| 23:12:37.713 | 434 | First SYN to 194.55.224.9:80 |
| 23:12:37.862 | 439 | First POST, 334 bytes, type 0x27 |
| 23:12:38.296 | 441 | HTTP 404, 15-byte body |
| 23:12:38.503 | 451 | Second POST, 224 bytes, type 0x27 |
| 23:12:39.080 | 463 | Third POST, 197 bytes, type 0x28 |
| 23:12:39.425 | 465 | First 404 with 23-byte body |
| 23:13:39.617 | 545 | Repeats begin, about every 60.5 s |
| 23:59:04.830 | 2654 | 49th and last POST |

## 6. Findings
Commands are run by [scripts/run_all.sh](scripts/run_all.sh) and [scripts/run_all.ps1](scripts/run_all.ps1).

![Annotated request in frame 439 and response in frame 465, with host and account data redacted.](images/annotated_exchange.png)

Text version of the image: Frame 439 is `POST /luiz/five/fre.php HTTP/1.0` with user agent `Mozilla/4.08 (Charon; Inferno)`, `Host: 194.55.224.9`, `Content-Type: application/octet-stream`, `Content-Key: 65D340C8` and `Content-Length: 334`. The body starts `12 00 27 00` (version 0x12, type 0x27); the rest is redacted. Frame 465, the reply to frame 463, is `HTTP/1.0 404 Not Found`, `Content-Length: 23`; its body is `08 00 00 00 00 00 00 00` followed by `File not found.`

### F1. Repeated POSTs matching LokiBot indicators
- **Observed (high):** 49 POSTs, each on its own TCP connection, to `/luiz/five/fre.php`, with user agent `Mozilla/4.08 (Charon; Inferno)`.
- **Assessed (moderate to high):** LokiBot. [Cofense](https://cofense.com/blog/lokibot-phishing-malware-baseline/) documents this user agent and lists `fre.php` panels, including one on the same IP under a different path.
- **Filter:** v2 in [filters.txt](detection/filters.txt). **Evidence:** [posts.csv](evidence/posts.csv).
- **Limitation:** network strings can be imitated; no sample or process data.

### F2. Application data sent in the first two messages
- **Observed (high):** body bytes begin `12 00 27 00` in frames 439 and 451 and `12 00 28 00` in the other 47. Frame 439 holds readable host and user strings.
- **Assessed (moderate to high):** [Navarrete et al., Unit 42](https://unit42.paloaltonetworks.com/lokibot-spike-analysis/) describe type 0x27 as stolen application or credential data and 0x28 as a command request.
- **Reproduce:** procedure P2, "Message header words".
- **Limitation:** the remaining data was not decompressed or validated. Contents are deliberately not reproduced here.

### F3. Automated cadence
- **Observed (high):** the first three POSTs span 1.22 s. Then 46 gaps of 60.51 to 60.78 s (mean 60.56 s) until the capture ends.
- **Evidence:** [post timeline](images/post_timeline.png), [posts.csv](evidence/posts.csv).
- **Limitation:** nothing after 23:59:05. [Malpedia's summary](https://malpedia.caad.fkie.fraunhofer.de/details/win.lokipws) gives a default command-request interval of 10 minutes, which does not match. A modified or different build is possible; this capture cannot say.

![Scatter plot of 49 POSTs over 46 minutes: two larger application-data messages at the start, then 47 requests of 197 bytes at a steady interval.](images/post_timeline.png)

### F4. No plaintext DNS answer gave the server address
- **Observed (high, this capture only):** 49 DNS responses, 48 with A records, none containing 194.55.224.9. Filter: `dns.a==194.55.224.9` returns 0. The HTTP `Host` header is the bare IP.
- **Assessed (moderate):** the client was probably configured with the IP.
- **Limitation:** a lookup before the capture, a cached answer, or encrypted DNS would not show.
- **Correction:** Milestones 2 and 3 used `ip.addr==194.55.224.9 && dns`, which only tests packet endpoints and could not support this claim.

### F5. The server's replies are not all alike
- **Observed (high):** all 49 replies are HTTP 404. Two bodies are `File not found.` (15 bytes). The other 47, all answering type 0x28 requests, put `08 00 00 00 00 00 00 00` before that text.
- **Hypothesis (low):** a command reply carrying no commands. A [published LokiBot exchange](https://github.com/executemalware/Malware-IOCs/blob/main/2024-03-25%20Lokibot%20IOCs) shows a similar 23-byte 404, but no source reviewed here defines the 8 bytes.
- **Meaning:** a 404 should not be read as "the server rejected the data".

**Correlation:** no host, proxy, firewall or IDS logs came with this capture. CSV files here are derived from the same packets and are not independent corroboration.

## 7. Competing explanations
| Hypothesis | For | Against | What would distinguish it |
|---|---|---|---|
| A. LokiBot infection | User agent, path, header words, host data in body, automated cadence | Interval differs from the reported default; no sample | Process and file listing, memory image, hash of the sending program |
| B. Benign or misconfigured application (AI-proposed) | Plain HTTP; host also does normal Microsoft traffic; 404s could mean a wrong URL | Unusual user agent; host and user data in a binary body; 8-byte reply prefix | Identify the process and its signer; ask the system owner |
| C. Test or simulation tool imitating LokiBot | The capture is distributed as training material | Packets alone cannot separate imitation from the real thing | Provenance from the publisher; endpoint evidence |

## 8. Conclusion
The evidence supports automated command-and-control style traffic matching LokiBot, including two messages of the application-data type. ATT&CK: T1071.001 Web Protocols (observed HTTP) and T1041 Exfiltration Over C2 Channel (supported by F2). Credential-access techniques reported for this family were **not** observed. No attacker attribution is made. Family reference: [MITRE ATT&CK software entry for LokiBot (S0447)](https://attack.mitre.org/software/S0447/).

**Next steps:** isolate and preserve the host; reset credentials from a clean device; search all sensors for the user agent, path and IP; collect endpoint process and persistence data.

## 9. Limitations
- One host, one 48-minute window, supplied by a third party, capture position not documented.
- No endpoint, server or log data. No TLS or QUIC decryption.
- The home baseline is from a different network and cannot define normal for this host.
- Detection was tested on six public or synthetic files plus the baseline; this does not measure a real false-positive rate.
