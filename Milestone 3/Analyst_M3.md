# M3 Revised Investigation and Procedures

## 1. Revised Case

### Scope
Unit 42 PCAP analysis for Loki Bot indicators on host 10.8.15.101.

### Inventory
- Target PCAP: Wireshark-tutorial-filter-expressions-1-of-5.pcap
- SHA-256: 194dea7c63543933f966cd5998bbe1ee19f37311f431895b4732598006027ef6
- Frames: 2659
- Duration: ~47.9 min
- Host: 10.8.15.101 (DESKTOP-WIN11PC)
- Baseline M1: SHA-256 221ad7aa01ecde7898c2b558f74e95fe9e9f5c71601297ad1713d49b5eb2e4e1 (1853 frames, ~39 s)

### Baseline (from M1)
Short home Wi-Fi capture. Dominant client 192.168.12.209. Mostly TLS 443 and DNS to gateway. 4 clear-text HTTP portal checks. No Loki indicators.

### Timeline (UTC 2023-08-15)
See timeline.csv.
- 23:11:12 DHCP lease for 10.8.15.101
- 23:11:13 NBNS registration
- 23:11:13 Microsoft connectivity check
- 23:12:37 First SYN to 194.55.224.9:80
- 23:12:37 First POST /luiz/five/fre.php UA Mozilla/4.08 (Charon Inferno)
- 23:12:38 to 23:59 ~49 POSTs at ~60 s intervals

### Supported Findings
1. Repeated HTTP POST beacons to known Loki Bot URI. High confidence. Direct packet evidence plus public UA/URI match.
2. Direct IP communication. No DNS for 194.55.224.9 inside capture. High confidence for negative finding.
3. Persistent ~60 s beacon cadence. High confidence inside window.

### Limitations
Single-host view. No decryption keys. No process list. No long baseline. Capture ends at 23:59. 404 responses do not disprove acceptance of POSTs.

### Feedback-Response Log
See feedback_response_log.md.
Key change: added timeline.csv, evidence index, full command transcript, AI verification. Confirmed malware identity remains hypothesis. Exfiltration remains hypothesis based on body size.

## 2. Three Operational Procedures

See separate runbook files.

## 3. Detection Validation

Filter version: loki_http_post_v1
Positive: target PCAP yields ~49 matches.
Negative: M1 baseline yields 0 matches.
Boundary: same URI different UA yields 0. Different path same UA yields 0.

Exact commands in runbook_triage_detection.md and clean_run_transcript.txt.
False-positive analysis: UA and path combination is highly specific. No known benign use.

Missed cases: TLS-wrapped variants or DoH-hidden DNS not covered by this clear-text filter.

## 4. Clean-Run Reproduction

Executed from empty directory using only written steps.
Results: 49 POSTs extracted. Cadence confirmed. No DNS for C2 IP.
Ambiguities fixed: path spelling /luiz/five/fre.php. Content-Length range 197-334.
Versions: tshark 4.x assumed. PCAP hashes verified.
Remaining: original PCAP file must be present. No internet required for core steps.

## 5. Handoff and Portfolio

Procedures map to case evidence frames 434-2654.
Knowledge areas: network forensics, C2 detection, indicator validation.
Evidence index: evidence_index.csv
README: this package.
Stop when reproduction succeeds and next steps (endpoint collection) are documented.
Portfolio commit: replace with actual ID.
Playbook URLs: internal program links only.

## Applied AI
Four suggestions evaluated. Two independently checked against packet data. Human remains responsible for escalation. See ai_verification_record.md.