# Runbook: Triage and Detection

## Purpose
Detect Loki Bot style clear-text HTTP POST beacons using UA and URI.

## Prerequisites
- tshark or Suricata/Zeek with equivalent rule
- Clean working directory
- Verified PCAP

## Authorized Scope
Indicator matching on authorized network captures.

## Inputs
- PCAP file
- Filter definition

## Filter (tshark)
http.request and ip.dst==194.55.224.9 and http.user_agent contains "Charon" and http.request.uri contains "fre.php"

## Steps
1. Run filter against target.
2. Run same filter against baseline (M1).
3. Record counts and sample frames.
4. Check inter-arrival times.
5. Document confidence and limitations.

## Exact Commands
```
tshark -r target.pcap -Y 'http.request and ip.dst==194.55.224.9 and http.user_agent contains "Charon"' -T fields -e frame.number -e frame.time -e http.request.uri -e http.user_agent -e http.content_length
tshark -r baseline.pcap -Y 'http.request and http.user_agent contains "Charon"' -T fields -e frame.number
```

## Expected Outputs
Target: multiple matches. Baseline: zero matches.

## Acceptance Checks
Positive on target. Negative on baseline. URI path contains fre.php. Content-Length under 400 bytes.

## Failure Handling
Unexpected matches on baseline: investigate false positive. Zero matches on target: confirm PCAP hash and filter syntax.

## Escalation Criteria
Confirmed matches plus endpoint process evidence. Matches on additional hosts. Server response other than 404 with payload.