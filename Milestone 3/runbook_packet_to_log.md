# Runbook: Packet-to-Log Processing

## Purpose
Extract HTTP POST indicators and timeline from PCAP into structured logs.

## Prerequisites
- tshark installed
- Preserved PCAP with verified hash
- Working directory with write access

## Authorized Scope
Read-only analysis of authorized PCAPs.

## Inputs
- Verified PCAP
- Output directory

## Steps
1. Verify hash.
2. Extract HTTP requests to C2 IP.
3. Extract DNS queries.
4. Build timeline of POSTs.
5. Compute conversation stats.

## Exact Commands
```
sha256sum target.pcap
tshark -r target.pcap -Y "http.request and ip.dst==194.55.224.9" -T fields -e frame.number -e frame.time -e http.request.uri -e http.user_agent -e http.content_length > posts.log
tshark -r target.pcap -Y "dns.qry.name" -T fields -e frame.number -e dns.qry.name > dns.log
tshark -r target.pcap -Y "ip.addr==194.55.224.9 && dns" -T fields -e frame.number
tshark -r target.pcap -q -z conv,tcp | grep 194.55.224.9
```

## Expected Outputs
posts.log with ~49 lines. Empty DNS match for C2 IP. Conversation stats showing sustained traffic.

## Acceptance Checks
POST count near 49. Inter-arrival near 60 s. No DNS for 194.55.224.9. UA matches Mozilla/4.08 (Charon Inferno).

## Failure Handling
Zero posts: confirm filter and IP. Tool error: check tshark version and PCAP integrity.

## Escalation Criteria
New URI or UA not in known set. Evidence of lateral movement. Large Content-Length indicating file exfil.