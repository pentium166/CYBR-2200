# Runbook: Capture and Preservation

## Purpose
Preserve original PCAP and compute integrity hashes for chain of custody.

## Prerequisites
- Read access to source PCAP
- sha256sum or equivalent
- Write access to evidence directory

## Authorized Scope
Network traffic captures only. No endpoint execution.

## Inputs
- Source PCAP path
- Case ID

## Steps
1. Copy PCAP to evidence directory.
2. Compute SHA-256.
3. Record frame count and duration with capinfos or tshark.
4. Store hash and metadata in evidence_index.csv.
5. Mark original as read-only.

## Exact Commands
```
cp source.pcap evidence/caseid_original.pcap
sha256sum evidence/caseid_original.pcap
tshark -r evidence/caseid_original.pcap -q -z io,stat,0
```

## Expected Outputs
- Identical hash to known good
- Frame count matches inventory
- Metadata file updated

## Acceptance Checks
Hash match. Frame count match. File permissions read-only for original.

## Failure Handling
Hash mismatch: stop. Re-acquire source. Notify chain-of-custody owner.

## Escalation Criteria
Missing source file. Hash mismatch after re-copy. Unauthorized access attempt.