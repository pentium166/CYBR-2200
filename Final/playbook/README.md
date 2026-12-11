# Operations Playbook: Network Analysis

| Procedure | Knowledge area | Case evidence |
|---|---|---|
| [P1 Capture and preservation](P1_capture_preservation.md) | Network forensics, evidence handling | E01, E13 |
| [P2 Packet-to-log processing](P2_packet_to_log.md) | Protocol analysis | E02 to E08 |
| [P3 Triage and detection](P3_triage_detection.md) | Detection engineering, escalation | E09, E10 |

All three run from one command: `scripts/run_all.ps1` (Windows) or `scripts/run_all.sh`. Output goes to a new `run_<UTC time>` folder each time.

**Stop** when hashes match, there are no FAIL rows, and results are recorded. **Do not** run recovered objects, contact the server, or publish request bodies.
