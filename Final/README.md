# Network Analysis Case Study: Repeated HTTP POSTs from a Windows host

## Overview
Offline analysis of a public Palo Alto Networks Unit 42 training capture. Question: does 10.8.15.101 send repeated, unencrypted HTTP POSTs to 194.55.224.9 consistent with published LokiBot behavior, and what can the capture show about scope and impact?

**Answer:** yes. 49 POSTs match published LokiBot network indicators. Two carry application-data message headers; 47 are command requests. The responsible program, and whether anyone used the data, cannot be determined from this capture.

- [Executive summary](executive_summary.md)
- [Full case study](case_study.md)
- [Analyst briefing (written, with annotated visuals)](briefing.md)
- [Operations playbook](playbook/README.md)
- [Evidence index](evidence/evidence_index.csv)
- [Revision and AI record](revision_and_ai_record.md)

## What I Did
- Captured and measured a short home-network baseline (Milestone 1).
- Investigated the Unit 42 capture: timeline, findings, competing explanations (Milestone 2).
- Wrote three procedures and tested versioned detection filters on positive, negative and boundary inputs (Milestone 3 and final).

## Evidence
Reproduce the central result (49 POSTs) in two steps:

1. Download `Wireshark-tutorial-filter-expressions-5-pcaps.zip` from the [Unit 42 tutorial repository](https://github.com/PaloAltoNetworks/Unit42-Wireshark-tutorials) (password is in its README). Extract it to an isolated folder. Do not open or run anything recovered from the traffic.
2. From this folder, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_all.ps1 -Source C:\path\to\extracted\pcaps
```

Tested with TShark 4.6.9 (Windows) and 4.2.2 (Linux). Times are UTC. To include the private baseline test, add `-Baseline "C:\path\to\baseline.pcapng"`; without it that test shows `NOT RUN`.

Expected: `POST requests: 49` and `FAIL rows: 0`. Linux or macOS: `bash scripts/run_all.sh /path/to/pcaps`.

## AI Use & Verification
AI assisted with hypothesis critique (earlier milestones) and with creating scripts for this final. See the [revision and AI record](revision_and_ai_record.md) for what was checked and corrected.

## What I Learned
- A 404 status does not mean a request failed
- An IP filter on DNS packets does not search DNS answers
- "about 49" and "about every 60 s" hid a burst of three requests at the start.

## Cybersecurity Connection
Information stealers can send data over ordinary HTTP. Header and body structure gave stronger evidence here than IP reputation or response status, and IP-only rules stop working when the server moves.

## Professional Connection
Security teams increasingly use AI tools, so analysts have to check their output. In this project, AI was used to create scripts for analysis, but proper precaution was taken with ensuring the quality and safety of the generated scripts.

