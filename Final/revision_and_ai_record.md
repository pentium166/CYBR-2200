# Revision and AI Record

## Responses to feedback
| Feedback | Change | Evidence |
|---|---|---|
| M1: no written comments (150/150) | Baseline kept; noted that filter 4 matches both directions | case_study.md section 3 |
| M2: malware identity and exfiltration remain hypotheses | Observed facts separated from assessments, each with confidence | case_study.md F1, F2 |
| M2: include timeline CSV, evidence index, command transcript, response log, commit, AI record | Added; commit ID recorded at submission | evidence/, this file |
| M3: run the same versioned filter on both inputs with exact counts and output | One filters.txt read by both scripts; exact counts per input and filter | detection/analyst_test_results.csv: baseline 0, 0, 0 |
| M3: show all three procedures, exact versions, before and after | One script runs P1-P3 and logs versions; v1 and v2 compared | evidence/analyst_clean_run_transcript.txt: TShark 4.6.9, FAIL rows 0 |
| M3: IP filter on DNS cannot rule out the IP in answers | Replaced with `dns.a==194.55.224.9` | F4, evidence/dns.csv |
| M3: preserve AI output; cite evidence for both checks | Section below | Original output not retained, stated below |

## Corrections to earlier milestones
- "About 49 POSTs" is exactly 49.
- "About every 60 s" omitted the opening burst of three.
- "Content-Length 197 to 334, varying": 47 of 49 are 197 bytes.
- "Server accepts but returns 404": acceptance is not shown.
- "Different path, same UA yields 0" (M3 boundary claim) was not backed by a test file; synthetic cases now exist.
- M3 said a length bound was accepted, but its filter had none; now explicitly rejected.
- M3 clean run recorded versions as "4.x assumed".

## AI use: Milestone 1
Not used.

## AI use: Milestone 2
**Tool and date:** 
ChatGPT (11/20/2026)

**Original output and prompt**
Not retained

AI was used in Milestone 2 for fact checking and overall review.

## AI use: Milestone 3
Prompt (sanitized): "Critique this runbook for Loki Bot HTTP POST detection. Suggest test cases for positive negative and boundary conditions. Identify gaps in confidence statements."

**Tool and date:** 
ChatGPT (12/7/2026)

**Original output:**
Not retained

| Suggestion | M3 decision | Evidence now | Revised decision |
|---|---|---|---|
| 1. Content-Length upper bound | Accepted | posts.csv: observed 197 to 334. This shows the range here, not a safe limit | Rejected as a filter condition |
| 2. Test against baseline HTTP | Accepted | Baseline run: v1, v2 and hunt each match 0 frames (analyst_test_results.csv) | Kept |
| 3. Check for legitimate "Charon" user agent | Rejected | [Cofense](https://cofense.com/blog/lokibot-phishing-malware-baseline/) ties the string to LokiBot; 0 matches in four other captures. Cannot prove no benign use exists | Kept, wording narrowed |
| 4. Require a 200 response | Rejected | All 49 replies are 404 (E05): requiring 200 would miss everything | Rejected |


## AI use: Final
**Tool:** Claude (Sonnet 5.5), 2026-12-10. **Request:** review all milestones and feedback and draft scripts for the final milestone.

**AI did:** wrote the filters, boundary file, scripts; found published protocol sources.

**AI did not:** run the Windows script automatically.

## My verification
| I checked | How | Result |
|---|---|---|
| 49 POSTs | http.request.method == "POST" && ip.dst == 194.55.224.9 | "Displayed: 49" in the status bar |
| Type 0x27 bytes in frame 439 | Press Ctrl+G, go to frame 439 and click the HTTP body data. Repeat for frame 463. | Body starts 12 00 27 00 in 439 and 12 00 28 00 in 463 |
| 8-byte reply prefix | Go to frame 465 and click the response body | 08 00 00 00 00 00 00 00, then "File not found." |
| `dns.a` filter returns nothing | Filter dns.a == 194.55.224.9, then dns.a == 23.47.50.80 | The second finds frame 20, which shows the filter does search answers. |

## Decisions I made
After close inspection, Sonnet 5.5's output was largely satisfactory and did not need major revision or retries. Some general refactoring, like script folder locations, was performed for convenience.

## Privacy review
Request bodies and account strings are not reproduced.
