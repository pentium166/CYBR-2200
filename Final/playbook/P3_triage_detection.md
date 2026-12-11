# P3. Triage and detection
- **Purpose:** decide whether a capture shows this activity and what to do next.
- **Prerequisites:** P1 passed.
- **Authorized scope:** indicator matching on authorized captures. No active contact with indicators.
- **Inputs:** working copies; [filters.txt](../detection/filters.txt); [expected.csv](../detection/expected.csv).

## Steps
1. Run every filter in `filters.txt` against every input (`run_all` does this).
2. Compare counts with `expected.csv`.
3. Triage matches:

| Result | Meaning | Action |
|---|---|---|
| v2 match | Method, user agent and script name all match | Escalate now as suspected compromise |
| hunt match only | Exact user agent, other method or path | Analyst review the same day; read headers and body type |
| v1 match only | Partial user agent or GET to the old IP | Review; likely imitation or variant |
| No match | These indicators were not seen | **Not** a clean bill of health |

## Acceptance checks
Every tested input reports `HASH OK`; each filter count equals `expected.csv`; boundary frames are v1: 1, 6, 7; v2: 1, 2, 8; hunt: 1, 2, 3, 5, 6, 8, 9. An input marked `NOT RUN` is reported as untested, not passed.

## Detection validation
| Input | Role | v1 | v2 | hunt |
|---|---|---|---|---|
| Unit 42 1-of-5 | Positive | 49 | 49 | 49 |
| Unit 42 2-of-5 to 5-of-5 (each) | Negative | 0 | 0 | 0 |
| Home baseline | Negative | 0 | 0 | 0 |
| Synthetic boundary file (9 cases) | Boundary | 3 | 3 | 7 |

Boundary cases, by frame:

| # | Case | v1 | v2 | hunt |
|---|---|---|---|---|
| 1 | Known pattern | hit | hit | hit |
| 2 | New server IP | **miss** | hit | hit |
| 3 | `gate.php` instead of `fre.php` | miss | **miss** | hit |
| 4 | Ordinary user agent | miss | miss | miss |
| 5 | GET, new IP | miss | miss | hit |
| 6 | GET, known IP | hit | miss | hit |
| 7 | Partial user agent `(Charon)` | hit | miss | miss |
| 8 | Query string after `fre.php` | miss | hit | hit |
| 9 | `fre.php.bak` | miss | miss | hit |

## Revision: v1 to v2
v1 depended on the server IP and matched any user agent containing `Charon`. v2 drops the IP, requires POST, the exact user agent and a script name ending in `fre.php`. Same totals on every file, but different frames on the boundary file (v1: 1, 6, 7; v2: 1, 2, 8), which is why totals alone are not enough.

A 400-byte length limit suggested earlier was **not** added: data uploads can be larger.

## False positives and misses
Counts above were confirmed on Windows with TShark 4.6.9 ([results](../detection/analyst_test_results.csv), [transcript](../evidence/analyst_clean_run_transcript.txt)). No false positives in four other public captures or the home baseline. These are small and mostly malicious-traffic tutorials, so they do not establish a false-positive rate. Security tests that replay LokiBot strings would match. Misses: HTTPS-wrapped traffic, changed user agent, renamed script (v2).

## Expected output
`FAIL rows: 0`.

## Failure handling
A negative file matches: open each matched frame, record why, and revise the filter under a new version number, keeping earlier results. Expected count wrong: record the reason. One such error occurred while building this test set (hunt expected 6, actual 7, because case 9 uses the exact user agent); see `test_results_before_expected_fix.csv`.

## Escalation criteria
Escalate to the incident lead for any v2 match; matches on more than one host; a response body other than the two known forms (**even with status 404**); or any type 0x27 message. Include host, first and last time, frame numbers, file hash and filter version. A person makes the containment decision.
