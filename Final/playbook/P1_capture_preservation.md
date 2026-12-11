# P1. Capture and preservation
- **Purpose:** keep originals unchanged and prove which bytes were analyzed.
- **Prerequisites:** Wireshark (tshark, capinfos); permission to analyze the capture.
- **Authorized scope:** your own network, written authorization, or published training data.
- **Inputs:** source captures; expected SHA-256 values in `detection/expected.csv`.
- **For a new capture:** record who, where, which interface, start and stop time (UTC), tool version; save as pcapng; hash immediately.

## Steps
1. Create an empty case folder.
2. Copy each source into `work/`; never open the original for analysis.
3. Set the copy read-only. (Protect the original in your evidence store too.)
4. `Get-FileHash -Algorithm SHA256 <file>` (Linux: `sha256sum <file>`).
5. `capinfos -c -a -e -u <file>`.

## Expected output (investigation file)
`HASH OK`, 2659 packets, 2872.652946 s. `capinfos` prints packet times in the computer's local time zone: on a US Eastern machine it shows 19:11:12 to 19:59:05, which is 23:11:12 to 23:59:05 UTC.

## Acceptance checks
Hash equals the expected value; packet count and duration match the inventory.

## Failure handling
Mismatch: stop, keep both files, download again to a new folder, compare. Missing optional baseline: the script records `NOT RUN`; do not report that test as passed.

## Escalate to
Case owner or instructor, if a second copy also mismatches, authorization is unclear, or the capture holds unexpected personal data.
