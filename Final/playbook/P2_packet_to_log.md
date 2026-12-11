# P2. Packet-to-log processing
- **Purpose:** turn packets into reviewable records.
- **Prerequisites:** P1 passed.
- **Authorized scope:** read-only analysis of the verified working copy.
- **Inputs:** investigation capture.

## Steps
`run_all` performs these. To run one by hand (`$P` is the working copy):

```
tshark -n -r $P -Y 'http.request.method=="POST" and ip.dst==194.55.224.9' -T fields -e frame.number -e frame.time_epoch -e tcp.stream -e http.request.uri -e http.content_length
tshark -n -r $P -Y 'udp.port==53' -T fields -e frame.number -e dns.flags.response -e dns.qry.name -e dns.a
tshark -n -r $P -Y 'dns.a==194.55.224.9'
tshark -n -r $P -Y 'http.response and ip.src==194.55.224.9' -T fields -e frame.number -e http.response.code -e http.content_length
tshark -n -r $P -q -z conv,ip
tshark -n -r $P -q -z io,phs
```

In Windows PowerShell 5.1, double quotes inside a filter must be written `\"`.

Message type: in the Wireshark GUI open frame 439, expand the HTTP body, and read the first four bytes. The script reads the same bytes for all 49.

## Expected output
| Check | Value |
|---|---|
| POST requests | 49 |
| Header words | `12002700` x 2, `12002800` x 47 |
| Responses | 404 length 15 x 2; 404 length 23 x 47 |
| Gaps over 30 s | 46, from 60.506 to 60.775 s |
| DNS | 98 messages; 49 responses; 48 with A record |
| DNS answers equal to the server IP | 0 |

## Acceptance checks
All values above match. Packet-derived CSVs are not treated as independent logs.

## Failure handling
Empty output: confirm the file hash, then run `tshark -v` and check the filter by itself in Wireshark. Different counts on another version: record both, do not edit expected values to force a pass without explaining why.

## Escalate to
Senior analyst, if any message type other than 0x27 or 0x28 appears, a response body differs from the two known forms, or request bodies grow.
