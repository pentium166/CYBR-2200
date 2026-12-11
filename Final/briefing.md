# Analyst Briefing (written equivalent of a narrated presentation)

## The question
A Windows host, 10.8.15.101, keeps posting to an outside server. Is it consistent with LokiBot, and what can we honestly say about impact?

## One result: the messages say what they are
![Scatter plot of 49 POSTs: two larger messages in the first second, then 47 requests of 197 bytes about every 60.5 seconds for 46 minutes.](images/post_timeline.png)

Within 1.2 seconds the host sent three messages. The first two carry the header value published as "application data"; the first holds the computer name and user name. The third, and the 46 after it, carry the value for "give me commands". Together with a distinctive user agent and path, this is a much stronger case than "repeated traffic to a strange IP".

## One limitation: a 404 tells us less than it seems
![Request in frame 439 and response in frame 465 with six numbered notes. Account data is redacted.](images/annotated_exchange.png)

Text version of the image: Frame 439 is `POST /luiz/five/fre.php HTTP/1.0` with user agent `Mozilla/4.08 (Charon; Inferno)`, `Host: 194.55.224.9`, `Content-Type: application/octet-stream`, `Content-Key: 65D340C8` and `Content-Length: 334`. The body starts `12 00 27 00` (version 0x12, type 0x27); the rest is redacted. Frame 465, the reply to frame 463, is `HTTP/1.0 404 Not Found`, `Content-Length: 23`; its body is `08 00 00 00 00 00 00 00` followed by `File not found.`

Every reply was "404 Not Found". That does not show the server rejected anything: 47 replies carry 8 extra bytes ahead of the usual text. We do not know what those bytes mean, whether data was stored, or which program on the host sent it. Only endpoint and server evidence could settle that.

## One procedure you can reproduce
Detection testing, [P3](playbook/P3_triage_detection.md):

1. Download the Unit 42 filter-expressions ZIP and extract it to an isolated folder.
2. Run `powershell -ExecutionPolicy Bypass -File .\scripts\run_all.ps1 -Source C:\path\to\extracted\pcaps`.
3. Confirm `POST requests: 49` and `FAIL rows: 0`.
4. Open `test_results.csv`. Note that v1 and v2 each match 3 boundary cases, then compare which frames they are. v2 survives a server IP change; v1 does not.

## What to do next
Isolate the host, reset its saved credentials from a clean machine, and search every sensor for the user agent. Do not name an attacker.
