# AI Verification Record

Prompt used (sanitized): Critique this runbook for Loki Bot HTTP POST detection. Suggest test cases for positive negative and boundary conditions. Identify gaps in confidence statements.

Four suggestions evaluated:
1. Add Content-Length upper bound to filter. Accepted. Added to acceptance checks (under 400 B).
2. Test against baseline with Microsoft HTTP. Accepted. Already in T2.
3. Check for possible legitimate Charon UA. Rejected after search. No legitimate use found. UA remains high-specificity.
4. Require 200 response. Rejected. Public reports show 404 common while data still accepted.

Independently checked:
- Suggestion 1: reviewed posts.log Content-Length values 197-334. Bound is valid.
- Suggestion 3: public sources confirm UA as classic Loki indicator with no benign hits in common software.

Decisions: kept combined UA + URI + IP filter. Human retains escalation responsibility for any new indicator or endpoint confirmation.
Fallback: if AI unavailable use only packet counts and public threat reports.