# Executive Summary

**Question.** Is the Windows host 10.8.15.101 (DESKTOP-WIN11PC) communicating with 194.55.224.9 in a way consistent with LokiBot, an information stealer, and what is the impact?

**Key findings** (capture of 2023-08-15, 23:11 to 23:59 UTC)

| Finding | Confidence |
|---|---|
| The host sent 49 unencrypted HTTP POSTs to `194.55.224.9/luiz/five/fre.php`. | High: directly observed |
| User agent, path and message headers match published LokiBot network behavior. | Moderate to high: no malware sample or endpoint data |
| Two messages (334 and 224 bytes) are marked as application data and include host and user details. | Moderate to high: relies on published protocol descriptions |
| After a three-request burst, 47 command requests continued with 46 gaps of 60.5 to 60.8 s until the capture ended. | High: directly measured |

**Supported impact.** Data identifying the host and user left the network, in messages of the kind this malware uses to send stolen application data. Treat any credentials stored on this host as potentially exposed.

**Not established.** Which program sent the traffic; how or when the host was infected; whether the server stored or used the data; whether any command was delivered; whether other hosts are affected; whether activity continued after 23:59.

**Limitations.** One supplied capture, no endpoint, proxy or firewall logs, and an undocumented capture position. Every server reply was HTTP 404, which does not show whether the data was accepted.

**Recommended next action.** Isolate 10.8.15.101 and preserve it for endpoint examination. From a clean device, reset passwords used or saved on it. Search proxy and firewall logs for the user agent and server IP across all hosts.
