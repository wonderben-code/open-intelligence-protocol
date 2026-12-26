---
"@oip/indexer": minor
---

`oip-indexer rekey <directory>` gives the key the indexer signs with up and makes another: one identity event, signed with the control key that `init` wrote to `next-control.key`, which removes the old key, says since when it was compromised if it was (`--compromised-since`), and names the new one. `rekey` and `rekeyCommand` do the same in a program. Until now such an event had to be written by hand.

A client has ten seconds for the headers of a request and thirty for the request, and the indexer has 4,096 connections open at most (`HEADERS_TIMEOUT_MS`, `REQUEST_TIMEOUT_MS`, `MAX_CONNECTIONS`). Before, the limits were those of Node.js: a minute, five minutes, and none.
