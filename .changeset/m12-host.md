---
"@oip/host": minor
---

A socket takes the answer to its own challenge and to no other. A `Hello` that answers the challenge the host issued on another connection authenticated its mind on any connection of the host. It now authenticates nobody there, and leaves that challenge as good as it was. No way to use the old behaviour was found: a `Hello` is bound to the host's origin and travels inside TLS.

A host's WebSocket places are no longer the first comer's to keep. One address has 64 connections open at most (`MAX_SOCKETS_PER_ADDRESS`). When the host is full, the connection open longest that is not a served mind's own closes with code 1013 for a newcomer, and a served mind has eight of its own at most, the newest (`MAX_OWN_SOCKETS`). Before, one address could hold all 1,024 and keep every served mind from its mail. The security review of the servers found it.

A client has ten seconds for the headers of a request and thirty for the request, and the host has 4,096 connections open at most (`HEADERS_TIMEOUT_MS`, `REQUEST_TIMEOUT_MS`, `MAX_CONNECTIONS`). Before, the limits were those of Node.js: a minute, five minutes, and none.
