---
"@oip/host": patch
---

A socket takes the answer to its own challenge and to no other. A `Hello` that answers the challenge the host issued on another connection authenticated its mind on any connection of the host. It now authenticates nobody there, and leaves that challenge as good as it was. No way to use the old behaviour was found: a `Hello` is bound to the host's origin and travels inside TLS.
