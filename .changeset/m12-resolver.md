---
"@oip/resolver": minor
---

One address has sixteen streams open at most (`MAX_STREAMS_PER_ADDRESS`), and is answered 429 for one more. Before, one address could hold all 256.

A client has ten seconds for the headers of a request and thirty for the request, and the resolver has 4,096 connections open at most (`HEADERS_TIMEOUT_MS`, `REQUEST_TIMEOUT_MS`, `MAX_CONNECTIONS`). Before, the limits were those of Node.js: a minute, five minutes, and none. A stream may stay open as long as it likes: the times are for what a client sends.
