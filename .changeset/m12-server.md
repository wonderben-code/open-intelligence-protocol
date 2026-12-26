---
"@oip/server": minor
---

`LISTENER_SETTINGS`, `listenerLimits`, `listenerOptions` and `holdListener`: how long a client has to send a request, and how many connections a service has open, as settings and as the options of a Node.js server.

A `Handler` is given a third argument, the client as a limit counts clients, so that a route can bound what one address holds open.
