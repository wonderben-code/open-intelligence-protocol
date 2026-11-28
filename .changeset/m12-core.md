---
"@oip/core": patch
---

An Ed25519 engine is tried on forty honest signatures besides the seven fixed trials, by four keys over messages of ten lengths, before it is used. The fixed trials caught an engine that accepts what core 4.4 refuses. An engine that refused what it allows, for some key or some length, had two honest signatures to pass, and a service using it would have disagreed with every client and said nothing.
