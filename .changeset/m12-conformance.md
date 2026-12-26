---
"@oip/conformance": minor
---

Two new kinds of case, `seal` and `sealed`, for sealing (Layer 1, 12.6), with the adapter methods `seal` and `sealed`. The vectors hold 34 more negative cases, each with its control, and three more must-accept cases: sealing, the unsigned types with a proof, and twelve more ways a signature or a key can break core 4.4. The Python checker seals and opens, by a construction of its own, and the differential tests compare the two implementations on sealings byte for byte.

**Breaking:** `runVectors`, `runCase` and `claimHolds` now return a promise, because the two methods of sealing may answer with one. Add `await` where you call them. Every other adapter method answers at once, as before.
