---
"@oip/client": minor
---

`Mind.countsForEach(record, minds)` says for each of several minds whether a record counts for it, with the logs of the minds the record names fetched once. Asking of each party of a Commitment in turn fetched every log once for each party: 64 parties were 4,161 requests.

`Mind.actsFor(record, signer, principal)` says whether one mind's proof on a record counts for another through a delegation or a charter role (Layer 2, 5.2). `countsFor` says whether a record counts for a mind by any route, and not whose proof makes it count.
