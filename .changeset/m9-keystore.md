---
"@oip/keystore": patch
---

On Node, a passphrase is stretched with Node's own scrypt, and elsewhere with that of `@noble/hashes` as before (ADR-0040). They are one function (RFC 7914): what one sealed, the other opens, and nothing that is stored changes. On Node an unlock takes about half the time and does not hold the thread, and tests that open keys under coverage run about ten times faster.
