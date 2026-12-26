# ADR-0045: What the security review of the cryptography changed

**Status:** Accepted, 26 December 2026 (M12).

It replaces one sentence of [ADR-0011](0011-hpke.md): "The Python checker does not seal or open. A second implementation of sealing, to test against, is owed to a later milestone." It adds to [ADR-0017](0017-the-keystore.md) and [ADR-0019](0019-the-system-keychain.md), where they describe what a control key remembers and how a keychain lock keeps a key.

## Context

The first of the five security reviews of M12 ([BUILD.md](../../BUILD.md), M12) read the cryptography and the encodings: Ed25519 under core 4.4 by both verification paths, the canonical form, content IDs, Multikeys, proofs, sealing, the keystore's sealed documents and its locks. The reviewer was a fresh agent with the repository and the specification, and attacked with programs of its own. [The record](../../reviews/build/M12-cryptography.md) has the report in full.

It forged nothing. It could not get a key or a signature past core 4.4, make one record have two content IDs, open a sealed packet as the wrong recipient, or read a key out of the keystore. What it found was around the arithmetic: one way to lose a mind's next control key for good (C1, High), ways for a keystore to lock itself out or to sign twice (C2, C4, C5, C6), and rules that both implementations kept and that no test vector held them to (C7, C8, C11).

## Decision

1. **A control key remembers the event that commits to it, and no key is destroyed on the word of a log that lacks that event (C1).** The client destroyed every control key "that no published event commits to", and decided that from the log as the resolvers that answered had served it. A resolver that missed the mind's last event serves a log that verifies and is one event short, so the key that event commits to was destroyed. A control key now carries `after`: the position and the content ID of the event that commits to it. The client refuses to extend a log that lacks that event, or has another in its place, before it signs, publishes or destroys anything. A key is destroyed only where the log shows that it signed. A key restored from a backup has no `after`, and the first identity change from it needs every resolver to answer.

2. **A keychain lock gives each key an account of its own, and lets go of a key only once it is replaced (C2).** A keychain lock kept the key of a role under one account, and a new key replaced it before the document sealed under the new key was stored. A backup restored beside its keystore, or a change of lock whose write failed, locked the keystore out. An account now ends in a random part, a lock has an optional `forget`, and the key before is forgotten only once the role is stored under the new one.

3. **The keystore signs the copy it bound (C4).** `ControlKeys.sign` bound a copy of the event and signed the caller's object, after a wait. It now checks, binds and signs one copy of its own. `InvocationKeys.sign` does the same.

4. **Nothing is sealed that is longer than what is read (C5), and every write is counted (C6).** A role document is refused before a key is bound if it would pass the 4 MiB the keystore reads. A backup is read up to 20 MiB. What a key remembers changes the generation, so `backupDue` no longer calls a backup current that lacks it.

5. **A socket takes the answer to its own challenge (C14).** The reviewer found no attack: a `Hello` is bound to the host's origin and travels inside TLS. The check is a few lines and removes the question.

6. **An Ed25519 engine is tried on forty honest signatures besides the seven fixed trials (C10).** What OpenSSL accepts by itself differs by version. The trials at start-up caught an engine looser than core 4.4. Against one that is stricter than core 4.4 they had two honest signatures. Four keys and ten message lengths now stand against that.

7. **The Python checker seals and opens, and the vectors hold sealing (C7).** This replaces the sentence of ADR-0011 quoted above. The checker writes HPKE out from RFC 9180 over its library's X25519, HMAC, HKDF-Expand and ChaCha20-Poly1305. It implements no primitive, and checks the construction against the RFC's test vector (Appendix A.2.1) on every run. The reference implementation uses the `@hpke` packages, so the two share no code for sealing. Two kinds of case, `seal` and `sealed`, are in the vectors. A `seal` case gives the sender's randomness, which HPKE takes as the input of its ephemeral key, so that the record is reproduced byte for byte. No sender uses given randomness outside a test.

8. **The conformance suite answers later.** HPKE answers with a promise in the reference implementation, so the adapter's two methods of sealing may answer with one, and `runVectors`, `runCase` and `claimHolds` return a promise. The other methods still answer at once. Whether every method should be allowed a promise, for an implementation whose signature check answers later, is a question for the review of the interfaces before 1.0.

9. **The vectors hold the unsigned types and more of core 4.4 (C8, C11).** A `Session`, a `Bundle` and a `Sealed` record with a valid proof are negative cases. Twelve more cases break core 4.4: the identity point in its writings that are not canonical, as `R` and as a control key; `R` and a control key of order 2, 4 and 8; a mixed-order control key that signs; and `S` with its highest bit set. Each control key signs its own genesis so that the plain verification equation holds. The reviewer also named `S` equal to L exactly. The vectors have no such case, because none can be made for a key of order L: the equation would need `R = −[k]A`, where `k` is a hash of `R` itself. The package's tests hold that case with a signature that fails for the other reason too.

## Consequences

- The differential tests compare the two implementations on sealings and on sealed records. Their first run found that the checker sealed a packet whose proof does not verify, where the reference implementation refuses. The checker now refuses.
- `@oip/conformance` changes its interface: a caller adds `await`. It has a changeset.
- Left with the maintainer: whether the everyday lock should also open the control keys (C3). The programs shipped use one lock for all four roles. [PROGRESS.md](../../PROGRESS.md) sets out the choice.
- Left for the next revision of the specification: how far a `Sealed` record may pass 1 MiB (C9, Q25); the sentence of core 4.4 that says what OpenSSL accepts, which is true of some versions (C10); and whether an agreement key must be the canonical `u` (C13, Q36).
- Left open, and said in the threat models: the indexer's keys are files in the clear (C12), and timing was not measured (C15).
