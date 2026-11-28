# ADR-0037: A reader of records, and what it knows of time

**Status:** Accepted, 28 November 2026 (M10).

It adds to [ADR-0009](0009-signing-for-a-party.md) and [ADR-0003](0003-evidence-model.md).

## Context

Whether a record counts for a mind, and how a Commitment stands, follows from the records and the logs alone (Layer 2, Sections 7 and 8). No key is needed to work it out. Until M10 the working out was part of `Dealings`, which a `Mind` has and which signs. The demo network has a stranger who reads what three minds published and checks it, and a stranger has no mind.

The first way of giving the stranger that working out took each record's proofs as first seen at the moment the reader happened to fetch them. The review of M10 showed what follows: the order of the reader's own loop decided whether a Revocation came before the signature it bears on. A reader that read an agent's feed before the firm's said the firm was bound by a Commitment its agent signed after the firm had revoked the delegation (K1 of [the record](../../reviews/build/M10-demo.md)).

## Decision

1. **`Reader` holds and judges records, and needs no key.** `countsFor`, `countsForEach`, `status`, `sentFor`, `holdRevocations` and `delegationsStand` are a reader's. `Dealings` is a reader that signs, and a `Mind` has one. A stranger makes a `Reader` with a `Lookup` and nothing else.

2. **A reader says how it has its own evidence of time: `live` or `history`.** A mind's own client is `live`. It takes records in as they are made, and when it first obtained a proof is evidence that the proof existed by then (core 9.4, item 1). A reader made with nothing more said reads `history`: what was made before it looked. The order in which it takes such records in says nothing of the order in which they were made.

3. **A reader of history holds everything as of its latest look.** It has one time for all the proofs it has taken in. Where a witness the lookup trusts first saw a proof earlier, that time is used. The moment the lookup happened to fetch a proof is not. So a Revocation the reader holds counts against a signature made under the delegation it takes back, whichever of the two was read first (Layer 1, 11.4, item 7).

4. **The record held has every proof that verifies, of every copy seen.** A lesser copy, or one with spoiled signatures, takes none away.

5. **The logs that decide are asked for first.** The author's, the parties', the signers' and those of the authors of delegations, and of the records the question rests on. A record that rests on more than 64 is refused with `too-large`. What else a record names is asked for as far as the bound goes, and decides nothing.

6. **A reader reads the clock of its lookup, and no other.** The times of what the lookup found and of what the reader holds are compared, so they are one clock's.

## Consequences

- A reader of history fails towards "not bound". Its verdict on a signature that rests on something with an end, a delegation that expires or a key that was removed, is the verdict of now. A stranger who comes after a delegation has run out finds a Commitment signed under it `proposed`. Evidence that the signature was made in time is what a feed with anchored checkpoints gives (core 9.7). Reading them is M12's, and the READMEs of the client and of the demo say so.
- Whether a delegation stands is asked the same way by a mind and by a stranger: by the rule of Layer 1, 11.4, of a proof made now, with the logs and the evidence that reader judges by.
- One question about one record asks for up to 64 logs, each time it is asked. A client that resolves a mind once for a reading is queued for M12.

## Alternatives

- **Take the order of fetching as the order of making.** It is what the first version did. A reader's loop is no witness.
- **Give a reader a clock of its own.** It had one beside the lookup's. Two clocks that disagree make a proof older than its signer, or a record newer than now. One clock is read.
- **Hold the copy that came last.** A copy with fewer signatures would then unsign a record for whoever held it. The proofs of every copy are kept.
