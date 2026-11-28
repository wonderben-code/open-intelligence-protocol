---
"@oip/client": minor
---

What a gateway needs, and what anyone needs to know of a mind a gateway made (Layer 0, Section 1).

- `NewMind.ext` and `ProfileFields.ext`: extension blocks in a new mind's `Genesis` and in a profile. A gateway names itself there for a mind it bridges (Layer 0, 1.2).
- `Lookup.assurance(mind)` says whether a mind is `native`, `bridged` by a gateway whose own feed attests it, or only `claimed` to be (1.3), with the gateway, protocol and endpoint the mind names.
- A gateway attests a mind with `publishRecord` of the mind's `Genesis`: the entry of its feed is the attestation.
- `publishRecord` of the record whose entry waited after a failed call returns that entry, and signs no second one for the record. A caller that asks again after a failure lists the record once.
- `Mind.pass(packet, to)` brings a packet that another mind signed to one of the minds it is for, sealed, as a courier does. A gateway that was handed a packet over another protocol passes it on with this (Layer 0, 3.3).
- A packet sent for another mind is taken as sent for it on a clock that moves. The delegations a packet's proof carries are first seen when the packet is, at one reading of the clock. They were recorded a reading later, so that each looked signed after the proof that used it (Layer 1, 11.4, item 1), and `Received.sentFor` was never set outside a test with a clock that stands still.
- `Lookup.record` records its first sight of the delegations a fetched record's proofs carry at the reading of the clock at which it records the proofs. A Commitment read from a feed, signed by an agent for its firm, now counts for the firm on a clock that moves.
- `Mind.receive({ keep })` calls `keep` with the packets it accepted before it notes that it has them. A program that must not lose a packet writes each down there: a mailbox gives a packet once.
- `Mind.holdRevocations(record)` reads the feeds of the authors of the delegations a record rests on, and holds the Revocations it finds (Layer 1, 11.5). `Mind.delegationsStand(record)` says whether those delegations stand now. `Mind.sentFor(packet)` says for which mind a packet was sent. A proof is judged as of when it was made, which is right for what a record binds its principal to. A program that is about to act for a delegate asks these first. `holdRevocations` fetches the author's own copy of a Revocation unless the copy this mind holds counts for its author: a copy under a signature that is nobody's does not keep the author's word unread. `delegationsStand` takes a delegation that is named and not held, a reference that is none, and a delegation with no end that can be read, as not standing.
- The records a packet carries are held at one reading of the clock. A delegation that a packet carries by reference counted only if its part came first.
- `Lookup.assurance` reads the gateway's feed page by page until it has the entry a profile names, and reads the block of the mind's `Genesis` as well as the profile's (OEP-0006, items 3 and 8).
- `Mind.delegationsStand` is the rule of Layer 1, 11.4 and 11.5 as `@oip/delegation` has it, judged for a proof made at this moment. A Revocation counts whatever its author later declares of the key that signed it, it is found by the content ID it names whichever mind its reference gives, and a delegate of a mind that has retired is acted for no more. It throws `invalid-record` for what is no record.
- `Mind.holdRevocations(record, reading)` reads the feed of the author that the delegation itself names, the one carried or held under the content ID. It keeps to a time its caller gives (`RevocationReading.spent`), fetches 64 Revocations of one feed at most (`MAX_REVOCATIONS_READ`), and holds only those that take back a delegation that was asked about.
- `MindOptions.delivery` (`DeliveryLimits`) says how many endpoints are tried for one packet and after how long no further one is. `ReceiveOptions.retry` set to `false` leaves the outbox alone, and `Mind.retry` takes `RetryOptions`, with a time to keep to.

After the third review of the gateways ([ADR-0041](../docs/adr/0041-what-the-third-gateway-review-changed.md)):

- `Mind.holdRevocations` looks for Revocations in every entry a home serves in the author's name, and not only in the feed as it verifies: a feed does not verify across a change of key for a reader that comes after. It throws `invalid-proof`, clause `L1 11.5`, where a Revocation of a delegation that was asked about was signed with a key its author has since given up and is first seen after that. Nothing was shown either way.
- `RevocationReading.passedOver`: a place a caller gives for what readings fetched and had no use for, so that a program that opens the mind anew for each reading goes on where the last stopped.
- `Mind.delegationsStand` judges a delegation's time by the mind's own clock, with nothing allowed for a second one.
- `DeliveryLimits.ms` is a hard bound: a try is given what is left of the time, and not the transport's whole wait anew.

After the fourth review of the gateways ([ADR-0043](../docs/adr/0043-what-the-fourth-gateway-review-changed.md)):

- The outbox brings a packet it holds to the recipients it still owes side by side, and gives up a packet that states no `expires` when it is seven days old.
- `Lookup.feed` takes a `FeedReading`: `spent` is asked before each page, and a reading whose time is spent throws `TransportError` `timeout`. One home is asked for a hundred pages at most (`MAX_FEED_PAGES`): a feed in more throws `too-large`. `RevocationReading.spent` reaches the pages of a feed too.
- Where `DeliveryLimits.endpoints` leaves some of a recipient's endpoints untried, the last that is tried is a mailbox, if the recipient has one, and a share of `DeliveryLimits.ms` is kept for it (Layer 1, 15.3).
