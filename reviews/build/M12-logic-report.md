# M12 security review: protocol logic and time

**Reviewed:** 26 December 2026 · **Commit:** `282ced0` (worktree, detached) · **Specification revision:** 2026-11-17 · **Node.js** v24.24.0 · **Python** 3.13.18 `cryptography` 50.0.1

## Verdict

I would not cut the release candidate from this commit. The rules of the protocol held everywhere I pushed: the two implementations gave the same answer on all 170 cases I built at the edges of time, identity logs, delegation, status and packet dates, to the nanosecond, and the three identity guards of the client (`mustBeLatest`, `mustHaveAnswered`, `destroyRevealed`) never signed or destroyed on the word of a short log. What did not hold is in the client, and it is three things. A packet is deleted from the mailbox when a resolver answers "too many requests" for its sender, which a stranger can bring about (L1). A packet of a session is handed to the application a second time once the mind has left the session (L2). An identity is frozen for good when the one resolver that took its last event loses it, because the client keeps no copy of what it published (L3). L1 and L2 are small, local fixes; I would release once they are fixed and tested, and L3 is fixed or the guide says plainly that the freeze is permanent. Of 74 faults I planted in the guards, the tests caught 67; six guards hold today with no test that would notice their breaking (L5, L6), and one fault changed nothing.

Every claim below says **ran** or **read**. *Ran* means a probe or a test run produced it on this machine. *Read* means I traced it in the source and did not execute it. The probes and their outputs are in `/tmp/claude-0/s/410692982867/scratchpad/review-m12-logic/`. Each runs from that directory as `node --conditions=@oip/source <probe>.ts`. The probes import the sources from `snap/` in that directory: a copy of `packages/` and `spec/` of the worktree, made while `git status --short` printed nothing, so that a planted fault could never colour a probe. `diff -r` of the copy against the clean worktree printed nothing when the work ended (ran). `OIP_ROOT=<path>` points a probe at another tree. The fault harness is `plant.py`, the faults are `faults1.py` to `faults5.py`, and the raw results are `faults.tsv`.

## Findings

| ID | Severity | Finding | Where |
|---|---|---|---|
| L1 | Medium | A packet is refused and removed from the mailbox when a resolver answers `rate-limited` (HTTP 429) for its sender. A stranger can bring the answer about with sealed junk, and the genuine packet is lost for good. The threat model says such a packet waits. **Ran** | `packages/client/src/messages.ts:1184`, `:1196-1203`, `:899-901`; `packages/client/src/lookup.ts:218-219`, `:674-684` |
| L2 | Medium | After `leaveSession`, the packets of that session are returned to the application a second time when their sealed records are posted again, and the session is followed anew. L1 12.4 says duplicates MUST be discarded by content ID; the client still remembers the IDs and does not ask. **Ran** | `packages/client/src/messages.ts:1220-1236`, `:1257-1270`; `packages/client/src/sessions.ts:487-509` |
| L3 | Medium | An identity can never change or retire again once the only resolver that took its last event serves the log without it for good (a restore from a backup). The client keeps no copy of the events it publishes, and the key that signed the event is destroyed. The operating guide says the mind publishes the event again. **Ran** | `packages/client/src/mind.ts:1859-1871`, `:1693`; `docs/guides/operating.md:114` |
| L4 | Low | `Mind.create`, stopped after the genesis is published and before the keystore is told its address, makes a second mind on the next call. The first stays published, unretired, and can never be retired. **Ran** | `packages/client/src/mind.ts:430-431`, `:380-382` |
| L5 | Low | Two rules hold with no test that would catch their breaking. L1 6.4 item 4 (a member's proof on a collective's event names no `authority`): with the check removed the reference accepts an event the specification refuses, and 923 tests pass. The client's check that an `Ack` is signed by the recipient it was asked of: removed, 388 tests pass. **Ran** | `packages/identity/src/log.ts:175`; `packages/client/src/messages.ts:833` |
| L6 | Low | Four bounds are exact today and no test holds them to the nanosecond: a delegation's `notBefore` and `expires` (300 s), a packet's `created` ahead of the clock (300 s), and a packet's longest life (7 days, 1 hour). Each moved by 1 ns survives every test of its package, the vectors and the differential test. **Ran** | `packages/delegation/src/chain.ts:250`, `:257`; `packages/net/src/dates.ts:77`, `:96` |
| L7 | Low | The two implementations disagree on records that are not well formed. The Python checker counts a signature on an `Intent` without `want`, an `Offer` without `terms`, a `Receipt` without `about` and 30 more of 80, and gives a status to a `Commitment` it calls malformed itself. The differential tests compare records under "no laxer" and cannot see it, and the vectors hold no such negative case. **Ran** | `spec/test-vectors/oip_vectors.py:1568-1569` (`record_ok`: "not a full schema"); `packages/conformance/README.md:122` |
| L8 | Note | A mind that once had to sign a collective's event (a founder, or a member that signed its own addition) makes the collective's log unverifiable, for every verifier shown one event of its own log that the verifier cannot judge. It does so even after the collective removed it. Both implementations agree, and the text of L1 4.4, 4.9 and 6.4 item 1 asks for it, beside 4.7's words that "a member's later events can never invalidate a collective it belongs to". Reach is narrow in the reference services, since a resolver stores no event it cannot judge (L1 17.2, read). A question for the specification. **Ran** (`p03-member-undecided.ts`) | `packages/identity/src/log.ts:224-251`; `spec/layer-1-mind-network.md` 4.7, 4.9, 6.4 |
| L9 | Note | A packet is accepted a second time if the client's clock is set back across the moment the packet was forgotten (300 s after its `expires`): two seconds back was enough. Whoever posts the record again must hold it. **Ran** (`p11-replay.ts`, step 6) | `packages/client/src/messages.ts:1331-1332` |

## L1. A packet is deleted when a resolver is busy

**What it breaks.** `docs/threat-models/client.md`, "A resolver cannot be asked for a sender's log": "The packet waits in the mailbox, and is judged when the resolver answers. It is not refused for a failure that is not its own." The brief's own question: is a record refused for good by a transient condition? It is.

**The code** (read). `Messaging.#judge` resolves each sender once (`messages.ts:1179-1186`). Only a `TransportError` puts the sender in `unasked` (`:1184`). A packet whose proof then does not count is `waiting` if its sender is in `unasked`, and `refused` otherwise (`:1196-1203`). Everything that is not waiting is removed from the mailbox (`:899-901`). A resolver's 429 carries `urn:oip:error:rate-limited`, which the client reads as an `OipError`, not a `TransportError`. `Lookup` ranks an `OipError` other than `not-found` as the failure that says most (`lookup.ts:218-219`) and throws it (`:674-684`). So a 429 is treated as a verdict on the packet. A 503 is a plain problem, becomes a `TransportError`, and the packet waits: the difference is an accident of the media type of the answer.

**Reproduction** (ran). `p05-rate-limited.ts` makes the resolver answer one way while Bob reads a mailbox that holds one genuine packet, then lets it answer normally and reads again:

```
resolver answers normally:                 received=1                        => DELIVERED
resolver cannot be reached:                waiting=1; then received=1         => DELIVERED
resolver answers 429 rate-limited:         refused=[L1 12.4 "the packet carries no proof that counts by its sender's own authority"] => LOST
resolver answers 503:                      waiting=1; then received=1         => DELIVERED
resolver answers 404 not-found:            refused=[L1 12.4 ...]              => LOST
```

`p06-stranger-drains.ts` uses the resolver's real gate at its default limits (`packages/resolver/src/main.ts:67-76`: a burst of 120, 600 a minute). A stranger posts sealed junk to Bob's inbox, each record "from" another unpublished address. A genuine packet arrives after it. Bob reads:

```
junk=100, 25 ms a request: bob asked the resolver 103 times,   0 answered 429 => genuine packet DELIVERED
junk=200, 25 ms a request: bob asked the resolver 203 times,  34 answered 429 => genuine packet LOST
junk=200,  5 ms a request: bob asked the resolver 203 times,  75 answered 429 => genuine packet LOST
junk=900, 25 ms a request: bob asked the resolver 903 times, 559 answered 429 => genuine packet LOST
junk=900, 100 ms a request: bob asked the resolver 903 times,  0 answered 429 => genuine packet DELIVERED
```

**Who can reach it, and what they gain.** Anyone who knows the victim's address. The victim's agreement key is public, a host stores a `Sealed` record unopened (`packages/host/src/host.ts:300`, read), and an inbox takes a post from anyone (ran: 202). Some 200 small records are enough at the default limits. The victim's client does the rest: it asks its resolver once for each sender, runs out its own allowance, and deletes whatever it could not look up. The sender was told the packet was stored. The recipient's application sees it only as one more refused packet, with a reason that blames the packet. No attacker is needed either: a client behind an address it shares with others, or one that reads a busy mailbox, meets the same limit (read). The last row of `p05` is the same path with a different cause: a sender whose log the recipient's resolvers do not hold yet is refused and removed, where a later reading would have found it.

**Suggested fix.** In `#judge`, leave a packet waiting for any failure to obtain its sender's log that is not a statement about the sender: `rate-limited`, `stale-version`, any 5xx, and a mix of answers in which no resolver served a log. Honour `retry-after`, and stop asking a resolver for the rest of a reading once it has said `rate-limited`. Consider letting a packet wait a bounded time on `not-found` as well. The test that would hold it sits beside "waits where its sender's log cannot be asked for, and is judged when it can" in `packages/client/test/messages.test.ts`: "waits where its sender's resolver answers 429, and is judged when it answers", and one with 200 unknown senders ahead of a known one at the resolver's default limits.

## L2. A session packet is returned twice after the mind leaves the session

**What it breaks.** L1 12.4: a receiver "MUST discard duplicates by content ID". `docs/threat-models/client.md`, "A packet is replayed": "A packet accepted is remembered, in the client's memory, for as long as it could arrive again, and is returned once."

**The code** (read). A packet that names a session goes to `#placed` (`messages.ts:1220-1236`) and never reaches the check `known.has(id)` that an ordinary packet meets at `:1239`. `#placed` tells a duplicate only by the sending chain the client holds (`:1257-1270`). `SessionBook.leave` forgets the session and its chains (`sessions.ts:487-509`). The content IDs of the packets stay in `known` for seven days, and nothing asks for them. The first packet of a session carries the `Session` record, so a replay of it opens the session again, as the comment on `leaveSession` says (`mind.ts:906-909`), and each later packet is then the next link of a chain the client believes it has not seen.

**Reproduction** (ran). `p07-session-replay.ts`. Ada sends two packets in a session. A carrier keeps the sealed records as posted and posts them again:

```
1. first reading:                                      received=["Please pay invoice 17.","Thank you."]
2. the same records posted again, session followed:    received=[]
3. posted again after the process started again:       received=[]
   bob leaves the session: true
4. posted again after bob left the session:            received=["Please pay invoice 17.","Thank you."]
5. and again an hour later:                            received=[]
   sessions bob follows now: 1
```

**Who can reach it, and what they gain.** Whoever holds the sealed records: the recipient's host, the sender, or any carrier before the host. Posting needs no authentication. The preconditions are that the recipient has called `leaveSession`, which is the ordinary way to end a session, and that the packets are younger than seven days. The application is handed a request a second time as new, with a valid signature and no mark of a duplicate, and acts on it twice. The mind is also back in a session it left.

**Suggested fix.** Ask `known` for a session packet whose chain the client does not hold, before `#placed`, and discard it as a duplicate. Or keep a tombstone of a session that was left until the window of its last packet has passed. The test: "a packet of a session the mind has left is not returned again while it is remembered", in `packages/client/test/sessions.test.ts`, with the first packet (which carries the `Session` record) and a later one.

## L3. The identity guards can refuse for good

**What it breaks.** `docs/guides/operating.md:114`: after a resolver is restored, the lost events are those "which a mind publishes again with its next identity event, as it sends its whole log each time", and a mind that names this resolver alone "cannot change its identity until the event is served again". `packages/client/README.md:1407`: "Ask again when a resolver that holds the event answers." Both assume somebody still holds the event. The brief asks whether the guards can refuse for good where they should recover. They can.

**The code** (read). `mustBeLatest` (`mind.ts:1859-1871`) refuses every identity change with `stale-version` while the resolved log lacks the event a control key remembers. That is right: signing a second event for the position would be duplicity if the first still exists anywhere. An event counts as published once one resolver takes it and serves it back (`publishAndConfirm`, `:1924-1963`), and `control.published` then destroys the key that signed it (`:1693`, as L1 3.11 requires). The client does not keep the event: `Mind.open` builds the log from what resolvers serve, and the client's memory holds no copy (ran, below). So if that one resolver loses the event, the mind holds the next key, cannot show the event that commits to it, and cannot sign the event again.

**Reproduction** (ran). `p14-lost-event.ts`. A mind names resolvers A and B. B is away for the second event. A then loses it, or loses everything:

```
== resolver A lost the last event; B never had the last event ==
A restored with the 1 event(s) B holds: 202
after 1 h more:   opened at seq 0; update -> refused: stale-version [L1 7.4] the mind's log was resolved without its event 1, which this keystore saw published: A served 1 event; B served 1 event.
                  retire -> refused: stale-version [L1 7.4] ...
after 24 h more:  the same        after 720 h more: the same
== resolver A lost everything; B never had the last event ==
after 1 h more:   update -> refused: stale-version ... A did not serve it (not-found); B served 1 event.   (the same after 24 h and 720 h)
```

Nothing was signed or destroyed in any of these: the guard held. Nothing in the client's interface brings the mind back either.

**Who can reach it, and what they gain.** Nobody gains. An operator's restore from yesterday's backup is enough to freeze every mind that changed its identity since and named that resolver alone, or whose other resolvers were away for the event. Such a mind can never again rotate a key, revoke a stolen one, move home or retire. `docs/guides/security-model.md:58` says of that state: "the identity can never change again, and a stolen everyday key could not be removed". A keystore backup made before the event would let the mind sign the position again, by luck. I did not examine whether a home, which is also brought the log (`mind.ts:1695-1698`), could serve as a source.

**Suggested fix.** Keep the mind's own events in the client's memory as they are published. They are public. Where a resolver serves the log short, publish the whole log to it again (the resolver takes a log from anyone, L1 17.1) and resolve once more before refusing. Tests in `packages/client/test/mind.recovery.test.ts`: "a resolver that lost the last event is given it again, and the identity changes", and the same after the process starts again. If the fix waits, change `operating.md:114` to say the freeze is permanent unless a copy of the event is found.

## L4. A second mind from one interrupted `create`

**What it breaks.** The comment on `Mind.create` (`mind.ts:362-364`) promises that a call which follows one that stopped "before the genesis was published" goes on with the same genesis. It says nothing of a stop just after. The brief asks about the order of writes and the windows a crash leaves.

**The code** (read). `create` publishes the genesis, calls `control.published(signed)` (`mind.ts:430`), then `keystore.setMind(address)` (`:431`). `control.published` clears the pending genesis and destroys the key it revealed. A process that stops between the two leaves a keystore with no mind and no pending genesis. The next `create` finds neither (`:380-382`) and makes a new genesis from the control key the first genesis committed to.

**Reproduction** (ran). `p04-create-crash.ts` stops `create` at each of its eight keystore writes and calls it again. Writes 1 to 7 resume the same mind. Stopped at write 8:

```
{"failAt":8,"failedName":"meta", ... "states":["ybui5xfy: 1 event(s), retired=false, same as keystore's mind=false",
                                               "2hpqv4ki: 2 event(s), retired=false, same as keystore's mind=true"]}
```

**Who can reach it, and what they gain.** No attacker: a crash, a full disk or a killed process in a window of one write. The resolver then holds a first mind that nobody can ever retire or change, because the key its genesis commits to was used up as the revealed key of the second genesis. Both minds list the same operational key, so records the owner signs verify for either address.

**Suggested fix.** Write the address before the pending genesis is cleared: `setMind` first, or both in one keystore write. On `create`, if no mind is set and a key carries an `after` binding, recover the address from it. The test, in `packages/client/test/mind.test.ts`: stop `create` at each keystore write in turn and assert that the resolver holds one mind afterwards.

## L5. Two rules with no test

**What it breaks.** CLAUDE.md, "Traceability": every requirement has a test that cites its clause. L1 6.4 item 4: a member's proof on another mind's identity event "has no `authority`". L1 13.2: an acknowledgement is the recipient's.

**The code** (read). `memberProof` returns early for a proof that names an `authority` (`packages/identity/src/log.ts:175`). `Messaging.#acknowledged` refuses an `Ack` whose signer is not the recipient it asked (`verified.value.recipient !== recipient`, `packages/client/src/messages.ts:833`); `acknowledges` in `@oip/net` asks only that the signer be one of the packet's recipients (`packages/net/src/ack.ts:137-143`), so for a packet to several minds the client's comparison is the one thing that ties an `Ack` to the endpoint it came from.

**Reproduction** (ran). Fault F08 removes the first check. All 15 test files of `@oip/identity` (513 tests), the golden vectors (400) and `differential.logs.test.ts` (10) pass. `p15-member-authority.ts` shows the fault is not idle. A collective of three with a threshold of two; one member signs, a second offers a plain proof by a key it has removed and a proof by its valid key that names an `authority`:

```
clean:      agree    ts=false py=false  a signs; b by the removed key, and with a proof that names an authority
with F08:   DISAGREE ts=true  py=false  a signs; b by the removed key, and with a proof that names an authority
```

Fault F69 removes the second check. 20 of the 21 test files of `@oip/client` (388 tests) pass. The existing test ("is taken from an endpoint only if it is the recipient's, for this packet, as it was sent", `messages.test.ts:446`) offers an `Ack` signed by a mind that is no recipient, which `acknowledges` refuses by itself; it never offers one signed by another recipient of the same packet.

**Who can reach it, and what they gain.** Nobody today: both guards hold. A change that dropped either would pass CI. The first would let one member carry a collective's threshold with a signature it made as somebody's delegate. The second would let the host of one recipient show the sender another recipient's acknowledgement as its own.

**Suggested fix.** Add the case of `p15` to `packages/identity/test/signing.test.ts` under `clause("L1 6.4")` ("item 4: a proof that names an authority does not count, though another proof of the member fails"), and as a negative vector in `oip_vectors.py`. Add to `messages.test.ts:446` a packet to two recipients whose first endpoint answers with the second recipient's `Ack`.

## L6. Four bounds no test holds to the nanosecond

**What it breaks.** Nothing today. L1 11.4 item 5 (a delegation's `notBefore` and `expires`, with 300 s either way), L1 12.4 (a packet's `created` at most 300 s ahead; a life of at most 7 days, or 1 hour to a query).

**The code** (read). `packages/delegation/src/chain.ts:250` and `:257`; `packages/net/src/dates.ts:77` and `:96`.

**Reproduction** (ran). Faults F24, F25, F46 and F48 move each bound by 1 ns. For each, every test file of the package, `conformance/test/vectors.test.ts` and the matching differential test pass (see the table). The bounds are right as they stand: `p08-delegation-edges.ts` (29 cases) and `p16-packet-dates.ts` (13 cases) put both implementations exactly on and 1 ns past each bound, and they agree with each other and with the specification. The sibling bounds are held: a proof 300 s and 1 ns after its evidence (F01), expiry (F18, F44, F47) and a challenge's age (F52) are all killed.

**Who can reach it, and what they gain.** Nobody. An off-by-one in a later change would pass CI, and the two implementations would then disagree by a nanosecond, which the differential campaigns do not reach.

**Suggested fix.** Four pairs of cases, on the bound and 1 ns past it, in `packages/delegation/test/chain.test.ts` and `packages/net/test/packet.test.ts`; better, the same eight as vectors, so that every implementation is held to them.

## L7. The Python checker counts signatures on records that are not well formed

**What it breaks.** The brief: every disagreement between the two implementations is a finding. Layer 2, 4.1, 4.2, 5.1 and 6.1 name the required members. `spec/test-vectors/oip_vectors.py` is the independent implementation that the golden values come from, and `--judge` is offered as the second opinion.

**The code** (read). `record_ok` says of itself "Structural checks this generator relies on (not a full schema)" (`oip_vectors.py:1568-1569`). It checks the members of a `Commitment`, and for an `Intent`, an `Offer` and a `Receipt` only a few optional ones. `packages/conformance/README.md:122` states the rule the differential test compares records by: "no laxer: whatever the schemas accept, the Python checker's structural checks accept". So the test is built not to see the Python side accept more. The vectors hold 39 `record` cases, none of which is a Layer 2 record without a required member (ran: a count over `vectors.json`).

**Reproduction** (ran). `p13-malformed-counts.ts` signs 80 variants of the four Layer 2 records with their author's valid key and asks both implementations whether the signature counts for the author:

```
DISAGREE counts for its signer: ts=false py=true  (ts schema: malformed)  Intent: without want
DISAGREE counts for its signer: ts=false py=true  (ts schema: malformed)  Offer: without terms
DISAGREE counts for its signer: ts=false py=true  (ts schema: malformed)  Receipt: about is a number
DISAGREE counts for its signer: ts=false py=true  (ts schema: malformed)  Commitment: resolves that is no list
...
records signed and asked: 80; disagreements: 33
```

`p09c.ts` and the end of `p09-status.ts`: the checker says a `Commitment` without `promise` is no well-formed record, and gives it the status `proposed` all the same; an `Intent` without `want` is `open`. In every disagreement the TypeScript implementation is the strict one and is right by the specification.

**Who can reach it, and what they gain.** Nobody attacks the reference through this. A second implementer who builds against the vectors and `--judge` can pass every case while taking an `Intent` that says nothing, and two conforming implementations would then disagree on what a signature covers.

**Suggested fix.** Have `--judge` validate against `spec/schemas/` (the JSON Schemas are in the repository) before any other judgement, or complete `record_ok` for the Layer 2 types and make `status` call it. Then tighten the differential rule for records from "no laxer" to "same" and add a missing-required-member case for each record type to the vectors.

## What held

- **The pure packages read no clock and do no I/O.** A search of `packages/{schema,core,identity,delegation,web,net}/src` for `Date.now`, `new Date(`, `performance.now`, timers, `Math.random`, `fetch(`, `node:fs` and `process.env` found nothing (ran).
- **Time, to the nanosecond.** `p02-time-edges.ts`, 23 cases, both implementations agree and match the specification: a proof exactly 300 s after its evidence counts and 1 ns later does not (core 9.3); a proof first seen 1 ns before a key's removal counts, at or after it does not (L1 6.1 item 3); a backdated removal cannot withdraw a proof seen earlier; `expires` plus 300 s is inclusive (core 9.6); `compromisedSince` equal to the proof's time withdraws it, 1 ns later does not; an event is never evaluated before the one before it (core 9.5); year 0000 and year 9999 with nanoseconds parse and compare (ran).
- **Delegation.** `p08-delegation-edges.ts`, 29 cases, no disagreement: `notBefore` less 300 s and `expires` plus 300 s inclusive; a delegation first seen 1 ns after the proof grants nothing; a revocation at the proof's instant revokes, 1 ns after does not; a revocation signed by a key later declared compromised still revokes; a link signed inside a declared compromise grants nothing; the author of a link in the middle may rotate its key afterwards, and may not have retired at or before the proof; the same link twice fails; a `Commitment` or `Receipt` under a delegation for `/oip/sign/Intent` does not count; `/oip/sign/Int` covers nothing; decimals of 64 characters compare exactly, and `5` equals `"5.0"` (ran).
- **Identity logs.** `p12-log-edges.ts`, 59 cases, no disagreement: events moved, repeated, swapped or taken from another mind; `seq` as 0, a negative, the largest safe integer, a string, `null`; eleven malformed timestamps; a revoked key added again; a key revoked and kept by one event; proofs before, at and after a retirement; collectives at every threshold from below the majority to above the membership; a member added without its signature; a removed member's signature; one member signing twice (ran).
- **Collectives and members' own logs.** `p03-member-undecided.ts`, 8 cases, and `p15-member-authority.ts`, 5 cases, no disagreement on clean sources (ran). See L8 for what the agreement amounts to.
- **Status over hostile graphs** (Layer 2, Section 8). `p09-status.ts`, 30 cases, the same status from both: a superseding record by a stranger or unsigned changes nothing; other minds that commit among themselves do not close an Intent; a stranger's `Receipt` is not heard; a debtor cannot revoke a creditor's `broken`; a chain of three receipts and the same chain with the middle one withheld; `expires` and `deadline` at and 1 s past (ran).
- **Packet dates.** `p16-packet-dates.ts`, 13 cases, no disagreement, each bound on and 1 ns past (ran).
- **Replay of an ordinary packet.** `p11-replay.ts`: a record that is in the mailbox twice is returned once; posted again, nothing; posted again after the process starts again with its memory, nothing; posted again exactly 300 s after its `expires`, nothing; 301 s after, refused as expired. With an empty memory it is returned again, which the threat model leaves open in so many words (ran). While a session is followed, and after a restart, its packets are not returned again (`p07`, steps 2 and 3, ran).
- **A resolver that cannot be reached, or answers 503, loses nothing.** The packet waits and is delivered later (`p05`, ran).
- **The identity guards.** With a log short of the published event, `mustBeLatest` signs nothing, publishes nothing and destroys nothing, at one hour, a day and thirty days (`p14`, ran). Faults in `mustBeLatest` (F63, F64), `mustHaveAnswered` (F65, F72), `destroyRevealed` (F66) and the confirmation that a log is served back whole (F70) are each killed by a test of `mind.recovery.test.ts` or `mind.test.ts` that is about that guard (ran).
- **Two processes on one keystore.** `p10-two-processes.ts` starts a second process at each of the first's network requests, 30 interleavings of `addKey` and `retire`. One of the two is told `changed`, or they run in turn. No interleaving left the log duplicitous or the identity unable to change (ran).
- **Two operations at once on one `Mind`.** `p17-at-once.ts`: the second identity change is refused with `in-use`, the resolver has seen no conflicting pair, and a later change works. Two readings of one mailbox at once, from one object or from two over one keystore and memory, return each packet once (ran).
- **`Mind.create` interrupted before the genesis is published** resumes the same mind at each of the seven earlier writes (`p04`, ran).
- **The client verifies what it is served.** A bundle for another mind (F61), a resolver's copy that does not verify (F62b) and a resolver's time ahead of the client's clock (F71) are each refused, and a test notices when they are not (ran). The first-seen times a resolver states are believed, which is the trust the threat model says a resolver is given (read).
- **The checker reproduces its own vectors.** `python3 spec/test-vectors/oip_vectors.py --check`: 191 negative cases rejected, 135 controls accepted (ran).
- **The tests.** 67 of 74 planted faults were killed, each by a test whose name states the rule that was broken. One survivor is an equivalent fault. Web and status: 8 of 8. Identity: 21 of 22. Delegation: 13 of 15. Network records: 13 of 15. Client: 12 of 14, one of the two survivors being the equivalent fault (ran).

## Planted faults

Each fault was planted alone in the clean worktree and removed with `git checkout -- <file>` before the next. The tests run were the package's own test files that concern the guard, then `packages/conformance/test/vectors.test.ts` where the guard is one the vectors reach, with `--maxWorkers=2 --bail=1`. A fault that survived was run again against the matching differential test and against every other test file of its package. Paths are under `packages/`.

| # | File:line | Fault | Killed? | Killing test |
|---|---|---|---|---|
| F01 | `identity/src/evidence.ts:66` | A proof may be dated 300 s and 1 ns after its evidence | yes | evidence.test.ts > [core 9.3] the evaluation time of a proof [core 9.1] counts for nothing when dated more than 300 seconds after its evidence |
| F02 | `identity/src/evidence.ts:93` | An event's date is no longer checked against its evidence | yes | evidence.test.ts > [core 9.5] the evaluation time of an identity event is the latest of its date, its evidence and the time of the event before it |
| F03 | `identity/src/evidence.ts:101` | An event's time is not raised to that of the event before | yes | evidence.test.ts > [core 9.5] the evaluation time of an identity event is the latest of its date, its evidence and the time of the event before it |
| F04 | `identity/src/evidence.ts:101` | `evidenced` is not carried forward from the event before | yes | evidence.test.ts > [core 9.5] the evaluation time of an identity event is the latest of its date, its evidence and the time of the event before it |
| F05 | `identity/src/log.ts:178` | A member's log need not be known as far as the evidence | yes | log.test.ts > [L1 6.4] [core 9.4] whose proof counts on a collective's event needs the member's log known as far as the evidence for the event before goes |
| F06 | `identity/src/log.ts:195` | A member's key removed exactly at the event's time still counts (`>=` to `>`) | yes | signing.test.ts > [L1 6.4] a member's proof on another mind's identity event item 3: stands if the key was removed after the event's evaluation time, and not otherwise |
| F07 | `identity/src/log.ts:188` | A proof pinned to the member's `Retire` counts | yes | signing.test.ts > [L1 6.4] a member's proof on another mind's identity event item 3: stands if the key was removed after the event's evaluation time, and not otherwise |
| F08 | `identity/src/log.ts:175` | A member's proof that names an `authority` counts (L1 6.4 item 4) | **no** | none. With the fault in place these ran and passed: all 15 test files of `@oip/identity` (513 tests), `conformance/test/vectors.test.ts` (400) and `differential.logs.test.ts` (10). The fault changes a verdict: see L5 |
| F09 | `identity/src/log.ts:932` | An event's `expires` is not checked | yes | witness.test.ts > [L1 4.9] an event that is invalid, and one the verifier cannot judge calls undecided what a later revision, an extension or other evidence might judge otherwise |
| F10 | `identity/src/log.ts:456` | `created` earlier than the event before is accepted | yes | log.test.ts > [L1 3.2] [L1 4.2] the members that chain an event to the one before refuses a created earlier than the event before, and accepts the same instant |
| F11 | `identity/src/log.ts:320` | A revoked key may come back | yes | log.test.ts > [L1 3.7] [L1 4.5] Update removes a revoked key from the sets the event leaves out, and never lets it back |
| F12 | `identity/src/log.ts:516` | A member as tall as the collective is accepted (`>=` to `>`) | yes | log.test.ts > [L1 4.7] nesting and work refuses a later event that relies on a member as tall as the collective |
| F13 | `identity/src/log.ts:944` | Proofs dated after the evidence still count | yes | log.test.ts > [core 9.3] [core 9.6] the proofs on an event are judged at the event's time does not count a proof dated more than 300 seconds after the evidence for its event |
| F14 | `identity/src/signing.ts:245` | The signer's log need not be known as far as the evidence | yes | signing.test.ts > [core 9.3] [core 9.4] a proof is judged at the time evidence shows it existed needs the signer's log as it stood no earlier than the evidence for the proof |
| F15 | `identity/src/signing.ts:267` | A proof at the instant of removal counts | yes | signing.test.ts > [L1 6.1] a proof by a valid operational key item 3: stops at the evaluation time of the event that removes the key, or retires the mind |
| F16 | `identity/src/signing.ts:274` | A proof at `compromisedSince` counts | yes | signing.test.ts > [L1 6.1] a proof by a valid operational key item 4: withdraws what a key signed from the time it is declared compromised |
| F17 | `identity/src/signing.ts:279` | The current-state rule ignores duplicity | yes | signing.test.ts > [L1 7.3] a proof by a key of a duplicitous mind is refused for the duplicity, where it is pinned after the branches part or describes the present |
| F18 | `identity/src/signing.ts:291` | Expiry bound plus 1 ns | yes | signing.test.ts > [core 9.6] expiry does not count a proof evaluated more than 300 seconds after the record expires |
| F19 | `identity/src/state.ts:165` | Removals on the other branches of a duplicitous log are ignored | yes | book.test.ts > [L1 7.3] resolving duplicity a duplicitous mind applies the removals of every branch, so duplicity never revives a key |
| F20 | `identity/src/book.ts:952` | Two events first seen at one instant are not duplicity | yes | book.test.ts > [L1 7.1] duplicity is two different events at one position, each valid against the same predecessor |
| F21 | `identity/src/state.ts:181` | The latest `compromisedSince` is kept, not the earliest | yes | log.test.ts > [L1 3.7] [L1 4.5] Update keeps the earliest compromisedSince when a key is revoked more than once |
| F22 | `identity/src/book.ts:444` | The pool of proofs holds one more than the limit | yes | book.test.ts > [L1 7.1] a copy of an event that is not well formed answers for a mind no longer, once it was shown more proofs for one event than one record carries |
| F23 | `delegation/src/chain.ts:242` | A delegation signed after the proof counts | yes | chain.test.ts > [L1 11.4] a delegation chain is signed by each author's own authority, no later than the proof that uses it (item 1) |
| F24 | `delegation/src/chain.ts:250` | `notBefore` bound less 1 ns | **no** | none. All 8 test files of `@oip/delegation` (103 tests), `vectors.test.ts` (400) and `differential.delegation.test.ts` (8) ran and passed |
| F25 | `delegation/src/chain.ts:257` | `expires` bound plus 1 ns | **no** | none. The same runs as F24 |
| F26 | `delegation/src/chain.ts:269` | A revocation at the proof's instant does not revoke | yes | chain.test.ts > [L1 11.5] revocation ends a delegation from the revocation's own evaluation time (item 7) |
| F27 | `delegation/src/chain.ts:294` | A link may expire after its parent | yes | chain.test.ts > [L1 11.4] a delegation chain grants no more at each link than the link before (item 4) |
| F28 | `delegation/src/chain.ts:41` | A chain of nine | yes | chain.test.ts > [L1 11.6] a proof that relies on delegation lists delegations, and from one to eight of them |
| F29 | `delegation/src/chain.ts:217` | A link's subject need not be the principal | yes | chain.test.ts > [L1 11.4] a delegation chain is of the principal's authority throughout (item 2) |
| F30 | `delegation/src/chain.ts:287` | A link may drop a statement of its parent's policy | yes | chain.test.ts > [L1 11.4] a delegation chain grants no more at each link than the link before (item 4) |
| F31 | `delegation/src/revocation.ts:64` | A revocation by another author revokes | yes | chain.test.ts > [L1 11.5] revocation is of the delegation's author by its own account: signed under another author, it revokes nothing |
| F32 | `delegation/src/revocation.ts:59` | Compromise is not disregarded for a revocation | yes | chain.test.ts > [L1 11.5] revocation stands whatever is later declared of the key that signed it |
| F33 | `delegation/src/policy.ts:196` | Policy work bound plus 1 | yes | policy.test.ts > [L1 11.3] [L1 11.1] a policy [L1 19] counts one for each value a statement is tried on, up to the work allowed |
| F34 | `delegation/src/policy.ts:210` | A selector that does not resolve is false, not an error | yes | policy.test.ts > [L1 11.3] comparisons are an error when the selector does not resolve, whatever is asked |
| F35 | `delegation/src/command.ts:59` | A command covers by prefix without the `/` | yes | create.test.ts > [L1 11.4] a delegation that passes one on is a mistake to ask for more than was given |
| F36 | `delegation/src/chain.ts:300` | The last link need not cover the command | yes | chain.test.ts > [L1 11.4] a delegation chain covers the signing of the record's type, which is one that can be delegated (item 6) |
| F37 | `delegation/src/chain.ts:225` | A link's delegate need not be the next author | yes | chain.test.ts > [L1 11.4] a delegation chain runs from the principal to the signer, link by link, in the order listed (items 2 and 3) |
| F38 | `web/src/status.ts:158` | An Intent is expired at `expires`, not after | yes | status.test.ts > [L2 8.1] the status of an Intent expires after its `expires`, and not at it |
| F39 | `web/src/status.ts:103` | A superseding record by another author counts | yes | status.test.ts > [L2 8.1] the status of an Intent is not changed by a superseding record that is not its author's, or not signed |
| F40 | `web/src/status.ts:105` | An unsigned superseding record counts | yes | status.test.ts > [L2 8.1] the status of an Intent is not changed by a superseding record that is not its author's, or not signed |
| F41 | `web/src/status.ts:128` | A closing Commitment need not count for the Intent's author | yes | status.test.ts > [L2 8.1] the status of an Intent is not closed by other minds that commit among themselves |
| F42 | `web/src/status.ts:233` | A Receipt may supersede another author's | yes | status.test.ts > [L2 8.3] the status of a Commitment leaves out a Receipt that a Receipt of the same author supersedes, and one that is revoked |
| F43 | `web/src/status.ts:270` | Overdue at the deadline, not after | yes | status.test.ts > [L2 8.3] the status of a Commitment items 7 and 8: is overdue after its deadline, if nothing says how it went |
| F44 | `web/src/counts.ts:33` | Expiry bound plus 1 ns | yes | status.test.ts > [L2 5.2] [L2 7.1] an author that signs for a party [core 9.6] does not, by a proof made more than 300 seconds after the record expires |
| F45 | `web/src/status.ts:221` | A Receipt by a mind that is no party is heard | yes | status.test.ts > [L2 8.3] the status of a Commitment hears only Receipts by a party that count for their author |
| F46 | `net/src/dates.ts:77` | A packet `created` 300 s and 1 ns ahead is accepted | **no** | none. All 17 test files of `@oip/net` (251 tests), `vectors.test.ts` (400) and `differential.network.test.ts` (11) ran and passed |
| F47 | `net/src/dates.ts:92` | A packet expired 300 s and 1 ns ago is accepted | yes | packet.test.ts > [L1 12.4] the dates of a packet [L1 19] rejects a packet that expired more than 300 seconds ago |
| F48 | `net/src/dates.ts:96` | A packet that lives seven days and 1 ns is accepted | **no** | none. The same runs as F46 |
| F49 | `net/src/dates.ts:81` | An old session packet is accepted without its chain | yes | packet.test.ts > [L1 12.4] the dates of a packet rejects a packet that states no `expires` once it is older than the receiver remembers |
| F50 | `net/src/packet.ts:167` | A packet for another mind is accepted | yes | packet.test.ts > [L1 12.4] receiving a packet is addressed to the receiver when `to` lists its address |
| F51 | `net/src/packet.ts:196` | A broker the packet does not list is accepted | yes | packet.test.ts > [L1 12.4] [L1 18.5] a packet addressed to a query is rejected from a broker the packet does not list, when it lists any |
| F52 | `net/src/hello.ts:139` | Challenge age bound plus 1 ns | yes | hello.test.ts > [L1 13.3] a Hello [L1 19] answers a challenge this server issued within the last 300 seconds |
| F53 | `net/src/hello.ts:131` | A `Hello` for another origin is accepted | yes | hello.test.ts > [L1 13.3] a Hello is for this server's origin, and no other |
| F54 | `net/src/hello.ts:96` | A challenge is not used up | yes | hello.test.ts > [L1 13.3] a Hello authenticates the mind that signed the server's challenge for the server's origin |
| F55 | `net/src/session.ts:455` | A mind that is no participant may send in a session | yes | session.test.ts > [L1 14.3] the participants of a session are the only senders in it |
| F56 | `net/src/session.ts:475` | `prev` is not checked | yes | session.test.ts > [L1 14.3] a sending chain rejects a packet that is no link: its prev is not the packet before it |
| F57 | `net/src/ack.ts:140` | An `Ack` by a mind the packet was not addressed to | yes | ack.test.ts > [L1 13.2] what an acknowledgement acknowledges is nothing from a mind the packet was not addressed to |
| F58 | `net/src/feed.ts:129` | A feed entry by another author is taken | yes | feed.test.ts > [L1 10.1] a mind's public feed lists what is no entry of this feed, with its place and why, and never throws |
| F59 | `net/src/location.ts:66` | A lower `seq` may replace the current location | yes | location.test.ts > [L1 15.2] the current location record is the one with the highest seq, in whatever order the records are held |
| F60 | `net/src/packet.ts:192` | A wrapper for another mind is accepted | yes | packet.test.ts > [L1 12.4] [L1 18.5] a packet addressed to a query is rejected where the wrapper is for another mind, or its broker did not sign it |
| F61 | `client/src/lookup.ts:809` | A bundle of another mind is accepted | yes | lookup.test.ts > [L1 17.2] what a resolver serves is verified is refused if it is no bundle, or the bundle of another mind |
| F62 | `client/src/lookup.ts:695` | (Did not compile: a parse error. Planted again as F62b) | not run | n/a |
| F63 | `client/src/mind.ts:1865` | `mustBeLatest`: a log short of the published event is accepted | yes | mind.recovery.test.ts > [L1 7.4] a log that is served short of its last event is not the word on which a control key is destroyed: the key the true log commits to is kept |
| F64 | `client/src/mind.ts:1873` | `mustBeLatest`: another event at the position is accepted | yes | mind.recovery.test.ts > [L1 7.3] a log that has another event where the keystore published one is extended no further by that keystore, which keeps its keys |
| F65 | `client/src/mind.ts:1901` | `mustHaveAnswered` always passes | yes | mind.recovery.test.ts > [L1 7.4] a keystore that holds control keys that have signed signs nothing while a resolver is silent: the log it is shown may be the log as the backup knew it |
| F66 | `client/src/mind.ts:1827` | `destroyRevealed` destroys nothing | yes | mind.recovery.test.ts > [L1 7.4] a keystore that holds control keys that have signed can change nothing where the log has moved on to a key it does not hold |
| F67 | `client/src/messages.ts:1239` | A duplicate by content ID is not discarded | yes | messages.test.ts > [L1 12.4] what a mind finds in its mailbox is returned once, though it arrives twice, and though the process ends before it is removed |
| F68 | `client/src/messages.ts:834` | An `Ack` for another sealing is accepted | yes | messages.test.ts > [L1 13.2] an acknowledgement is taken from an endpoint only if it is the recipient's, for this packet, as it was sent |
| F69 | `client/src/messages.ts:833` | An `Ack` signed by another recipient of the packet is accepted | **no** | none. 20 of the 21 test files of `@oip/client` (388 tests) ran and passed; `browser.real.test.ts` was not run |
| F70 | `client/src/mind.ts:1955` | A log not served back whole counts as published | yes | mind.test.ts > a resolver that takes a log and does not serve it yet leaves the event to be finished: its keys are kept until a resolver serves it |
| F71 | `client/src/lookup.ts:751` | A resolver's time ahead of the client's clock is believed | yes | messages.test.ts > [L1 12.1] a packet that is sent [L1 12.6] [L1 13.2] [L1 15.3] is signed, sealed to its recipient, and posted to the recipient's inbox |
| F72 | `client/src/mind.ts:1640` | `mustHaveAnswered` is not called | yes | mind.recovery.test.ts > [L1 7.4] a keystore that holds control keys that have signed signs nothing while a resolver is silent: the log it is shown may be the log as the backup knew it |
| F73 | `client/src/lookup.ts:698` | `asOf` overstated to the verifier | **no** | none, and none could: the value stamps a result that `#learn` discards. An equivalent fault, not a finding |
| F74 | `client/src/messages.ts:1184` | A transport failure no longer leaves a packet waiting | yes | messages.test.ts > [L1 12.4] what a mind finds in its mailbox [core 9.4] waits where its sender's log cannot be asked for, and is judged when it can |
| F62b | `client/src/lookup.ts:696` | A resolver's copy of a log is not verified | yes | lookup.test.ts > [L1 17.2] what a resolver serves is verified is refused if an event of the log does not verify |

## Not examined

- The cryptography and the `core` primitives (JCS, content IDs, Ed25519, sealing): another reviewer's area. I used them and did not test them.
- The services' own logic: the host (mailboxes, quotas, WebSocket delivery), the indexer and brokers, the bridge, the MCP server and the CLI. I ran the resolver and the host only as far as the client probes needed them.
- Whether a home can serve as a second source of a mind's own log (L3), and whether a keystore backup made before the lost event recovers the identity in practice.
- Sessions beyond replay: `Resume` and retransmission, branches of a sending chain, a session with more than two participants, 1,024 sessions at once.
- Feeds, checkpoints and Merkle proofs (L1 Section 10), lineage, `Fork` and merge, `Participant` profiles and capability queries. Faults F58 and F59 touch feeds and locations; nothing else does.
- Signing for a party through a collective or a delegation (Layer 2, Section 7) beyond the cases of `p08` and the kills of F41 and F44.
- Clocks that jump while an operation is in flight, and a client's memory that is restored from a backup (the threat model leaves the second open).
- `browser.real.test.ts` and the browser's storage. Long campaigns: I ran each differential test once at its default length, and only against a planted fault.
- The body of the Python checker as code. I used it as a judge on some 250 cases of my own and read `record_ok`, `verify_log`, `valid_key`, `member_signers` and the policy evaluator; I did not review the rest.
- What I assumed: that the worktree at `282ced0` is what will be released; that the resolver's default limits are those of `packages/resolver/src/main.ts`; and that the test world of `packages/client/test/world.ts` behaves as the real services do, since it mounts their real applications.
