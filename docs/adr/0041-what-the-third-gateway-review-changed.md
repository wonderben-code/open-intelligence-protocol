# ADR-0041: What the third review of the gateways changed

**Status:** Accepted, 28 November 2026 (M9).

It adds to [ADR-0034](0034-what-the-gateway-reviews-changed.md) and [ADR-0036](0036-what-the-second-gateway-reviews-changed.md), and replaces decisions 1, 4, 5 and 8 of ADR-0036 where they differ.

## Context

ADR-0036 records what the second pair of reviews changed. A third review followed, by an agent given both earlier reports, the record and the diff of those fixes. Its report is in [reviews/build/M9-bridge.md](../../reviews/build/M9-bridge.md).

It found most of what the earlier reviews found closed, and three things of High severity. One of them the fixes themselves brought: a number in a request's text was read in time that grows with the square of its length. One was wider than the finding it came from: a Revocation is not seen once its author has changed its key. One came from two fixes together: what is kept for a requester whose endpoints say nothing was brought first, for thirty days, with no bound.

## Decision

### For the client, which both gateways rest on

1. **A Revocation is looked for in every entry a home serves in its author's name.** `verifyFeed` names the well-formed entries it has no place for (`unplaced`). Once a mind has given up a key, the entries that key signed have no place in its feed for a reader that comes after (core 9.3), and neither has anything that follows them. `Mind.holdRevocations` reads what those entries list too, and the two of an equivocation. A Revocation is its author's by its own signature, wherever it is listed.

2. **Where a reader cannot tell, it says so.** A Revocation of a delegation that was asked about, signed with a key its author's log once had, and first seen after the author gave that key up, does not count as a reader first sees it. It may be the author's own, made while the key was. `holdRevocations` throws `invalid-proof` with clause `L1 11.5`: nothing was shown either way. This replaces the part of ADR-0036, decision 1, that said a Revocation counts whatever its author later declares. That holds for a reader that saw it before the key was given up, and for a declared compromise as Layer 1, 11.5 has it. It does not hold for a reader that comes after a removal.

3. **A delegation's time is judged by the asker's own clock.** `Mind.delegationsStand` allows nothing for a second clock. The 300 seconds of Layer 1, 11.4, item 5 are for the clock of whoever made a proof. Whoever asks whether a delegation stands as it acts has one clock. A delegation stands at the moment it runs out, and not a second later.

4. **What a reading passed over can be kept by its caller.** `RevocationReading.passedOver` is a place a caller gives for what readings fetched and had no use for. A program that opens the mind anew for each reading goes on where the last stopped. This makes ADR-0036, decision 4, true for a gateway: without it, a feed that lists more Revocations than one reading fetches was never read to its end.

5. **The time of a delivery is a hard bound.** `DeliveryLimits.ms` is the time that trying a recipient's endpoints may take. A try is given what is left of it, and not the transport's whole wait anew. ADR-0036, decision 5, let a second try begin before the time was over and run for the transport's ten seconds: a delivery "of twelve seconds" took twenty.

6. **A hold is not lost by one touch that fails.** It is lost when its file is gone or says another's mark, or when it could not be touched for as long as makes it another's to take. Let go, a hold removes its own file whatever it believed of itself.

7. **Text of a stranger's is read in time that grows with its length.** A pattern that looks for a run at the end of a text, and may begin anywhere, takes the square of the run to say no. The zeros at the end of a number and the slashes at the end of an endpoint's URL are counted from the end. A base URL names a host.

### For both gateways

8. **Where a gateway cannot tell whether a delegation stands, it declines at once and says why.** That is so for a feed longer than a client reads, as before, and now for a Revocation that a key since given up signed. A request that will meet the same answer at every later pass is not left to wait.

9. **A pass asks for its hold when it comes back from waiting.** The MCP relay did so after a call. The A2A relay now does so after the agent, a file and a requester's endpoint. A pass that lost its hold writes, signs and sends nothing more.

### For the MCP gateway

10. **A number of a request is at most 1,024 characters.** Every number a program holds is written in full in fewer than 400. The work of reading a number is bounded before any of it is done, since the text of a request is read before the policy is asked.

11. **An answer the outbox gave up is said to be lost.** The gateway keeps no answer beyond the outbox's hour. What the outbox drops, because its packet expired or an endpoint now refuses it, is named in the pass's result and in the log, once.

### For the A2A gateway

12. **What no endpoint took is brought last, less and less often, and so much of it is kept.** This replaces ADR-0036, decision 8. A pass reads the mailbox and follows its tasks first. What was kept is sent anew last, the longest-waiting first: an hour after the first sending that was not taken, and twice as long after each one more, up to a day. Eight things are kept for one requester and 64 for one agent. A requester with eight things waiting has its next request refused, and the agent is not asked. What is not taken beyond the bounds is said to be lost.

13. **Arrived means that the requester took it.** What another participant of a session took, the requester has not. What the outbox gave up has not arrived. A question, a refusal and the gateway's own words are kept as an answer is.

14. **The tasks an agent has ended are none of the 256.** A task whose end waits to be brought to its requester keeps nobody else from asking.

### For the vectors

15. **An entry that is a record and no well-formed `Entry` attests nothing.** The case `bridge-entry-with-no-place` holds it. The case before it carried an entry that is no record at all, which any check of a proof refuses.

## Consequences

- A principal that has changed its key and took a delegation back with the key it then gave up has that delegate declined at every gateway that reads its feed afterwards, and so has a principal whose delegation itself the old key signed. Both sign anew. A principal that changed its key and took nothing back is served as before.
- A requester whose endpoints are away for more than the outbox's hour does not get the answer of an MCP call. It asks again, and the tool runs again.
- A stranger with many minds can fill what an A2A gateway keeps for one agent. An honest requester whose endpoint is away just then has its answer tried for an hour, and not kept after that.
- A delegation that is used within 300 seconds after it ran out is refused by a gateway, though a record signed under it in that time counts for its principal by Layer 1, 11.4.
- `Relayed` of the A2A gateway has two members more, `lost` and `kept`, and `open` counts the tasks an agent has not ended.

## Left for the specification

How a feed stays readable across a change of key is not said. Three ways are open: the entries are signed again with the present key, which core 3.1 allows; a host's first sight of an entry is taken as evidence; or a checkpoint is anchored, as core 9.7 names. Whether what Layer 1, 11.5 says of a declared compromise holds for a key that is simply removed is not said either. Both are queued for an OEP in [PROGRESS.md](../../PROGRESS.md). Until then a gateway declines where it cannot tell.

## Alternatives

- **Decline every delegate of a principal whose feed does not verify whole.** It is what the review proposed, and it is simpler. It would decline the delegates of every mind that ever changed its key, for good, whether or not anything was taken back. Reading what the entries list costs a little more code, and declines only where a Revocation of the delegation itself cannot be judged.
- **Count a Revocation that a removed key signed.** It takes authority away and grants none, so counting it is safe for the principal. It is not what core 9.3 says, and whoever holds a key a mind gave up could then end that mind's delegations for ever. The specification is to say which.
- **Keep an MCP answer until an endpoint takes it, as the A2A gateway does.** It needs the same bounds and the same order, for a result of up to a quarter of a megabyte each. The requester of a tool can ask again, and the Receipt of a call under a Commitment is on the feed.
