# ADR-0043: What the fourth review of the gateways changed

**Status:** Accepted, 28 November 2026 (M9).

It adds to [ADR-0034](0034-what-the-gateway-reviews-changed.md), [ADR-0036](0036-what-the-second-gateway-reviews-changed.md) and [ADR-0041](0041-what-the-third-gateway-review-changed.md), and replaces part of decisions 5, 12 and 14 of ADR-0041 and of decision 4 of ADR-0036 where they differ.

## Context

A fourth review, by a fresh agent given the third report and the diff of its fixes, found the eighteen findings of the third closed, almost all of them, and two things of High severity in what the bounds of that round left out. Its report is in [reviews/build/M9-bridge.md](../../reviews/build/M9-bridge.md).

Both were of one kind. The third round had bounded what a gateway does for a requester: twelve seconds for a delivery, eight things kept for one requester, a feed read within the pass's time. Each bound was right for the case it was written for, and each had a way round it that needed no skill:

- a request in a **session** was answered to every participant the opener had named, up to sixty-four, each tried in turn, in a packet that never expired;
- a feed was bounded in its **entries**, and a home chooses how many entries a page has;
- the eight things kept for one requester were what waited to be **brought**, and a requester that took everything could have every open task of an agent.

So the decisions below are stated as what a stranger can make a gateway do at all, and not as a bound on one path.

## Decision

1. **A gateway answers in a session of few minds, and whoever asked alone in one of many.** A `Session` record is unsigned, and names up to sixty-four other minds with or without their leave (Layer 1, 14.1). A gateway's mind answers in a session that has at most eight other participants (`MAX_SESSION_OTHERS`, in `@oip/local`, one rule for both gateways). In a larger one it answers the requester, outside the session, and nobody else: no packet of a bridged mind goes to minds a stranger named. What it says in a session states until when it may be delivered, an hour, as what it says outside one does.

2. **The outbox tries a packet's recipients at once, and keeps no packet for ever.** This is the client's, and holds for every mind. A packet the outbox holds is brought to the recipients it still owes side by side, as it was first sent: a try costs the time of one delivery, and not that time for each recipient. A packet that states no `expires`, as a packet of a session may, is given up when it is seven days old, which is as long as any packet may be delivered for (Layer 1, 12.1).

3. **A feed is read only where it can change the answer.** This replaces part of decision 4 of ADR-0036. The MCP gateway reads for the mind a packet was sent for in two cases alone: the tool is open to that mind and not to the sender, or the request names a Commitment that the bridged mind owes that mind and not the sender. A tool that is open to anyone is open to the sender, and nothing is read then.

4. **A feed is a hundred pages of one home at most, read for as long as the reading has.** `Lookup.feed` asks one home for a hundred pages (`MAX_FEED_PAGES`) and takes the time a reading has (`FeedReading.spent`), asked before each page. A feed in more pages is `too-large`, and a gateway declines at once what rests on it, as it does for a feed of too many entries. The notes a gateway keeps of Revocations that readings passed over are bounded at 4,096: beyond that the oldest go.

5. **One requester has so many tasks open with an agent, and no more.** This adds to decision 14 of ADR-0041. Of the 256 tasks an agent may have open, sixteen may be one requester's (`MAX_OPEN_FOR_ONE`). An agent that asks for more in each task leaves each open, and they are the requester's to answer or to let end.

6. **A requester that has not taken what it was sent stands behind the others.** This adds to decision 12 of ADR-0041. In a pass, what a requester asks stands behind what the others ask from the moment something is kept for it. What is said once, a refusal, is sent once: the outbox keeps nothing of it. Whoever named endpoints that say nothing is the one that waits for them.

7. **A note of what was sent is of one thing.** A task kept one note for a question that no endpoint took and for its end. The note of a question is let go when the task ends, so the end is sent at once, and a Receipt is counted as brought when the end was taken. Where a question is asked again because no endpoint took it, a reply to an earlier copy goes on with the task: the last eight copies are kept as questions (`MAX_QUESTION_COPIES`). Where the agent asks something new, what it asked before is asked no more, as before.

8. **The served side tries what a mind did not take.** Each reading of the gateway's mailbox tries what waits in the gateway's own outbox and is due, for ten seconds at most. A client's message may be brought for an hour (`MESSAGE_SECONDS`). One that can be brought no more ends its task, in the gateway's own words. One place among a task's 128 messages is kept for the mind, so that its answer in words has room where a client's message took the last but one.

9. **A mailbox is tried last, whatever was tried before it.** This adds to decision 5 of ADR-0041. Where a sender tries only so many endpoints of a recipient, the last of them is a mailbox, if the recipient has one, and where other endpoints stand before it an equal share of the delivery's time is kept for it (Layer 1, 15.3). The time of a delivery is as hard a bound as before.

10. **Which of two packets came first is the mailbox's to say.** The packets that wait for a gateway were ordered by the time of the reading and then by `created`, which the sender writes, compared as text. They are ordered by the reading's time, as a time, and by the place the mailbox gave each (`nth` of a kept packet, `inOrderOfArrival`). What waits to be sent anew is ordered by the moment it was last sent.

11. **What is let go is said.** What the A2A relay could not bring in thirty days, and what it said once and no endpoint took, is among what a pass lost, and `serve` logs a line for each.

## Consequences

- A mind in a session of more than eight others is answered outside the session. Its client finds the answer by `replyTo`, and the other participants do not see it.
- A packet of a session that could not be brought in seven days is given up. Its recipient then lacks a link of the sender's chain in that session, and asks for it as for any gap (Layer 1, 14.3).
- A delegate of a mind whose home serves its feed in more than a hundred pages is declined by the MCP gateway. An honest home serves a hundred entries to a page, which is the ten thousand entries a client reads in any case.
- A requester with sixteen tasks open, in each of which the agent waits for an answer, is refused a seventeenth, and told to answer or to wait.
- With one endpoint to try, a sender that has set such a limit tries the recipient's mailbox, and not the endpoint the recipient names first.
- `@oip/client` has `MAX_FEED_PAGES`, `FeedReading` and `Lookup.feed(mind, reading)`. `@oip/local` has `answeredIn`, `MAX_SESSION_OTHERS` and `inOrderOfArrival`. `@oip/bridge-a2a` has `MAX_OPEN_FOR_ONE`, `MAX_QUESTION_COPIES` and `MESSAGE_SECONDS`, and `@oip/bridge-mcp` has `MAX_PASSED_OVER`.

## Alternatives

- **Answer in every session, with the outbox bounded.** The bound would hold the cost, and a bridged mind would still send its signed packets to sixty-four minds a stranger chose.
- **Refuse a request of a large session.** A requester in an honest session of ten would be refused for the size of its session. It is answered, alone.
- **Keep where the reading of a feed stopped, and go on from there at the next pass.** A feed changes between passes, and what was read is judged whole (Layer 1, 10). A reading that cannot finish within a pass is not made to finish in pieces: a request that was tried stands behind the others, and is told when it is too old.
- **Count the open tasks of one requester among what is kept for it.** A task that is open is the agent's to end, and what is kept is the requester's to take. They are two bounds, since they are let go by two different minds.

## Left open

- **A stranger with many minds of its own** has sixteen open tasks for each, and so needs sixteen minds to fill an agent's 256. The threat model says so, beside the same of what is kept.
- **A request with a Commitment that the mind sent for is owed under** has that mind's feed read, within the pass's time. A mind that the bridged mind has entered into a Commitment with is no stranger.
- **A process that stands still between asking for its hold and its next write** can still sign twice, as the threat model of the A2A gateway says.
