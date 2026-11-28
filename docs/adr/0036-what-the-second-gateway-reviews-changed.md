# ADR-0036: What the reviews of the gateways' fixes changed

**Status:** Accepted, 21 November 2026 (M9).

It adds to [ADR-0034](0034-what-the-gateway-reviews-changed.md), and replaces its decisions 6 and 13 where they differ.

## Context

ADR-0034 records what the first two reviews of the gateways changed. The fixes were large, so two more reviews followed, each by an agent given the first report, the record and the diff of the fixes. Their reports are in [reviews/build/M9-bridge.md](../../reviews/build/M9-bridge.md).

Both found the fixes sound where the first reviews had looked, and not sound against the adversary the fixes were made for. A delegate whose delegation was taken back still had tools called, by naming the delegation in a way of its own choosing. A stranger could keep a pass far beyond its time. A key in a URL's query reached a packet. And the new mechanisms had faults of their own: two processes could each take a stale hold over, and the served side of the A2A gateway waited for one silent mind.

## Decision

### For the client, which both gateways rest on

1. **Whether a delegation stands is the protocol's rule, asked of now.** ADR-0034, decision 13, had `Mind.delegationsStand` as a rule of its own: no delegation expired, none revoked by a Revocation held that counts for its author. It differed from Layer 1, 11.4 and 11.5 in three ways that could each be used. It is now that rule, as `@oip/delegation` has it, judged for a proof made at this moment. So a Revocation counts whatever its author later declares of the key that signed it, a Revocation is found by the content ID it names whichever mind its reference gives, and a delegate of a mind that has retired is acted for no more.

2. **Whose a delegation is, the delegation says.** A proof may name a delegation by reference. The address a reference begins with is a hint of where to look (core 6.3), and whoever wrote the reference chose it. `Mind.holdRevocations` reads the feed of the author that the delegation itself names: the one carried, or held under the content ID. A delegation that is named and not held shows nothing, and no feed is read for it.

3. **A copy nobody signed does not stand in for its author's.** A Revocation on a feed is left unfetched only where the copy held is its author's own, by the rule of decision 1. Anyone who has read a Revocation can give out the same record under a signature that is nobody's.

4. **A reading of feeds for Revocations is bounded.** It keeps to a time its caller gives, fetches 64 Revocations of one feed at most, and holds only those that take back a delegation that was asked about. What it fetched and did not hold, it remembers by what it revokes. Read again, it goes on where it was.

5. **A delivery is bounded by its sender.** A recipient writes the list of its own endpoints, 32 at most, and one that takes a connection and says nothing costs a sender the transport's whole wait. `MindOptions.delivery` says how many endpoints are tried for one packet, and after how long no further one is. A reading of the mailbox can be told not to try the outbox again (`ReceiveOptions.retry`), and `Mind.retry` takes a time to keep to.

### For both gateways

6. **Each server and each agent has a turn of its own.** This replaces the rounds of ADR-0034, decision 6. Under `serve`, a pass for one of them begins a round's time after its own last pass ended, whatever the others take. Eight are relayed for side by side. A round that waited for its slowest pass let one slow server keep them all.

7. **A pass begins nothing more once it has had its time.** ADR-0034 said a pass "takes 30 seconds at most". It does not: a call that is under way, and a request to a home that is under way, end as they end. What is bounded is what is begun. The reading for Revocations, the bringing of an answer and the outbox each ask whether the time is spent.

8. **A bridged mind brings an answer to three endpoints at most, for twelve seconds.** What no endpoint took is tried again last in a pass, with the time that is left.

9. **One of two processes that find a hold left behind takes it over.** The hold is looked at again once the take-over is one process's alone. A hold that is fresh by then is another's.

10. **A pass of the A2A gateway has a hold, as a pass of the MCP gateway has.** It takes the hold of its bridged mind's directory, and asks it before each piece of its work. Under `serve`, it also asks whether the program still has the gateway's directory.

### For the MCP gateway

11. **The policy is asked before anything is read.** Where a tool is open neither to a request's sender nor to the mind it was sent for, the request is declined at once. No feed is read for a stranger with two minds of its own.

12. **A request that cannot be dealt with stands behind those that were tried less often.** What is written of it says how often it was tried.

13. **"Not read" is not "not there".** Where something is written of a request and cannot be read, no tool is called: it may be that the tool was being called.

14. **A credential is searched for as the gateway itself writes it.** A parameter of the query is written as a form writes it, which differs from a path in six characters. Each part of a value is searched for, and each as base64 writes it wherever it falls in something longer, as JSON text writes it, and in hexadecimal.

15. **A credential a server repeats where it lists its tools is not published.** `bridge` leaves such a tool out of the profile and says so. A profile is published for good, where a result goes to one requester.

16. **What is sent and is no secret has its own place.** Every value of the credentials file was a secret, and a result that held the word `production` was refused where `NODE_ENV` was `production`. `notSecret` holds what a server needs and nobody need keep: it is sent the same way, and is not searched for.

17. **A number in JSON text is read as it is written, or the text is no call.** An integer beyond 2^53, or a fraction with more digits than a double keeps, was read as its neighbour, and the tool was called with that. Layer 0, 2.1 says so now ([OEP-0006](../../oeps/oep-0006-bridge-clarifications.md), item 9).

### For the A2A gateway

18. **The reading of the mailbox waits for no message that is on its way.** ADR-0034, decision 11, had an answer wait for every message whose sending had not returned, so that it would find its task. One mind whose endpoints say nothing then kept every mind's answers waiting. An answer that finds no task while a message is on its way is kept for the next reading, for a minute at most.

19. **A task holds so much.** 128 messages, and 2 MiB of what was said and delivered. A message that a task has no room for is refused, and a mind that sends more ends its task. A task is one file, written whole when it changes and given whole to whoever asks.

20. **A request reads the tasks it gives.** How many tasks a mind has is the number of files. What a listing asks of each task is kept in memory by the file's time and length, and a file is read again when it has changed.

## Consequences

- A gateway acts for a delegate only by the protocol's own rule. The reference client has one implementation of it, in `@oip/delegation`.
- A request sent for a mind the operator named costs a read of that mind's feed, within the pass's time. A request for a mind the operator did not name costs nothing but its answer.
- An operator who has ordinary configuration in `credentials.json` moves it under `notSecret`. Left where it is, it is searched for as before, and nothing is disclosed by that.
- A requester that passes an identifier of 64 bits as a number in JSON text is told that its text is no call. As a string, or within what a double holds, it is carried.
- A long conversation in one A2A task ends at 128 messages. A client begins a new task in the same context.
- A requester with more than three endpoints is reached at the first three. Its mailbox is commonly among them: a location record lists endpoints in the order its mind prefers.

## Alternatives

- **Search case-insensitively, and for parts of a credential.** It finds more, and refuses more results that hold no secret. A server that transforms a credential is not what the search is for: the documents say so.
- **Take numbers of any length from JSON text.** The tool is called through a library that has doubles. A text that two readers read as two calls is refused, as a member name twice is.
- **Keep the round, and give it a time.** A round with a time still begins every server's next pass together, after the slowest.
- **Write a task down before its message leaves.** It needs the packet's ID before the packet is sent, which the client does not give. Keeping the answer for a reading does the same with nothing new in the client.
- **Read all of an author's feed for Revocations, however long.** A feed is its author's to fill, and a stranger can be an author. The bound is on what one reading fetches, and a reading goes on where the last one stopped.
