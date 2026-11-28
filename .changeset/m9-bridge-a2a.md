---
"@oip/bridge-a2a": minor
---

A gateway between the Open Intelligence Protocol and A2A 1.0 (Layer 0, Sections 1 and 3), as a library and as the program `oip-bridge-a2a`.

- **An A2A agent as a mind.** `Gateway.bridge` reads an agent's card, verifies its signatures, and makes a bridged mind that the gateway attests in its own feed. `Gateway.relay` passes requests on to the agent, and brings back packets and Receipts that say what the gateway observed.
- **A mind as an A2A agent.** `Front`, `A2aServer` and `listen` serve an Agent Card and the JSON-RPC binding of A2A for a mind that lists the card in its profile. The mind answers with packets.
- **The OIP extension for A2A.** An agent that declares it is sent the whole signed packet. A client that sends one has it verified under Layer 1, 12.4 and brought to the mind as it is.

What the independent review of the gateway changed ([ADR-0034](../docs/adr/0034-what-the-gateway-reviews-changed.md)):

- A Receipt is brought to the requester, and is not published in the bridged mind's feed (OEP-0006, item 10). Its statement holds the agent's name for the task, quoted, and none of the agent's words. Those are content of the packet, each part with its digest in the Receipt's evidence.
- One `serve` runs from a gateway's directory at a time (`serve.hold`).
- The gateway's minds send their answers under the guard of `@oip/server`. `OIP_BRIDGE_FETCH_ALLOW` names further address ranges for a test network.
- A request is not passed on past its `expires`, or after a day where it names none. An agent that cannot be reached is asked once in a pass. Under `serve`, each agent has a turn of its own, eight are relayed for side by side, and a pass begins nothing more once it has had 30 seconds.
- What a task ended with is gathered once and written down before its Receipt is signed.
- The served side keeps 4,096 tasks for a mind at most, sweeps a context that is idle for a day, takes `application/json` alone, and has timeouts for headers and requests. A card has 8 signatures at most.
- A pass holds its bridged mind's directory (`RELAY_HOLD_FILE`), as a pass of the MCP gateway does, and asks the hold before each piece of its work.
- A bridged mind brings an answer to three endpoints of a requester at most, for twelve seconds (`DELIVERY`). What no endpoint took is tried again last in a pass, with the time that is left.
- The served side waits for no message that is on its way: one mind whose endpoints say nothing keeps no other mind's answers. An answer that finds no task while a message is leaving is kept for the next reading, for a minute at most.
- A task holds 128 messages and 2 MiB of what was said and delivered (`MAX_TASK_MESSAGES`, `MAX_TASK_SIZE`). A message a task has no room for is refused, and a mind that sends more ends its task. A listing reads only the tasks it gives.
- What is sent has arrived when an endpoint of the requester took it. An answer, or the end of a task with its Receipt, that no endpoint took is kept and brought again, for thirty days: it was counted as brought, and was gone after an hour. `Relayed.untaken` names what was sent and not taken, and `Relayed.receipts` the Receipts that arrived. What an endpoint refused is sent again after an hour (`RESEND_SECONDS`).
- A task whose end is written down is not followed anew where its requester answers an earlier question of it: one Receipt is signed for a task. What an agent says of its refusal is quoted wherever the gateway repeats it. A `serve` that cannot begin leaves no hold behind.
- The served side reads a task again after every wait. A task that the mind ended while a client's cancelling or message was on its way keeps its end and what was delivered: the cancelling is refused, and the message is refused with word that the mind has it. A question the mind asked meanwhile stays the task's question.
- `LISTENING` gives what a client of the served interface is held to (ten seconds for the head of a request, thirty for the whole of it, 256 connections), and what `listen` returns says what the server that listens has.

After the third review ([ADR-0041](../docs/adr/0041-what-the-third-gateway-review-changed.md)):

- A pass reads the mailbox and follows its tasks first, and brings again what no endpoint took last. The wait between two sendings doubles, from an hour to a day (`MAX_RESEND_SECONDS`). Eight things are kept for one requester and 64 for one agent (`MAX_KEPT_FOR_ONE`, `MAX_KEPT`).
- `Relayed.lost` names what was not taken and is not kept, and `Relayed.kept` counts what waits to be brought. `Relayed.open` counts the tasks an agent has not ended.
- What the outbox gave up is not counted as brought. A question, a refusal and the gateway's own words that no endpoint took are kept as an answer is.
- `RelayEdges.lost`: a pass that lost its hold while it waited writes, signs and sends nothing more.
- A task that has had its last message is delivered to all the same, and the gateway's own mind has the bound on a delivery that the bridged minds have.

After the fourth review ([ADR-0043](../docs/adr/0043-what-the-fourth-gateway-review-changed.md)):

- A bridged mind answers in a session of at most eight other participants, for an hour, and whoever asked alone, outside the session, in a larger one.
- Sixteen of an agent's open tasks may be one requester's (`MAX_OPEN_FOR_ONE`). What a requester asks stands behind what the others ask from the moment something is kept for it, and a refusal is sent once.
- The note of a question that no endpoint took is let go when its task ends: the end is sent at once, and its Receipt is counted when the end was taken. The last eight copies of a question that is asked again are questions of its task (`MAX_QUESTION_COPIES`).
- The served side tries what waits in the gateway's own outbox at each reading of its mailbox. A client's message may be brought for an hour (`MESSAGE_SECONDS`), and one that can be brought no more ends its task. One place of a task's 128 messages is kept for the mind.
- `Relayed.lost` names what could not be brought in thirty days too, and `serve` logs a line for each thing lost (`passLines`).
