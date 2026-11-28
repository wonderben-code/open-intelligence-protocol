---
"@oip/bridge-mcp": minor
---

A gateway that makes MCP servers participants (Layer 0, 2.1).

- `oip-bridge-mcp bridge <url>` lists the tools of an MCP server and makes the server a bridged mind, attested in the gateway's feed, with a capability for each tool: the tool's name as its `id`, its description as its `summary`, and its input schema under `ext["oip.mcp"].inputSchema`. `bridge --stdio <label> -- <command>` does the same for a server that is a command on this machine.
- `oip-bridge-mcp serve` relays. A packet with verb `request` whose body is `{ "tool", "arguments" }` is a call of the tool. The result comes back in a `deliver` packet, a tool's failure in an `error` packet with the server's own result, and a refusal by the operator's policy in a `decline` packet.
- JSON that a record cannot hold, a number with a fraction for one, is carried as its JSON text: in a request, in a result and in an input schema (OEP-0006, item 5).
- A tool is called only for a mind the operator's `policy.json` names, by its own identity or by a delegation to send for a mind it names. The policy names nobody until the operator writes it.
- A tool is called at most once for a request. A pass that stops in the middle of a call tells the requester so, and does not call again.
- The server's credentials are a file that is its owner's alone. Headers go to the server's own origin and nowhere else, and no value of the file is written anywhere.
- A Receipt, with the digest of the result as evidence, is signed for a call made under a Commitment that the bridged mind has entered into and the request names.
- `Gateway`, `Relay`, `connector`, `capabilitiesOf`, `readPolicy` and the rest are exported for a program that is its own gateway.

What the independent review of the gateway changed ([ADR-0034](../docs/adr/0034-what-the-gateway-reviews-changed.md)):

- One pass at a time relays for a bridged mind (`relay.hold`), and one `serve` runs from a gateway's directory (`serve.hold`).
- A delegation must stand when the gateway acts. Before a tool is called for a request sent for another mind, the feeds of the delegations' authors are read for Revocations (OEP-0006, item 9).
- A server's words are searched for the operator's credentials before any are passed on. A result that repeats one is not passed on, and nothing a transport says of a failure is.
- A Receipt has outcome `progress`, is written down when it is signed, and is published once. The gateway looks at the first eight references of a request for the Commitment.
- A URL with a query is refused: it is published in the mind's records. What a server wants in its query goes in `credentials.json`, under `query`.
- JSON text with a member name twice, or a number that is not finite, is no call. A value is carried as the parser for records read it.
- A request is not acted on past its `expires`, or after a day where it names none. `Relayed.lost` names the answers that no endpoint took.
- All that a server wrote takes 224 KiB of a profile at most. The list of tools is read through the MCP client library's own paging, 32 pages at most.
- The gateway's minds ask under the guard of `@oip/server`. `OIP_BRIDGE_FETCH_ALLOW` names further address ranges for a test network.
- The policy is asked before anything is read. Where a tool is open neither to a request's sender nor to the mind it was sent for, the request is declined at once, and no feed is read for it.
- Whether a delegation stands is the rule of Layer 1, 11.4 and 11.5, asked of the moment the gateway acts (`Mind.delegationsStand`). The reading of feeds for Revocations keeps to the pass's time.
- A request that cannot be dealt with stands behind those that were tried less often. Where something is written of a request and cannot be read, no tool is called.
- A credential is searched for as the gateway itself writes it: as a form writes a parameter of the query, each part of a value, and each as base64 writes it wherever it falls, as JSON text writes it, and in hexadecimal. `bridge` leaves a tool out of the profile where a server repeats a credential in its list of tools.
- `credentials.json` has `notSecret` (`NOT_SECRET`) for what a server needs and nobody need keep. It is sent the same way and is not searched for.
- A number in JSON text that a double reads otherwise is no call (Layer 0, 2.1; OEP-0006, item 9).
- Under `serve`, each server has a turn of its own. A bridged mind brings an answer to three endpoints of a requester at most, for twelve seconds (`DELIVERY`), and tries what no endpoint took last in a pass.
- What a tool returned is written down before a Receipt is signed of it. A pass that stopped between the Receipt and the answer told the requester that nobody knew whether the tool ran, while the mind held its own Receipt of the result. The next pass now makes the answer of what was written down, and brings the Receipt that was signed: one for a call.
- A pass asks its hold again when a call returns (`RelayEdges.lost`). A process that stood still in a call for half a minute, and woke after another had taken its hold over and answered, sent a second answer that contradicted the first. It now writes and sends nothing more.
- A feed of more entries than a client reads no longer holds a request for good. After a stop, a bridged mind with such a feed publishes its Receipt again and answers (the Receipt may have a second entry in the feed). A request that rests on a delegation of a mind with such a feed is declined at once, and told why.

After the third review ([ADR-0041](../docs/adr/0041-what-the-third-gateway-review-changed.md)):

- A number in a request's JSON text is at most 1,024 characters (`MAX_NUMBER_TEXT`), and is read in time that grows with its length. A requester is told all four kinds of text that are no call.
- Where the gateway cannot tell whether a delegation stands, because its author signed a Revocation with a key it has since given up, it declines at once and says so.
- A feed that lists more Revocations than one reading fetches is read in the passes it takes.
- `Relayed.lost` names an answer the outbox gave up, and `Relayed.failed` may name the outbox in place of a packet.

After the fourth review ([ADR-0043](../docs/adr/0043-what-the-fourth-gateway-review-changed.md)):

- A feed is read only where it can change the answer: the tool is open to the mind a request was sent for and not to its sender, or the request names a Commitment that the bridged mind owes that mind and not the sender. A feed that a home serves in more than a hundred pages is declined as one of too many entries is.
- The bridged mind answers in a session of at most eight other participants, for an hour, and whoever asked alone, outside the session, in a larger one.
- The notes of what readings passed over are bounded (`MAX_PASSED_OVER`): beyond 4,096 the oldest go.
