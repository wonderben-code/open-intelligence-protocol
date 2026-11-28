---
"@oip/mcp-server": minor
---

First version: the OIP MCP server, `oip-mcp` (Layer 0, 2.2).

- A host such as Claude Desktop or Claude Code starts it, and its model is given nine tools: `oip_whoami`, `oip_find`, `oip_send`, `oip_inbox`, `oip_publish_intent`, `oip_make_offer`, `oip_commit`, `oip_receipt`, `oip_status`. Each is described for a model.
- It speaks MCP over standard input and output, in the revisions up to 2025-11-25 and in that of 2026-07-28, through the official library.
- The keys stay in the server. No tool returns one, and no tool reads a file: a record is named by its content ID.
- What other minds wrote reaches the model as data, under a member named `untrusted`, with control characters written as escapes and long texts cut. What the server verified is apart from it.
- A Commitment or a Receipt is signed only once the person has confirmed it through MCP elicitation, or a policy of theirs (`policy.json`, in the policy language of Layer 1, 11.3) permits it. The question is written by the server from the record. An answer counts for the question it was given to, once. A host that cannot ask gets no signature.
- No tool signs a Delegation.
- A prompt-injection suite sets a model that does whatever it reads against a mind that writes calls for it in packets, a profile, an Offer and the promise of a Commitment.

What the independent review of the server changed ([ADR-0035](../docs/adr/0035-what-the-mcp-server-review-changed.md)):

- The question shows or names every member of the record, or is not put: conditions, deliverables, `selfReport`, unknown terms, extensions, what a record replaces. A record that cannot be shown whole is not signed through the server.
- Every text of a record is on one line of the question, after words of the server's own. A role or a currency of its writer's making is quoted. A Receipt's question names its record by content ID, with its price, deadline and status.
- A policy lets through only what it speaks of, member by member. A price limit alone permits nothing. `oip_status` no longer says what the policy would permit. A `policy.json` that is there and cannot be read stops the server.
- A role its writer made up, and the words of a Commitment another mind wrote, are under `untrusted` in every result.
- An Offer is taken up only if it counts for its author and stands open. A draft no Commitment may be is refused before the person is asked.
- `oip_inbox` shows the packets it has not shown, the oldest of each sender in turn, and has `before` and `packet`. One result has room for 60,000 characters of other minds' words.
- An error does not say where on the machine the mind's directory is. `oip_receipt` is marked as what cannot be taken back.

After the second review ([ADR-0039](../docs/adr/0039-what-the-second-review-of-the-mcp-server-changed.md)):

- A policy speaks of what a statement selects, or something it is in, and of nothing beside it. A policy that names each party's mind, and not who owes, permits nothing now: give the parties whole, as the README shows.
- `oip_commit` refuses a record named in `resolves` that is not its author's or does not stand open, and a Commitment to co-sign that is not its writer's, whose writer is no party, or that can be signed no longer. An Offer's conditions go into the Commitment that takes it up.
- A result has one room for other parties' words, counted as they are written. `oip_inbox` gives each sender that waits a share of it, notes a packet as shown when the next call comes (`theCallBefore`), and reads one packet whole by its ID, with `at` for one that is too long for a result.
- The question counts a run of blanks of any kind, in every member, and writes marks that show nothing, and look-alikes of a quotation mark, as escapes.

