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

After the third review ([ADR-0042](../docs/adr/0042-what-the-third-review-of-the-mcp-server-changed.md)):

- A policy judges a part of a record as it judges the whole: under `any`, an element with a member named `proof` is no longer taken as spoken of. What a policy speaks of is worked out in one walk of the record.
- The question counts three or more in a row of what shows nothing, blanks and characters that are not seen together, and writes every character a display leaves out as an escape. A currency is shown as a code only where it is three to five capital letters. A member too long for a line is taken apart, a part to a line.
- A Receipt's question says "written by" only where a signature on the record counts for that mind, and no policy answers where none does. `oip_commit` refuses a Commitment whose writer is no party and acts for none, whoever else has signed it, and says of one another mind wrote what it says it answers.
- An Offer is taken up on all of its terms: every member of its price and of its terms goes into the Commitment and is shown. An Offer whose terms use `deadline` or `selfReport`, or whose price names who pays, is refused with how to write the Commitment out.
- `oip_inbox` lets the turns of senders go on from call to call, orders packets by when and where the mailbox gave them, keeps what a reading showed in the mind's directory (`inbox-readings.json`), and names the packets of the reading before by ID (`theCallBefore.packets`), whichever server reads next. A piece read with `at` is cut by what it takes as it is written. `Work.lastShown` and `MIN_SHARE` are gone.

After the fourth review ([ADR-0044](../docs/adr/0044-what-the-fourth-review-of-the-mcp-server-changed.md)):

- A question counts a run of blanks in the name of a member, a role and a currency as it does in a value, and the name of a member is 128 characters at most. A member of the price or of a party that does not fit a line is taken apart. A party's further members are each on a line beneath it.
- The first of two that look like an apostrophe is an escape for each of the thirty-seven code points Unicode lists, and so is a combining mark with no letter to stand on.
- A `summary` in a Commitment another mind wrote is shown among the terms the server does not know, quoted. One carried over from an Offer is shown as the Offer's own words.
- An Offer's term of any name is carried, one named `__proto__` too.
- `receivedAt` is the moment the mailbox was read, by this machine's clock, and packets are ordered by it. `Limits` has `name`, and a packet read by its ID gives the name of a member whole.
- `unspoken` reads a record without its proofs.
