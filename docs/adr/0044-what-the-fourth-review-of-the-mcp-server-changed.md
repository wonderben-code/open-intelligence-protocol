# ADR-0044: What the fourth review of the MCP server changed

**Status:** Accepted, 28 November 2026 (M8).

It replaces part of decisions 2, 3, 7 and 8 of [ADR-0042](0042-what-the-third-review-of-the-mcp-server-changed.md), where they differ, and adds to its decision 9.

## Context

A fourth review of `@oip/mcp-server`, by a fresh agent given the third report and the diff of its fixes, found no way to a signature without a question or a policy, and rated nothing High. It found what a person is shown before they say yes still open in one place: a run of blanks was counted in every value and in no name. Its report is in [reviews/build/M8-mcp-server.md](../../reviews/build/M8-mcp-server.md).

That was the third time the same finding was closed for the place the review before had put the text, and open one step to the side: 520 spaces in a value, then two blanks and a mark in a value, then 1,500 spaces in the name of a member. ADR-0042 stated its rule over the class of characters, and tested every character. The class that was missed is the places a text can stand. The decisions below are stated over that class.

Two sentences of ADR-0042 were not so, and are corrected here: that no sender has a word in the order of packets (decision 3), and that every member of an Offer's terms is carried (decision 7).

## Decision

1. **Every text of another's is written by one of three functions, and each counts runs.** This replaces part of decision 2 of ADR-0042. The question writes a text of the record's in three ways: as it reads (the promise, an Offer's summary), as the record has it (any value), and as a name (the name of a member, a role, a currency). Each way is one function, and nothing else in the module writes such a text. Each counts a run of three or more that show nothing and does not show it. A test goes over the places a text can stand, twenty-one of a Commitment's question and fifteen of a Receipt's, and holds for each that no line has such a run.

2. **A name has a length of its own.** The name of a member is 128 characters at most, as a role and a currency are 64. A Commitment with a longer one is not asked about, and not signed. A line of the question is so no longer than its name and its value together allow.

3. **The look-alikes of a quotation mark are Unicode's list, and a courtesy.** This replaces part of decision 2 of ADR-0042. The first of two that look like an apostrophe is an escape, for each of the thirty-seven code points that Unicode's list of confusables gives the skeleton of the apostrophe, and three or four apostrophes in one character are an escape as a quotation mark's look-alikes are. A combining mark that has no letter to stand on, after a blank or first in a text, is an escape too: on a blank it draws what it likes. The list is of today, and a font may draw what no list has. What says whose text a line is, is the words the line begins with, which are the server's on every line.

4. **Which of two packets came first is the moment of the reading, by this machine's clock.** This replaces part of decision 3 of ADR-0042, which ordered by the time a packet was kept with. That time is the evaluation time of the sender's signature (core 9.3): the later of what the sender wrote into its proof and the mind's first sight of that proof. A clock that is ahead moved it forward, and a proof the mind had seen before, carried in another packet, dated a packet to that sight. A kept packet now has the moment its reading was made (`read`), one for all that the reading found, beside its place in that reading (`nth`). `inOrderOfArrival` of `@oip/local` orders by both, and the `oip` command and the server use it. The server gives that moment as `receivedAt`.

5. **A term of any name is a term.** This replaces part of decision 7 of ADR-0042. A member of an Offer's terms or of its price that is named `__proto__` is carried into the Commitment as any other is: it is defined, and not assigned.

6. **A summary is said to be whose it is.** This replaces part of decision 7 of ADR-0042. No schema gives a Commitment's terms a summary. One that the server carried over from an Offer it took up is shown under "The Offer's own summary of its terms, in its writer's words". One in a Commitment that another mind wrote is a member its writer made up, and is shown among the terms the server does not know, quoted.

7. **A member of the price or of a party is taken apart as any other.** This adds to decision 8 of ADR-0042. A price in bands, or a party with an address for service, is shown a part to a line where it does not fit one.

8. **A packet that is read by its ID gives a name whole.** The name of a member was cut at 128 characters in every reading. Read by its ID, a packet gives each name as long as it is, within the room of the result, as it gives each text.

9. **A statement of a part is asked of the record without its proofs.** `unspoken`, as it is exported, read a part with the record's `proof` on and the whole without. It takes the proofs off, as the evaluator does (Layer 1, 11.3).

## Consequences

- A kept packet has one more member, `read`. A packet that was kept before has none, and is placed by the time of its signature, as before.
- `receivedAt` of a packet read from now on is the moment of its reading. Two packets of one reading have the same.
- A question's lines for a party with further members, and for a price with further members, are laid out differently: each further member is on a line of its own, beneath what it is of.
- A Commitment whose terms have a member with a name longer than 128 characters cannot be signed through the server. The `oip` command signs it.
- Two servers of one mind write their readings under names of their own, so neither fails for the other's rename.

## Alternatives

- **Say the length before each text.** The review proposed it: no character in a text can forge a count that stands before it. A person does not count 58 characters, and the lines of a question would each begin with a number that means nothing to most readers. The server's own words at the start of every line say whose text follows, and a test holds that for every line.
- **Order by the number of the reading.** No clock is in it. The `oip` command and the gateways keep packets too, and have no such number. One moment by the machine's clock serves all three.
- **Leave a summary out of what an Offer brings.** An Offer's summary may be as long as a promise, and is what its writer says the terms are. Taken up without it, the Commitment would say less than the Offer did.

## Left open

- **A sender that has been shown once waits behind every address that has never been shown**, for as long as new addresses write. ADR-0042 names the cure, showing first the senders the mind has dealt with, and it is not built. The README and the threat model now say what follows from the rule.
- **What shows nothing and is in no class of Unicode's**, a currency such as `MUSD`, and marks that stack: the threat model says each.
- **A call that fails after it has written its readings.** The mind's records are written down after a tool has run. If that fails, the readings are written already, and the packets of the reading before were named in a result nobody got. It is the disk that fails there, and nothing else was found that does.
