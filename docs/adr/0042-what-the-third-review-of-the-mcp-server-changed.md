# ADR-0042: What the third review of the MCP server changed

**Status:** Accepted, 28 November 2026 (M8).

It replaces decisions 3 and 6 of [ADR-0039](0039-what-the-second-review-of-the-mcp-server-changed.md) and part of its decisions 1, 2, 5 and 8, and adds to its decisions 5 and 7.

## Context

[ADR-0035](0035-what-the-mcp-server-review-changed.md) and [ADR-0039](0039-what-the-second-review-of-the-mcp-server-changed.md) record what the first two reviews of `@oip/mcp-server` changed. A third review, by a fresh agent given the second report and the diff of its fixes, found one thing of High severity: the new rule for what a policy speaks of had a hole, and through it a Commitment that said more than the policy did was signed with no question. It also found that three fixes of the second round were again closed only for the case that review had given, that a reading whose result was lost was pointed to the wrong packets, and that one piece of a long packet was eight times the room of a result. Its report is in [reviews/build/M8-mcp-server.md](../../reviews/build/M8-mcp-server.md).

The same thing has now happened twice: a fix closed the reproduction and not the class. The decisions below are therefore each stated as a rule over a class, and each has a test that goes over the class and not over a sample of it.

## Decision

1. **A part of a record is judged as the policy language judges it.** This replaces part of decision 1 of ADR-0039. `any` speaks in the elements its statement holds for, and `or` through those of its statements that hold. Whether a statement holds for an element is asked as Layer 1, 11.3 asks it, of a list that has that one element. It was asked of the element as if it were a record, and a record's `proof` is not what it says: a member named `proof` in an element was then passed over, and the element taken as spoken of. What a policy speaks of is a tree of the places its statements select. A record is walked against it once, so a list of thirty thousand is answered for in time that grows with its length.

2. **What is not seen is one set, and three in a row of what shows nothing is a run.** This replaces part of decision 8 of ADR-0039. The characters that are written as escapes, in the question and under `untrusted`, are the controls, the format characters, private-use and unassigned code points, the line and paragraph separators, and every character a display is told to leave out (`Default_Ignorable_Code_Point`). It is the set `@oip/schema` escapes and the repository's own source is held to. A run is three or more characters in a row, each a blank of any kind or a character of that set. It is counted and not shown. In a member shown as JSON a run is counted by what the escapes say, so a line break is one of a run. Two blanks and a mark of no width, five hundred times over, are one run of fifteen hundred. The marks that Unicode lists as confusable with the quotation mark are escapes, and so is the first of two that look like an apostrophe.

3. **The turns of senders go on from call to call, and no sender writes the order.** This adds to decision 5 of ADR-0039. A sender that has never been shown comes before one that has, and of two that have, the one shown longer ago. Which of two packets came first is the time of the reading that found each, and within one reading the place the mailbox gave it (`nth` of a kept packet). `created`, which the sender writes, plays no part, and times are compared as times. Decision 5 said a sender has "400 characters each at least". A call lists a hundred packets at most, so a share is 600 at the least and the 400 was never reached: the constant is gone.

4. **What a reading showed is the directory's to remember.** This replaces decision 6 of ADR-0039, which held it in the server's memory. The packets of a reading, the number of readings and the turns of up to 1,024 senders are kept in `inbox-readings.json` in the mind's directory. The next reading notes the packets of the one before as shown and names them by ID (`theCallBefore`), whichever server makes it. Nothing is written until a call has a result of its own, so a call that fails leaves them to be named by the next. A file that holds anything but what the server writes says nothing, and the packets of the last reading are then shown again.

5. **A piece of a packet's text is cut by what it takes where it is written.** This adds to decision 7 of ADR-0039. A piece is as much as takes 240,000 characters as a string of JSON in the result, and is not cut between the two halves of a character. Where a reading begins is bounded by the length of the text, and the bound a host checks (`MAX_AT`) is beyond any text.

6. **A name in `author` is not a signature, in either question.** This replaces part of decision 2 of ADR-0039. A Receipt's question says "written by" only where the record counts for the mind it names as its author. Where it does not, the question says that no signature on it counts for that mind, and no policy answers for the person. A Commitment another mind wrote is co-signed only where its author is a party, or where the author's own proof counts for a party through a delegation or a role (`Mind.actsFor`): a party's own signature beside the author's does not make the author one. Decision 2 read as if every record a Commitment names in `resolves` were asked about. That holds for a Commitment the server writes. Of one another mind wrote, the question says what it says it answers, and that the server has not looked at those records.

7. **An Offer is taken up on all of its terms.** This replaces decision 3 of ADR-0039. Every member of the Offer's price besides the amount and the currency goes into the Commitment's price, unless the caller names a price of their own. Every member of its terms that no schema names goes into the Commitment's terms, and so do its terms in plain words (`summary`) where they say other than the promise. `quantity` is the Offer's: it says how often the Offer may be taken up. A member named `deadline` or `selfReport` means something in a Commitment and nothing in an Offer, and a price that names who pays is no Offer's: such an Offer is refused, and the refusal says how to write the Commitment out.

8. **A member too long for a line is taken apart.** This adds to decision 2 of ADR-0035. A member that fits a line of 600 characters is shown on one, as the record has it. One that does not, and is a list or an object, is shown a part to a line, and each part in the same way, four steps deep at most. The conditions and the deliverables are always a line each. The README names the four limits: 2,000 for the promise and for the terms in plain words, 600 for a line of any other member, 64 for a role or a currency, 8,000 for the whole.

9. **A currency is a plain code, or it is quoted.** A code of three to five capital letters is shown as it is. Anything else is quoted and said to be the record's text.

## Consequences

- The mind's directory has one more file, `inbox-readings.json`. It holds content IDs of packets and addresses of senders, which the directory holds already.
- A host that starts the server anew for every conversation is given each packet once. Before, each conversation was given the same packets as new ones, since a server that stopped forgot what it had shown.
- Where one result is lost, the next reading names its packets. Where the result that named them is lost as well, they count as shown and nothing says so again: `all` lists them. No call can tell a server that a result arrived.
- A turn is an address's, and an address costs its maker a key. Whoever makes two thousand addresses has two thousand turns, and another sender's packet waits a hundred calls of twenty. The README says so.
- Honest text pays for the rule of decision 2. An emoji with its selector has an escape after it, a Persian word with the joiner its spelling needs has one in it, and a flag that is spelt in tag characters is followed by a count.
- A Commitment that takes up an Offer says more than it did, and a policy must speak of what it says or the person is asked.
- `@oip/local` has a new member of a kept packet, `nth`, which the CLI notes as well. `@oip/client` has `Mind.actsFor`. `Work.lastShown` is gone.
- `theCallBefore` was the work's, shared by every server one factory makes. It is now the directory's, which every server of that mind shares in any case.

## Alternatives

- **Show the packets of the last reading again when a server starts anew, say so, and then note them.** The review proposed this for a server started for each conversation. Such a host would be shown every packet twice, in two conversations, and a packet that asks for something would ask twice. Naming them by ID loses nothing and repeats nothing.
- **Refuse an Offer whose terms have members the Commitment would not carry.** An honest Offer by the word could then not be taken up with the tool at all.
- **Order the packets of one reading by a keyed hash, or at random.** No sender could then aim for the front. Honest packets would be shown in an order that is nobody's. The place a mailbox gave a packet cannot be written by a sender either.
- **Show first the senders the mind has dealt with.** That would hold a known sender's packet ahead of two thousand strangers. It needs the server to know whom the mind has dealt with by the mind's own signature, which is more than a reading asks today. It is left for later.
- **Escape every look-alike of every mark.** The question rests on the quotation mark of JSON alone, so its look-alikes are the ones that matter.

## Left open

- The review's E9, as ADR-0039 says: fixed on the branch of M10.
- By Layer 1, 11.3 two texts that are both numbers are compared as numbers. A policy that pins a text which is a number pins every way of writing it. The README says so.
- Each packet of a listing has about 450 characters of the server's own: its ID, its sender, the time. They are not counted in the room, which is of other parties' words. The README says so.
