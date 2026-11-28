# ADR-0039: What the second review of the MCP server changed

**Status:** Accepted, 28 November 2026 (M8).

It replaces part of decisions 4, 8, 10 and 11 of [ADR-0035](0035-what-the-mcp-server-review-changed.md), and adds to it.

## Context

[ADR-0035](0035-what-the-mcp-server-review-changed.md) records what the first review of `@oip/mcp-server` changed. A second review, by a fresh agent given the first report and the diff of the fixes, found the four High findings closed and nothing new of High severity. It could not get a Commitment, a Receipt or a Delegation signed without a question or a policy. Its report is in [reviews/build/M8-mcp-server.md](../../reviews/build/M8-mcp-server.md).

What it found was of three kinds. Three fixes were closed only for the case the first review gave. Three promises of the documents were not kept. And nine defences were held by no test.

## Decision

1. **A policy speaks of what a statement selects, and of nothing beside it.** This replaces part of decision 4 of ADR-0035, which took a statement about something in a member to speak of the whole member. A policy speaks of a thing where a statement selects it, or something it is in. `all` speaks, in each element of its list, of what its own statement selects there. `any` does so in the elements it holds for. `or` speaks through those of its statements that hold. A negation speaks of all that its statement selects. What a record says that no statement reaches is named by its place, as `.parties[1].role`, and the person is asked. The examples of the README, of `--help` and of the source give the parties whole, with who owes: the examples before them signed the same deal with the roles turned round.

2. **What a Commitment rests on is its author's, and can still be signed.** This adds to decision 8. Every Intent and Offer a Commitment names in `resolves` is asked what the Offer it takes up is asked: that it counts for its author and stands open. A Commitment another mind wrote is co-signed only where it counts for the mind it names as its author, where its author is a party or signs for one (Layer 2, 5.2), and where the time it can be signed until has not passed (core 9.6). Each is refused before the person is asked.

3. **An Offer is taken up on its terms.** Its conditions go into the Commitment, where the question shows them.

4. **A result has one room, and the room counts what is written.** This replaces decision 10. One room of 60,000 characters is made for a result and shared by all of it: the packets of a reading, the records a search found, the roles of a Commitment's parties and what the Commitment says. It counts each text as JSON writes it, each number, each name, and a place for every value on a line of its own. A role of its writer's making is cut where the question cuts one, at 64 characters.

5. **Each sender that waits has a share of a result.** This adds to decision 11. The room of a reading is divided among the senders whose packets wait, with 400 characters each at least. A sender whose packets each fill a result is shown beside the others, and not before them.

6. **A packet is noted as shown when the next call comes.** This replaces part of decision 11, which noted it when its result was made. Nothing tells a server that a result arrived. The packets of a reading are held in the server's memory until the next reading, which notes them and says how many they were. A server that starts anew shows them again. A packet read by its ID is noted at once: the model named it.

7. **One packet read by its ID is read whole.** Each text is given as long as it is, in a result with four times the usual room. A packet too long for that says so, and `at` reads its text on, a piece at a time.

8. **Nothing stands out of sight in the question.** This adds to decision 2. A run of three or more blanks of any kind is counted and not shown, in the promise and in every other member: every space of Unicode, the blank of braille and the fillers of Hangul. The variation selectors and the combining grapheme joiner are written as escapes, in the question and under `untrusted`. In a member shown as a string of JSON, what looks like its quotation mark and is none is written as an escape. A mind named by what is no address is quoted, and said to be no address.

9. **The directory of a local network is a path of the machine.** This adds to decision 13. It is not said to the model. A directory that was given by a name of its own, as `oip`, is a word and no path, and is taken out of no sentence.

## Consequences

- A policy written after the old examples permits less than it did. A policy that names each party's mind, and not who owes, now permits nothing: the person is asked, and the README says how to give the parties whole. This is the safe direction, and it is a change a person will meet.
- A policy is asked of each record by itself. It permits any number of records that meet it, and the README now says so.
- A packet may be shown twice: after a server was stopped, or where a host asks again for what the call before showed. A packet shown twice costs less than one never seen.
- A result with numbers, empty texts and deep structure shows less of them than before, since they are now counted.
- `oip_inbox` has a new argument, `at`, and a result may have `theCallBefore`. A tool's description and its schema say so.
- Two names of members that are shown alike are both kept, the second under a name that says so.
- `Dealings` judged a record that names 64 other addresses without its parties' logs (the review's E9). That is fixed where a reader of records is made, on the branch of M10, and reaches this package when the branches are merged.

## Alternatives

- **Ask of every member of a record that a statement names it exactly.** A policy could then never give the terms whole with one comparison, and every policy would be as long as its records. A statement speaks of what is in what it selects.
- **Note a packet as shown when its result is made, and say in every result how many the call before showed.** The review named this as the least that would do. It leaves a stopped server's packets unseen. The note is made at the next call, and the count is said as well.
- **Escape the variation selectors in `printable` of `@oip/local`.** Every program that prints would then write an emoji's presentation selector as an escape. It is done where a stranger's words are put before a person who must say yes, and where a model reads them.
- **A place to read on from in a packet's own structure.** A position in the text of the copy is the same for every reader, and the pieces join to the whole.
