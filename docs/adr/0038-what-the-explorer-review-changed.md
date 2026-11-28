# ADR-0038: What the review of the Explorer changed

**Status:** Accepted, 28 November 2026 (M11).

It adds to [ADR-0032](0032-the-explorer.md).

## Context

The OIP Explorer is a site that looks a mind up and verifies what it finds in the reader's browser ([ADR-0032](0032-the-explorer.md)). Its promise is in two parts: what it calls verified was verified there, and it asks nobody the reader did not choose.

An independent review reproduced five breaks of that promise in the built site. Its report is in [reviews/build/M11-explorer.md](../../reviews/build/M11-explorer.md). The page gave a status to a record its author never signed. Listing the minds an indexer knows asked those minds' homes. An entry's own word for its type stood where the page's verdict stands. The count of signatures "checked here" counted proofs that verify nothing. And the windows of a mind's keys were worked out by the page, wrongly.

## Decision

1. **Every request passes one gate.** `Asked` lets through requests to the resolvers and indexers the reader chose, and to a mind's homes while its reader has its feed read: the homes the page named. Nothing else is asked. A profile that could only be verified at its mind's home is not listed, and the page says whom it did not ask.

2. **A record that does not count for its author is nobody's word.** Every record a feed lists is asked whether it counts for the author it names. One that does not is shown as what was published, and has no status. `Reader.judge` of `@oip/client` judges many records at one look, with the logs they rest on asked for once.

3. **The page's verdict stands beside the record's own type.** An entry is headed with the type of the record that was read. Where the entry lists it as something else, the page says so and gives no status.

4. **What is called verified is what the verifier's functions say.** A key's stretch ends where `removalTime` of `@oip/identity` says. Who signed an event is what Layer 1, 4.1, 4.3 and 4.4 ask, which the client verified or it gave no log. The page counts nothing from the proofs an event carries: anyone can add one.

5. **What is a mind's own word is marked so.** Its other names and its kind stand outside what is verified. When an event took effect is the resolvers' word, as witnesses, and the page says that.

6. **A feed is read a page at a time.** A press reads 20 records. The reader reads on, or stops, and leaving the page ends the reading.

7. **One set of characters is escaped, the repository's.** What is not seen in a stranger's text is shown as its escape, by the set `@oip/schema` has, with the blank of Braille and marks piled on one letter. A name with nothing to see is "(no name)".

8. **The demo window carries nothing its page did not ask.** It hands a service's redirect to the page and fetches nothing for it. It ends on a signal with its network stopped and removed.

9. **The pages are held to what they promise by tests that would fail without it.** The walk in a browser keeps each request whole, reads the page's policy and tries what it forbids, and asks of each request whether it says where it comes from. Each part of a page is rendered from a view whose every member is unlike every other, and its text is read.

10. **The pages that show something are held by axe.** Lighthouse scores the two pages a reader meets before choosing a service. The walk runs `axe-core` on every page it shows, in both colour schemes, and on a mind's page with its feed at the width of a phone. `axe-core` is a development dependency of the Explorer, pinned to the version Lighthouse brings, so the lockfile gains no package. It is the engine Lighthouse itself runs for accessibility, is licensed under MPL-2.0, and is in nothing that is shipped. The test runs it in the page as a debugger would: the page's policy would not let the site load it.

11. **A feed that does not verify whole is not called empty.** The page says how many entries stand at one place, where there are two, and that the feed is verified no further (Layer 1, 10.3). It says how many entries a home served that have no place in the feed as verified, which is what a reader meets after a mind has changed its key (core 9.3). It lists neither, and takes nothing on their word.

## Consequences

- A listing can be shorter than what an indexer named: a profile that the chosen services cannot verify is left out, and the page says so.
- Everything read from a feed is judged again when more is read, at the cost of a request for each mind and not for each record.
- The page shows less under "Verified in this browser" than it did, and what it shows there the client verified.
- A status is a word and a colour. Who made the claim behind a `broken` status, and the policy of a delegate a party is bound through, are not shown yet, and the README says so.

## Alternatives

- **Ask a listed mind's homes, and say so.** The reader chose resolvers and indexers. A listing that asks hosts of a stranger's choosing tells those hosts who is looking, before the reader has pressed anything about that mind.
- **Show a status for whatever a feed lists, with a warning.** A status is the page's verdict. A record nobody signed has none to give.
