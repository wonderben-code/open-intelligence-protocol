# M11 review: the OIP Explorer

**Reviewed:** 21 November 2026 · **Diff:** `49e56a7..488d48b` on `m11-explorer`, then the fixes (`488d48b..HEAD`) · **Specification revision:** 2026-11-17, with [OEP-0001](../../oeps/oep-0001-core-clarifications.md) to [OEP-0006](../../oeps/oep-0006-bridge-clarifications.md)

[BUILD.md](../../BUILD.md), Section 7, asks for a fresh review at the end of each milestone, by an agent whose only context is the repository, the specification and the milestone's diff. M11 had one. It was read-only, reproduced each finding in the built site in Chromium, and planted 42 faults, one at a time.

This file records every finding and what was done about it. Nothing was waived: every finding is **fixed**, in whole or in the part its row says.

## Verdict

"Not ready to merge. The site is cleanly built, small, and careful in many places (text only, no markup sinks, settings read back as HTTPS origins, the feed behind a button, a strict policy in the document, no default services). But five things break the milestone's own rules, and I reproduced each in the built site in Chromium." They were X1 to X5 below. "Behind them: the acceptance tests hold the page to very little. Of 42 faults I planted, one at a time, 32 survived."

## What the fixes decided

[ADR-0038](../../docs/adr/0038-what-the-explorer-review-changed.md) has them. The four that change what a reader meets:

1. **The page asks only whom its reader chose.** Every request passes one gate: the resolvers and indexers chosen, and a mind's homes while its reader has its feed read. A profile that could be verified only at its mind's home is not listed, and the page says whom it did not ask.
2. **A record that does not count for its author is nobody's word.** It is shown as what was published, and has no status. An entry is headed with the type of the record that was read, and not with the entry's own word for it.
3. **What the page calls verified, the client's own functions verified.** Key windows, who signed each event, and whether a record counts are asked of `@oip/identity` and of the client's reader. The page works out none of them itself.
4. **A feed is read a page at a time**, with a way to read on and a way to stop.

## Findings

| Id | Severity | Finding | What was done |
| --- | --- | --- | --- |
| X1 | High | The feed gives a status, and says "with its proofs verified", for an Intent or Offer its author never signed | **Fixed.** Every record is asked whether it counts for the author it names (`Reader.judge`). One that does not is said to be nobody's word, and has no status |
| X2 | High | Listing the minds the indexers know asks the homes of listed minds: hosts the reader did not choose | **Fixed.** Every request passes through `Asked`. A profile that could only be verified at its mind's home is not listed, and the page says whom it did not ask |
| X3 | High | An entry's `objectType` is shown as the record's type where the status stands | **Fixed.** An entry is headed with the type of the record that was read. Where the entry lists it as something else, the page says so and gives no status |
| X4 | High | The count of signatures "checked here" includes proofs that do not verify | **Fixed.** Each event says who signed it by what Layer 1, 4.1, 4.3 and 4.4 ask. Nothing is counted from the proofs an event carries |
| X5 | High | Key windows are the Explorer's own computation, and wrong | **Fixed.** A key's stretch ends where `removalTime` of `@oip/identity` says. A key declared compromised says from when |
| X6 | Medium | Unverified aliases and the mind's `kind` stand under "Verified in this browser" | **Fixed.** Both are marked as the mind's own word, and the names stand outside what is verified |
| X7 | Medium | The documents say the page tells its reader that a status is judged by what was read. It did not | **Fixed.** The page says so beside the statuses |
| X8 | Medium | "Nothing below is taken on a resolver's word" is not so for the times shown | **Fixed.** The page says that when an event took effect is the resolvers' word, as witnesses |
| X9 | Medium | "The indexers list no such mind" when an indexer is down or the query is invalid | **Fixed.** The start page says what each indexer answered |
| X10 | Medium | Reading a feed is unbounded in the page | **Fixed.** A press reads 20 records, "Read 20 more" reads on, "Stop" stops, and leaving the page ends the reading |
| X11 | Medium | "It has no profile that counts now" where Layer 1, 16.4 gives one | **Fixed.** A mind whose location record names no profile has the latest one its feed publishes shown, once the feed is read |
| X12 | Medium | Reasons that do not name the clauses that ask for the thing; no test ties a reason to what it stands beside | **Fixed.** The reasons name the clauses the review found missing, a collective's log has a reason of its own, and a table in `why.test.ts` holds each reason to its clauses and each status to the reason of its record's type |
| X13 | Medium | Lighthouse scores only the two pages with nothing on them | **Fixed.** The walk in a browser runs axe, the engine Lighthouse runs, on every page it shows: the start page, the services after a refusal and after they were kept, the listing, a mind's page before and after its feed is read with everything on it opened, a wrong address, a collective, a mind nobody knows and a page that is none. Each in the light scheme and the dark, and a mind's page with its feed at 320 px too. Lighthouse stays for the two pages a reader meets first, and for performance |
| X14 | Medium | The last acceptance criterion is held by origin only; the policy and the referrer are held by no test | **Fixed.** The walk keeps each request whole. Requests to the site are for its own files, with no query. Requests to the services are of the four kinds Layer 1 names, about the minds the walk looked at and the indexer's own. None says where it comes from. A second tab reads the policy as written and tries what it forbids: the browser refuses each, and says by which rule. Each part of a page is rendered from a view whose every member is unlike every other (`views.test.tsx`), and the walk meets a wrong address that is there to be seen, a refused setting, a feed read once however often its button is pressed, and a mind whose log does not verify |
| X15 | Medium | At 320 px the mind's page scrolls sideways | **Fixed.** Keys are a list of cards |
| X16 | Medium | A screen reader is told nothing of a wrong address or of a lookup that ended well | **Fixed.** Both are announced, and the buttons that ask keep the focus |
| X17 | Medium | The demo window follows redirects | **Fixed.** It hands a service's redirect to the page and fetches nothing for it |
| X18 | Medium | `pnpm explorer:demo` dies when a service of the network is down | **Fixed.** It tells the page that the service is down |
| X19 | Medium | Ctrl-C leaves the program's network behind, with key files | **Fixed.** A signal ends it with its network stopped and removed |
| X20 | Medium | The threat model says the built site may be opened from a disk. It is a blank page | **Fixed.** The documents say to serve it from one's own machine, and how. Without script the page says that it needs one |
| X21 | Low | `shown` escapes fewer characters than `@oip/schema`'s | **Fixed.** One set for both, with the Braille blank and marks piled on one letter. A name with nothing to see is "(no name)" |
| X22 | Low | The timeline leaves out what an event did besides | **Fixed.** Revocations, other names, the next control keys, members and their threshold, a child, a successor. A collective's page names its members |
| X23 | Low | A transport failure names the origin twice | **Fixed** |
| X24 | Low | Every status is green; Layer 2, 8.3 and 5.4 ask displays for more | **Fixed in part, and the rest said.** A status of a thing gone wrong is not green. Who made the claim behind `broken`, and a delegate's policy, are not shown: the README's limits say so |
| X25 | Low | Results the modules carry and no page shows | **Fixed.** A replaced profile is marked, and the page says which indexers and homes were asked and what each answered |
| X26 | Low | Three failure messages reach the page without `shown` | **Fixed** |
| X27 | Low | The demo window: a new tab is not carried, causes are hidden, source maps served as HTML | **Fixed.** It serves every tab of its context, and the site's files by their own types |
| X28 | Low | No changeset for the two packages the diff touches | **Fixed** |
| X29 | Low | The homes the page names and the homes it then asks can differ | **Fixed** with X2: only the homes the page named are asked |
| X30 | Low | Wording | **Fixed.** Each of the four |
| N1 | Note | What M11 rests on in earlier milestones | **Noted.** A status for a record nobody signed is refused where the Explorer asks (`Reader.judge`). Whether `status()` of `@oip/web` should refuse it is in PROGRESS.md's queue of questions for the specification |

## Planted faults

32 of the review's 42 faults survived the tests the milestone had. They were planted again once the fixes were in, each as the code now has it, with others of the same kind beside them: 52 in the components, 9 in the modules that make a view, 17 in a browser. All are killed but two that change nothing: a failure's message read from one member or another that hold the same text.

Planting them found one thing more, which no finding of the review named. A feed with two valid entries at one place is verified up to the entry before them, and no further (Layer 1, 10.3). The page said "N more stand at a place the feed had filled already", and called a feed whose first place has two entries empty. It now says how many stand at which place, that nothing tells which the mind stands by, and that the feed is verified no further. The same was so of a feed whose entries a key since given up signed, which a reader that comes after cannot verify: the page called it empty, and now says how many entries a home served that it could not place.

## What the review did not reach

- Lighthouse on a mind's page or the listing. Firefox and Safari: everything was in Chromium.
- A real screen reader.
- A duplicitous mind, a feed with equivocation or refused entries, a charter with a status: read, not run.
- `pnpm run ci`, coverage, Stryker, which the reviewer was told not to run.
- The packages that Lighthouse brings with it, which were not audited.

## Still owed

- **A review of the fixes**, by a fresh agent given the report and the diff of the fixes.
- Nothing for the mutation score beyond `src/oip/`, which is a layout of what the client verified.
