# M8 review: the MCP server

**Reviewed:** 21 November 2026 · **Diff:** the M8 milestone, to `fab9c29` on `m8-mcp-server`, then the fixes (`fab9c29..HEAD`) · **Specification revision:** 2026-11-17, with [OEP-0001](../../oeps/oep-0001-core-clarifications.md) to [OEP-0006](../../oeps/oep-0006-bridge-clarifications.md)

[BUILD.md](../../BUILD.md), Section 7, asks for a fresh review at the end of each milestone, by an agent whose only context is the repository, the specification and the milestone's diff. M8 had one, of `@oip/mcp-server` and what it rests on in `@oip/local`.

The review was read-only. It proved its findings with probes it ran through MCP, in both eras of the protocol, and says of every claim whether it ran it or read it. It planted 41 faults, one at a time. This file records every finding and what was done about it. Nothing was waived: a finding is **fixed**, or it is **queued** with where it goes, or it is **left open** and said to be in the threat model.

A second review, of the fixes, followed: see [The review of the fixes](#the-review-of-the-fixes). What is owed before the milestone closes is under [Still owed](#still-owed).

## Verdict

"Not ready to merge. The confirmation mechanism itself is sound: I could not get a Commitment, a Receipt or a Delegation signed with no question and no policy, by any tool, argument, replay or cross-use of a state. What fails is what the question shows and what the model is told."

## What the fixes decided

[ADR-0035](../../docs/adr/0035-what-the-mcp-server-review-changed.md) has them. The three that change what a person meets:

1. **All of it, or no question.** A record that cannot be shown whole is not asked about, and not signed.
2. **A policy speaks of everything it lets through.** A price limit does not limit a promise.
3. **A mailbox is shown each sender in turn**, and a result has one budget for other minds' words.

## Findings

| ID | Severity | Finding | What was done |
| --- | --- | --- | --- |
| S1 | High | A party's `role` in a Commitment another mind wrote goes into the question unescaped: a stranger writes whole lines of it, and sends raw ESC and U+202E to the host | **Fixed.** Every text of a record is on one line, after words of the server's own. A role the protocol does not define is a string of JSON in ASCII. A test checks every line of a question against the server's own beginnings |
| S2 | High | The question for a co-signed Commitment omits binding terms: `selfReport`, unknown members of `terms`, `ext`, `supersedes`, `links`, `onBehalfOf`. Conditions and deliverables are named and not shown. A promise is cut at 2,000 characters | **Fixed.** Every member is shown or named, and a test goes over every member of the Commitment's schema. A record that cannot be shown whole is not signed. The README and the tool's description say what now holds |
| S3 | High | A stranger's words reach the model outside `untrusted`: a role in `oip_status` and `oip_commit`, and the whole Commitment under `says` after a co-signature or an Offer taken up | **Fixed.** Both are under `untrusted`, with the notice |
| S4 | High | One `oip_status` on a stranger's 64-party Commitment makes 4,161 requests | **Fixed.** `Mind.countsForEach` judges all the parties with the logs fetched once. A test holds 64 parties to fewer than 320 requests |
| S5 | Medium | A price's `currency` is free text of any length, shown beside the amount | **Fixed.** A currency that is no plain code is quoted and said to be the record's text. One longer than 64 characters is not shown, and the record is not signed |
| S6 | Medium | The example policy signs unasked any Commitment priced at up to 50 USD, whatever it promises. `oip_status` tells the model which ones qualify | **Fixed.** A policy lets through only what it speaks of, member by member. The example names the promise, the parties, the price and who pays. `policyPermitsSigningUnasked` is gone |
| S7 | Medium | A Receipt's question does not identify its record | **Fixed.** Content ID, parties, promise, price, deadline and status |
| S8 | Medium | `oip_inbox` cannot reach past the 100 newest kept packets, and a packet not shown once is no longer new | **Fixed.** The server notes what it has shown. A call shows the oldest of each sender in turn, and the next goes on. `before` pages, and `packet` reads one |
| S9 | Medium | The bounds on a stranger's data do not protect a model's context: three packets gave a result of ten million characters | **Fixed.** One result has room for 60,000 characters of other minds' words, counted as they are shown |
| S10 | Medium | Threat-model claims that no test holds | **Fixed.** A test for each: F11, F16, F25, F28, F43 (see below) |
| S11 | Medium | `oip_commit` takes up an Offer without checking it is its author's or still open | **Fixed** |
| S12 | Medium | Errors carry the mind's directory path to the model. An unreadable `policy.json` is treated as no policy | **Fixed.** An error names "the mind's directory", and the log has the path. Only a file that is not there is no policy |
| S13 | Low | `printable` leaves U+061C, zero-width characters and tag characters as they are | **Fixed** in `@oip/local`: every format character is escaped |
| S14 | Low | `oip_receipt` about a record whose `parties` is no list fails with a `TypeError` | **Fixed.** The question is written from a record of any shape |
| S15 | Low | A member named `__proto__` in a stranger's data becomes the safe copy's prototype | **Fixed.** Members are defined, not assigned |
| S16 | Low | The person is asked about Commitments that can never be signed | **Fixed.** What no Commitment may be is refused before the question |
| S17 | Low | Each call costs about 1 ms for each record ever held, and nothing is dropped | **Queued** for the performance pass of M12, and said in the threat model |
| S18 | Low | Two servers on one directory: half the calls fail with the keystore's `changed` | **Left open**, and said in the threat model: run one server for a directory. Nothing is signed twice by it |
| S19 | Low | Tool hints understate: `oip_receipt` is not marked binding, and `oip_status` and `oip_find` are marked read-only | **Fixed** for the first. For the second, `reads` is now defined: such a tool sends, signs and publishes nothing, and may note what it found |
| S20 | Low | `answers` and `resolves` take any held record. Log lines are not made printable. A policy of one statement that always holds permits everything | **Fixed.** Each is an Intent or an Offer. A line of the log is printable. Such a policy speaks of nothing, and permits nothing |
| N1 | Note | The Inspector is fetched by `npx` at run time, pinned by version only. `server.json` is held to the package, not to the Registry's schema. Claude Desktop is untried | **Noted** in PROGRESS.md: the Registry and Claude Desktop need Eks |
| N2 | Note | The schema admits any text as a namespaced role and as a currency. `Dealings.#fresh` refetches every named mind's log for each question | **Queued.** A bound for roles and currencies is a change to a record format, and is in the specification feedback queue. The refetching is for M12 |

Also from the report: the changeset marked `@oip/cli` as a patch while four exports left it. It is a minor change now.

## Planted faults

41 planted, 29 killed, 12 survived. Each survivor has a test now.

| Fault | What it changed | The test that holds it now |
| --- | --- | --- |
| F02 | The text of a result is not escaped a second time | `errors.test.ts`: is written as text that nothing in it can reorder |
| F04 | The currency is not escaped | `question.test.ts`: gives a currency that is no plain code as the record's text |
| F05 | A role in a Receipt's question is not escaped | `question.test.ts`: shows what the record's writer chose as that writer's text |
| F11 | The digest of a co-signature does not name the Commitment | `strangers.test.ts`: is signed for a yes that was said to it, and to no other |
| F13 | `oip_commit` does not itself refuse unknown arguments | `corners.test.ts`: is refused by the tool itself |
| F15 | A client that can only open a URL counts as able to ask | `mcp.test.ts`: puts no question through a client that can only open a URL |
| F16 | A Commitment the mind is no party to is signed | `strangers.test.ts`: is not signed by a mind it does not name |
| F25 | Why a packet was refused is outside `untrusted` | `corners.test.ts`: gives why a packet was refused as its sender's word |
| F27 | The mind's own profile is not copied safely | `corners.test.ts`: is the mind's own profile made safe to show |
| F28 | Calls overlap | `corners.test.ts`: is done one piece at a time |
| F43 | A state is accepted for years | `late.test.ts`: stands for ten minutes |
| F64 | `oip_inbox` returns 100 by default | `strangers.test.ts`: hides no other sender's packet (25 wait, 20 are shown) |

## The review of the fixes

**Reviewed:** 21 November 2026 · **Diff:** the fixes, `fab9c29..0064a78` · by a fresh agent given the first report, this record, ADR-0035, the threat model and the diff.

The second review ran the first reviewer's nine probes again, wrote six of its own, compared `countsForEach` with `countsFor` over 165 judgements, and planted 62 faults. It says of every claim whether it ran it or read it.

**Verdict:** "Not ready to merge yet, and close. The four High findings of the first review are closed, and I rate nothing new High. I could not get a Commitment, a Receipt or a Delegation signed without a question or a policy, and for every valid record the question holds every member that is signed, on lines the stranger cannot break."

Of the first review's findings it found fifteen closed, noted or open as said, and six closed in part: S6, S8, S9, S11, S12 and S19, with S20. What was left of each is among its own findings below. [ADR-0039](../../docs/adr/0039-what-the-second-review-of-the-mcp-server-changed.md) has what the fixes to them decided.

| Id | Severity | Finding | What was done |
| --- | --- | --- | --- |
| E1 | Medium | The example policies sign the same deal with the roles turned round: a statement about something in a member spoke of the whole member | **Fixed.** A policy speaks of what a statement selects, or something it is in, and of nothing beside it. The three examples give the parties whole, and a test takes each and fails if the roles turned round are let through. The README says that a policy permits any number of such records |
| E2 | Medium | `resolves` goes round the check on an Offer | **Fixed.** Every Intent and Offer a Commitment names in `resolves` must be its author's and stand open, as the Offer it takes up must |
| E3 | Medium | A co-signature for a Commitment that is not its writer's, or is past its expiry | **Fixed.** Refused before the question: where no signature counts for the mind named as author, where the author is no party and signs for none, and where the time it can be signed until has passed |
| E4 | Medium | The budget of a result is not one, and does not count what is written | **Fixed.** One room for a result, shared by all of it, counting each text as JSON writes it, each number, each name and a place for every value. A made-up role is cut at 64 characters. Tests measure the text of whole results of `oip_inbox`, `oip_find` and `oip_status` |
| E5 | Medium | A sender whose packets fill the room is shown alone | **Fixed.** Each sender that waits has a share of a result's room |
| E6 | Medium | Packets are noted as shown before anyone has been shown them | **Fixed, as far as a server can know.** A packet is noted when the next call comes. A server that starts anew shows it again, and the call after a reading says how many packets that reading showed and how to list them again. MCP gives a server no word that a result arrived: a host that gave up on a result and calls again is told of it, and is not shown the packets unasked |
| E7 | Medium | A text can stand out of sight in the question | **Fixed.** A run of blanks of any kind is counted, in every member. Variation selectors and the combining grapheme joiner are escapes, in the question and under `untrusted`. Look-alikes of the quotation mark are escapes in a member shown as JSON |
| E8 | Medium | `oip_inbox { packet }` does not read a packet whole | **Fixed.** Each text is given as long as it is, in four times the room, and `at` reads a longer packet's text on, a piece at a time |
| E9 | Medium | A record that names 64 other addresses is judged without its parties' logs | **Fixed on the branch of M10**, where the reader of `Dealings` is made anew: the parties, the author and the signers are fetched first. It reaches this package when the branches are merged |
| E10 | Low | The question says "whoever owes" may say a Commitment with `selfReport` is fulfilled. Any party may | **Fixed.** "Any party to it, a witness too" |
| E11 | Low | An error says the path of a local network's directory | **Fixed.** It is a path as the mind's directory is |
| E12 | Low | Two members whose names are shown alike: the second is dropped, with no note | **Fixed.** Both are kept, the second under a name that says so |
| E13 | Low | An Offer's conditions are neither carried into the Commitment nor shown | **Fixed.** They are the Commitment's, and the question shows them. Its `summary` and `quantity` are the Offer's own, and are not carried |
| E14 | Low | A Receipt's question about a record that is no Commitment: a line with no words of the server's, a `mind` of free text, no question about an Offer with a price | **Fixed.** Each such line begins with the server's words, what is no address is quoted and said to be none, and a price that names nobody says so |
| E15 | Low | Five `resolves` cannot be asked about; an address is "67 characters long"; "a Offer"; a directory named `oip` is taken out of every sentence | **Fixed**, all four. What a Commitment answers is shown a record to a line |
| E16 | Note | A link to nothing is no policy; `[["!=", ".", ""]]` permits everything; four things read and not run | **Said, and one fixed.** The README says both. The two lines `main` writes at start are printable now. A reason a packet was refused for shares the result's room, and is not shown once the room is spent: a test holds that now, and the mailbox gives a refusal once. A Receipt's question shows how its record stands, and a yes given within ten minutes counts whatever the record became since: left as it is, and said here |
| E17 | Medium | Nine defences that no test holds | **Fixed.** A member of a party and a further member of the price (Q07, Q08); `terms.type` and `terms.author` (P08); `saying` with `__proto__`, and a policy through it (W10); the limits by their numbers (B03, B11); the reasons' room (B08); a list that ends where the room does (B12); a packet read by its ID is noted (B10). W10, B08 and B10 were planted again and fail their tests |

## What the review did not reach

- A real host. How Claude Desktop or Claude Code shows a question is not known here. The lines S1 forged were in the text the server sends, so that finding did not depend on a host.
- The machine keychain.
- `pnpm run ci`, coverage, Stryker and the Inspector, which the reviewer was told not to run.

## Still owed

- **A third review**, of the fixes to the review of the fixes, by a fresh agent, until a review finds nothing that changes an answer.
- **The mutation score** of `@oip/mcp-server` (85% or more).
