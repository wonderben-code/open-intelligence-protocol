# M8 review: the MCP server

**Reviewed:** 21 November 2026 · **Diff:** the M8 milestone, to `fab9c29` on `m8-mcp-server`, then the fixes (`fab9c29..HEAD`) · **Specification revision:** 2026-11-17, with [OEP-0001](../../oeps/oep-0001-core-clarifications.md) to [OEP-0006](../../oeps/oep-0006-bridge-clarifications.md)

[BUILD.md](../../BUILD.md), Section 7, asks for a fresh review at the end of each milestone, by an agent whose only context is the repository, the specification and the milestone's diff. M8 had one, of `@oip/mcp-server` and what it rests on in `@oip/local`.

The review was read-only. It proved its findings with probes it ran through MCP, in both eras of the protocol, and says of every claim whether it ran it or read it. It planted 41 faults, one at a time. This file records every finding and what was done about it. Nothing was waived: a finding is **fixed**, or it is **queued** with where it goes, or it is **left open** and said to be in the threat model.

A review of the fixes is owed before the milestone closes: see [Still owed](#still-owed).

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

## What the review did not reach

- A real host. How Claude Desktop or Claude Code shows a question is not known here. The lines S1 forged were in the text the server sends, so that finding did not depend on a host.
- The machine keychain.
- `pnpm run ci`, coverage, Stryker and the Inspector, which the reviewer was told not to run.

## Still owed

- **A review of the fixes**, by a fresh agent given the report and the diff of the fixes.
- **The mutation score** of `@oip/mcp-server` (85% or more).
