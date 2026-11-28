# M8 review: the MCP server

**Reviewed:** 21 November 2026 · **Diff:** the M8 milestone, to `fab9c29` on `m8-mcp-server`, then the fixes (`fab9c29..HEAD`) · **Specification revision:** 2026-11-17, with [OEP-0001](../../oeps/oep-0001-core-clarifications.md) to [OEP-0006](../../oeps/oep-0006-bridge-clarifications.md)

[BUILD.md](../../BUILD.md), Section 7, asks for a fresh review at the end of each milestone, by an agent whose only context is the repository, the specification and the milestone's diff. M8 had one, of `@oip/mcp-server` and what it rests on in `@oip/local`.

The review was read-only. It proved its findings with probes it ran through MCP, in both eras of the protocol, and says of every claim whether it ran it or read it. It planted 41 faults, one at a time. This file records every finding and what was done about it. Nothing was waived: a finding is **fixed**, or it is **queued** with where it goes, or it is **left open** and said to be in the threat model.

A second review, of the fixes, followed: see [The review of the fixes](#the-review-of-the-fixes). A third, of the fixes to that one, found one thing of High severity: see [The third review](#the-third-review). What is owed before the milestone closes is under [Still owed](#still-owed).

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
| E3 | Medium | A co-signature for a Commitment that is not its writer's, or is past its expiry | **Fixed.** Refused before the question: where no signature counts for the mind named as author, where the author is no party and signs for none, and where the time it can be signed until has passed. The third review found the second of these let through where another party had signed (G9), and the same line unguarded in a Receipt's question (G8) |
| E4 | Medium | The budget of a result is not one, and does not count what is written | **Fixed.** One room for a result, shared by all of it, counting each text as JSON writes it, each number, each name and a place for every value. A made-up role is cut at 64 characters. Tests measure the text of whole results of `oip_inbox`, `oip_find` and `oip_status` |
| E5 | Medium | A sender whose packets fill the room is shown alone | **Fixed.** Each sender that waits has a share of a result's room |
| E6 | Medium | Packets are noted as shown before anyone has been shown them | **Fixed, as far as a server can know.** A packet is noted when the next call comes. A server that starts anew shows it again, and the call after a reading says how many packets that reading showed and how to list them again. MCP gives a server no word that a result arrived: a host that gave up on a result and calls again is told of it, and is not shown the packets unasked. The third review found the remedy named the wrong packets, and none after a call that failed (G5, G6): what a reading showed is now kept in the directory and named by ID |
| E7 | Medium | A text can stand out of sight in the question | **Fixed.** A run of blanks of any kind is counted, in every member. Variation selectors and the combining grapheme joiner are escapes, in the question and under `untrusted`. Look-alikes of the quotation mark are escapes in a member shown as JSON. The third review found blanks two at a time behind a mark nobody sees, and more marks and look-alikes (G3) |
| E8 | Medium | `oip_inbox { packet }` does not read a packet whole | **Fixed.** Each text is given as long as it is, in four times the room, and `at` reads a longer packet's text on, a piece at a time |
| E9 | Medium | A record that names 64 other addresses is judged without its parties' logs | **Fixed on the branch of M10**, where the reader of `Dealings` is made anew: the parties, the author and the signers are fetched first. It reaches this package when the branches are merged |
| E10 | Low | The question says "whoever owes" may say a Commitment with `selfReport` is fulfilled. Any party may | **Fixed.** "Any party to it, a witness too" |
| E11 | Low | An error says the path of a local network's directory | **Fixed.** It is a path as the mind's directory is |
| E12 | Low | Two members whose names are shown alike: the second is dropped, with no note | **Fixed.** Both are kept, the second under a name that says so |
| E13 | Low | An Offer's conditions are neither carried into the Commitment nor shown | **Fixed.** They are the Commitment's, and the question shows them. Its `summary` and `quantity` are the Offer's own, and are not carried. The third review found the rest of an Offer's terms dropped unsaid (G11): all of them are carried now, the summary too |
| E14 | Low | A Receipt's question about a record that is no Commitment: a line with no words of the server's, a `mind` of free text, no question about an Offer with a price | **Fixed.** Each such line begins with the server's words, what is no address is quoted and said to be none, and a price that names nobody says so |
| E15 | Low | Five `resolves` cannot be asked about; an address is "67 characters long"; "a Offer"; a directory named `oip` is taken out of every sentence | **Fixed**, all four. What a Commitment answers is shown a record to a line |
| E16 | Note | A link to nothing is no policy; `[["!=", ".", ""]]` permits everything; four things read and not run | **Said, and one fixed.** The README says both. The two lines `main` writes at start are printable now. A reason a packet was refused for shares the result's room, and is not shown once the room is spent: a test holds that now, and the mailbox gives a refusal once. A Receipt's question shows how its record stands, and a yes given within ten minutes counts whatever the record became since: left as it is, and said here |
| E17 | Medium | Nine defences that no test holds | **Fixed.** A member of a party and a further member of the price (Q07, Q08); `terms.type` and `terms.author` (P08); `saying` with `__proto__`, and a policy through it (W10); the limits by their numbers (B03, B11); the reasons' room (B08); a list that ends where the room does (B12); a packet read by its ID is noted (B10). W10, B08 and B10 were planted again and fail their tests. The third review planted all nine again, and all nine were killed |

## The third review

**Reviewed:** 28 November 2026 · **Diff:** the fixes to the second review, `0064a78..b5efc8e` · by a fresh agent given the first two reports, this record, ADR-0035, ADR-0039, the threat model and the diff.

The third review ran the second reviewer's probes again, wrote six files of its own, ran each through MCP where a tool was in question, and planted 64 faults: the nine that had survived the second review, and 55 of its own. It says of every claim whether it ran it or read it.

**Verdict:** "Not ready to merge. I found things that change an answer, and one of them changes whether something is signed."

Of the second review's seventeen findings it found each closed for the case that review gave, but for E9, which is open as said. All nine of the faults that had survived were killed. Three fixes were again closed only for the reproduction given (E5, E6 and E7, as G4, G5 and G3), and the new rule for what a policy speaks of had a hole of its own (G1). [ADR-0042](../../docs/adr/0042-what-the-third-review-of-the-mcp-server-changed.md) has what the fixes decided. Each is stated there as a rule over a class, and each has a test that goes over the class and not over a sample of it.

| Id | Severity | Finding | What was done |
| --- | --- | --- | --- |
| G1 | High | A policy with `any` over a list signed unasked a Commitment whose list held a further element with a member named `proof`: the rule dropped that member when it asked whether a statement held for the element | **Fixed.** Whether a statement holds for an element is asked as Layer 1, 11.3 asks it, of a list of that one element. Tests hold the reviewer's case under `any`, and under `or` within `all` |
| G2 | Medium | `permits` took time that grew with the square of a list a quantifier goes over: 17 seconds for one `oip_commit` on a record of 120 kB | **Fixed.** What a policy speaks of is a tree, and a record is walked against it once. A test answers for thirty thousand conditions in under a second |
| G3 | Medium | Text out of sight again: blanks two at a time with a mark between that nobody sees, a text spelt in such marks, eight more look-alikes of the quotation mark, two apostrophes | **Fixed.** What is not seen is one set, the one the repository's source is held to. Three or more in a row of what shows nothing, blanks and unseen characters together, are a run, counted and not shown. In JSON a run is counted by what the escapes say. The look-alikes Unicode lists are escapes, and the first of two apostrophes. Tests go over every character of Unicode for the first two, and every member of the look-alikes. The fourth review found this closed for a value and open for a name, a role and a currency (I1), and the list of apostrophes to be eleven of Unicode's thirty-seven (I2): both are closed since |
| G4 | Medium | Twenty senders kept another sender's packet waiting, call after call. The order of packets within a reading was the time each sender wrote | **Fixed, and its limit said.** The turns go on from call to call: a sender never shown comes first, then the one shown longest ago. The order is the reading's time and the place the mailbox gave, and no sender's word. A turn is an address's, and whoever makes many addresses has many turns: the README says so. The fourth review found that the time was the evaluation time of the sender's signature, which a sender can move (I6): a kept packet has the moment of its reading since, and the order is by that |
| G5 | Medium | A reading whose result never arrived: the remedy named the newest packets, which those were not, and after a call that failed nothing was said of them | **Fixed.** The next reading names the packets of the one before by ID. Nothing is written until a call has a result of its own, so a call that fails leaves them to be named by the next |
| G6 | Low | A server started anew for each reading showed the same twenty packets every time | **Fixed.** What a reading showed, and whose turn it is, is kept in the mind's directory. The server that starts next notes those packets and names them |
| G7 | Medium | One piece read with `at` was eight times the room of a result, and a packet's text could be longer than `at` reached | **Fixed.** A piece is cut by what it takes as it is written in the result, and never between the halves of a character. `at` is bounded by the text. The README says how long a piece is |
| G8 | Medium | A Receipt's question said "written by" of a name in `author` that never signed the record | **Fixed.** It says so only where the record counts for that mind. Where it does not, it says that no signature on it counts for that mind, and no policy answers for the person |
| G9 | Low | A Commitment whose writer is no party and signs for none was asked about where another party had signed | **Fixed.** The author is a party, or the author's own proof counts for one (`Mind.actsFor`, new in `@oip/client`) |
| G10 | Low | A Commitment to co-sign may say it answers any record, and the question said "It answers" | **Fixed.** Of a Commitment another wrote, the question says what it says it answers, and that the server has not looked at those records |
| G11 | Low | An Offer by the word, with a least and a late fee, was taken up as a price alone | **Fixed, but for one name.** Every member of the Offer's price and of its terms is carried and shown, its terms in plain words too. A term named `__proto__` was dropped unsaid, as the fourth review found (I4), and is carried since. An Offer that uses `deadline`, `selfReport`, or a price that names who pays, is refused with how to write the Commitment out |
| G12 | Low | Honest Commitments that could not be asked about: three deliverables, an extension with ten lines. The README named two limits of four | **Fixed in part.** A member too long for a line is taken apart, a part to a line. A single text longer than 600 characters in such a member is still not shown. The README names the four limits. A member of the price or of a party was still one line, as the fourth review found (I5): it is taken apart since, and the limits are five, with that of a name |
| G13 | Low | Sentences that were not so, in the README, ADR-0039, the threat model and this record | **Fixed.** The README says any party may say a Commitment with `selfReport` is fulfilled. The 400 characters of ADR-0039, decision 5, were never reached: ADR-0042 says so, and the constant is gone. The description of `oip_inbox` names `theCallBefore`. The rows above for E3, E6, E7, E13 and E17 say what the third review found. The threat model says where E9 is fixed. The refusal of a Commitment past its time no longer says a signature "would count for nothing", which holds only five minutes later |
| G14 | Note | A negation speaks of a member without limiting it; a currency such as `millionUSD` read as a plain code; times compared as text; `theCallBefore` shared by every server of one factory | **Said, and three fixed.** The README warns of `!=` and `not` on a role, and says that texts that are numbers are compared as numbers, and that the server's own words about a packet are outside the room. A currency is a code of three to five capital letters, or quoted. Times are compared as times. `theCallBefore` is the directory's. An emoji with its selector has an escape after it: the price of the rule, and said in ADR-0042 |
| G15 | Medium | Twelve of the 55 planted faults survived all tests | **Fixed.** Tests now hold: a text of 300,000 characters read whole by `at` (K12); a listing with `all` that passes over no packet (K09); every blank and every look-alike, by going over all of them (Q01, Q03); the lines `main` logs, with a directory whose name clears the screen (M01, M02); a sender that has used its share and the senders after it (K08); the roles and the words of a signed Commitment in one room (W06, H02); an empty member that a statement selects into (P08; one that no statement selects had no test until the fourth review asked for it, I8). Three change nothing a caller can reach, as the review says (P09, W09, H02). All were planted again with the faults of this round: see below |

### Planted again

After the fixes, 67 faults were planted one at a time in the committed code: the survivors named above that a caller can reach, and one or more for each rule of ADR-0042. 65 were killed by the tests as they stood. Two survived, and each has a test now and is killed by it: a packet of the reading before that the directory keeps no more was named in `theCallBefore`, and a run of line breaks in a member shown as JSON was not counted where the question is written, though the function that counts it was tested by itself.

## The fourth review

A fourth review followed: a fresh agent given the third report, this record and the diff of its fixes, with seven probes of the third reviewer run again and 89 faults planted.

"Not ready to merge, and near. I found no way to a signature without a question or a policy, and I rate nothing High. I did find something that changes an answer a person can meet: what they are shown before they say yes." G1 and G2, the finding of High severity and the one beside it, are closed: against an oracle the reviewer wrote apart from the code, the rule named the same unspoken paths in all 60,000 random cases. Of its 89 faults, 81 were killed.

[ADR-0044](../../docs/adr/0044-what-the-fourth-review-of-the-mcp-server-changed.md) records what was decided.

| #   | Severity | Finding | What was done |
| --- | -------- | ------- | ------------- |
| I1  | Medium   | A run of blanks was counted in every value and in no name: the name of a member of the terms, of the price, of a party or of the record, a role, a currency. A term named with a sentence, 1,500 spaces and another sentence was asked about on a line of 1,570 characters, and signed on yes. It is E7 and G3 a third time, one step to the side | **Fixed.** Every text of another's is written by one of three functions, each of which counts runs, and nothing else writes one. The name of a member is 128 characters at most. A test goes over the places a text of the record's can stand, twenty-one of a Commitment's question and fifteen of a Receipt's, and not over the characters |
| I2  | Medium   | The first of two apostrophes was an escape for eleven of the thirty-seven code points Unicode lists. So was no blank with a combining mark on it | **Fixed.** The list is Unicode's thirty-seven, and three or four apostrophes in one character are escapes. A mark with no letter to stand on is an escape. The documents say the list is a courtesy: what says whose text a line is, is the words it begins with |
| I3  | Low      | The name of a member was cut at 128 characters in every reading, one packet read by its ID included | **Fixed.** Read by its ID, a packet gives each name as long as it is, within the room of the result |
| I4  | Low      | An Offer's term named `__proto__` was dropped when the Offer was taken up, with nothing said | **Fixed.** A member of any name is defined, and not assigned, in the terms and in the price |
| I5  | Low      | A member of the price or of a party longer than 600 characters was one line, and the Commitment could not be asked about: a price in twelve bands | **Fixed.** Each is taken apart as any other member is |
| I6  | Low      | The time a packet is kept with, ordered by and given as `receivedAt` was the evaluation time of its sender's signature: a clock 200 seconds ahead moved it forward, and a proof seen before in another packet moved it back. Four documents said no sender has a word in it | **Fixed.** A kept packet has the moment its reading was made, by this machine's clock. The order is by that and by the place the mailbox gave, in the server and in the `oip` command, and `receivedAt` is that moment |
| I7  | Low      | `summary` in a Commitment another wrote was shown unquoted under the server's heading "Its terms in plain words" | **Fixed.** In a Commitment another wrote it is a member its writer made up, quoted among the further terms. One the server carried over from an Offer is shown as the Offer's own words |
| I8  | Medium   | Eight of the 89 planted faults survived, five with a reach, none of them a signature | **Fixed.** Tests now hold: an empty member that no statement selects; two statements of which one selects into what the other selects, in either order; a listing with `all` as nobody's turn; the place and the moment the `oip` command keeps with a packet. Three change nothing that can be reached, as the review says |
| I9  | Low      | The `oip` command noted `nth` and did not order by it, and compared times as text | **Fixed.** One function of `@oip/local` orders kept packets, and both use it |
| I10 | Low      | Nine sentences that were not so, in the threat model, this record, `PROGRESS.md`, ADR-0042 and the README | **Fixed.** Each says what is so. ADR-0042 is not edited: ADR-0044 says which of its sentences it corrects |
| I11 | Note     | A sender shown once waits behind every address never shown. A model in a new conversation cannot know whether the packets of the call before reached anyone. `unspoken` read a part with the record's proofs on. `MUSD` is a plain code. A few characters show nothing and are in no class. Two servers shared one name for a file they rename. One line of the log was not made printable | The third, the last two and the tool's description: **fixed**. The others are **said**, in the README and the threat model |

### Planted again, after the fourth review

After the fixes, 36 faults were planted one at a time in the committed code: the reviewer's survivors that a caller can reach, and one or more for each decision of ADR-0044. 34 were killed by the tests as they stood. Two survived, and each has a test now and is killed by it: the look-alikes of a quotation mark were not escaped in a name, where what is left of them in ASCII is two apostrophes; and the `oip` command's listing could be sorted by the text of each packet's time, since in the test that order and the order of arrival were the same.

## What the review did not reach

- A real host. How Claude Desktop or Claude Code shows a question is not known here. The lines S1 forged were in the text the server sends, so that finding did not depend on a host.
- The machine keychain.
- `pnpm run ci`, coverage, Stryker and the Inspector, which the reviewer was told not to run.

## Still owed

- **A fifth review**, of the fixes to the fourth, by a fresh agent: the fourth found something that changes what a person is shown, so the reviews go on until one finds nothing that changes an answer. The fourth reviewer's own word is that a look at how a question is written, and at its test, should do.
- **The mutation score** of `@oip/mcp-server` (85% or more).
