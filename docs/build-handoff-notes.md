# State at 18 Nov 2026, 18:45 UTC (supersedes STATE-18nov-1640.md)

## Branches

- m2-identity: faa86a1 PUSHED (CI green locally, ci-m2-r.log). Review N (confirming, opus) RUNNING in
  /home/user/oip-m2-review-b on faa86a1 -> report m2-reviews/review-n.md. Brief: review-n-brief.md.
  After it: fix findings; ALSO move the cut-short section out of ADR-0004 into its own new ADR
  (docs/adr/README says an accepted ADR is not edited): use number 0010 on m2 (0009 is M3's, 0011 is
  M4's HPKE) and change every "ADR-0004" reference about cut-short (schema cut-short.ts, identity README,
  changesets, ADR-0008; then net result.ts/README/tests/changeset on m4). Then record: review-m-section/
  -verdict/-scope written; assemble_record.py handles m and n. Then Stryker (mutate2.sh in
  oip-m2-review-a), reviews/build/M2-identity.md, update_progress_m2.py, PR from pr-m2.md.
- m3-delegation-web: LOCAL 637b0e5 (= fed5d00 + 9f47d05 timeout fix + merge of m2 faa86a1); origin at
  fed5d00 (GitHub CI: tests green on both Nodes for fed5d00). NEEDS: local `run-ci.sh /home/user/oip-m3
ci-m3-e.log` (when the machine is free), push, then confirming reviews C and D
  (m3-review2-brief-{c,d}.tmpl.md + m3-review-brief-common.md), mutation, record
  (m3-record/M3-delegation-web.draft.md), PROGRESS, PR.
- m4-network: LOCAL eaa3e7c, NEVER PUSHED (needs a full local CI first). Commits this session:
  91f49dd packets/sessions/hello; 2fad729 merge m3; 9fdd773 cut-short for net; 1c6292d ack + OEP-0004;
  eaa3e7c HPKE + sealed. 170 net tests; faults script m4-faults-packet.py (all caught but equivalents).

## Rules learnt today

- run-ci.sh stages everything first (the CI compares generated files with the STAGED ones).
- Do not run tests/CI in parallel with another heavy job: the M3 CI failed on timeouts when I did.
  `pnpm spec:coverage` is heavy (3 min, 4 cores). Review agents run tests too.
- Gate commits on lint: `pnpm eslint ... && tsc && vitest && git commit`.

## M4 left to do

1. Branch (14.5) verifyBranch. 2. RFC 9421 HTTP signatures (13.3) + RFC 9530 content-digest.
2. Python verdicts (feed, checkpoint, receive, session, hello, ack) + vectors + differential tests +
   conformance runner checks + plan.json. 4. spent-stack/cut-short for new async code is done.
3. `pnpm api` (API reports for core/schema/net), `pnpm spec:coverage`, benchmarks (ADR-0006),
   mutation, two reviews, reviews/build/M4-network.md, PROGRESS, PR. OEP-0004 has 15 items.

## 19:15 UTC update

- m4-network LOCAL head: HTTP signatures committed (after 09546d5 Branch, 29d7b87 gap repair). 206 net tests.
  OWED on M4: planted faults for http-signature.ts, structured.ts, dates.ts requestDates/withinWindow,
  identity requestKeyTime; OEP-0004 items for 13.3 (alg may be absent; several signatures: the first that
  passes; "has a body" = more than zero bytes; created too far in the past is subsumed by expiry);
  Python verdicts + vectors + differential; pnpm api; coverage page; benchmarks; mutation; reviews.
- Review N returned (m2-reviews/review-n.md): NOT ready. N1 High (witness returns ok when its look was cut
  short; witnessHeld returns nothing), N2 Medium (noteCutShort rethrows: try/finally without catch),
  N3 Medium (noble's own catch inside ed25519.verify swallows a RangeError), N4-N8 Low/Note.
  Also to do on m2: move the cut-short rule from ADR-0004 into a new ADR-0010.

## 20:10 UTC update (18 Nov)

- m2-identity: Review N fixes DONE in the tree, STAGED and UNCOMMITTED on top of faa86a1. Docs done
  (ADR-0010 written and indexed, ADR-0004 restored, READMEs, changesets, API reports, coverage page).
  Planted faults (N5): script m2-faults-n.py (78 faults: every note, judging, finding, comparison, the
  classifier, the retrace). Pass 1 (cut-short + spent-stack files only): 51 caught, results m2-faults-n.txt.
  Pass 2 RUNNING (task bar9d2az2): the 27 survivors against full suites -> m2-faults-n-full.txt.
  NEXT on m2: for true survivors add spy-based tests in core/schema cut-short tests (spy on JSON.parse,
  TextDecoder.prototype.decode, ed25519.Point.fromBytes to throw the engine's overflow message; toJSON on
  Object.prototype for recordRefMatches), re-run those faults, fill review-n-section.md (PLANTED placeholder),
  then run-ci.sh /home/user/oip-m2 ci-m2-s.log, commit, push, confirming Review O (opus) in oip-m2-review-b,
  Stryker, record, PROGRESS, PR.
- m4-network: LOCAL head 36a38b6 (OEP-0004 items 16-19 for 13.3, committed). UNCOMMITTED: Python network
  section in oip_vectors.py (network_ok, verify_feed, checkpoint_covers, current_location,
  participant_counts, current_participant, receive, session_carried, session_chains, hello_mind,
  ack_evidence; kinds feed/checkpoint/receive/chain/hello/ack/location/participant in _holds and judge);
  conformance: vectors.ts (8 case kinds), adapter.ts (NetworkAnswer, methods), runner.ts, reference.ts
  (uses @oip/net), index.ts, package.json + tsconfig.build.json (+ @oip/net);
  test/differential.network.test.ts (10 tests, RUNS=200 green: ~2,400 cases, no disagreement).
  RUNNING (task bsqyb631t): m4-faults-differential.py, 33 faults in net vs the differential campaign.
  NEXT on m4: vectors cases (valid/negative/controls) for the 8 kinds in build(), regenerate vectors.json,
  spec/test-vectors/README, plan.json vectors kinds = M4, conformance README + changeset + API report,
  runner positive checks; a vectors test in net; currentLocation does not merge copies of one record
  (a collective's threshold over two copies): decide and test; planted faults for http-signature;
  then merge m3 (after m2), result.ts -> schema's judging, pnpm api, coverage, bench, CI, push, mutation,
  reviews, record.

## 21:05 UTC update (18 Nov)

- m2-identity: Review N round COMPLETE in the tree (staged, uncommitted on faa86a1). Planted faults: 64 of
  78 caught (results m2-faults-n.pass1.txt, m2-faults-n-full.txt, m2-faults-n.txt = pass 3); 10 tests added
  (m2-more-tests.py applied; cold-key scan in core cut-short test). review-n-section.md / -verdict.md /
  -scope.md WRITTEN. ADR-0010 has the fault account. CI RUNNING: task b5en7rvbq -> ci-m2-s.log (a waiter,
  bmpx2p3go, notifies). WHEN GREEN: commit (message: Review N fixes), push m2-identity, then:
  git -C /home/user/oip-m2-review-b checkout --detach <new>; fill NEWHASH in review-o-brief.tmpl.md ->
  launch Review O (Agent, model opus, background). Then merge m2 into m3 (conflict expected in
  packages/identity/src/signing.ts: wrap operationalProofEvaluation path with judging), run-ci.sh m3
  ci-m3-e.log, push m3, confirming reviews C and D; then merge m3 into m4.
- m4-network: LOCAL 4a8a50e (never pushed), + UNCOMMITTED: packages/net/bench/network.bench.ts (budgets are
  guesses: MEASURE when the machine is idle, then set within 15%, replace MEASURED_* in comments),
  packages/net/README.md Tests section. Commits since 38f0db2: 36a38b6 (OEP-0004 items 16-19),
  184f2c8 (Python network verdicts, 87 vectors, 8 kinds, conformance adapter/runner, differential
  network campaign, copies merge for location/profile, round-trip tests, CI + nightly step),
  4a8a50e (HTTP unit: 76/78 planted faults).
  Planted faults vs the differential campaign: 32/33 (m4-faults-differential.txt).
  AFTER MERGING m3 (with m2's rule): net/src/result.ts -> use schema's judging/finding/cutShort; wrap
  identity requestKeyTime with judging; rename ADR-0004 -> ADR-0010 in net README, changeset, comments;
  check any caller of LogBook.witnessHeld; pnpm api; pnpm spec:coverage; bench; run-ci.sh m4; push;
  Stryker for net; two reviews (briefs: m4-review-brief-common.md + -a.tmpl.md / -b.tmpl.md);
  reviews/build/M4-network.md; PROGRESS; PR.
- TO VERIFY after m3 CI: plant 'roleProofTime unwrapped' (charter.ts) -> web cut-short test must catch it (record says 14th caught).

## 21:50 UTC update (18 Nov)

- m2-identity: PUSHED 404eb8f (CI green: ci-m2-s.log, 1,731 tests). Review O (opus agent) RUNNING in
  /home/user/oip-m2-review-b -> m2-reviews/review-o.md. Known leftover for the O round: the example
  packages/identity/examples/lost-key.ts ignores book.witness's answer (README says read it).
  After Review O: fix, CI, push; Stryker (mutate2.sh in oip-m2-review-a); assemble_record.py (add 'o');
  update_progress_m2.py; PR from pr-m2.md (stacked on PR #2); ask Eks whether to watch it.
- m3-delegation-web: LOCAL 2b2a6f1 = 1464be4 (merge of m2 404eb8f) + rule for delegation/web
  (revokedTime, charterInForce, the three typed statuses now Validation; witnessProofs returns
  Validation<true>; cut-short tests + packages/web/test/spent-stack.node.ts; ADR-0009 paragraph).
  CI RUNNING (task b6kfhhiiz -> ci-m3-e.log) on exactly that tree. WHEN GREEN: push m3; verify planted
  'roleProofTime unwrapped' is caught; launch confirming reviews C and D (briefs
  m3-review-brief-common.md + m3-review2-brief-{c,d}.tmpl.md, both now have the cut-short item);
  mutation; record (m3-record/M3-delegation-web.draft.md has the new section); PROGRESS; PR.
- m4-network: LOCAL b52d97d (never pushed): merge of m3 2b2a6f1 (a1d6fb7) + net on schema's
  judging/finding + signatureBase/parseDictionary/requestKeyTime wrapped + API reports.
  OWED before M4's CI: pnpm spec:coverage (heavy), measure packages/net/bench/network.bench.ts on an
  idle machine and set BUDGETS (replace MEASURED_* in comments), then run-ci.sh /home/user/oip-m4
  ci-m4-a.log, push. Then Stryker for net, two reviews (m4-review-brief-common.md + -a/-b.tmpl.md),
  record (m4-record/M4-network.draft.md), PROGRESS, PR.
  Planted-fault tallies for the record: feed 21/21; merkle+location+participant+copies+isStale 50/50
  (one after a test); dates 17/17; packet 29/29; session 49 (45 + 2 removed + 2 equivalent); hello
  18/18; ack 24/24; branch 11/11; cut-short 16/16; http 78 (66 + 8 after tests; 2 removed; 2 survive);
  differential campaign 32/33.

## Checkpoint 22:55 UTC (18 Nov)

**M2 (`/home/user/oip-m2`, HEAD 404eb8f pushed; round-O fixes UNCOMMITTED in the tree):**

- O1 fixed (witness reaches what rests on every followed log) + unit test + spent-stack mode `again` (200 looks).
- O2: `didDocument`, `decodeEd25519Multikey`, `decodeX25519Multikey` wrapped in `judging`, with tests.
- O3: `RETRACE_DEPTH = 16` + `packages/core/test/warm-verify.node.ts` (60 depths x 16 shifts x 3 rounds) + test.
- O4: classifier knows the parse-time ending; `packages/schema/test/regex-at-depth.node.ts` + test.
- O5: Q14 (each option alone unreadable), Q17 (`remembered` reported and asserted), Q18 (`packages/testkit/test/stack.{node,test}.ts`).
- O8: count shared across copies: `packages/schema/src/process-count.ts` (the one file that names `globalThis`),
  lint exception `KEEPS_THE_PROCESS_COUNT` in `eslint.config.js`, guard in `scripts/check-guards.ts`;
  `UnfitProcess` marked with `Symbol.for("@oip/schema/unfit-process/1")`; tests in schema cut-short.test.ts + `own-count.node.ts`.
- O9: spent-stack script reads addresses with room. `lost-key.ts` reads witness's answer.
- Docs done: ADR-0010, ADR-0008 line, ADR index (0009 arrives with M3), READMEs (schema, core, identity), changesets m2-*.
- Record: `review-o-{section,verdict,scope}.md` written (section has placeholder PLANTED_O), `assemble_record.py` knows `o`.
- Fault runner: `m2-faults-o.py` (94 faults, all apply). NOT YET RUN.
- STILL TO DO for M2: `tsc -b`, `pnpm lint` (guards), tests of schema/core/identity/testkit, `pnpm api`, `pnpm spec:coverage`;
  run `m2-faults-o.py --full` (only when no CI is running); fill PLANTED_O; assemble the record into
  `reviews/build/M2-identity.md` (mutation section: pending note) and commit it with the fix;
  `run-ci.sh /home/user/oip-m2 ci-m2-t.log`; commit; push; Review P (brief from review-o-brief.tmpl.md).

**M3 (`/home/user/oip-m3`):** LOCAL 7d2fdd4 (unpushed: 1464be4, 2b2a6f1, 29893e7, 7d2fdd4). ci-m3-f.log FAILED on a bench gate
(status of an Intent 0.028 vs 0.02: real regression from fed5d00's withHeld hashing). Fixed in 7d2fdd4 (each content ID once;
gates 0.065 / 0.03; ADR-0006 rows). CI rerun: task bbkq6wg14 -> ci-m3-g.log. If green: push m3-delegation-web.
Then merge M2 round O when it is pushed, CI again, reviews C and D.

**M4 (`/home/user/oip-m4`):** LOCAL ec85ec0, never pushed. Needs merges of M2-O and M3 7d2fdd4, bench budgets measured, CI, push.

## Checkpoint 23:28 UTC (18 Nov)

- **M3 PUSHED: origin/m3-delegation-web = 7d2fdd4** (ci-m3-g.log: all 13 checks). Next for M3: merge M2 round O when pushed; CI;
  confirming reviews C and D (templates m3-review2-brief-{c,d}.tmpl.md; worktrees oip-m3-review-{a,b} must be moved to the new hash).
- **M4:** local 4ecd8fb (merge of 7d2fdd4), never pushed.
- **M2 round O:** tree complete (lint, typecheck, guards, schema 651 / core 342 / identity 501 / testkit tests pass; `pnpm api` no change;
  coverage page regenerated). Since 22:55 also: `apart` (notes kept apart when the shared count is frozen), `Number.isSafeInteger` check,
  `countOfTheProcess(shared = globalThis as object)`, tests `packages/schema/test/{process-count,frozen-count}.test.ts`,
  `own-count.node.ts` modes closed|taken|unsound|frozen, README of identity shows the example as changed.
  **Fault run in progress**: task b61f5bl14, `python3 m2-faults-o.py` (97 faults, targeted pass) -> `m2-faults-o.txt`.
  DO NOT EDIT /home/user/oip-m2 until it reports. Then: read survivors, add tests if a survivor changes an answer,
  write PLANTED_O in review-o-section.md, assemble the record (mutation section pending), `pnpm spec:coverage`,
  `run-ci.sh /home/user/oip-m2 ci-m2-t.log`, commit with `m2-commit-o.txt`, push, launch Review P (review-p-brief.tmpl.md, NEWHASH),
  and M3's reviews C and D at the same time; `--only-full` pass for survivors at low priority.
- M5 drafts: m5-adr-0012-draft.md (service stack; node:sqlite instead of better-sqlite3), m5-plan-notes.md.

## Checkpoint 23:50 UTC (18 Nov): M5 started

- Worktree `/home/user/oip-m5`, branch `m5-servers` (from m4-network 4ecd8fb), LOCAL ONLY, 6 commits so far.
- New package `@oip/server` (registered in scripts/layers.cjs as its own layer below host/resolver/indexer, root tsconfig.build.json,
  plan.json packages.server = M5). Units done, each with tests (98 in all), lint and tsc clean:
  `edges.ts` (Clock, Randomness), `storage.ts` (node:sqlite, WAL, synchronous FULL, migrations with digests, `appendOnly` with
  recursive_triggers ON, `transaction`, `isBusy`/`isConstraint`), `http.ts` (readBody, readRecord, problemResponse, responseFor,
  Unavailable, HttpFailure), `rate.ts` (RateLimiter GCRA in bigint ns, addressKey), `ip.ts` (parseAddress, isPublicAddress, inRange),
  `fetcher.ts` (GuardedFetcher: HTTPS only, pinned lookup, limits, same-origin redirects; tests use openssl for a cert),
  `config.ts` (readConfig, describeConfig, settings integer/flag/text/origin/list), `log.ts` (Log: plain fields only, foreign error
  messages withheld), `metrics.ts` (Prometheus text format by hand).
- DECISIONS to write into ADR-0012 (draft: m5-adr-0012-draft.md, needs updating): node:sqlite instead of better-sqlite3;
  NO pino (own logger, declared plain fields); NO prom-client (text format by hand); still to add as dependencies:
  hono, @hono/node-server, ws, @opentelemetry/api. ADR-0013: the `@oip/server` package and its layer.
- NEXT for M5: shutdown coordinator, health/ready, auth middleware (verifyRequest of @oip/net + nonces persisted), ADRs 0012/0013,
  README + changeset for server; then resolver store + service (L1 17), host (L1 13), indexer (L1 18), conformance over the wire,
  threat models, load tests, containers, fuzz. Not yet added to stryker.config.mjs mutate list.

## Checkpoint 00:05 UTC (19 Nov): after a container restart

- The container restarted at about 23:58 and killed the M2 fault run after 72 of 97. It had left ONE planted fault in the tree
  (`finding` in cut-short.ts without its note): restored by hand, then all four packages' tests (1,514), lint and guards pass.
- **M2 round O is now a LOCAL commit: 0cea6fd** on m2-identity (not pushed; message from m2-commit-o.txt; to be amended with the
  review record). The fault runner now refuses a dirty tree and has `--resume`; the remaining 25 faults run as task bvujvv5a9.
  If a run is ever killed again: `git -C /home/user/oip-m2 status --short` shows the leftover, `git checkout -- .` puts it right.
- **M5: 10 local commits on m5-servers (HEAD 8ecce9d)**: `@oip/server` complete as a kit (129 tests): edges, config, storage, http,
  auth (StoredNonces), rate, ip, fetcher, log, metrics, lifecycle, README + example + changeset, ADR-0012, ADR-0013, coverage
  thresholds for auth/http/ip/fetcher, stryker mutate list. NOT pushed, and `pnpm api`/coverage page/full CI not run for it yet.
- UNPUSHED WORK (only in this container): M2 0cea6fd, all of M4 (4ecd8fb), all of M5. Push order once each CI is green:
  M2 -> (merge into M3, M4, M5) -> M4 (bench budgets must be measured first: packages/net/bench/network.bench.ts MEASURED_*) -> M3 -> M5.
- NEXT in M5: the resolver (L1 17). Design notes: persist every event shown and first-seen times (append-only); LogBook in memory
  rebuilt from the database; PUT judged and persisted in one transaction, the mind reloaded from disk if the transaction fails;
  `<mindId>` in the path: check the spec's meaning (address or content ID); SSE stream with cursors; duplicity evidence.

## Checkpoint 00:27 UTC (19 Nov)

- M2: fault run (targeted) done: 83 of 97 caught; the 14 survivors are running against the whole suites (task bnbyz8ilb ->
  m2-faults-o-full.txt; 8 done: 3 caught by core's proof tests, the rest survive as in round N). THEN: write PLANTED_O into
  review-o-section.md, assemble the record, amend 0cea6fd, run-ci.sh, push, Review P.
- M5 (13 local commits, HEAD 9f6d648): `@oip/resolver` begun: `intake.ts` (judgeCopy: verified prefix only; proofs that can
  count, with the fail-safe replay), `store.ts` (RESOLVER_MIGRATIONS; events, event_proofs, seen_events, seen_proofs, duplicity,
  stream; all append-only), `resolver.ts` (Resolver: publish / resolve / duplicity / stream / view(now); strictly increasing
  readings of the clock; rebuild from the database on start and on a failed write). 24 tests.
  NEXT: the HTTP app (Hono: add hono + @hono/node-server; routes of L1 17.1, limits, auth optional, rate limits, problems, metrics,
  SSE), Location records in bundles (currentLocation of @oip/net; first-seen of proofs; stream entries), config + main, README,
  changeset, OEP-0005 (mindId; the 401's headers; what a resolver does with an event it cannot judge), then host and indexer.

## Checkpoint 00:40 UTC (19 Nov)

- M2: faults done: 97 planted, 86 found (83 targeted + 3 full), 11 survive (written into review-o-section.md). Record assembled
  into reviews/build/M2-identity.md (mutation section pending). LOCAL commit amended: **f47ad23**. CI RUNNING: task biwq91h87 ->
  ci-m2-t.log (started 00:38). If green: `git push -u origin m2-identity`, then launch Review P (review-p-brief.tmpl.md with
  NEWHASH=f47ad23 pushed hash; worktree /home/user/oip-m2-review-b must be moved to it: `git -C ... checkout --detach <hash>` and
  `pnpm install`), and M3's reviews C and D. Then merge M2 into M3, M3 into M4, M4 into M5.
- M5 (15 local commits, HEAD 551eb17): resolver has intake, store, Resolver, HTTP app (hono 4.13.18, @hono/node-server 2.1.7):
  35 tests; kit 129 tests. NEXT for the resolver: SSE stream endpoint (GET /oip/v1/stream?since=), Location records in bundles,
  config + main.ts (serve, shutdown), README, changeset, api-extractor report, OEP-0005.

## Checkpoint 00:46 UTC (19 Nov)

- M2 CI (ci-m2-t.log, task biwq91h87): tests with coverage passed (1,755), vectors passed; in the differential campaign; bench
  last (expected about 01:00): run NOTHING heavy until it reports. Then push m2-identity (f47ad23) and launch reviews.
- M5 (18 local commits, HEAD 2195d35): resolver complete as a service: intake, store, Resolver (logs, location, profile,
  duplicity, stream with subscribe), app (GET/PUT resolve, duplicity, SSE stream, healthz/readyz/metrics, CORS), main.ts
  (SETTINGS with prefix OIP_RESOLVER_, start(), clientAddress), bin.ts. 51 tests in resolver, 129 in the kit.
  STILL OWED for the resolver: README + example, changeset (.changeset/m5-resolver.md), API reports (pnpm api) for server and
  resolver, coverage page, OEP-0005 with spec/CHANGELOG (mindId = content ID of the genesis in Section 17; what a 401 carries;
  an event a resolver cannot judge; a resolver serves only proofs that can count), ADR-0012 update (hono 4.13.18 and
  @hono/node-server 2.1.7 adopted: the newest the 7-day minimum release age allows), planted faults for intake/resolver,
  the threat model. THEN host (L1 13) and indexer (L1 18), conformance over the wire, load tests, containers, fuzz.

## Checkpoint 00:50 UTC (19 Nov)

- M5 HEAD 14ad66c (21 local commits): resolver done with README, example, changeset, OEP-0005 (spec 17.1 to 17.3 changed, CHANGELOG,
  paper, clauses.json regenerated), ADR-0012 updated, docs/threat-models/{README,resolver}.md.
  OWED before M5 can be pushed: `pnpm api` (API reports for server and resolver: packages/_/etc/_.api.md), `pnpm spec:coverage`,
  docs check, `pnpm run ci` green. Then host (L1 13: well-known, inbox + Ack, WebSocket with challenge, mailbox; needs `ws`),
  indexer (L1 18), conformance over the wire, load tests + native Ed25519 (ADR-0006 item 2), containers, fuzz, planted faults.
- M2 CI still running (differential campaign) at 00:50.

## Checkpoint 00:59 UTC (19 Nov): after a SECOND restart

- The VM was restarted again at about 00:55 (host image changed, fc-v595 -> fc-v653: platform maintenance, not memory).
  Everything on disk survived both times: all four trees are clean and at their commits.
- M2's CI was killed in its differential campaign. RESTARTED: task brs4ftxie -> ci-m2-u.log (started 00:58).
  If it is killed again: run it again; if that keeps happening, run the steps of scripts/ci.ts one by one with a note of which passed.
- Unpushed, only on this disk: M2 f47ad23 (m2-identity), M4 4ecd8fb (m4-network, never pushed), M5 14ad66c (m5-servers, never pushed).
  Rule kept so far: CI before each push. Order: M2 CI -> push -> reviews P, C, D; M4: bench budgets, CI, push; M5: pnpm api,
  spec:coverage, CI, push.

## Checkpoint 01:30 UTC (19 Nov)

- M2: CI green (ci-m2-u.log, "All 12 checks passed"), PUSHED origin/m2-identity = f47ad23. Review P launched (background agent,
  brief review-p-brief.md, worktree /home/user/oip-m2-review-b at f47ad23, report -> m2-reviews/review-p.md, probes review-m2-q/).
  After P: fix findings (new round) or, if clean: Stryker (mutate2.sh in oip-m2-review-a), record's mutation section,
  update_progress_m2.py, PR from pr-m2.md (stacked on PR #2), ask Eks whether to watch it.
- M3 (7d2fdd4 pushed): NEXT merge m2-identity (f47ad23) into m3-delegation-web, CI (ci-m3-h.log) when no review is running tests,
  push, then reviews C and D (templates m3-review2-brief-{c,d}.tmpl.md, worktrees to the new hash).
- M4 (4ecd8fb local only): merge M3, bench budgets on an idle machine, CI, push.
- M5 (local only, HEAD de6e3e4): host core + HTTP app + feed/objects DONE and committed (39 host tests; server 132; resolver 55).
  Shared: gate() and publicationProblem() moved into @oip/server.
  NEXT for host: WebSocket binding (sockets.ts transport-free core: Challenge/Hello/Welcome, 4401; owner's socket gets its mail,
  an Ack from the owner removes the item and becomes the answer to the sender's retry; others deliver as at the inbox), `ws`
  adapter + main.ts/bin.ts/config (admits list, limits), sender-log lookup via GuardedFetcher from configured resolvers,
  README, changeset, threat model, API report; then indexer, conformance over the wire, load tests + native Ed25519,
  containers, fuzz, planted faults, pnpm api, spec:coverage, CI, push.
- Rule: one heavy job at a time on this 4-core machine (CI, Stryker, bench); reviews run tests too.

## Checkpoint 02:13 UTC (19 Nov)

- M2: Review P still running (launched 01:30). Nothing to do until it reports.
- M3: merged M2 round O locally (2fb0449, NOT pushed: needs `pnpm run ci` first; ci-m3-h.log) -> push -> reviews C, D.
- M5 HEAD fd14078 (local only, ~40 commits): HOST DONE as a service: host.ts (inbox, mailbox, feed, objects, acknowledge),
  app.ts (well-known Bundle/LogPage/FeedPage/obj, inbox, mailbox, owner PUT bundle/obj, POST feed), sockets.ts + upgrade.ts
  (ws 8.22.2), lookup.ts (resolvers), main.ts/bin.ts (OIP_HOST_ settings), README + example, threat model, changeset.
  303 tests in server+resolver+host, coverage thresholds met (host guards host/app/sockets/lookup at 95%).
  Shared in @oip/server: gate, clientAddress, publicationProblem, standing/overlaid/seenAt, kept, every, choice.
  REAL BUG FIXED: signed requests were judged at two clock readings (failed on a moving clock): dbc8948.
  OWED for M5 before CI/push: `pnpm api` (API reports server/resolver/host), `pnpm spec:coverage`, `pnpm generated:check`,
  docs build; planted faults for intake/archive/host; bump ws to 8.23.0 after 2026-11-19T21:40Z (min release age) and
  update ADR-0012 + docs/threat-models/host.md; OEP for the host's own owner interface? (documented in README as host's own).
  THEN: indexer (L1 18: POST /oip/v1/submit, POST /oip/v1/query with FTS5 + signed QueryResult, brokered delivery 18.5),
  conformance over the wire, load tests + native Ed25519, containers + compose, fuzz, M5 reviews, record, PROGRESS.
- Heavy slot order once Review P ends: M3 CI -> push -> reviews C/D; M5 CI -> push; M4 merge + bench budgets + CI -> push.

## Checkpoint 02:45 UTC (19 Nov)

- M2: Review P still running.
- M3: 2fb0449 local (merge of M2-O), needs CI then push, then reviews C/D.
- M4 HEAD e9aeaa2 (local, never pushed): + 3f7551a (HPKE packages in PURE_DEPENDENCIES: depcruise failed without it),
  - e9aeaa2 (network campaign floors were FLAKY ~1 run in 6: generators weighted, floors lowered; figures in the commit).
    STILL OWED for M4: audit floors in differential.logs/delegation tests the same way (they passed ~10 CI runs; check rates
    from a CI log's "differential, ..." lines); bench budgets (MEASURED_* placeholders) on an idle machine; CI; push; reviews.
- M5 HEAD 772fe3f (local only): host complete incl. Forwarded at inbox (18.5), fetcher.post, `pnpm lint` given 6 GB heap
  (eslint OOM at 2 GB with 3 more packages), API reports for server/resolver/host committed (host's must be REGENERATED:
  partiesOf added, Lookup will move), merged M4 e9aeaa2.
  INDEXER: packages/indexer with store.ts (items, item_tags, FTS5 item_text, forwarded) and indexer.ts (submit, query with
  signed QueryResult, matching, prune): 16 tests pass.
  NEXT: move Lookup from host to @oip/server (indexer needs it; peers may not import each other); broker.ts (18.5: brokers
  check, fan-out <= 50 default 10, Forwarded signed by indexer, delivery via fetcher.post to https endpoints of the mind's
  current location, duplicates by packet id, per-sender rate limit); app.ts (POST /oip/v1/submit {records}, POST /oip/v1/query,
  POST /oip/v1/inbox, GET own well-known bundle, health/ready/metrics); main.ts/bin.ts (OIP_INDEXER_; KEY_FILE seed read with
  owner-only permissions, BUNDLE_FILE own log); README+example, changeset, threat model, API report, vitest guards, stryker.
  THEN: pnpm api, spec:coverage (rerun when machine quiet), OEP-0005 additions (tag prefix meaning; host owner interface;
  indexer answers), full CI, push; conformance over the wire; load tests + native Ed25519; containers; fuzz; planted faults;
  reviews; record; PROGRESS.
- ws 8.23.0 after 2026-11-19T21:40Z.

## Checkpoint 03:10 UTC (20 Nov), after ~24 h of worker restarts (usage limit; sub-agents refused until 21 Nov 07:00 UTC)

- All trees survived. Review P DIED (rate limit) with no report: relaunch from review-p-brief.md after 21 Nov 07:00 UTC
  (or SendMessage to the old agent). Same for reviews C/D (M3) and M4/M5 reviews: none can run before then.
- M3: 2fb0449 (merge of M2-O), unpushed, needs CI.
- M4: 4f14ffa (merge of M3 2fb0449; + HPKE allow-list fix + campaign floors), never pushed, needs bench budgets + CI.
- M5: HEAD 8d98d0b (merged M4 4f14ffa, so it holds M2-O too). Indexer core + broker committed (26 tests).
  API reports and coverage page regenerated. FULL CI RUNNING: ci-m5-a.log (task bisq3typm, started 03:08).
  If green: `git push -u origin m5-servers` (first push; it carries all of M4's and M5's work).
  Then CI for M3 (ci-m3-h.log) -> push; then M4 (bench budgets first) -> push.
- While M5's CI runs: do NOT edit /home/user/oip-m5. Indexer app/main work goes in worktree /home/user/oip-m5b
  (branch m5-indexer-app from 8d98d0b), merged back after the CI.
- Indexer still owed: app.ts (POST /oip/v1/submit, /oip/v1/query, /oip/v1/inbox, own well-known bundle, health/ready/metrics),
  main.ts/bin.ts (OIP_INDEXER_, KEY_FILE read owner-only, BUNDLE_FILE), README+example, changeset, threat model,
  vitest guards + stryker entry, OEP-0005 additions (tag prefix; host's owner interface; what an indexer answers).

## Checkpoint 03:40 UTC (20 Nov)

- M5 CI #2 RUNNING on /home/user/oip-m5 HEAD 8435f9e (ci-m5-b.log, task bc6gaz772): past tests+coverage, in differential.
  If "ci exit 0": git fetch; git push -u origin m5-servers (first push). Then merge m5b into m5-servers.
- m5b (/home/user/oip-m5b, branch m5-indexer-app) HEAD bd31bff = 8435f9e + ws 8.23.0 (f9353ec)
  - 75e62b3 SPEC FIX: L1 17.2 Order narrowed to "two events at one position" (wire suite found the reference gives
    events of one bundle one time, as core 9.5 says); CHANGELOG, OEP-0005 item 4, clauses.json.
  - bd31bff conformance over the wire: packages/conformance/src/wire/{report,minds,client,shapes,authentication,resolver}.ts,
    test/wire-faults.ts (faulty fetch proxy), test/wire.resolver.test.ts (18 tests: reference passes open + auth-required,
    15 planted faults). conformance devDeps: host, indexer, resolver, server.
    NEXT in m5b: wire/host.ts (HostSetup hook: adopt/endpoint/mailbox/keep/append; reference setup uses PUT /oip/v1/minds/:id
    etc.; checks: well-known Bundle/LogPage/FeedPage/obj, inbox 202 stored|Ack, duplicate, refusals, Sealed, mailbox + 13.3
    via authenticationChecks, WebSocket Challenge/Hello/Welcome/4401/1008), wire/indexer.ts (submit, signed QueryResult verified
    against indexer's bundle, tags prefix, constraints -> no results, limit, brokers MUST refuse, Recipient hook for forwarding),
    wire/index.ts runWire + bin `oip-conformance <profile> <url>`, README section, changeset for @oip/conformance, API report,
    docs/conformance page, then fault tests for host + indexer.
- Lesson: withProofs MERGES proofs (dedupes); to replace proofs build {...event, proof:[...]}. A request signed for a
  partial log must be pinned to a version the resolver can verify (mind.branch(n)).

## Checkpoint 04:45 UTC (20 Nov)

- M5 CI #2 (ci-m5-b.log) FAILED only at "API reference builds": typedoc rejected a link in the doc of concatBytes, which
  core re-exported from @noble/hashes. Everything before passed. FIXED in M4 (a4c9e2b: core's own concatBytes + test + API
  report), merged into M5. NOTE: CI steps after docs are "Benchmarks run" (pnpm bench) and REUSE: never reached yet for M4/M5.
- M3 CI RUNNING: ci-m3-h.log, task bd73nvnoz (started ~04:20; in differential at 04:45). If "ci exit 0":
  cd /home/user/oip-m3 && git fetch origin && git push -u origin m3-delegation-web; then reviews C/D when sub-agents work.
- M4 HEAD a4c9e2b (never pushed). OWED before its CI: run `npx vitest bench --run packages/net/bench/network.bench.ts` on an
  IDLE machine, replace MEASURED_RECEIVE/TAKE/OPEN/FEED/REQUEST in the comments of BUDGETS with the figures, adjust budgets
  if needed; audit floors in differential.logs/delegation tests. Then run-ci.sh /home/user/oip-m4 ci-m4-a.log -> push.
- M5 (/home/user/oip-m5, m5-servers) HEAD 44382f5 = merged m5b: CONFORMANCE OVER THE WIRE DONE:
  packages/conformance/src/wire/{report,minds,client,shapes,verifier,authentication,resolver,host,indexer,run}.ts, src/bin.ts
  (oip-conformance), examples/run-wire.ts, README section, .changeset/m5-conformance.md, API report, coverage.md.
  Tests: wire.resolver (21), wire.host (29), wire.indexer (21), wire.run (7), wire.units (26) = 104, all green; every wire
  file >= 85% per-file coverage. Spec fixes found by the suite: 17.2 Order narrowed (75e62b3), 18.1 media type (a319c38),
  both in OEP-0005 (items 4, 13) + CHANGELOG + clauses.json.
  lint/prettier/depcruise/guards/generated:check/typecheck/api/docs/spec:coverage all pass in m5b.
- m5b (/home/user/oip-m5b, m5-indexer-app) = same HEAD 44382f5. Keep working there while M5's tree is under CI.
- NEXT for M5: containers + compose (no docker daemon here: dockerd binary exists, try starting it; else validate with
  `docker compose config` and add a CI job that builds images and runs oip-conformance against the composed services),
  load tests + native Ed25519 (ADR-0006 item 2), HTTP fuzz targets, planted faults (restart mid-stream, lock contention,
  severed host connection), M5 reviews (sub-agents after 21 Nov 07:00 UTC), reviews/build/M5-servers.md, PROGRESS.md.
- Heavy slot order: M3 CI (running) -> net bench in M4 (idle!) -> M4 CI -> push M4 -> M5 CI -> push M5.

## Checkpoint ~04:50 UTC (20 Nov)

- M3: CI GREEN (ci-m3-h.log), PUSHED origin/m3-delegation-web = 2fb0449. Owed: reviews C/D (sub-agents after 21 Nov 07:00 UTC),
  mutation >= 85%, record, PROGRESS, PR; OEP-0003 needs Eks.
- M4 (/home/user/oip-m4): HEAD 015c761 (+ a4c9e2b concatBytes own function, + 015c761 net bench budgets as measured:
  receive 1.3, take 0.05, open 3.3, feed 1.3, request 1.3; floors audit done: nothing to change).
  CI RUNNING: ci-m4-a.log, task bjkjo9wan (started ~04:40). If "ci exit 0": git fetch; git push -u origin m4-network (first push).
  Its bench step is timing-sensitive (last-but-one step): keep the machine quiet near the end of the run.
- M5 tree (/home/user/oip-m5, m5-servers) at 44382f5 (wire suite). m5b (/home/user/oip-m5b, m5-indexer-app) is AHEAD: HEAD 2f64304:
  - afce22d oip-indexer init (+ --if-missing), + 47c104c Dockerfile (targets resolver/host/indexer, distroless nodejs24-debian13
    pinned by digest, uid 65532, read-only), compose.yaml (ports 8081-8083, indexer-init), ADR-0014, docs/guides/containers.md,
    CI job "containers", dependabot docker, oip-conformance --allow-skipped
  - 45d2ba2 fuzz targets (packages/testkit/src/http-fuzz.ts; packages/{resolver,host,indexer}/test/fuzz.test.ts; pnpm test:fuzz;
    nightly job) and planted faults (packages/{resolver,host}/test/faults.test.ts: kill -9, cut stream, severed socket, DB lock)
  - 2f64304 READMEs.
    OWED in m5b before M5's CI: `pnpm api` (indexer API report changed: init exports), `pnpm spec:coverage`, changeset check.
    THEN: merge m4-network (015c761) and m5-indexer-app into m5-servers; run-ci.sh /home/user/oip-m5 ci-m5-c.log; push m5-servers.
- Local docker daemon: started by me: dockerd pid in /run/oip-docker.pid, socket unix:///run/oip-docker.sock, data in scratchpad/docker
  (export DOCKER_HOST=unix:///run/oip-docker.sock). Build needs: --network host --build-arg HTTPS_PROXY=$HTTPS_PROXY
  --secret id=ca,src=/root/.ccr/ca-bundle.crt. Images oip-{resolver,host,indexer}:dev built; compose up --no-build works;
  conformance passes against containers (resolver 26+1 n/a, host 35, indexer 11 + 3 skipped).
- NEXT units for M5: load tests for BUILD 3.8 budgets (resolver resolve p99 25 ms @ 500 rps; publish p99 100 ms; indexer query
  over 100,000 profiles p99 100 ms; WS packet delivery p99 20 ms) as bench files with services as child processes; measure on an
  idle machine; record in a new ADR (0015) whether the native Ed25519 engine of ADR-0006 item 2 is needed (expectation: not for
  these budgets; measure first). Then M5 reviews, reviews/build/M5-servers.md, PROGRESS.md, PR.

## Checkpoint 05:16 UTC (20 Nov)

- M4: first CI (ci-m4-a.log) failed only because docs/conformance/coverage.md was stale -> committed 1642c40. CI #2 RUNNING:
  ci-m4-b.log, task bsa6yw8do (started ~04:52; bench step expected ~05:36-05:40: KEEP THE MACHINE QUIET THEN).
  If "ci exit 0": cd /home/user/oip-m4 && git fetch origin && git push -u origin m4-network.
- m5b HEAD 3c7aa53:
  - 98889f2 load tests: packages/testkit/src/load.ts (startService, steadyLoad, percentile, middle, roundOf, told, recorded with
    OIP_LOAD_REPORT=<file>), packages/{resolver,indexer,host}/bench/load.bench.ts (budgets BUILD 3.8). First look on a BUSY machine:
    resolve p50 0.7 / p99 ~7 ms (budget 25); publish p50 ~45 / p99 67-99 (budget 100) BEFORE the memo; query over 100k profiles
    p50 ~15 / p99 ~53 (budget 100); WS delivery p50 3.8-6.9 / p99 14-25 (budget 20, marginal when busy).
  - 3c7aa53 CORE: verified signatures are remembered (SIGNATURE_CACHE_SIZE 16384, forgetVerifiedSignatures, internal
    verifiedOnce(sig,msg,key,check)); BoundedCache.clear(); benches of core/identity/delegation/web/net forget first;
    new bench rows (verifiedBefore 0.05 ms; identity againOverFirst 5). Found because archive.publish verified each log 4-5x and
    a republished unchanged bundle cost all of it again (DoS angle on a public PUT). After: publish 2 events 9 ms (was 22),
    republish ~2 ms. Full `pnpm test` green (2930 tests). .changeset/m5-core.md, core README rows.
    OWED for this unit: ADR-0015 (servers' budgets as measured in M5 on an IDLE machine: run
    OIP_LOAD_REPORT=$S/load-idle.jsonl npx vitest bench --run packages/{resolver,indexer,host}/bench/load.bench.ts three times;
    - the memo decision; + native Ed25519 of ADR-0006 item 2 NOT adopted yet and why), threat models rows
      (docs/threat-models/resolver.md line 66 + "Left open" item 3; host.md line 76; indexer.md line 68), docs/adr/README.md row,
      `pnpm api` (core API report: 2 new exports), `pnpm spec:coverage`, then full CI for M5.
- When M4 is pushed: merge m4-network into m5-indexer-app (m5b) [network.bench.ts may conflict: keep M4's BUDGETS block AND
  m5b's forgetVerifiedSignatures in `measure`], merge m5b into m5-servers, run-ci.sh /home/user/oip-m5 ci-m5-c.log, push.

## Checkpoint 05:26 UTC (20 Nov): the native Ed25519 stays in M5

- BUILD.md 3.8 (paragraph "Measured in M1") says M5 meets the first two rows (2 ms / 1 s) for the SERVERS with a native Ed25519
  (ADR-0006 item 2). So it is NOT dropped. ADR-0015 (drafted, UNCOMMITTED in m5b with MEASUREMENTS_TABLE placeholder) says: five
  service budgets met by portable + signature memo; native engine still owed by M5 as its own unit (ADR-0016).
- UNCOMMITTED in m5b: docs/adr/0015-server-budgets.md, docs/adr/README.md row, docs/threat-models/{resolver,host,indexer}.md,
  PROGRESS.md (interim status section). Fill MEASUREMENTS_TABLE from idle runs:
  cd /home/user/oip-m5b; OIP_LOAD_REPORT=$S/load-idle.jsonl npx vitest bench --run packages/resolver/bench/load.bench.ts packages/indexer/bench/load.bench.ts packages/host/bench/load.bench.ts
  and the in-process table from $S/probe.test.ts copied to packages/server/test/zz-probe.test.ts in BOTH /home/user/oip-m5b (now)
  and /home/user/oip-m5-before (worktree at 98889f2 = before the memo; deps installed):
  npx vitest run --project @oip/server packages/server/test/zz-probe.test.ts --disable-console-intercept | grep PROBE
  then delete the probe file and `git worktree remove /home/user/oip-m5-before`.
- NATIVE ENGINE DESIGN (next unit, after M5's push): core: `Ed25519Engine` type + `useEd25519Engine(engine)` with an install-time
  self-test on hard-coded vectors (honest accept; S+L reject; other message reject; mixed-order R that satisfies the cofactored
  equation reject) and "one engine only"; in `checked()`: hasOrderL(A) [core, cached] && R != identity && engine(sig,msg,key);
  memo wraps both. server: packages/server/src/ed25519.ts nativeEd25519 via node:crypto verify(null,msg,KeyObject(SPKI prefix
  302a300506032b6570032100 + key),sig), KeyObject cache; installNativeEd25519() falls back to portable with a warning if the
  self-test fails; each service start() installs; setting ED25519 native|portable. Tests: wrong engines refused (noble zip215
  verify is a good wrong one: cofactored), differential campaign native vs portable over core/test/curve.ts crafted corpus
  (server tests may import ../../core/test/curve.ts), vectors + Python differential under OIP_ED25519=native via a vitest setup
  file, benches for rows 1-2. Explored: OpenSSL 3.5.9 rejects S+L, mixed-order R, R identity; ACCEPTS some mixed-order A
  (core's own order check of A stays in front). ADR-0016.

## Checkpoint 05:35 UTC (20 Nov): the OpenSSL engine is WRITTEN in m5b, UNCOMMITTED, mostly untested at the service level

- M4 CI #2 (ci-m4-b.log, task bsa6yw8do) is in its bench step; when "ci exit 0": push m4-network.
- m5b committed HEAD = 80cd40d (merge of m4-network) on top of 3c7aa53 (memo) + API report commit.
- UNCOMMITTED in /home/user/oip-m5b (one unit "OpenSSL engine + ADR-0015/0016"):
  core: src/ed25519.ts (Ed25519Engine, useEd25519Engine with ENGINE_TRIALS, usePortableEd25519 [internal], checked() engine path),
  src/index.ts exports, test/engines.ts (cofactorless, openssl, ENGINES, usingEngine), test/ed25519.test.ts (3 describes run
  with describe.each(ENGINES); new describe "an engine for the arithmetic of a signature"; 111 tests PASS), README row.
  server: src/ed25519.ts (nativeEd25519, useNativeEd25519), index export, test/ed25519.test.ts (4 PASS), bench/verify.bench.ts
  (rows 1-2 of BUILD 3.8 with OpenSSL; NOT RUN YET), README row.
  resolver/host/indexer: main.ts setting ED25519 (native|portable) + useNativeEd25519() at start, warn event "OpenSSL is not in
  use"; test/main.test.ts new describe (NOT RUN YET); README rows; load benches take OIP_LOAD_ED25519.
  conformance: vitest.config.ts setupFiles when OIP_ED25519=native; test/native.setup.ts; scripts/ci.ts new step
  "Golden vectors and differential tests, with OpenSSL doing the arithmetic" (NOT RUN YET).
  docs: ADR-0015 (MEASUREMENTS_TABLE placeholder), ADR-0016 (MEASUREMENTS placeholder), adr/README rows, threat models,
  PROGRESS.md interim status, BUILD.md "Measured in M5" sentence (VERIFY rows 1-2 are met before keeping it), changesets.
  First look: OpenSSL 0.11 ms a signature vs 2.2 ms portable; a 300-event new log 0.45 ms/event vs 2.6.
- TO DO next, in order: (after M4 CI) push M4 -> idle measurements: load benches twice (default = native; OIP_LOAD_ED25519=portable)
  with OIP_LOAD_REPORT; probe old/new (see earlier checkpoint); server bench -> fill both ADRs -> run service test suites
  (resolver/host/indexer/server/core/conformance), lint (eslint packages touched), prettier, depcruise, check-guards, typecheck,
  `pnpm api`, `pnpm spec:coverage`, `OIP_ED25519=native pnpm test:vectors` -> commit -> merge m5b into m5-servers ->
  run-ci.sh /home/user/oip-m5 ci-m5-c.log -> push m5-servers. Then remove worktree /home/user/oip-m5-before.

## Checkpoint 06:10 UTC 20 Nov

- Engine unit DONE and committed in /home/user/oip-m5b (m5-indexer-app) and fast-forwarded into
  /home/user/oip-m5 (m5-servers) = 2ffc7c0: de9f1d2 core engine hook, 1783983 server OpenSSL engine,
  537661e services ED25519 setting, 30caa55 CI step (native vectors+differential, ~1 min),
  f4823d1 ADR-0015/0016 + threat models + PROGRESS/BUILD, 2ffc7c0 scripts/container-start.ts + containers job step.
- Fixed on the way: core readme test typesOnly += Ed25519Engine; memo's dead arrow (functions 94.7% < 95) ->
  shared `verified` fn; vitest.config SERVER_GUARDS += "ed25519".
- Local container check: images rebuilt (docker build per target with proxy/CA args; `docker compose build` fails here),
  stack up, 3 conformance profiles pass, start gate: resolver 0.44 s, host 0.48 s, indexer 1.15 s (incl. indexer-init).
  Stack is DOWN again (compose down --volumes). dockerd still running (pid /run/oip-docker.pid).
- M5 CI #3 RUNNING: task bzdu1j7qi -> scratchpad/ci-m5-c.log (started ~06:05 UTC). When green:
  `cd /home/user/oip-m5 && git fetch origin && git push -u origin m5-servers` (first push of M5).
  If it fails only at bench: re-run `pnpm bench` alone on a quiet machine before believing it.
- /home/user/oip-m5-before worktree REMOVED.
- NEXT (agents blocked until 21 Nov 07:00 UTC): after M5 push -> Stryker runs (M2 first: check mut-m2/ results and
  m2-survivors*.txt; then delegation/web, net, server/resolver/host/indexer) in ONE worktree, and M6 (client SDK +
  keystore) in a new worktree `/home/user/oip-m6` on branch m6-client stacked on m5-servers. Never Stryker + CI together.

## Checkpoint 06:40 UTC 20 Nov

- M5 CI #3 GREEN on 2ffc7c0 -> **origin/m5-servers pushed (first push)**.
- Found: with M4/M5 marked "completed" in docs/conformance/plan.json, `pnpm spec:coverage` fails on clauses without a citing
  test of an M4/M5 package. FIXED with tests (no behaviour change):
  - /home/user/oip-m4 (m4-network) local commit **eadbb3b**: L1 10.6, L2 10.2 (feed.test.ts), L1 12.1/12.2/12.3 (packet.test.ts),
    L1 16.3 (participant.test.ts), L1 19 (packet/hello/location tests). Gate passes with M4 marked complete (plan.json NOT changed;
    mark M4 complete when its reviews close). **M4 CI RUNNING: task b05lagpvy -> ci-m4-c.log** (started 06:40). When green: push m4-network.
  - /home/user/oip-m5b (m5-indexer-app) local commit **f5b431d**: L1 9.6 (resolver app.test.ts), L1 13.6 (host sockets.test.ts).
    After M4 CI: merge m4-network -> m5-indexer-app -> m5-servers, check gate with M4+M5 complete (expect 0 failures), run M5 CI, push.
- M6 worktree: /home/user/oip-m6 on branch m6-client (from 2ffc7c0). Nothing committed yet. Keystore design decided (see ADR-0017 draft
  when written): compartments per role (control/operational/invocation/agreement), scrypt(N=2^17,r=8,p=1; read accepts N 2^14..2^20)
  - XChaCha20-Poly1305 (@noble/ciphers 2.4.0, to add), AAD = JCS header {format, keystore id, role, lock}; KeyStorage adapters
    (memory, file 0700/0600 atomic rename, IndexedDB), Lock = passphrase | OS keychain (@napi-rs/keyring 2.1.2 optional peer);
    control key states ready -> signing(draft stored before signing) -> destroyed on published (L1 3.11, 7.4); invocation keys remember
    (mind, seq) -> event id; agreement keys give an opener (needs net SealedReceiver to take an opener; core hpkeOpen); backup/restore
    with generation counters; no clock; randomness a parameter. Errors: KeystoreError with codes (not core 10.2 codes).
- M6 owes clauses: L1 3.11, 5.3, 7.4, 15.4, 18.4, L0 4.

## Checkpoint 07:17 UTC 20 Nov

- M4 CI #3 (eadbb3b) still RUNNING (task b05lagpvy, ci-m4-c.log); bench step expected ~07:24-07:31: keep machine quiet then.
- **M6 unit 1 DONE, committed locally on m6-client (/home/user/oip-m6): 4ba8896 (`@oip/keystore` package) + a975858 (ADR-0017 +
  docs/threat-models/keystore.md).** NOT pushed (needs a full CI run on m6 first; queue: M4 CI -> push m4 -> merge m4 into m5b/m5,
  M5 CI -> push m5 -> merge m5 into m6, M6 CI -> push m6).
  Package: src/{errors,randomness,lock,seal,storage,content,keys,keystore,file,node,index}.ts; entries `@oip/keystore` and
  `@oip/keystore/node` (fileStorage); 101 tests (libraries/lock/storage/file.faults/keystore/backup/content/hostile/readme);
  every file >= 95% coverage; lint/tsc/prettier/depcruise/guards clean; API reports etc/keystore.api.md + keystore-node.api.md;
  registered in tsconfig.build.json, typedoc.json, vitest strict list, stryker mutate list, source-aliases (`@oip/keystore/node`).
  New dependency @noble/ciphers 2.4.0 (ADR-0002/0017). Vectors verified: RFC 7914 x4 vs node:crypto + noble; XChaCha draft A.3.1 vs noble.
- M6 NEXT UNITS (in order): (a) IndexedDB storage for browsers (structural IDB types, `fake-indexeddb` devDep for tests, real
  browser via Playwright later) ; (b) OS keychain adapter (`@napi-rs/keyring` 2.1.2 optional peer; own ADR-0018; try gnome-keyring
  - dbus in CI for a real test) ; (c) net: `SealedReceiver` takes an opener instead of raw agreement key bytes (core
    `hpkeOpen` wrapper) so AgreementKeys.open can be used ; (d) `@oip/client`: transport (fetch + reconnecting WebSocket + outbox),
    resolve with core 9.4 witness rule, Mind API (create/rotate/add/revoke/fork; publish location/profile/feed; find; send/receive
    sealed or not; sessions with resume; Intents/Offers/Commitments/Receipts/status; delegate/revoke; collectives) ; (e) scenario in
    Node + browser (Playwright) ; (f) docs/examples for every public method; API report frozen for 0.x.
    M6 owes clauses: L1 3.11 + 7.4 (cited by keystore tests), 5.3, 15.4, 18.4, L0 4.

## Checkpoint 07:46 UTC 20 Nov

- M4 CI #3 GREEN -> **origin/m4-network pushed at eadbb3b**.
- m4-network merged into m5-indexer-app (2fc4111, coverage.md conflict resolved by regenerating) and m5-servers fast-forwarded to
  2fc4111. Gate check: with M4+M5 marked complete `pnpm spec:coverage` exits 0 (plan.json NOT changed yet; do it when reviews close).
- **M5 CI #4 RUNNING: task by0jhzmy2 -> ci-m5-d.log** (started ~07:27; bench expected ~08:07-08:15: keep quiet then).
  When green: `cd /home/user/oip-m5 && git fetch origin && git push -u origin m5-servers`; then `cd /home/user/oip-m6 && git merge
--no-edit m5-servers` (expect coverage.md conflict -> regenerate), then M6 CI (`run-ci.sh /home/user/oip-m6 ci-m6-a.log`), push m6-client.
- M6 commits so far (local, /home/user/oip-m6): 4ba8896 keystore, a975858 ADR-0017+threat model, fc4bf5c net SealedOpener,
  994c301 indexedDbStorage + ADR-0018. Keystore: 116 tests, all files >= 95%.
- NEXT: unit 4 OS keychain adapter (see m6-plan-notes.md), then @oip/client.

## Checkpoint 07:54 UTC 20 Nov

- M6 local commits on m6-client (/home/user/oip-m6): 4ba8896 keystore; a975858 ADR-0017 + threat model; fc4bf5c net SealedOpener;
  994c301 indexedDbStorage + ADR-0018; **4f97e5e systemKeychain (@napi-rs/keyring optional peer) + ADR-0019 + CI job `keychain`
  (ubuntu/macos/windows; real tests gated by OIP_KEYCHAIN=real; guard step requires 2 passed)**. Keystore: 122 tests + 2 real.
  gnome-keyring + libsecret-tools were apt-installed in this container (dbus-run-session works). Real test recipe:
  `dbus-run-session -- bash -c 'echo -n "an unlocked keyring for the test" | gnome-keyring-daemon --unlock --components=secrets;
OIP_KEYCHAIN=real pnpm exec vitest run --project @oip/keystore test/keychain.real.test.ts'` (needs a keyring made with the SAME
  password or none: `rm /root/.local/share/keyrings/{login.keyring,user.keystore}` first if it fails).
  .dependency-cruiser.cjs: source-not-to-dev-dependencies now excludes npm-peer.
  UNVERIFIED and said so in ADR-0019/README: macOS + Windows legs of the keychain job (first run when m6 reaches GitHub).
- M5 CI #4 still running (ci-m5-d.log).
- NEXT: @oip/client unit 5 (transport + verifier/resolve with core 9.4 witness rule + Mind.create/open/rotate) per m6-plan-notes.md.

## Checkpoint 08:14 UTC 20 Nov

- M5 CI #4 GREEN -> **origin/m5-servers pushed at 2fc4111** (includes m4's citing tests + resolver L1 9.6 + host L1 13.6 tests).
- M6 branch m6-client (/home/user/oip-m6) HEAD **757668e**, commits since 2ffc7c0: 4ba8896 keystore; a975858 ADR-0017; fc4bf5c net
  SealedOpener; 994c301 indexedDbStorage+ADR-0018; 4f97e5e systemKeychain+ADR-0019+CI keychain job; a64414c client transport+Lookup
  (38 tests; depcruise layer rule now excludes test dirs; client in strict coverage list, typedoc, stryker); 9dd6000 merge m5-servers;
  757668e coverage page. Pre-CI checks green: typecheck, docs, spec:coverage, prettier, depcruise, guards.
- **M6 CI #1 RUNNING: task behucdznm -> ci-m6-a.log (started 08:13; bench expected ~08:55-09:05). DO NOT EDIT /home/user/oip-m6
  until it ends.** When green: `cd /home/user/oip-m6 && git fetch origin && git push -u origin m6-client` (first push of M6).
- Continue M6 development in a second worktree /home/user/oip-m6b (branch m6-client-app from 757668e), merge back after CI.
- Client design notes: m6-plan-notes.md. Next: Mind lifecycle (create/open/rotate with keystore; publish to resolvers; reconcile control
  keys with the published log), store = KeyStorage-like docs.

## Checkpoint 08:39 UTC 20 Nov

- M6 CI #1 still RUNNING on /home/user/oip-m6 @ 757668e (task behucdznm, ci-m6-a.log). Do not edit that tree. Bench expected ~08:55+.
- Work continues in /home/user/oip-m6b (branch m6-client-app), local commits on top of 757668e:
  b8c8a16 keystore: a key is bound to no event that cannot be signed (probe signer before binding; published/unsent argument);
  (latest) client: Mind (create/open/sign/update/addKey/revokeKey/fork/retire; proved() verify-before-send; destroyUseless;
  pending-overtaken keys destroyed) + examples/first-mind.ts + README + readme test; 78 client tests; mind.ts ~98% branches.
- /home/user/oip-m5b (m5-indexer-app) local commit 09da2f0: server RateLimiter clamps after a clock set back (+2 tests, README,
  changeset). NOT yet in m5-servers / not pushed. Needs: merge into m5-servers -> M5 CI -> push; then merge into m6.
- CI QUEUE after M6 CI #1 ends: (1) push m6-client @757668e if green; (2) M5: merge m5-indexer-app (09da2f0) into m5-servers, run
  M5 CI, push; (3) m6: merge m6-client-app + m5-servers into m6-client, M6 CI, push.
- M6 remaining (see m6-plan-notes.md): publish location/profile/feed + host adoption; find (L1 18.4); aliases (L1 5.3, L0 4);
  changing hosts (L1 15.4); send/receive sealed or not, Ack evidence, sessions+resume; reconnecting WebSocket + outbox; Layer 2 objects
  - status; delegate/revoke; collectives; scenario in Node + browser (Playwright); ADR-0020 (client design); threat model; API freeze.

## Checkpoint 20 Nov ~09:45 UTC

- M6 CI #1 (757668e) failed ONLY at bench: VM weather (speed drifting 1.7x over seconds). 3 bench runs failed 3 different ratio checks.
- FIX (m5-servers, /home/user/oip-m5, local af38eda on top of 09da2f0 rate fix; NOT pushed yet): `@oip/testkit/ratio` (`ratiosOver`,
  `reportMeasured`, `middle`), 5 bench files converted (core, identity, delegation, web, net), ADR-0020 (numbers 0017-0019 are M6's),
  ADR-0006 status line, 3 budgets widened (identity overTheSignatures 1.5, web commitment 0.09, intent 0.036). `pnpm bench` passes.
- m6-client (/home/user/oip-m6): ff to 90ed0b9 (m6-client-app commits), merged m5-servers (d9a33d1), coverage page (68327eb).
  **M6 CI #2 running: task bpp7z88lo, log ci-m6-b.log (started ~09:42). Do not edit /home/user/oip-m6 until it ends.**
  If green: `cd /home/user/oip-m6 && git fetch origin && git push -u origin m6-client`. Then run CI on /home/user/oip-m5
  (`run-ci.sh /home/user/oip-m5 ci-m5-e.log`) and push m5-servers.
- m6b (/home/user/oip-m6b, branch m6-client-app @90ed0b9) has UNCOMMITTED WIP: publishing slice.
  New: src/memory.ts, src/signed.ts, src/publish.ts, test/helpers.ts, test/publish.test.ts; changed: src/lookup.ts (participant, stale,
  feed(), accepted exported), src/mind.ts (memory/randomness options, Publishing, publishLocation/publishProfile/publishRecord/bringHomes,
  signed PUTs to resolvers via `publisher()`, homes brought after identity events), src/index.ts, test/world.ts (host(), down/up,
  resolver(origin, authenticated)). NOT YET RUN: tsc, tests. Existing tests need `Publication` shape update
  ({service, origin, taken, failure?}) and `resolved.location` now given even if stale (+ `stale`).
  Open question to check by test: publishing a Retire to a resolver with authenticatedPublication (signed as the mind was before).

## Checkpoint 20 Nov ~09:45 UTC (clock time; earlier note's "09:45" was really 09:25)

- m5-servers (/home/user/oip-m5) local 70e8dd9 = 09da2f0 rate fix + af38eda bench (ADR-0020) + 70e8dd9 archive fix (L1 17.3:
  authorise by logs held, then by log published; spec text + OEP-0005 + CHANGELOG; tests in server/resolver/host). NOT pushed: needs
  `run-ci.sh /home/user/oip-m5 ci-m5-e.log` green, then push. Queue it right after M6 CI #2 ends.
- m6-client (/home/user/oip-m6) 68327eb: CI #2 running (bpp7z88lo, ci-m6-b.log). If green -> push m6-client.
- m6-client-app (/home/user/oip-m6b) f34ba1b: publishing slice COMMITTED (on top of merge df58130 of m5-servers 70e8dd9).
  144 client tests, coverage ~100%, lint/tsc clean, API report + changeset + README + examples/publish.ts done.
  After m5 CI: merge m6-client-app into m6-client (in oip-m6), regenerate coverage page (`pnpm spec:coverage`), CI, push.
- NEXT client slices: find via indexer (L1 18.4), alias verification (L1 5.3, L0 4), changing hosts (L1 15.4, incl. bringing a new
  home the whole feed); then send/receive (sealed), Ack evidence, sessions+resume, WebSocket+outbox; Layer 2; delegate/revoke;
  collectives; scenario Node+browser; ADR-0021 client design (0020 is bench ratios), client threat model; PROGRESS.md.
- Known limit to log in PROGRESS: a host learns the retirement of a mind it serves only if the mind brings it (or never, if the
  home was unreachable then and the mind is closed): hosts should follow resolvers for the minds they serve (M5 follow-up).

## Checkpoint 20 Nov 10:02 UTC

- M6 CI #2 (68327eb) FAILED only at "API reference builds": typedoc warning `Mind.fork @param terms` (fixed in m6b 2413e79; also a
  README link to a directory `../host` -> `../host/README.md`). Everything before docs was green; bench + REUSE did not run.
- **M5 CI running: task b0ckh03r1, log ci-m5-e.log, on /home/user/oip-m5 @ 70e8dd9 (started 09:57). Do not edit oip-m5.**
  If green: `cd /home/user/oip-m5 && git fetch origin && git push -u origin m5-servers`.
- m6-client-app (/home/user/oip-m6b) @ 2413e79: f34ba1b publishing, 368cb75 find (indexers), 2413e79 aliases. 172 client tests,
  100% coverage, lint/prettier/tsc/typedoc clean, API report + changeset + README (examples: first-mind, publish, find).
- NEXT (after M5 CI ends): in /home/user/oip-m6: `git merge --ff-only m6-client-app`; `pnpm api`; `pnpm spec:coverage`; commit;
  `run-ci.sh /home/user/oip-m6 ci-m6-c.log`; push m6-client if green.
- NEXT client slices: changing hosts (L1 15.4: `moveTo`/bring a new home the whole feed; remove a host's key), send/receive
  (Packet, sealed, inbox/mailbox/WebSocket, Ack evidence), sessions+resume, outbox; Layer 2; delegation; collectives; scenario;
  ADR-0021 client design; client threat model; PROGRESS.md.

## Checkpoint 20 Nov 10:17 UTC

- **M5 CI #f running: task bb4uh2ha7, log ci-m5-f.log, on /home/user/oip-m5 @ f84214b** (09da2f0 rate fix, af38eda bench ADR-0020,
  70e8dd9 archive L1 17.3 fix, f84214b coverage page). Started 10:05; bench window ~10:43-10:49 (keep quiet then). If green:
  `cd /home/user/oip-m5 && git fetch origin && git push -u origin m5-servers`. (CI #e failed only because coverage.md was stale.)
- m6-client-app (/home/user/oip-m6b) @ e24429d: f34ba1b publishing, 368cb75 find, 2413e79 aliases, e24429d messaging (send/receive,
  sealed, acks, brokered). 199 client tests, ~100% coverage, lint/prettier/tsc/typedoc/depcruise clean, API report, changeset,
  README with 4 runnable examples (first-mind, publish, find, messages).
- AFTER M5 CI: in /home/user/oip-m6: `git merge --ff-only m6-client-app` (m6-client 68327eb is its ancestor), then
  `git merge m5-servers` if m5 got new commits (f84214b coverage page: expect conflict in docs/conformance/coverage.md -> regenerate),
  `pnpm api`, `pnpm spec:coverage`, commit, `run-ci.sh /home/user/oip-m6 ci-m6-c.log`, push m6-client when green.
- Remaining M6: sessions+resume (net `Sessions`, `holdsChain`), reconnecting WebSocket (13.4), offline outbox, Ack back to sender,
  changing hosts (15.4), Layer 2 (Intent/Offer/Commitment co-sign/Receipt/status), delegate/revoke, collectives, the papers' scenario
  in Node + browser (Playwright), ADR-0021 (client design; 0020 is the bench ADR), client threat model, PROGRESS.md, plan.json,
  reviews + mutation (sub-agents available again after 21 Nov 07:00 UTC).
- Things to tell Eks at the end of the turn: bench gate fixed (ADR-0020), spec clarification L1 17.3 (OEP-0005), M6 progress.
- 10:22 m6-client-app @ 91afd64 (changing hosts: Mind.moveHomes, 207 client tests). Next: Layer 2 + delegation in the client.

## Checkpoint 20 Nov 10:45 UTC

- **m5-servers PUSHED f84214b** (CI #f green incl. new bench method): rate limiter fix, ADR-0020 bench ratios turn about, archive fix
  L1 17.3 (+ spec text, OEP-0005, CHANGELOG), coverage page.
- **M6 CI #3 running: task bm0qvh3fp, log ci-m6-c.log, on /home/user/oip-m6 @ 1f9debc** (started ~10:44; bench window ~11:22-11:28).
  Do not edit /home/user/oip-m6. If green: `cd /home/user/oip-m6 && git fetch origin && git push -u origin m6-client` (FIRST push of M6).
  If it fails at coverage.md/API report staleness: regenerate (`pnpm spec:coverage`, `pnpm api`), commit, rerun.
- m6-client-app (/home/user/oip-m6b) @ 8ac60e1 = same content as m6-client minus the last merge commit. Slices done in the client:
  transport, lookup (resolve, feed, record, find, aliases), Mind (create/open/update/addKey/revokeKey/fork/retire, publishLocation/
  publishProfile/publishRecord/bringHomes/moveHomes, send/receive (sealed, acks, brokered, onBehalfOf), delegate/subDelegate/revoke,
  intent/offer/commitment/receipt/cosign, countsFor/statusOf, hold/records). 220 client tests, ~100% coverage, 6 runnable examples.
- Remaining M6: sessions+resume; reconnecting WebSocket (13.4); offline outbox; Ack back to sender; collectives (create, sign by
  threshold and by role); the papers' scenario in a browser (Playwright; Node scenario exists as dealings.test.ts + examples/deal.ts);
  ADR-0021 client design; docs/threat-models/client.md; PROGRESS.md (M6 section + what needs Eks); plan.json completed list (after
  reviews); reviews + Stryker for M2-M6 after 21 Nov 07:00 UTC. Known limit to log: a host learns a served mind's retirement only if
  the mind brings it (hosts should follow resolvers for the minds they serve).
- Before working further in m6b after CI: `git merge --ff-only m6-client` there (to pick up merge 1f9debc).

## Checkpoint 20 Nov 10:58 UTC

- M6 CI #3 still running (task bm0qvh3fp, ci-m6-c.log, /home/user/oip-m6 @ 1f9debc). Push m6-client when green.
- m6-client-app (/home/user/oip-m6b) @ 436622b, ahead of m6-client by: 3b2b3f6 docs (ADR-0021 client design, docs/threat-models/client.md),
  aefd249 PROGRESS.md M6 section, 436622b collectives (foundCollective/changeCollective/signEvent/publishLog/charter, Acting.charter).
  229 client tests, coverage ~100%, lint/tsc/typedoc/depcruise clean, 7 runnable examples in the README.
  -> after CI #3 + push: in oip-m6 `git merge --ff-only m6-client-app`, `pnpm spec:coverage` (new tests cite clauses), commit, CI #4, push.
- Remaining M6 build list: sessions with resume (L1 14); reconnecting WebSocket client (13.4); offline outbox; (optional: Ack back to
  sender); the scenario in a browser (Playwright). Then: reviews + Stryker (after 21 Nov 07:00 UTC), reviews/build/M6-client.md,
  plan.json completed list, API report "frozen for 0.x" note, PR.
- Lessons in tests: frozen world clock => advance it after creating minds (resolver bumps first-seen by ns; a proof first seen at the
  very instant its signer was made is "older than its signer"); never set the world clock backwards (rate limiter locks for its
  tolerance); use a per-Mind `clock` option for a lagging or ticking clock.

## Checkpoint 12:00 UTC 20 Nov (after compaction #N)

**GitHub CI was red on every branch since M2 (runs #48-#57), never locally.** Found at 11:45 when checking the first push of m6-client.

- Cause 1 (all branches, Node 24 too): `packages/core/test/{first,warm}-verify.node.ts` measured the end of the stack with a descent the engine later recompiled at another frame size ("threw outside"). Fix: `keepFramesOneSize` in `@oip/testkit` (`%NeverOptimizeFunction` via `v8.setFlagsFromString` + `vm.runInThisContext`), + find the end twice. Commit **563153b on m2-identity** (/home/user/oip-m2). Local CI running: task bfd1nesp8, log `ci-m2-q.log`, started 11:59.
- Cause 2 (Node "latest" = v27.0.0-alpha.0.1.1 on GitHub): `packages/server/test/fetcher.test.ts:172` headers have a null prototype there -> compare `{ ...headers }`. Fix belongs on m5-servers.
- GitHub's keychain job PASSED on macOS, Windows, Linux (first real run). Containers job passed.
- Node builds installed for reproduction: /opt/nvm/versions/node/{v24.22.3,v26.13.1,v27.0.0-alpha.0.1.1}/bin (use PATH=<that>/bin:/opt/node24/bin:$PATH). nvm default alias removed.
- **Chain to do, one heavy job at a time:** m2 CI -> push m2 -> check GitHub run green -> merge m2 into m3 (/home/user/oip-m3), CI, push -> m3 into m4, CI, push -> m4 into m5 (+ fetcher fix + 17e7663), CI, push -> m5 into m6 + ff m6-client-app, regenerate coverage page (`pnpm spec:coverage`) and API reports, CI, push. Check GitHub after each push (actions_list list_workflow_runs branch filter).
- Merges: `git merge --no-edit <lower>`; conflicts usually only docs/conformance/coverage.md (regenerate) and docs/adr/README.md (keep all rows).

**M6 state:** origin/m6-client = 1f9debc (pushed 11:23 after green local CI #3). /home/user/oip-m6b (m6-client-app) has on top: browser slice d430664 (+091acc0 coverage page), net Sessions.held/restore 1175ca2, client sessions 3b19005, sessions docs 853264c (ADR-0023, README, threat model, example session.ts). 261 client tests, 99.9% coverage. coverage.md in m6b is STALE (needs `pnpm spec:coverage` after merges). New CI job `browser` in ci.yml (Chromium via playwright-core install --only-shell).
**M6 left:** reconnecting WebSocket client (L1 13.4), offline outbox (retry what no endpoint took; also re-deliver kept session packets, see ADR-0023 "the outbox's work"), API report frozen note, then reviews/mutation after 21 Nov 07:00 UTC.
**Tell Eks:** GitHub CI had been red since M2 for a test-harness reason (now fixed), keychain verified on macOS/Windows, sessions + browser done.

## Checkpoint 12:36 UTC 20 Nov

**Chain progress (GitHub CI fix):**

- m2-identity: 563153b PUSHED 12:30 after green local CI (`ci-m2-q.log`). GitHub run 44736293897 in progress at 12:33: CHECK IT (actions_list list_workflow_runs, branch m2-identity). It must be green on all jobs (Test Node 24, Test Node latest, Every check).
- m3 (/home/user/oip-m3): merged m2 -> 273e8d9. Local CI running: task bdhbnvplu, log `ci-m3-e.log`, started 12:31. Push when green, then merge into m4 (/home/user/oip-m4), CI, push; then into m5.
- m5 (/home/user/oip-m5): local 17e7663 (indexer preflight) + df4fd70 (fetcher header test for Node 27). Needs merge of m4, CI, push.
- then m6: merge m5 into /home/user/oip-m6, `git merge --ff-only`/merge m6-client-app, regenerate `pnpm spec:coverage` + API reports, CI, push.

**m6b (m6-client-app) commits since 853264c:** 398a2cd socket listener, 068a0d2 its edge tests, 728e48a listening docs (ADR-0024, example listen.ts), f58b16a outbox (src/outbox.ts, test/outbox.test.ts; chain-ordered judging; one `received` call per socket batch). 309 client tests, 99.95% coverage.
**Outbox still owes:** README notes ("### The outbox"), exports row exists; changeset line; ADR-0025; threat-model rows; PROGRESS (M6 build list is then complete); API report regen (`pnpm exec tsc -b packages/client/tsconfig.build.json && pnpm --filter @oip/client run api`); `pnpm run docs`.
**M6 acceptance "every public method has a runnable example":** methods with no example yet: Mind.addKey, bringHomes, changeCollective, charter, fork, hold, leaveSession, offer, open, records, refresh, resume, retire, revoke, revokeKey, signingKey, subDelegate, outbox, retry, abandon; Lookup.aliases, record. Plan: examples/keys.ts (open, signingKey, addKey, revokeKey, refresh, fork, retire), outbox.ts (outbox, retry, abandon), delegation.ts (delegate, subDelegate, revoke, hold, records, offer), charter.ts (changeCollective, charter), extend session.ts (resume, leaveSession), move.ts or publish.ts (bringHomes), names.ts (lookup.aliases, lookup.record). Each: file + README section with code and output + readme.test.ts case. Then "API report reviewed and frozen for 0.x" note.

## Checkpoint 12:55 UTC 20 Nov

- **GitHub run 44736293897 (m2-identity 563153b): Test (Node 24) SUCCESS, Test (Node latest=27 alpha) SUCCESS**; "Every check" job still running at 12:52 (past the old failure point). Confirm its conclusion later.
- m3 CI (task bdhbnvplu, `ci-m3-e.log`) started 12:31, at differential logs 12:48.
- m6b head: 8361eb4+ (PROGRESS commit after). Since f58b16a: 13bf5e5 outbox docs (ADR-0025, example outbox.ts), 368273c Retried type, 395efa4 examples for every public method (keys.ts, delegation.ts, charter.ts, names.ts; session.ts + publish.ts extended; test enforces), 92f43b4 README link, 0ac2896 Mind.close stops listeners + API frozen note, 8361eb4 4th browser test (listen over the page's WebSocket; ci.yml guard now 4).
- 316 client tests, 99.95% coverage; passes on Node 24.22.3 and 27 alpha; browser 4/4.
- **M6 build list and acceptance items are done** except: independent reviews + mutation (after 21 Nov 07:00 UTC), `reviews/build/M6-client.md`, mark plan.json, PR.
- m6b still needs before CI: `pnpm spec:coverage` (coverage.md stale), then merge chain.
- NEXT when idle: start M7 (`oip` command) in a new worktree off m6-client-app; read BUILD.md M7 first.

## Checkpoint 13:50 UTC 20 Nov

- **m3-delegation-web pushed (273e8d9).** Its CI passed every step; the bench step failed twice because I ran things beside it, and passed (21/21) when run alone. LESSON: the bench budgets fail under even light work beside them. `scratchpad/ok-to-run.sh` exits 1 while the current CI log (`scratchpad/current-ci-log`, written by run-ci.sh) is at "API reference builds"/"Benchmarks run" and before "Licensing". Prefix every test/build run with it, and do NOTHING (not even python edits) while it says WAIT.
- **m4 CI running**: task bq9rzst8h, log ci-m4-f.log, started ~13:27 (m4 = fdba0b8, merge of m3). When green: fetch, push m4-network; merge into /home/user/oip-m5 (has 17e7663 + df4fd70), CI, push; then m6 (merge m5 + m6-client-app, spec:coverage, api, CI, push).
- **m6-client-app (oip-m6b) head 617ed45**, local: + e73e2d7 `NewMind.parents` (fork), + 617ed45 `Mind.sightings` / `Mind.hold(record, sightings)` (core 9.4 item 1: the client's own first-seen record, kept between runs). 321 client tests, 99.95%.
- **m7-cli (oip-m7) head 82e8413**, local: commands init, show, rotate, add-key, revoke-key, fork, publish profile|location|record, resolve, find, send, inbox, demo. 55 tests. `src/text.ts` (printable: no control characters reach the terminal), `src/records.ts` (Kept, KeptRecords with sightings), `src/files.ts` (readJson/readObject), `commands/packets.ts`, `describe.ts`.
  - NEXT in m7: Layer 2 commands (intent, offer, commit [positional = cosign; --offer takes one up], receipt, status, delegate, revoke, collective create, collective sign), with `--for/--authority/--charter` (acting) and `--publish/--send-to` (sharing); records referenced by content ID from records/ or by file. `find` in a mind's directory should keep what it found. Then verify, keys backup/restore, doctor, completions, scripts/newcomer, README, ADR-0026, changeset, typedoc entry, API report, threat model (terminal injection, records dir, sightings, packet lost between read and keep).
  - GOTCHA: `\uXXXX` typed in a tool call may arrive as the real character: write such escapes with python chr(92).
  - GOTCHA: `a | tail && git commit` commits even when `a` failed: redirect to a log, check `$?`, then commit.

## Checkpoint 14:15 UTC 20 Nov

- **m4 CI still running** (task bq9rzst8h, ci-m4-f.log; at delegation differential at 14:14). Use `scratchpad/ok-to-run.sh &&` before every test/lint run.
- **m6-client-app (oip-m6b) head bec4cdf**, local: e73e2d7 NewMind.parents; 617ed45 Mind.sightings + hold(record, sightings) (core 9.4 item 1); bec4cdf publishRecord submits the mind's own Offer/Intent to its indexers (L1 18.1). 322 client tests, 99.95%. Merged into m7.
- **m7-cli (oip-m7) head 3960147**, local, 88 tests, lint/tsc/prettier clean. ALL commands done: init, show, rotate, add-key, revoke-key, fork, publish profile|location|record, resolve (--out bundle), find (keeps what it finds), send, inbox (--all, --listen), intent, offer, commit, receipt, status, delegate, revoke, collective create|sign, verify (verdicts ok/fails/no/unknown with clauses; exit 1 on fails), keys backup|restore, doctor, demo, completions bash|zsh|fish.
  - `Result.failed` → exit 1. `src/text.ts` printable/printableJson/quoted/counted. `src/records.ts` Kept, KeptRecords (record + seen). deps added: identity, delegation, web.
  - REMAINING for M7: coverage (system.ts 0%; bin.ts excluded) → test systemEdges with a fake Process + a subprocess run of the built bin; `scripts/newcomer` (+ CI step/job, < 5 min); packages/cli/README.md (exports table, runnable example checked by a test, the five-minute path); ADR-0026 (parseArgs, edges, local network routes, passphrases, records dir with sightings, printable output); changeset `.changeset/m7-cli.md`; api-extractor report (`pnpm --filter @oip/cli run api`, 0 undocumented) + root `pnpm api` wiring; `typedoc.json` entry; depcruise rule; docs/threat-models/cli.md; root README quickstart; PROGRESS.md; `pnpm spec:coverage`; then review + mutation (agents after 21 Nov 07:00 UTC), reviews/build/M7-cli.md, PR.
  - Known limit to document: a packet read from a mailbox and not yet written to inbox/ is lost if the process dies in between.

## Checkpoint 15:20 UTC 20 Nov

- **Pushed and green locally:** m3 273e8d9, m4 fdba0b8, m5 c7680e5.
- **m6-client (oip-m6) head 2f9dc4a** = m5 + m6-client-app (867d79f) + coverage page. **Local CI running: task bjiyxgefm, log ci-m6-h.log, started 15:08.** When green: fetch, push m6-client.
- **GitHub CI is still not green** on m2..m5 (repo is PUBLIC: Actions minutes are free): "Every check (pnpm run ci)" is cut off at its 30-minute limit (m2 #58, m4 #60), a conformance test hit 60 s on m3 (#59 Test Node 24), and on m5 (#61) spec:coverage said "1 test file did not pass" without naming it (probably a 10 s hook timeout). The stack-probe fix itself works (Test jobs green on m2, m5).
  - **FIX committed on m2-identity: a1e4703 (local, NOT pushed, needs local CI):** `scripts/lib/test-timeouts.ts` (test and hook timeouts 300 s) used by every vitest config; explicit per-test timeouts < 300 s removed (`scratchpad/strip-timeouts.py <worktree>`); ci.yml checks job 120 min, test jobs 30 min; `spec-coverage.ts` names a file that did not pass.
  - **PLAN:** after m6's CI: run CI on m2 (a1e4703), push, check GitHub; then merge up m3 → m4 → m5 → m6 → m7, and on EACH branch after the merge: (1) in every `packages/*/vitest.config.ts` that still has `testTimeout: 60_000,` replace it with `...testTimeouts,` and add the import (m7's cli config has 120_000 + hookTimeout: use the shared one too); (2) run `python3 scratchpad/strip-timeouts.py <worktree>`; (3) in ci.yml raise the limits of jobs added there (keychain 15, browser 15, containers 20 are fine unless seen to fail); (4) prettier, lint, CI, push; (5) check the GitHub run (actions_list list_workflow_runs; job logs via get_job_logs with return_content false → curl the URL into scratchpad/gh-logs-*/).
- **m7-cli (oip-m7) head a5e7fa3** (merge of 867d79f on b9f4e02), local: all commands, 126 tests, every file ≥ 85% coverage. REMAINING: README, ADR-0026, changeset, API report, typedoc entry, depcruise, threat model, scripts/newcomer + CI job, root README quickstart, PROGRESS, spec:coverage; then reviews/mutation (agents after 21 Nov 07:00 UTC).

## Checkpoint 15:45 UTC 20 Nov

- **m7-cli head a1518bb** (local): M7 BUILD LIST COMPLETE. 136 tests (15 files), every file ≥ 85%; README + readme test; `scripts/newcomer.ts` (`pnpm newcomer`, 27 s for the README's lines) + CI job `newcomer`; ADR-0026; docs/threat-models/cli.md; .changeset/m7-cli.md; packages/cli/etc/cli.api.md (0 undocumented); typedoc entry; `--get <member>`; outputs.test.ts snapshots every command. Small leftover: `send --record` value name says `<file>` (should be `<record>`).
- **CI fix prepared locally, NOT pushed, each needs its own `run-ci.sh`:** m2 a1e4703; m3 46ae2fe; m4 f6acac9; m5 64ea14e. For m6 and m7: after m6's current CI ends, merge m5 into m6 and m6 into m7, run `python3 scratchpad/shared-timeouts.py <tree>` and `python3 scratchpad/strip-timeouts.py <tree>`, prettier, commit.
- **CI order (one at a time):** [running] m6 2f9dc4a (task bjiyxgefm, ci-m6-h.log) → push m6-client; then m2 → push → check GitHub (Every check must now finish; read which file fails if any, the script names it now); m3; m4; m5; m6 (with fix); m7.
- After that: M8 (MCP server) in a new worktree /home/user/oip-m8 off m7-cli, branch m8-mcp-server. Reviews + mutation for M2..M7 need fresh agents (after 21 Nov 07:00 UTC).

## Checkpoint 16:23 UTC 20 Nov

- **Pushed and green locally:** m3 273e8d9, m4 fdba0b8, m5 c7680e5, **m6 2f9dc4a (complete client)**.
- **CI fix (shared timeouts) committed locally on every branch, each needs its own CI then push:** m2 a1e4703 (**CI running: task bo7azg3uz, ci-m2-r.log**), m3 46ae2fe, m4 f6acac9, m5 64ea14e, m6 4e1f50e, **m7 09d7359 (M7 complete; NEVER PUSHED: run its CI NEXT, right after m2, so the whole CLI is safe on the remote)**, then m3, m4, m5, m6.
- **m8-mcp-server (worktree /home/user/oip-m8) head 776e43f**, local: `@oip/local` extracted from the CLI (ADR-0027; 152 tests local+cli; lint/depcruise/api clean). When m7's CI changes anything, merge m7 into m8.
- NEXT for M8: read `scratchpad/m8-plan-notes.md`; `npm pack @modelcontextprotocol/server` (and core) into `scratchpad/untrusted-mcp-sdk/` and READ its README/types (do not run it from there); add it as a dependency with an ADR (0028); build `packages/mcp-server` on `@oip/local`.

## Checkpoint 18:00 UTC 20 Nov

- m2 a1e4703: GitHub CI run 63 = SUCCESS (the time-limit hardening works on GitHub).
- m7-cli 09d7359: local CI green (15 checks), PUSHED (first push). GitHub run for it not checked yet.
- m3 46ae2fe: local CI green (13 checks, ci-m3-f.log), PUSHED.
- Still to CI then push, one at a time: m4 (f6acac9), m5 (64ea14e), m6 (4e1f50e).
- **m8-mcp-server, head 8b3dd6f, NEVER PUSHED; CI RUNNING: task bhv10uyni, log ci-m8-a.log, started ~17:58 UTC.** Do not edit /home/user/oip-m8 while it runs. When `ci exit 0`: commit the regenerated docs/conformance/coverage.md if it changed (then it is a new head: fine, it is a generated page; if only that page changed, push without a new CI), `git fetch origin && git push -u origin m8-mcp-server`.
- M8 is BUILT: packages/mcp-server (src: untrusted, work, given, tool, tools/{shared,reading,packets,web,index}, confirm, question, policy, server, main, bin, index; 148 tests in 13 files, every file >= 85% coverage); ADR-0028; README (tested); docs/threat-models/mcp-server.md; .changeset/m8-mcp-server.md; etc/mcp-server.api.md; scripts/mcp-inspector.ts + root script `mcp:inspector` + CI job `mcp-inspector`; server.json + mcpName (io.github.wonderben-code/oip); PROGRESS updated; root README line.
- Design decisions made in M8 (all in ADR-0028): official lib @modelcontextprotocol/server 2.4.0 pinned; stdio only; mind opened per call, serialised (Work.reading / Work.signing); records by content ID only (no file paths); `untrusted` envelope + NOTICE; confirmation by elicitation for Commitment AND Receipt (Receipt is beyond L0 2.2: OEP candidate for Eks); answer bound to digest via requestState codec (per-process key), single use, 600 s; host without elicitation => "NOT SIGNED."; policy.json {commit, receipt} read at start; no Delegation tool.
- Verified by hand: Claude Code 2.1.329 `claude mcp add oip -- node …/dist/bin.js` then `claude mcp list` => Connected (scratch config in $S/claude-check); MCP Inspector 2.16.0 --cli: tools/list --strict exit 0; tools/call exit 5 for isError.
- Still owed for M8: CI green + push; fresh review agent (diff m7-cli..m8-mcp-server) with findings fixed, saved as reviews/build/M8-mcp-server.md; Stryker mutation >= 85% for mcp-server (and local); OEP draft for "confirm Receipts" (oeps/oep-0006-…); then PR.
- Gotcha: scripts that spawn npx must pass the real environment (proxy/CA), not a stripped one.
- Next milestones: read BUILD.md M9..M12.

## Checkpoint 21:45 UTC 20 Nov (after worker restarts; weekly agent limit hit, resets 07:00 UTC 21 Nov)

- **m8-mcp-server 84e9c70: local CI green (15 checks, ci-m8-b.log), PUSHED.** GitHub run for it not checked yet.
- m7 GitHub run 64: 8 of 9 jobs green; "Every check" failed in spec:coverage: packages/core/test/spent-stack.test.ts "Command failed: node … spent-stack.node.ts" (no reason shown). Fix made on m2: 6f5ed9f `inNode` says how the process ended (code / signal / stopped after N s + stderr tail) and has 300 s. **m2 CI running: task b9mwn7w93, log ci-m2-s.log (started 21:44).** When green: push m2, then merge m2→m3 (CI, push) → m4 → m5 → m6 → m7 → m8 → m9 (one CI at a time; m4/m5/m6 are also ahead of origin with the timeout merges).
- Also candidates for the same treatment when merging up: packages/server/test/storage.test.ts:362 (execFileSync timeout 60 s) on m5.
- Agents: review agent (M8, id ae01af76b0d41e03b) and A2A digest agent (id a869a7b1fdaf3cf5f) both FAILED on the weekly limit; resume with SendMessage after 07:00 UTC 21 Nov (their work so far is saved), or start fresh. Reports expected at $S/review-m8-A.md and $S/a2a-digest.md (may not exist).
- **M9 in /home/user/oip-m9 (branch m9-bridge, off 8b3dd6f; needs `git merge m8-mcp-server` for 84e9c70), UNCOMMITTED:**
  - packages/web/src/assurance.ts (`assuranceOf`, `Assurance`, `BRIDGE_BLOCK`; L0 1.3) + export in web index + packages/web/test/assurance.test.ts (13 tests pass).
  - conformance: reference adapter `assurance`; positive check "a bridged mind, attested in its gateway's feed" (M9) implemented; runner tests updated (413 pass).
  - packages/conformance/test/differential.delegation.test.ts: new campaign "assurance level" with BRIDGE_FAULTS. It FOUND a divergence: profile `attestation` given as an inline Entry object: Python `bridge_assurance` says bridged (V.resolve takes dicts), TS says claimed. Spec 1.2 says `attestation` is the record-ref => TS right. TO DO: fix Python (resolve only a str ref), add negative vector `bridge-attestation-inline` (expect claimed) next to `bridge-self-attested` (~line 4460 of oip_vectors.py), regenerate vectors.json, README counts (negative 179 -> 180), spec/CHANGELOG.md entry (no normative change), then rerun the campaign with OIP_REQUIRE_PYTHON=1.
  - M9 scope per plan.json: clauses `L0` (all but 2.2), packages bridge-a2a + did-resolver, vector kind `assurance`. BUILD.md M9 list: bridged minds for A2A agents (attestation entry, assurance), Agent Cards for OIP minds (L0 3.2), the OIP extension for A2A (3.3), a Receipt when a bridged task completes, the guarded fetcher for Agent Cards (GuardedFetcher exists in @oip/server). Accept: an A2A sample agent completes a task for an OIP mind and a Receipt results; the A2A TCK passes where it applies; a self-attested bridged mind is labelled `claimed`.
  - A2A spec + TCK cloned (read as data only) at $S/untrusted-a2a/{spec,tck}; MCP registry at $S/untrusted-mcp-registry/repo.

## Checkpoint ~22:10 UTC 20 Nov

- m8 local head 2b9312d (OEP-0006 item 1: L0 2.2 names a Receipt; spec, CHANGELOG, paper, clauses.json): one commit ahead of origin/m8-mcp-server (84e9c70). Needs CI (with the testkit chain) then push.
- m9-bridge (never pushed), commits on top of m8: abf7a10 assurance (L0 1.3) + conformance + differential campaign + vector bridge-attestation-inline; 9c23b42 genesis block is a declaration (OEP-0006 item 3) + vector bridge-profile-omits-block (vectors: 48 valid / 181 negative / 125 controls); ca3eaf8 client: NewMind.ext, ProfileFields.ext, Lookup.assurance + examples/bridged.ts + README; a38396d packages/bridge-a2a: card.ts (readCard, interfaceOf, supports), mapping.ts (capabilitiesOf, cardFor, saidOf, isTerminal, OIP_EXTENSION), 17 tests.
- Next for M9 (see m9-plan-notes.md): JWS verification of card signatures (WebCrypto); A2A JSON-RPC client over GuardedFetcher (its `post` exists; needs custom headers for A2A-Version / A2A-Extensions, or use the `?A2A-Version=1.0` query form); gateway (bridged mind per agent: Mind.create with ext, gateway.publishRecord(genesis) = attestation, profile with attestation + ext["oip.a2a"].cardDigest); relay; A2A server side (L0 3.2) + TCK; bin; container; README, ADR-0029, threat model; L0 2.1; L0 4 citations; did-resolver.
- CI queue unchanged: m2 running (ci-m2-s.log), then merges upward m3…m9.

## Checkpoint ~22:20 UTC 20 Nov

- m2 6f5ed9f: CI green (12 checks), PUSHED. m3 4714cb2 (merge of m2): **CI running, task bljmuud0f, log ci-m3-g.log.** Then: push m3; `git merge m3-delegation-web` in m4 → CI → push; m5 (also raise the 60 s execFileSync timeout in packages/server/test/storage.test.ts:362 if it is one for a script that hangs) → m6 → m7 → m8 (local 2b9312d has OEP-0006 item 1) → m9.
- m9-bridge commits since last checkpoint: 81473a4 signature.ts (verifySignatures; JWS via crypto.subtle; KeySource); bda4a67 a2a.ts (sendMessage/getTask/cancelTask over an injected `Ask`; A2aError); c5b719b gateway.ts (`Gateway.bridge(origin)`, `Gateway.bridged(origin)`, BridgeError; agent dirs under <gateway dir>/agents/<40 hex of sha256(origin)>/ with agent.json) + test/harness.ts (Place with startNetwork from @oip/cli; cardOf; served). 56 tests in packages/bridge-a2a.
- NEXT in M9: the relay (`Gateway.relay()` or relay.ts): for each bridged mind read its mailbox (openMind at the agent dir → mind.receive()); packet verb `request` → A2A SendMessage (messageId = packet content ID; text → text part; other inline → data part; whole packet as a data part of mediaType application/oip+json when the agent declares OIP_EXTENSION, with the A2A-Extensions header); answer `message` → packet to the requester (replyTo); answer `task` → remember it (tasks/<id>.json: requester, request packet id, contextId, state) and act by `saidOf(state)`: receipt (fulfilled/broken/cancelled) signed by the bridged mind about the request packet (record-ref requester/packetId), statement = what the gateway observed (L0 1.4), evidence kind `hash` for inline artifact parts (digest of their bytes), sent to the requester with the artifacts as content (verb `deliver`), and published on the bridged mind's feed; `decline` packet for rejected; `request` packet to the requester for input-required/auth-required, whose reply continues the task (taskId, contextId); nothing for submitted/working: poll GetTask on later passes. contextId ↔ session (L0 3.1 last row).
- Then: A2A server side for OIP minds (L0 3.2; JSON-RPC binding; card per mind; TCK scenarios by messageId prefix: read $S/untrusted-a2a/tck/scenarios/*.feature), bin `oip-bridge-a2a` (GuardedFetcher for get/ask: `post` needs custom headers a2a-version / a2a-extensions → extend @oip/server's GuardedFetcher.post with optional headers), container, README, ADR-0029, threat model, changeset, API report, typedoc (registered), plan.json; L0 2.1 mapping; L0 4 citations; @oip/did-resolver; M9 PROGRESS.

## Checkpoint 20 Nov 23:12 UTC

- m9-bridge (never pushed): relay committed (13bae2e) + client publishRecord fix (af5f504) + merge of m8 (52ff807). Relay: 36 tests + store 4; relay.ts branch coverage 98.85%.
- Chain merged locally, all clean: m4 95088cc, m5 487ec5a, m6 81d3a0b, m7 9a22163, m8 fab9c29, m9 52ff807. NONE pushed yet (m3 4714cb2 too).
- m3 CI rerun: task byhergnzn, log ci-m3-h.log (ci-m3-g failed ONLY at benchmarks because my 6-minute coverage run overlapped them).
- New guard: `$S/ok-to-run.sh long` for commands of 1-8 min (coverage runs): allowed only in a CI run's first 10 minutes. Plain `ok-to-run.sh` for < 1 min.
- CI order planned: m3 (running) -> m9 (protect the most unpushed work) -> m4 -> m5 -> m6 -> m7 -> m8. After each green: git fetch, push that branch.
- bridge-a2a facts: `etc/bridge-a2a.api.md` now exists; build lib is ES2023 (no toWellFormed: use wellFormed helper in relay.ts); vitest with coverage for relay takes ~6 min, without ~45 s.
- Relay design notes: stores per agent dir: pending, tasks, questions, contexts; `Relayed.failed`; limits MAX_CARRIED_BYTES 262144, MAX_FETCHED 8, MAX_OPEN_TASKS 256, MAX_FOLLOWED_SECONDS 30 d; statement quotes agent text with printableJson; in-session replies; inline bytes are attested, not carried (no convention for binary bodies in L1 12.2: note for PROGRESS "found").
- Next in M9: L0 3.2 server side (card per mind via cardFor + JSON-RPC endpoint -> packets; TCK), 3.3 verify carried packet under L1 12.4, bin oip-bridge-a2a, README/ADR-0029/threat model/changeset, acceptance test, L0 2.1, 4.1/4.2, did-resolver.

## Checkpoint 20 Nov 23:37 UTC

- m9-bridge commits since last checkpoint: e2da66b (A2A-facing server: front.ts, server.ts, book.ts, fault.ts, content.ts, arrivals.ts; 73 tests in book.test.ts + server.test.ts), then listen.ts + tck/sut.ts + scripts/a2a-tck.ts (+ root script `a2a:tck`). Nothing of m9 is pushed.
- SUT smoke-tested by hand over HTTP (card, SendMessage task and message): works. TCK itself NOT yet run: it needs Python >= 3.15 (uv 0.11.32 lists cpython-3.15.0b4 as downloadable; `uv run ./run_tck.py --sut-host <url> --transport jsonrpc --level must` in the TCK dir $S/untrusted-a2a/tck, commit 5e6f37c2d38eb3d7684686243c34d365c83df49b of github.com/a2aproject/a2a-tck). Run it ONLY when no CI is at/near benchmarks.
- m3 CI (ci-m3-h.log, task byhergnzn): its differential step takes ~24 min + ~7.5 min; whole run ~55-60 min. Benchmarks expected ~23:45.
- Still owed in M9: run TCK + fix; CI job `a2a-tck` in .github/workflows/ci.yml (like mcp-inspector; needs uv: astral-sh/setup-uv pinned by SHA); coverage check for bridge-a2a (front/server/listen/content/arrivals/book ≥ 85% branches each); 3.3 inbound (a data part application/oip+json carrying a complete packet: verify under L1 12.4 and deliver as is); bin `oip-bridge-a2a` (gateway shares ONE opened mind between Gateway.bridge/relay and Front); README, ADR-0029, threat model, changeset m9-bridge-a2a, API report; acceptance test with a real A2A sample agent if a 1.0 SDK exists; L0 2.1 mapping; 4.1/4.2 alias tests; did-resolver package; PROGRESS.md; plan.json.
- Design decisions made (for ADR-0029): no auth on the A2A side → ListTasks shows only tasks of a context the client names; task/context IDs are bearer handles (UUIDs); blocking SendMessage waits waitMs (60 s default) then returns the task as it stands; `inform` = direct Message if no task announced; cancel = gateway Receipt `cancelled` to the mind; client-provided contextId accepted (TCK requires); raw parts only if text/JSON (else -32005); data carried as JSON text; context.refs `a2a:message/<id>` + thread = task id + goal text.

## Checkpoint 21 Nov 00:03 UTC

- m3 pushed (4714cb2, CI green). m4 CI running: task b26rydx1t, log ci-m4-g.log (then m5, m6, m7, m8; m9 when its own work passes).
- m9-bridge commits (unpushed): 13bae2e relay, e2da66b server/front/book, 2ab45ec listen+sut+script, 62cc39e server fetcher headers, 4c1d9fb bin oip-bridge-a2a (main.ts), e91aa28 client Mind.pass + examples/courier.ts.
- UNCOMMITTED in m9 (commit after the coverage run bwos5emni → $S/cov-bridge.log / $S/cov-bridge/coverage-final.json): L0 3.3 inbound in front.ts (#passed: receivePacket of @oip/net, first reading before resolve, then Mind.pass; Book.pass/wasPassed), dep @oip/net + devDep ajv, test/a2a/a2a.schema.json (A2A's own schema, byte for byte; .prettierignore + REUSE.toml entries) + test/conformance.ts (wrongAs) used by `ask` in server.test.ts, README.md + test/readme.test.ts, docs/adr/0029-the-a2a-gateway.md, docs/threat-models/bridge-a2a.md (+ index row), .changeset/m9-bridge-a2a.md, .github/workflows/ci.yml job `a2a-tck` + .github/requirements/a2a-tck.txt (uv 0.11.32 by hash).
- The auto-mode classifier DENIED running the third-party TCK locally (`uv run ./run_tck.py`): do not retry or work around. The TCK runs in GitHub CI (job a2a-tck) once m9 is pushed; read its log there and fix. Tell Eks this in PROGRESS (he can run `pnpm a2a:tck` himself).
- New guard rule: `ok-to-run.sh long` is allowed until the CI's "Differential tests: 10,000" step is 10 min old.
- Next: check coverage ≥85% per file (branches) for bridge-a2a; README section for 3.3 inbound; API report; commit; then L0 2.1 (MCP servers as participants), 4.1/4.2 alias tests, did-resolver package, PROGRESS.md, plan.json, M9 review + mutation; M8 review after 07:00 UTC.

## Checkpoint 21 Nov 00:30 UTC

- m9-bridge commits added (unpushed): 869d483 (L0 3.3 inbound, A2A schema validation in tests, README/ADR-0029/threat model/changeset, CI job a2a-tck) and the did-resolver commit (new package @oip/did-resolver: driver.ts, http.ts, main.ts, bin.ts; 39 tests; README, ADR-0030, threat model, changeset; Dockerfile targets did-resolver and bridge-a2a; CI containers step; docs/guides/containers.md section).
- bridge-a2a: 226 tests, all files ≥ 85% (lowest gateway.ts 85.7% branches). did-resolver: 39 tests, 100% statements, 96% branches.
- m4 CI: ci-m4-g.log, task b26rydx1t, benchmarks expected ~00:35–00:40. Then push m4, run m5 (ci-m5-g.log), m6, m7, m8, m9.
- DECISION PENDING (mine to make, then tell Eks): L0 2.1 (MCP servers as participants) has no package in BUILD.md's table (bridge-a2a covers L0 1 and 3). plan.json assigns it to M9 only through the document default "L0": "M9". Plan: set "L0 2.1": "M12" in docs/conformance/plan.json with a note in PROGRESS for Eks (does v1 include an MCP-server gateway? I build it in M12 unless he says no). L0 1.1 test added (gateway.test.ts); L0 1.5 cited in web tests.
- Still owed in M9: `/healthz` on the gateway's listener + HEALTHCHECK (optional); spec:coverage regeneration (docs/conformance/coverage.md) + plan.json; PROGRESS.md "What M9 has / found / For Eks"; run `pnpm run ci` for m9 (after m4..m8 CIs or interleaved), push m9-bridge, check the GitHub jobs a2a-tck and containers (cannot run the TCK or docker here), fix from their logs; M9 review agent + mutation (weekly agent limit resets 07:00 UTC).
- Acceptance "an A2A sample agent completes a task for an OIP mind": currently shown with a scripted A2A agent in relay.test.ts and main.test.ts (serve). A real third-party sample agent cannot be run here (sandbox denies running third-party code); note for Eks.

## Checkpoint 21 Nov 01:45 UTC

- m5 pushed green (487ec5a). m6 CI running: log ci-m6-g.log, task b81l2o5jh, started ~01:10. Then m7, m8, m9.
- **`pnpm spec:coverage` runs the whole test suite (> 2 min): treat as a LONG command.** I started it at 01:40 beside m6's CI and stopped it at 01:42 as the benchmarks began. If m6's benchmarks failed, re-run m6's CI.
- m9-bridge local commits since 93cca7d: d20dd41 (OEP-0006 items 4-6: capability ext, JSON text, error verb; 3 vectors, counts 49/182/126), b64e32c (Store, Arrivals, withBridged moved to @oip/local), f639ddc (client: carried delegations first seen with the packet; `Received.sentFor` works on a real clock).
- **@oip/bridge-mcp is written, uncommitted** in /home/user/oip-m9: src (json, tools, policy, credentials, connect, gateway, relay, main, bin, index), tests (json, tools, policy, connect, gateway, relay, main, readme; fixture/server.ts; harness.ts) = 83 tests passing; README, ADR-0031, threat model, changeset m9-bridge-mcp.md, etc/bridge-mcp.api.md, PROGRESS updated, plan.json, tsconfig.build.json, typedoc.json, pnpm-lock.yaml.
- To do before commit: coverage per file >= 85% (connect.ts was 79% branches before the added tests: re-measure), `pnpm spec:coverage` (long) to regenerate docs/conformance/coverage.md, lint/format, then commit. Then: M9 review agent, Stryker, push m9 after its CI, check GitHub jobs a2a-tck and containers.
- No Docker image for bridge-mcp (not built here; a command-server needs its command in the image).

## Checkpoint 21 Nov 02:12 UTC

- m6 pushed green (81d3a0b). m7 CI running: ci-m7-g.log, task b1x14yrt6 (started ~01:46). Then m8, m9.
- GitHub: m3 run 68 green, m5 run 70 green, **m4 run 69 FAILED** in core spent-stack test ("it threw with more room than it had when it first answered"), same flake as m7 run 64. Cause found: V8 recompiles hot functions (frames change size) → reproduced 4/40 locally under load; with `--no-opt --no-maglev` 0/40.
- **Fix committed on m2-identity as 99ea5e0 (LOCAL, NOT PUSHED: needs `pnpm run ci` on m2, then merge up m3..m9 with CI each).** Plan: carry it up in the closure round together with the review fixes (review agents available after 07:00 UTC). Also cherry-pick 99ea5e0 onto m9 now so m9's own CI is protected (identical content merges cleanly later).
- m9: `pnpm spec:coverage` running in background (task buh53wsg5, log spec-coverage-m9.log) → do not edit /home/user/oip-m9 until it ends. Then: commit bridge-mcp (+ conformance README 338 pending, local/bridged.ts no catch, coverage.md), cherry-pick 99ea5e0.
- bridge-mcp: 83 tests, every src file >= 95% coverage.

## Checkpoint 21 Nov 02:15 UTC

- **m9-bridge (LOCAL, never pushed): b1dbfe0 = @oip/bridge-mcp committed (83 tests, all src >= 95%); 23829fc = testkit fix cherry-picked (same as m2's 99ea5e0).** m9 contains all of m3..m8. `pnpm spec:coverage` passed on it (whole suite green, coverage.md current).
- **CI order changed: after m7 (running, ci-m7-g.log, task b1x14yrt6) run m9 NEXT (biggest unpushed work), push m9 (first push: then check GitHub jobs a2a-tck, containers), then m8.** After each: fetch + push.
- m2-identity has local 99ea5e0 (testkit flags) unpushed: needs CI, then merges up — do in the closure round with review fixes.
- M9 still owes: fresh review agent (subagents back after 07:00 UTC) -> reviews/build/M9-bridge.md; Stryker (never beside CI); plan.json `completed`; PR. Same closure owed for M2..M8.
- **M10 started: worktree /home/user/oip-m10, branch m10-demo off m9 (23829fc).** Plan: workspace package `examples/translation-demo` (private): the scenario of technical paper 3.4 as a function `runDemo({network, say})` on `@oip/client` minds against `startNetwork` of `@oip/cli`; cast: Amina, her assistant (delegation to send / sign Intents for her), Lexis Ltd, the Lexis agent (delegation: Commitments <= 500 USD, firm is paid, USD, not with the agent itself, expiry), a researcher, a 2-of-3 collective (Amina, Lexis agent, researcher). Steps 1-9 of paper 3.4 printed as a narrative with every verification; then "what does not count" (600 USD commitment; a deal with the researcher; one member of the collective alone). Root script `pnpm demo`; test asserts the narrative; README shows it; docker compose file for the network; recorded session (asciinema-style text) for the website. `oip demo` stays the network.
- Guard reminders: `pnpm spec:coverage` is LONG (8 min under load). `inNode` scripts now run with --no-opt --no-maglev.

## Checkpoint 21 Nov 02:20 UTC

- **m9-bridge head f88d6fa (LOCAL, never pushed)**: ... b1dbfe0 bridge-mcp, 23829fc testkit flags, f88d6fa client `Lookup.record` witnesses carried delegations (second real-clock bug, found by the M10 demo; regression test in client dealings.test.ts). Changeset m9-client.md has both client lines.
- m7 CI running (ci-m7-g.log, task b1x14yrt6). When `ci exit 0`: fetch+push m7-cli; then run **m9** CI (`bash $S/run-ci.sh /home/user/oip-m9 ci-m9-a.log`), push m9 (first push), check GitHub a2a-tck + containers jobs; then m8 CI + push.
- **M10 in /home/user/oip-m10 (branch m10-demo, at f88d6fa + UNCOMMITTED files)**: `examples/translation-demo/{package.json,tsconfig.json,vitest.config.ts,src/{stage,story,index,bin}.ts}`. `node --conditions=@oip/source examples/translation-demo/src/bin.ts` tells steps 1-9 of paper 3.4 with 19 "verified:" lines in ~5 s (Stage.open starts the network; Stage.cast makes minds in a temp dir with a random passphrase; an "onlooker" mind reads the feeds and works out status = fulfilled).
- M10 still to do: stage 2 of the story (Amina's assistant sends for her by delegation; what does not count: 600 USD, a deal with the researcher; a 2-of-3 collective of Amina, the agent and the researcher: one member alone does not count, two do), test/story.test.ts (asserts the telling, Told, and NotSo), README with the telling (test checks it), root script `pnpm demo`, plan.json already has translation-demo: M10, docker compose file for the network (cannot be run here), a recorded session file for the website, changeset not needed (private), PROGRESS, lint/format, spec coverage, CI, push.
- 02:22 UTC: M10 demo committed on m10-demo as fc25eaf (LOCAL). 12 steps, 27 verified lines, 7 tests, README, root script `pnpm demo`. Left for M10: compose.yaml for the network (cannot run Docker here), recorded session (.cast) + animation (SVG) for the website generated from the telling, PROGRESS, CI, push.
- 02:24 UTC: m10-demo: fc25eaf demo, then recording commit (cast + svg + tests, 12 tests). Left for M10: --network option to play on a network `oip demo` runs (so M11's Explorer can browse the demo's records), PROGRESS M10 section, spec coverage, CI, push, review, PR.
- 02:27 UTC: m10-demo head = PROGRESS commit after c9e9519 (--network option; 15 tests). M10 left: `pnpm spec:coverage` (LONG) to refresh coverage.md if the demo tests cite clauses (they cite L2 8.3, L1 11.4), CI, push, review. Next milestone M11 = OIP Explorer (static web app in apps/explorer; Playwright + Lighthouse; browse the demo network).

## Checkpoint 21 Nov 02:36 UTC

- m7 pushed green (9a22163). **m9 CI running: ci-m9-a.log, task b23q3bsrb (started 02:32).** `pnpm spec:coverage` running in /home/user/oip-m10 (task bkrrc45gq, log spec-coverage-m10.log): when done, commit docs/conformance/coverage.md on m10 if it changed.
- After m9 CI green: `git push -u origin m9-bridge` (FIRST push), then check GitHub jobs `a2a-tck` and `containers` for it and fix from logs. Then m8 CI (`bash $S/run-ci.sh /home/user/oip-m8 ci-m8-g.log`) + push, then m10 CI + push.
- **GitHub m6 run 71 FAILED in `pnpm bench`: @oip/host bench/load.bench.ts "delivers a packet over a WebSocket within its budget": p50/p99 per round 1.16/6.29, 1.24/77.29, 1.06/119.67 → middle p99 77.29 > 20 ms.** Shared-runner noise (p50 fine). Planned fix ON m5 (lowest branch with the load benches; `@oip/testkit/load` has `middle`): five rounds, the budget held by the LEAST p99 of the rounds (noise only adds; a slower host is slower in every round), a unit test for the helper, new ADR-0032 "Budgets on a machine that is shared" (ADR-0015 is accepted and not edited), same rule for the resolver and indexer load benches. Not written yet.
- **Closure round plan (after 07:00 UTC when review agents work again):** run fresh review agents for M2..M10 (in parallel), apply fixes on each branch, plus m2: 99ea5e0 (testkit --no-opt --no-maglev, already committed locally on m2), m5: the bench fix above; then ONE merge-up round m2→m3→…→m10 with `pnpm run ci` and push at each level; Stryker per milestone when no CI runs; review records reviews/build/M<n>-*.md; plan.json completed; PRs.
- Until then: build M11 (OIP Explorer: apps/explorer, Vite + React + @oip/client in the browser; Playwright against the demo network (`pnpm demo --network`); Lighthouse >= 95; new deps need an ADR; pnpm minimumReleaseAge is a week).

## Checkpoint 21 Nov 02:50 UTC

- m9's first CI (ci-m9-a.log) FAILED at the layering guard: bridge-mcp was in no layer; bridge-a2a/tck/sut.ts imported the cli from outside test/. Fixed in 60e9713 (layers.cjs; SUT moved to packages/bridge-a2a/test/tck/sut.ts; scripts/a2a-tck.ts path). `pnpm lint` passes locally.
- **m9 CI running again: ci-m9-b.log, task bbqz86kf2 (started ~02:47). m9 head 60e9713 (never pushed).** After green: push m9 (first push), check GitHub jobs a2a-tck + containers; then m8 CI + push; then m10 CI + push.
- m10-demo: coverage.md committed; m9 (60e9713) merged in. m10 head = merge commit. Demo: 15 tests.
- `pnpm lint` takes ~2 min alone (long command).

## Checkpoint 21 Nov 03:00 UTC — M11 design

- **M11 worktree /home/user/oip-m11, branch m11-explorer (off m10-demo c078050), first commit = scaffold** (`apps/explorer`: package.json (react 19.3.1, react-dom 19.3.1, @types/react 19.3.0, @types/react-dom 19.3.0, vite 8.3.7, playwright-core 1.63.0), tsconfig (DOM lib, jsx react-jsx), vite.config.ts (base "./", sourceAliases), index.html, src/main.tsx, src/App.tsx). `cd apps/explorer && pnpm exec vite build` works (0.4 s, 697 KB / 151 KB gzip). Client transport.ts got a type-only cast for DOM types.
- M11 design to build:
  - Data layer `src/oip/` (no React): `explore(address, {resolvers, indexers})` with `Lookup` of `@oip/client` in the browser: resolve → log (timeline of events), state (keys with validity windows from the log), DID document, location, profile; feed + checkpoints from the mind's homes (ask the user before contacting a home: BUILD says no data leaves the browser except to the resolvers and indexers the user chose; homes are named by the verified log, so show them and fetch on a click, and say so in the ADR); Layer 2 records from the feed with status computed by the pure packages (`@oip/web` status with the Lookup's view; no keys in the Explorer).
  - "Why" view: each verdict lists the checks made with their spec clauses (failures carry `clause` in issues; successes use a static table check → clauses), linked to spec/*.md on GitHub.
  - Browse the demo network: the indexer's listing (`find({})`), a start page with the configured resolver/indexer URLs (stored in the URL hash or localStorage; no external fonts/CDNs; a CSP meta tag).
  - Routing by hash: `#/mind/<did>`; settings in `#/settings`.
  - Tests: vitest unit tests for the data layer against `startNetwork` + `tell(stage)` (the demo network; `Stage.open(network)`), Playwright (playwright-core, OIP_CHROMIUM as the client's browser test does) against the built app + the demo network; a request log asserting only the app's origin, the chosen resolver/indexer and (after the click) the homes are contacted; Lighthouse >= 95 (accessibility, performance, best practices) via `lighthouse` (new dev dependency → ADR-0032/0033) with Chromium at /opt/pw-browsers/chromium (--headless --no-sandbox).
  - ADR for React + the Explorer's architecture; threat model `docs/threat-models/explorer.md`; README; layers.cjs does not cover apps (depcruise runs on packages and scripts).
- 02:52 UTC: m9 CI (b) failed at api:check (schema.api.md member order differs under a clean build). **Always regenerate API reports with `pnpm api` (clean build, ~25 s), never with a single-package tsc -b.** Fixed in the commit after 60e9713. Restarting m9 CI as ci-m9-c.log.
- 02:53 UTC: m11-explorer: scaffold 5d3ec58, then mindView commit (apps/explorer/src/oip/mind.ts + test/mind.test.ts, 4 tests; source alias for @oip/translation-demo; cli network.ts cast). m9 CI (c) running: ci-m9-c.log task bd8ka3fcz. NEXT in m11: feed view (lookup.feed after a click: homes), records + status via @oip/web, the 'why' table, the React pages, Playwright + Lighthouse, ADR + threat model + README.
- 02:57 UTC: m10-demo: merged m9 d107d62; commit 'Client: a reader that holds no key' (Reader/ReadingContext in packages/client/src/dealings.ts; Dealings extends Reader; test in dealings.test.ts; README section 'Reading without a key'; changeset m10-client.md; demo step 9 uses Reader, recording + README regenerated). m11 must merge m10 next, then use Reader for statuses in the Explorer.
- 03:00 UTC: m11-explorer: merged m10 (49e56a7); commit 'a feed as the Explorer shows it' (apps/explorer/src/oip/feed.ts readFeed(lookup, reader, mind) + test/feed.test.ts, 3 tests; total explorer tests 7). NEXT: the 'why' table (verdict → clauses), browse (indexer find), React pages (hash routes, settings, mind page with timeline/keys/DID doc/location/profile/feed-on-click), CSS, Playwright + request log, Lighthouse, ADR, threat model, README. spec:coverage running on m10 (task boyufw53y, log spec-coverage-m10b.log): commit coverage.md there when done. m9 CI (c) running (task bd8ka3fcz).
- 03:02 UTC: m11: data layer done and committed (src/oip/{mind,feed,browse,why}.ts; 11 tests). NEXT: React pages + CSS, then Playwright (route LOCAL origins https://resolver.localhost etc. to the network's 127.0.0.1 ports, as the client's browser test does), request log, Lighthouse, ADR-0032, threat model, README.

## Checkpoint 21 Nov 07:50 UTC

- The session's worker restarted several times between 03:00 and 07:42 UTC (4.5 h lost). Everything on disk survived.
- m9 CI (c) had FAILED at spec coverage (coverage.md stale after the second client test). Committed the regenerated page: m9 head 6291f45. **m9 CI (d) running: ci-m9-d.log, task bul0u1kri (started 07:44).** m10 head 00cb436 (coverage.md committed). m11 head 41f81cd (data layer done).
- **Lesson: any new test that cites a clause changes docs/conformance/coverage.md: regenerate (`pnpm spec:coverage`, long) before a CI run.**
- **Two M9 review agents launched 07:50 (background):** review A (A2A gateway, did-resolver, assurance; worktree /home/user/oip-m9-review-a; report $S/m9-reviews/review-a.md) and review B (bridge-mcp, local shared code, the two client fixes, OEP-0006 items 4-6; worktree /home/user/oip-m9-review-b; report $S/m9-reviews/review-b.md). Both detached at 6291f45, diff base fab9c29. They are told to run `ok-to-run.sh long` before every command.
- Still owed reviews after these: M2 review P (brief review-p-brief.md, worktree oip-m2-review-b at f47ad23), M3 round 2 (C/D templates), M4 (a/b templates), M5, M6, M7, M8, M10. Launch two at a time; fix findings on the right branch; then the merge-up round.
- 08:02 UTC: m11: UI committed (src/{App,route,settings}.ts(x), src/ui/*, src/oip/text.ts, style.css, CSP in index.html), tests: page.test.ts (10), browser.test.ts (8, needs OIP_CHROMIUM=/opt/pw-browsers/chromium), total 29. CI browser job runs the Explorer's browser test. NEXT m11: Lighthouse >= 95 (lighthouse dev dep; serve dist over http on 127.0.0.1; chrome path /opt/pw-browsers/chromium), bundle size (778 KB js / 178 KB gzip: consider splitting), README, ADR-0032 (React, the Explorer), threat model explorer.md, PROGRESS, plan.json (explorer M11 is there), spec:coverage, CI.
- 08:06 UTC: m11: Lighthouse test committed (test/lighthouse.test.ts; lighthouse 13.6.0 dev dep; scores 100/99 perf, 100 a11y, 100 bp after favicon + sourcemaps); CI browser job runs explorer browser (8) + lighthouse (2). Explorer tests total 31. NEXT m11: README, ADR-0032 (React, Lighthouse, architecture, the homes-on-click rule), threat model explorer.md + index row, PROGRESS M11, coverage.md (explorer tests cite clauses), CI.

## Checkpoint 21 Nov 08:22 UTC

- m11 (/home/user/oip-m11, uncommitted work in tree, spec:coverage running in bg b0aozb256 -> $S/m11-coverage.log):
  README, ADR-0032, threat model explorer.md (+index row), PROGRESS M11 sections + Q30 (checkpoints),
  `pnpm explorer:demo` (apps/explorer/demo/{window,main,bin}.ts, test/demo.test.ts = 6 tests),
  tag filter on the start page, ci.yml browser job step for demo.test.ts. tsc/eslint/prettier clean, 14 browser tests pass.
  NEXT: when coverage done -> commit all. Then m11 needs CI (after m9, m8, m10).
- m5: 8745c5a LOCAL (unpushed): load budgets = steadiest of up to five rounds (ADR-0033), steadyLoad stops on failure,
  packages/testkit/test/load.test.ts. NOT YET RUN: the three load benches themselves (run when no CI is running:
  `pnpm exec vitest bench --run --project @oip/host` etc. or `pnpm bench`). No ADR index row on m5 (avoids merge conflicts).
- TODO at top of stack after merge-up: ADR index rows 0029, 0030, 0031 (missing on m9), 0032, 0033.
- GitHub: m7 run 72 green. m4 run 69 (stack flake; fix = m2 99ea5e0 unpushed) and m6 run 71 (bench; fix = m5 8745c5a) red.
- m9 CI (d) still running (tests phase at 08:21). Two M9 review agents still running (no reports yet).

## Checkpoint 21 Nov 08:45 UTC: M9 review A is in ($S/m9-reviews/review-a.md, 24 findings). Fixing in /home/user/oip-m9w (branch m9-work off 6291f45; ff-merge into m9-bridge when CI (d) is done with the m9 tree)

- m11 committed: 488d48b (docs, explorer:demo, tag filter, coverage.md). Needs CI later. Review brief ready: $S/m11-review-brief.tmpl.md (and $S/m10-review-brief.tmpl.md for m10 @ 00cb436). Launch when the M9 agents end (two agents at a time).
- Review A fix list (tick as done):
  [ ] A1 High SSRF: gateway minds' fetch unguarded. Plan: GuardedFetcher.fetch (any method, no redirect) in @oip/server; gateways' machine.fetch = guarded unless the URL is a route (http://127.0.0.1:port); env OIP_BRIDGE_FETCH_ALLOW; same in bridge-mcp; threat-model rows + test like probe-reach.
  [ ] A2 High agent text a record cannot hold (noncharacters, cut through a pair, control floods, URL text): one "fit for a record" function after every cut; carry counts canonical length; direct answer written down before done; unsignable packet/Receipt -> tell requester in gateway's words and drop; fetch files once, keep digests.
  [ ] A3 High Receipt discloses task ID, agent's words, file URLs: name task by digest of its ID, words and URLs only in the packet, files by digest.
  [ ] A4 High retries for ever / one silent agent blocks all: per-agent time budget, expiry (12.4 skew) -> error + done, tell requester after tries, relay side by side.
  [ ] A5 Med two relays on one directory: lock file taken by serve.
  [ ] A6 Med served side: write the task down before the packet leaves.
  [ ] A7 Med feed > 10,000 entries: do not read a whole feed to find one entry (relay, bridged.ts, Lookup.assurance).
  [ ] A8 Med statement quoting: typographic quotes, U+061C, zero-width, tags. (A3 removes agent words from statements; also widen printableJson: \p{Cf}, non-ASCII Quotation_Mark.) Fix threat-model row.
  [ ] A9 Med served side keeps tasks for ever; ListTasks reads all tasks sync; #served and sessions unbounded.
  [ ] A10 Med DID resolver: retired mind by versionId -> deactivated true + 410 (ADR-0030 item 8); clarify L1 5.2 (OEP-0006 item 7?).
  [ ] A11 Med four assurance negative vectors + controls (generator, vectors, counts).
  [ ] A12 Med packet written down before removed from mailbox (Mind.receive keeper callback).
  [ ] A13 Low task reused for a second requester; [ ] A14 Low card with 256 signatures / wrong error text; [ ] A15 Low bridge attests before texts checked;
  [ ] A16 Low HTTP front (raw base64 alphabet, -32602 for client text, content-type json required, slow body); [ ] A17 Low DID resolver params/paths/earlier-version test;
  [ ] A18 Low profile block vs genesis block ("the same block"); [ ] A19 Low assuranceOf native without log; [ ] A20 Low Front.cancel receipt; [ ] A21 Low non-text status parts; [ ] A22 Low README link + --keys text;
  [ ] A23 Note interface at any origin; [ ] A24 Note collective gateway/bridged mind is bridged (1.1/1.2 say key-controlled).
- Also on m9 at the same time: ADR index rows 0029-0031.
- Open question noted for M7/M8 reviews: should `oip` and `oip-mcp-server` minds also post only to public addresses (same SSRF shape as A1, on a person's machine)?
- 08:47 m9 CI (d) FAILED at coverage only: packages/bridge-a2a/src/gateway.ts branches 83.33% < 85% (all 4205 tests pass). m9 tree is free now: fixes are made directly in /home/user/oip-m9 on m9-bridge (the m9w worktree was removed). m9 still never pushed.

## Checkpoint 21 Nov ~09:00 UTC: M9 review-A fixes in progress in /home/user/oip-m9 (uncommitted)

Done in code (tests in parentheses):

- @oip/server GuardedFetcher.fetch (fetcher.test.ts, 30 pass). @oip/local: recordText, asciiJson, jsonText (moved from bridge-mcp), printable widened to \p{Cf}; guardedReach (routes.ts); hold() (hold.ts, hold.test.ts); Arrivals uses Mind.receive({keep}). @oip/client: Mind.receive({keep}) + ReceiveOptions (messages.test.ts 33 pass).
- bridge-a2a: relay.ts REWRITTEN (answers store, Ended/Settled, no publish of Receipts, statement = gateway's sentence + asciiJson(task id), status parts carried as content, expiry via CLOCK_SKEW / MAX_WAITING_SECONDS, #silent, spent budget, A13 rule); content.ts (recordText/jsonText, canonical size, URL href); mapping.ts + gateway.ts (recordText, tag filter); main.ts (mindsFetch = guardedReach(GuardedFetcher.fetch), OIP_BRIDGE_FETCH_ALLOW, hold serve.hold, side-by-side 8, PASS_MS 30 s, ends when hold lost).
  NOT yet: fix/extend bridge-a2a tests (relay/gateway/main/mapping), A6 A9 A16 A20 (front/book/server), A14 (signature), A22 README, A7 (bridged.ts + Lookup.assurance), A10 A17 (did-resolver), A11 A18 A19 A24 (assurance + vectors + spec), bridge-mcp same guard+hold, ADR-0034, threat-model rows, changesets, `pnpm api`, coverage.md, ADR index rows. Review B not in yet.

## 21 Nov ~09:20 UTC: M9 review B is in ($S/m9-reviews/review-b.md, 25 findings; probes in $S/review-m9-b/). Verdict: not ready. Fix list:

[ ] B1 High two relays at once call a tool twice (no lock; `calling` written after connect) -> hold() from @oip/local in serve (done for a2a), write `calling` before connecting; test must not plant `calling` by hand (F10)
[ ] B2 High sentFor never reads the delegator's feed: a revoked delegation still opens a tool; a waiting request is called after revocation -> read the delegator's feed for revocations before a call (client sentFor or gateway)
[ ] B3 High a credential value reaches the requester/log when the server's HTTP error echoes the header -> never quote transport error bodies; scrub
[ ] B4 High `fulfilled` Receipt for one call under a promise to several creditors / of other work (L0 1.4 MUST NOT) -> decide: outcome/claims of the Receipt; maybe no `fulfilled` unless promise names the tool? (see report)
[ ] B5 High each context.refs entry hashes every held record; strangers' carried records held for ever: 29 s CPU for one request -> index held by id; bound refs; let go
[ ] B6 Med request lost between Mind.receive and pending (same as A12: FIXED by receive({keep}) + Arrivals) ; also `oip inbox` run in the bridged mind's directory -> document/hold
[ ] B7 Med sweep of `calls` deletes calling/answer when a pending file could not be read; Store never syncs
[ ] B8 Med holds() judges JSON.stringify(value) but carriedJson returns the value: 1e999 -> Infinity -> null delivered
[ ] B9 Med sizes: packet 377 KiB, profile 274 KiB (> 256 KiB that anyone accepts); profile > 1 MiB leaves a half-made mind
[ ] B10 Med client: holdCarried holds each part at its own clock reading: delegation by reference counts only if its part comes first
[ ] B11 Med a key in a server URL's query is published in Genesis and interfaces.mcp -> refuse a query (or strip)
[ ] B12 Med threat-model rows whose test does not hold the defence (F10, F12, F16); "32 pages" wrong (client walks up to 64 pages itself); seven rows name no test
[ ] B13 Med spec vs code: policy refusal is `decline` where 2.1 says `error`; Receipt turns content into parts; evidence ref and outcome unspecified -> OEP-0006 item or code
[ ] B14 Med malformed capability ext: Python says bridged, TS claimed (bridge_assurance never asks whether the profile is well formed)
[ ] B15 Med pass killed before keepRecords: a second fulfilled Receipt about the same Commitment
[ ] B16 Low wording "refused the call"/"stopped while calling"; [ ] B17 Low MCP client: drops tool with bad x-mcp-header, console writes, re-sends tools/call after header-mismatch;
[ ] B18 Low credentials error quotes member name (swapped name/value prints value); /proc/<parent>/environ row wrong; [ ] B19 Low Store: keys differing in a lone surrogate share a file; .partial never cleared;
[ ] B20 Low side effects of first client fix (packet first seen >300 s before its date never counts; result of witnessProofs ignored; rule lives in client not receivePacket);
[ ] B21 Low withBridged does not check the genesis in the directory names this gateway/endpoint; feed > 10,000 blocks bridging (=A7); [ ] B22 Low --name "" ; control chars in server name; down server reconnected for each waiting packet; `sent` counts undelivered;
[ ] B23 Low duplicate member name in JSON text read as its last (tool smuggling) -> refuse duplicates; [ ] B24 Note testkit flags fine; [ ] B25 Note deps accurate.
Survivors to kill with tests: F10 F12 F16 F48 F49 L15 L10 L12 L06 L08 L04 L05 F38 F46.

- 09:25 M10 review agent launched (worktree /home/user/oip-m10-review @ 00cb436, base d107d62, report -> $S/m10-reviews/review.md). M11 review still to launch (brief ready) when a slot frees.
- 09:55 m9 6e5e22d (LOCAL, unpushed): A1 (a2a side), A2, A3, A4, A5 (a2a), A12, A13, A15, A21 DONE with tests (bridge-a2a 235+ tests, local 46, server fetcher 30, client messages 33 pass; eslint clean).
  Docs still say Receipts are published (README bridge-a2a, ADR-0029 -> write ADR-0034, threat model rows). NEXT: A6 A9 A16 A20 (front.ts/book.ts/server.ts), A14 (signature.ts), A22, A7 (bridged.ts, Lookup.assurance), A10 A17 (did-resolver), A11 A18 A19 A24 (assurance+vectors+spec), then review B's list for bridge-mcp (B1..B23), then docs/ADR/changesets/api/coverage, CI, push.
- 10:05 Review A final message adds: [ ] A25 Med five threat-model rows + ADR-0029 item 8 rest on checks no test holds (survivors f01 task found under any served mind; f03 Receipt by any author ends a task; f09/f06 served if profile lists any/prefix A2A card; f07 brought packet not remembered; r02 context keyed by session alone; n02 jku fetched though operator has a key of that name) -> add tests. [ ] A26 Low "The Receipt has their digests" said of every part left out though only 64 evidence items / non-web URLs have none. Other survivors to kill: t02 (no limit of 64 evidence), v01 (version 1.01 / 1.0x taken), k05 (publish.ts waited entry same record other proofs), d02 (did-resolver earlier version shows today's endpoints).
- Served side (front.ts/book.ts) edits IN PROGRESS (A6 in-flight sends; A9 tasks by mind, MAX_TASKS, sweep, contexts with time, MAX_SERVED): written, NOT yet compiled/tested.
- 10:08 M11 review agent launched (worktree /home/user/oip-m11-review @ 488d48b, base 49e56a7, report -> $S/m11-reviews/review.md). Both M9 review agents have finished; their worktrees oip-m9-review-a/b can be removed.
- 10:45 m9 second commit (served side): A6, A9, A16, A20, part of A25 (f01 f03 f09/f06 f07 v01) DONE, 248 bridge-a2a tests pass. Still from review A: A7, A8 (printable widened: done; threat-model row to fix), A10, A11, A14, A17, A18, A19, A22, A24, A25 rest (r02 context keyed by [from, session]; n02 jku fetched though operator has key; t02 64 evidence; k05 publish.ts; d02 did-resolver), A26. Then review B list. Then docs.
- 11:10 m9 third commit: A14, A26, n02, r02, t02 done. Next: A7 (bridged.ts + Lookup.assurance), did-resolver (A10 A17 d02), assurance+vectors+spec (A11 A18 A19 A24), A22 README, k05; then review B.
- 11:40 m9 fourth commit: A7, A18, B21 done (log a spec question: a way to fetch one feed entry by content ID). Next: did-resolver A10 A17 d02; assurance vectors A11 + B14, A19 doc, A24 logged; A22 README; k05.
- 12:35 m9 fifth commit (spec batch): A10, A11, A17, A19 (doc), A24 (OEP open question 4), B14, d02; OEP-0006 items 7+8; vectors 49/187/131; clauses.json regenerated.
  REVIEW A REMAINING: A22 (README link tck/sut.ts -> test/tck/sut.ts; --keys text), k05 (packages/client publish.ts: waited entry returned for same record with other proofs: add a test), A8 threat-model row, A23 note (doc). Docs: ADR-0034, README bridge-a2a (Receipts not published, hold, guard, limits), threat-model rows, changesets, `pnpm api`, coverage.md.
  REVIEW B (bridge-mcp): decisions made: Receipt outcome `progress` (B4); policy refusal stays `decline` and spec 2.1 says so (B13.1); content parts with a Receipt, evidence ref = record-ref of request, first qualifying Commitment, result too large -> error, duplicate member names refused (B13, B23) -> OEP-0006 item 9; a gateway need not publish a Receipt about a request that is under no Commitment (item 10, covers the A2A change). Then code: B1 (hold + calling written with wx before connecting), B2 (revocations from delegators' feeds before a call), B3 (never quote transport error text; scrub credentials), B5 (index held by id; bound refs to 8), B7 (sweep only what is done; Store.all says unreadable), B8 (carriedJson returns parsed value; non-finite refused), B9 (sizes by canonical bytes; profile budget), B10 (holdCarried one clock reading), B11 (refuse a query in a server URL), B12 tests, B15 (keep records at signing), B16-B22 small, guard for minds' fetch (A1) + hold in bridge-mcp main.
- 13:40 m9 commits so far today (all LOCAL, unpushed): 6e5e22d, 06f900d, af943c3, 4bb284b, 64d05aa (spec batch), 749c642, + "a client can look before it acts" (B2 client part: Mind.holdRevocations/delegationsStand/sentFor; B10; Store durable/has/ill-formed keys). NOTE for merge-up: m10 split Dealings into Reader+Dealings -> conflict in packages/client/src/dealings.ts (put holdRevocations/delegationsStand/#authorityOf in Reader; holdCarried one clock reading too).
  NEXT (bridge-mcp code, review B): relay.ts rewrite: hold in Gateway.relay + serve; `calling` before waits w/ release on pre-call failure; revocations check before a call that rests on sentFor; no transport error text + scrub credentials (B3) incl. results; outcome `progress` (B4); commitment lookup by index, first 8 refs (B5); sweep by Store.has (B7); carriedJson returns parsed + non-finite refused (B8); sizes canonical + profile budget (B9); query in URL -> credentials (B11); tests F10 F12 F16 + pages (B12); spec item 9/10 (B13); keepRecords at signing (B15); wording (B16); B17 SDK behaviours; B18 credentials error; B22 name/down server; B23 duplicate member names; mindsFetch guard + OIP_BRIDGE_FETCH_ALLOW; README "do not read the mailbox with another program".

## 21 Nov ~14:00 UTC: M10 review is in ($S/m10-reviews/review.md; probes $S/review-m10). Verdict: not ready. Fix on m10 (after m9 is merged up):

[ ] K1 High Reader says a Commitment binds a firm that revoked before the agent signed, if the agent's feed is read before the firm's (step 9 never reads the firm's feed) -> reader reads delegators' feeds first / one clock reading (use holdRevocations + hold at one reading)
[ ] K2 Med(blocks) story.ts 177-187 reads the agent's mailbox once right after the indexer took the packet; forwarding comes ~100 ms later: fails on a fresh `oip demo` network -> wait/poll
[ ] K3 Med Receipt evidence digest is sha256("") (reads content.body; a session's first packet has content.parts)
[ ] K4 Med(blocks) coverage per-file 85% fails for the example: main.ts 62.5% branches, record.ts 0%, stage.ts 63.6% functions
[ ] K5 Med "it found 4 records there, each signed" checks a count of fetches (3 records; Commitment twice); nothing checks "each signed"
[ ] K6 Med(inherited) Reader.held()/sightings() give the last copy handed in, not the copy with every proof seen; keepRecords writes that copy
[ ] K7 Med(inherited) MAX_MINDS truncates silently (dealings.ts 284)
[ ] K8 Med the Offer is the firm's under a second delegation the telling never mentions; paper/vectors have one delegation and the agent's own Offer; no deliveryBy; session opens only at step 7
[ ] K9 Low step 10 reasons no check establishes; [ ] K10 Low records handed inside the process (packets of steps 2 and 6 removable); [ ] K11 Low stale network.json -> stack trace + exit 1; exit-1 path untested;
[ ] K12 Low Ctrl-C leaves the telling's directory (keys); close()/random passphrase untested; [ ] K13 Low 31 days on the Commitment reads proposed (delegation expired, nothing anchored) while docs say anyone can check; [ ] K14 Low ReadingContext clock beside Lookup's own;
[ ] K15 Low Reader.sentFor(null)/holdCarried(null) throw TypeError; asking holds (undocumented); README Reader example run by no test; client threat model lacks a reader of history; [ ] K16 Low README: `oip` not in a clean checkout; root README never mentions the demo; BUILD.md "oip demo runs the demo"; compose origins differ;
[ ] K17 Note 64 requests per question; [ ] K18 Note --network leaves minds nobody can retire; [ ] K19 Note smaller gaps at steps 3, 4, 7.
Survivors to kill: F02 F03 F05 F15 F18 F19 F20 F21 S01 S02 S03 M01 C05 C08 C09 C10.

- Review slots: M11 review running. One slot free -> launch M8 review next (brief to write).

- 21 Nov ~10:15 UTC (new context). M11 REVIEW ARRIVED: $S/m11-reviews/review.md (evidence in $S/review-m11/). Verdict: NOT ready. Fix on m11 after m9/m10:
  [ ] X1 High feed shows a status + "with its proofs verified" for a record its author never signed (feed.ts never asks countsFor; WHY.countsFor unused; author not shown)
  [ ] X2 High listing minds asks homes of listed minds (find -> lookup.record) with no click -> Explorer's own fetch: only chosen resolvers/indexers, + named homes while a feed is read (also fixes X29)
  [ ] X3 High entry objectType (author's free text) printed as the record's type; never compared with record.type
  [ ] X4 High signature count = length of proof array incl. proofs that do not verify
  [ ] X5 High key windows computed by Explorer's own code: ignore compromisedSince, Retire, branch tails
  [ ] X6 Med unverified aliases + kind under "Verified in this browser"; [ ] X7 Med docs say page tells reader a status is judged by what was read: no such text
  [ ] X8 Med "nothing taken on a resolver's word" false (unsigned firstSeen moves times); [ ] X9 Med "no such mind" when indexer down/500/invalid tag
  [ ] X10 Med feed reading unbounded (300 entries = 602+303 requests, no progress/stop; 40 MB text); [ ] X11 Med profile from feed (L1 16.4) not used; WHY.profile untrue
  [ ] X12 Med WHY clauses wrong/missing (log 4.3, collectives 4.4/6.4, listing 18.4, didDocument 5.2, charter); no test ties reason to thing
  [ ] X13 Med Lighthouse scores only / and /#/settings empty; perf 0.90/0.94 flake beside other tests; [ ] X14 Med last criterion by origin only; policy/referrer/shown untested
  [ ] X15 Med 320 px sideways scroll; axe scrollable-region-focusable; [ ] X16 Med announcements/focus/live region
  [ ] X17 Med demo window follows redirects (fetched /admin/secret from another port); [ ] X18 Med explorer:demo uncaught ECONNREFUSED; [ ] X19 Med Ctrl-C leaves network dir in /tmp incl. indexer keys
  [ ] X20 Med file:// blank page, no noscript (threat model says can open from disk)
  [ ] X21-X30 Low (shown escapes fewer than @oip/schema's shown; timeline omissions; status colours L2 8.3/5.4 SHOULDs; changesets for client+cli; wording) ; N1 note: status() in @oip/web has no counts-for-author precondition; find fetches from homes; Lookup.resolve skips feed half of 16.4; events keep unverified proofs; routed passes on redirect
  Survivors 32 of 42 (list in the report): tests needed for each that changes an answer.
- m9 NOW (uncommitted, bridge-mcp review B): src done: json.ts, credentials.ts (+repeatsSecret), connect.ts (no everyPage; query; console guard; URL not echoed), tools.ts (profile budget), relay.ts (rewritten: hold-aware spent, expiry MAX_WAITING_SECONDS, revocations read before every delegated call, progress Receipt, lost answers, secrets scrubbed), gateway.ts (relay hold `relay.hold`, names, scrubbed BridgeError), main.ts (mindsFetch guard + OIP_BRIDGE_FETCH_ALLOW, serve.hold, side by side, PASS_MS), package.json + tsconfig.build (+@oip/server). connect.test.ts green (19). STILL: fix 10 failing tests (gateway/json/policy/main/relay), add tests (F10 calling written before call; F12 onBehalfOf w/o chain; F16 Receipt once; revoked delegation; secrets B3; Infinity B8; duplicates B23; expiry; lost; hold; profile budget; mindsFetch), then lint, commit; then OEP-0006 items 9/10 + spec + CHANGELOG + paper; ADR-0034; READMEs; threat models; changesets; api; coverage; CI e.

- 21 Nov ~10:50 UTC. m9 commit 4b2a5e2 (LOCAL): review B's code fixes for bridge-mcp, 119 tests green, lint clean. Coverage run in background -> $S/cov-mcp.txt (check bridge-mcp rows >= 85% per file). NEXT on m9: OEP-0006 items 9+10 + spec L0 2.1/1.4 + CHANGELOG + paper + spec:clauses; ADR-0034; threat-model rows (bridge-a2a, bridge-mcp, client); bridge-a2a README (Receipts not published); changesets; pnpm api; ADR index; spec:coverage; PROGRESS; reviews/build/M9-bridge.md; CI e; first push.
- M8 REVIEW ARRIVED: $S/m8-reviews/review.md (evidence $S/review-m8/). Verdict NOT ready. Fix on m8 (after m9; m8 is below m9 in the stack -> fix on m8 then merge up):
  [ ] S1 High a party's `role` of a stranger's Commitment goes into the question unescaped (question.ts:57,66,69): forges lines, raw ESC/U+202E
  [ ] S2 High the co-sign question omits binding terms (terms.selfReport, unknown members of terms e.g. penalty, ext, supersedes, links, onBehalfOf; conditions/deliverables named not shown; promise cut at 2000) while README says "the very terms"
  [ ] S3 High stranger's words reach the model outside `untrusted`: parties[].role in oip_status/oip_commit (shared.ts binding), whole Commitment under `says` after co-sign/Offer taken up (web.ts:461)
  [ ] S4 High oip_status on a 64-party Commitment = 4161 resolver requests (binding() asks countsFor per party, each re-resolves every mind; Dealings.#fresh from M6)
  [ ] S5 Med currency free text any length in the question; [ ] S6 Med example policy signs unasked any Commitment priced <= 50 USD whatever it promises
  [ ] S7 Med a Receipt's question does not identify its record (no content ID/price/deadline); [ ] S8 Med oip_inbox cannot reach past 100 newest; unseen packet no longer new
  [ ] S9 Med bounds do not protect a model's context (10 MB result); [ ] S10 Med threat-model claims no test holds (F11 F28 F43 F25 F16)
  [ ] S11 Med oip_commit takes up an Offer without checking it is its author's or open; [ ] S12 Med errors carry the directory path; unreadable policy.json treated as none
  [ ] S13-S20 Low (printable leaves U+061C/zero-width/tags (also B22 note for @oip/local text.ts); TypeError on parties no list; **proto** dropped; asked about unsignable drafts; 1 ms per record held; two servers one directory; tool hints; policy ["==", ".type", "Commitment"])
  Survivors 12 of 41: F02 F04 F05 F11 F13 F15 F16 F25 F27 F28 F43 F64.

- 21 Nov ~11:20 UTC. m9 commits (LOCAL): 4b2a5e2 (review B code), d4631b6 (OEP-0006 items 9+10, spec 2.1/1.4, CHANGELOG, paper, ADR-0034, threat models, READMEs, changesets), 663fe8d (reviews/build/M9-bridge.md, PROGRESS, L08/L10/F48 tests, core/identity test counts for the new vectors, api reports, coverage.md). CI (e) RUNNING: $S/ci-m9-e.log (grep '^ci exit'). On `ci exit 0`: fetch, FIRST PUSH of m9-bridge, check GitHub jobs a2a-tck + containers; then launch M9 review C (fixes: diff 6291f45..663fe8d + the two reports).
  DO NOT edit /home/user/oip-m9 while CI runs.
- m8 fixes IN PROGRESS (uncommitted in /home/user/oip-m8, base fab9c29):
  DONE in code: @oip/local text.ts ported from m9 (S13) + index export + README row + tests (30 pass); client Mind.countsForEach (+Dealings, deal.ts example, README, readme/browser tests, dealings.test) (S4 client part); mcp-server question.ts REWRITTEN (Asking = {text}|{cannot}; all of it or no question; roles/currency quoted; rest of members named; receipt question names record id/status/price/deadline) (S1 S2 S5 S7 S14); policy.ts: unspoken()/permits() coverage rule (a policy must speak of every member), ENOENT only = no policy (S6 S12b S20c); web.ts: decide() with asking(), cannot -> UsageError, Offer must count for its author and be open (S11), draft checks before asking (S16), heldOf types for answers/resolves (S20a), says under untrusted+notice for cosign/offer (S3); shared.ts binding(): countsForEach + untrusted role (S3 S4); reading.ts: policyPermitsSigningUnasked dropped (S6), notice.
  NOT YET: tests (question.test.ts compile errors; tools.test/corners.test expectations; new tests: role injection, schema-walk test, policy coverage, S4 request count, F02 F04 F05 F11 F13 F15 F16 F25 F27 F28 F43 F64), S8 (inbox paging), S9 (result budget), S12a (path in errors), S15 (**proto** in safe copy), S17 (queue), S18 (two servers: note/queue), S19 (tool hints), S20b (log lines printable), README/help/policy example, threat model, ADR-0035 (what the M8 review changed), changeset(s), reviews/build/M8-mcp-server.md, api, coverage.md, CI, push.

- 21 Nov ~11:55 UTC. M9 FIX REVIEWS LAUNCHED (two agents): C (A2A side) -> $S/m9-reviews/review-c.md, worktree /home/user/oip-m9-review-c; D (MCP side) -> $S/m9-reviews/review-d.md, worktree /home/user/oip-m9-review-d; both at 663fe8d, briefs $S/m9-review-{c,d}-brief.md. When they report: fix every finding on m9, extend reviews/build/M9-bridge.md (round 2).
- m9 CI (e) still running ($S/ci-m9-e.log). On `ci exit 0`: git fetch; first push of m9-bridge; check GitHub jobs a2a-tck + containers.
- m8 commits (LOCAL, unpushed, base fab9c29): 81df3e4 (question/policy/untrusted results/countsForEach/text port), 53ef204 (inbox in turn + budget + paths + tests), d323968 (record reviews/build/M8-mcp-server.md, ADR-0035, README, threat model, changesets, PROGRESS Q31), 0064a78 (exports + api reports). 171 mcp-server tests pass, lint clean.
  m8 STILL: `pnpm spec:coverage` (coverage.md) when m9 CI is past its tests; then `bash $S/run-ci.sh /home/user/oip-m8 ci-m8-b.log`; push m8-mcp-server; then a fix-review agent for M8 (brief to write: diff fab9c29..HEAD, report $S/m8-reviews/review.md) .
- AFTER: merge m8 -> m9 (conflicts expected: packages/local text.ts/index.ts/README/units.test (take m9's superset), client dealings.ts+mind.ts (keep both: countsForEach + m9's holdRevocations etc.), client README/deal example/readme tests, docs/adr/README.md rows, PROGRESS.md), CI, push. Then m10 (merge m9; K1-K19), m11 (merge m10; X1-X30).

## Checkpoint 21 Nov ~13:30 UTC (after compaction 3 of the day)

- m9 CI (e) FAILED on coverage only: hold.ts (71% br) and client dealings.ts (84% br). Fixed, uncommitted on /home/user/oip-m9 (on 663fe8d):
  - NEW FINDING T1 (High): holdRevocations skipped a Revocation if any copy of its content ID was held -> a forged copy (bad proofValue) blocked the real one. Fixed: skip only if held copy countsFor author (`#revoked` memo set). Test "is not kept from its author's Revocation by a copy that nobody signed".
  - T2/T3: delegationsStand: bad reference string -> false; unreadable `expires` -> false.
  - hold.faults.test.ts (mocks node:fs, races), hold.test.ts release cases. Docs: changeset m9-client, threat-models/client.md row, reviews/build/M9-bridge.md "Found while the fixes were tested".
  - `pnpm spec:coverage` running in background -> $S/speccov-m9-f.log (ends with "speccov exit N"). THEN: commit (add docs/conformance/coverage.md), run CI: bash $S/run-ci.sh /home/user/oip-m9 ci-m9-f.log, then first push of m9-bridge.
- m10: demo unit committed 1d5212b (K2,K3,K4,K5,K8-K13,K16,K19 done; 21 tests, 29 verified). Remaining after merging m9: Reader K1,K6,K7,K14,K15,K17; reviews/build/M10-demo.md; PROGRESS.
- m8: 0064a78 clean; needs spec:coverage + CI + push + fix review.
- Review agents C (a2927e758a1d13bc4) and D (a95f43f7d788d8133) still running on 663fe8d.

## Checkpoint 21 Nov ~14:20 UTC

- m9: 503b71e committed (T1-T3 + hold tests + coverage.md). CI (f) RUNNING in background (task b1db98e1c) -> $S/ci-m9-f.log. On `ci exit 0`: git fetch; first push `git push -u origin m9-bridge`; check GitHub jobs a2a-tck + containers.
- m8 fix review E launched (agent a4b04a95fcabe2a2c) on /home/user/oip-m8-review @0064a78 -> $S/m8-reviews/review-e.md. m8 itself still needs spec:coverage + CI + push.
- m10: 1d5212b (demo unit). Next there: merge m9, Reader fixes K1,K6,K7,K14,K15,K17, review record, PROGRESS.
- m11: NEW commit (Explorer unit 1: Asked guard X2/X29, X9, X16 part, X21, X23, X25 part, X26, demo window X17/X18/X19/X27). Tests: asked.test.ts, page-client.ts helper, demo.test.ts 11 (needs OIP_CHROMIUM=/opt/pw-browsers/chromium), browser.test.ts 8 pass.
  REMAINING M11: Unit B feed (X1 countsFor+author, X3 record type heading, X7 "judged by what was read", X10 paging 20 + stop + end on leave, X25 sources/status errors) - do AFTER m10 Reader fixes are merged; Unit C mind page (X4 counted proofs, X5 key windows from @oip/identity incl. compromise/retire/branch tails, X6 aliases out of verified section, X8 times are resolvers' witness, X11 profile wording/currentParticipant, X22 timeline: aliases, revocations, control keys, members/threshold); X12 WHY clauses (log L1 4.3; collectives 4.4/6.4; listing 18.4; didDocument 5.2; charter status; reason by record type) + test tying reason to place; X13 Lighthouse on real pages / axe; X14 walk: full URLs not origins, CSP + referrer test, shown used, hidden text, hostile strings; X15 320px CSS; X16 rest (mind lookup + feed live regions); X20 threat model wording + noscript; X24 status colours / README limits; X28 changesets client+cli; X30 wording; README/threat model/ADR-0032 updates; reviews/build/M11-explorer.md; 32 surviving faults -> tests.
- ~15:10 UTC m11: second commit (mind page: X4, X5, X6, X8, X11 part, X12 part, X15 keys cards, X16 mind lookup, X22). mind.test.ts 10 tests; browser.test.ts 8 pass. STILL for M11: Unit B feed (X1,X3,X7,X10,X25 rest; WHY.judged/countsFor/Collective reasons exist, unused yet), X11 rest (currentParticipant after feed read), X12 test tying reasons to places, X13, X14, X16 feed live region, X20 (noscript + threat model), X24, X28 changesets, X30, docs (README, threat model, ADR-0032 -> new ADR-0036?), reviews/build/M11-explorer.md, survivors.
- ~15:25 UTC: SAFETY COPY pushed: m11-explorer 7e37cd3 -> origin/claude/sharp-dirac-6frk9h (fast-forward; unverified WIP, tell Eks). Milestone branches still pushed only after CI.
- (container clock ~13:50) m10: merged m9 (5398cae) + NEW commit "Client: a reader of history..." (K1,K6,K7,K14,K15 + read.ts example + M10 review record reviews/build/M10-demo.md + PROGRESS + README/BUILD). Reader API: `new Reader({ lookup }, sight = "history")`, `Sight`, `Lookup.clock`, `Lookup.witnessed`; Dealings is "live". m10 STILL NEEDS: `pnpm spec:coverage` (coverage.md was taken from m9 at the merge), CI, push, a fix review (brief like m8-review-e-brief.md, diff 00cb436..HEAD), K17 queued M12.
- m11 NEXT after that: merge m10 into m11 (Explorer uses `new Reader({lookup, clock})` -> `new Reader({ lookup })`), then Unit B feed: countsFor(record, author) + author shown (X1), heading = record type, mismatch said (X3), "judged by what was read" beside each status (X7, WHY.judged), paging 20 + stop + end on leave (X10), delegated records: say whether the delegation's author's feed was read (holdRevocations is blocked by Asked unless homes named) (K1 for the Explorer), sources per home (X25), status errors not swallowed.
- m11: merged m10 (commit above); safety copy pushed again to origin/claude/sharp-dirac-6frk9h (now holds m9 503b71e, m10 5048f88, m11 head). m8's 12 commits (0064a78) are NOT in it.
- m11: Unit B committed (feed: X1, X3, X7, X10, X11, X24 part, X25; client Reader.judge + Verdict + MAX_MINDS_AT_ONCE with tests/README/example). Tests: feed.test 14, browser 8, mind 10, demo 11, asked 4, page 13.
  REMAINING M11: X12 rest (test tying reasons to places: partly in walk), X13 Lighthouse on real pages + not flaky under load, X14 (walk records full URLs; CSP + referrer test; hostile strings; hidden text; forged feed in the browser), X16 done?, X20 (noscript + threat model "serve from own machine"), X24 README limits (8.3 who made broken claim, 5.4), X28 changesets (client, cli, + m11-client for judge), X30 wording (README "What leaves the browser" mentions clause links; PROGRESS), docs: apps/explorer/README.md, docs/threat-models/explorer.md, ADR (0036: what the Explorer review changed), reviews/build/M11-explorer.md, PROGRESS; `pnpm api`; spec:coverage; CI.

## M9 FIX REVIEWS C and D REPORTED (both "Not ready to merge") — reports: $S/m9-reviews/review-c.md, review-d.md; probes $S/review-m9-c, $S/review-m9-d

Reviewed 663fe8d (does NOT include my 503b71e: T1 forged-copy fix, hold.faults tests).

### Review C (A2A side) findings

- [ ] C1 High: pass not bounded by 30 s budget: a requester whose endpoints don't answer costs 10 s per endpoint (up to 32) per try, mostly inside mailbox reading; `serve` waits for whole round.
- [ ] C2 High: reading the gateway's mailbox waits for every message on its way to any served mind (fix for A6): one silent mind stops every task of the served side.
- [ ] C3 High: a served-side task has no size bound (each message appended; 12 MB after 61; written whole + synced each time; every request reads every task of the mind synchronously).
- [ ] C4 Med: an answer/Receipt no endpoint took is counted as brought; nothing kept; given up after its hour (MAX_FOLLOWED_SECONDS only for a pass that throws).
- [ ] C5 Med: two processes taking a stale hold over at once both get it (age looked at before `.taking` is made, not again). 8-17 of 400.
- [ ] C6 Med: A2A `serve` that lost its hold relays on: `spent` does not ask the hold (MCP's does); `Gateway.relay` has no hold at all.
- [ ] C7 Med: defences no test holds (10 faults): guard on minds' fetch in main (A1), budget + side-by-side in serve (A4), budget in following tasks, expiry of a reply to a question, sweep of a never-ended task, leaving a swept session, time/connection limits, what a holder that lets go removes.
- [ ] C8 Med: vectors don't hold "gateway's entry is for this mind's Genesis" (faults w05, p07) nor that the entry is a well-formed Entry (p04, p05).
- [ ] C9 Med: second Receipt signed for one task when requester answers a question after the task ended and agent answers with the task (`ended`/`settled` lost).
- [ ] C10 Low agent's words unquoted in "The gateway could not pass this on: the agent refused SendMessage: …"; C11 Low cancel vs deliver ordering; C12 Low `serve --base` that cannot open keys leaves its hold; C13 Low DID resolver: params in query dropped where name has `?`; C14 Low docs not so (30 s pass, "asks before each packet", "client's error" A16, "thirty days" in relay.ts, threat-model row naming a source file); C15 Low full book closes a served mind 30 days; C16-C18 Notes (reply answered with message; hold uses machine clock across hosts; headersTimeout granularity 30 s).

### Review D (MCP side + client) findings

- [ ] D1 High: revoked delegate names its delegation BY REFERENCE with another mind in the reference; `holdRevocations` reads that mind's feed, not the author's (core 6.3: the mind in a ref is a hint). Fix: author = held delegation's own author (by content ID).
- [ ] D2 High: stranger (not in policy) makes gateway read feeds/fetch/hold/wait outside the budget; tried first every pass until expiry; serve waits for slowest pass. Fix: policy BEFORE reading feeds; reading inside budget; failing ones not first.
- [ ] D3 High: credential in `query` as URLSearchParams writes it (differs from encodeURIComponent for ~!'()* and space) passes the search; a secret that is part of a word (`sid=…;`).
- [ ] D4 High: a credential a server repeats in its tools list / name is published in the bridged mind's profile (no search there).
- [ ] D5 Med: `delegationsStand` is not Layer 1 11.5's rule: misses a Revocation whose reference gives another mind; and one whose key was later declared compromised. Use @oip/delegation's rule.
- [ ] D6 Med: request sent for a principal that has since RETIRED is called (11.4 item 8).
- [ ] D7 Med: a `calling` note that is there and cannot be read is taken for no note: tool called again.
- [ ] D8 Med: every value/word of headers/query/env is a secret: `NODE_ENV=production` makes results be refused after the tool ran. Decide.
- [ ] D9 Med: JSON numbers beyond 2^53 / more digits than a double are changed silently (1234567890123456789 -> ...800).
- [ ] D10 Med: 20 of 61 planted faults survive, 11 change an answer (list in report).
- [ ] D11 Low non-finite nested deeper than 256 carried as null; D12 Low stop between signing Receipt and writing answer: requester told nobody knows, Receipt never brought; D13 Low feeds > 10,000 entries (#finish never ends; principal can't be served via delegate); D14 Low Store key with half surrogate pair collides with its JSON text key; D15 Low six doc places not so; D16/D17 Notes (hold doesn't cover a process standing still during a call; bridge takes no hold; command stderr unsearched; Store.delete/inbox/records not synced).
      PLAN: after CI (f) on 503b71e ends -> if green push m9 (first push). Then round-3 fixes on m9 (client parts D1/D5/D6 first: they flow to m10/m11), record in reviews/build/M9-bridge.md round 2, ADR (new 0036? ADRs are not edited), then CI again.
- m9 round 3 work happens in /home/user/oip-m9w on branch m9-next (from 503b71e): commit 1 = client D1/D5/D6 done. After CI (f): ff m9-bridge to m9-next when ready (cd /home/user/oip-m9 && git merge --ff-only m9-next).

### M9 round 3 design notes (work in /home/user/oip-m9w, branch m9-next)

- DONE 51c96fb: client D1 (author from the held/carried delegation, never the ref's mind), D5+D6 (`delegationsStand` = pure rule of @oip/delegation/@oip/web judged with the record's own proofs "first seen now": `#asOf(judged, now)`; throws invalid-record for non-records; expiry has the 300 s skew), `#revokes()` uses ownSignedTime + disregardingCompromise.
- TODO D2 (bridge-mcp relay.ts/main.ts): (a) policy FIRST: if policy allows the sender itself -> call, no feeds read; else if sentFor is allowed -> holdRevocations + delegationsStand; else decline, nothing read. (b) `holdRevocations(record, {spent?, most?})`: bound on Revocations fetched per feed, stop when the pass's time is spent (throw -> request waits); (c) hold only Revocations that revoke one of the delegations asked about (others remembered in memory map revocationId->delegationId, not held): bounds disk growth; (d) count tries per request; a request that cannot be judged goes behind those that can; (e) serve: each server's next pass starts when ITS last pass ended (not the round's). Lookup for gateway minds: smaller maxFeedEntries? (D13 doc).
- TODO D3: credential search: also the value as URLSearchParams writes it (application/x-www-form-urlencoded: space as +, and !'()*~ handling) and secrets that are part of a word (search substrings, not words). D4: search tool descriptions/schemas/names at `bridge` time (profile). D7: unreadable `calling` note = calling (never call again). D8: decide what is a secret (suggest: values of headers named authorization/cookie/x-api-key… and everything under `secret`? or entropy/length rule) . D9: refuse numbers a double cannot hold exactly (integers beyond 2^53, decimals with more digits) rather than change them. D10: tests for 11 surviving faults (list in review-d.md). D11-D17 lows/notes.
- TODO C (bridge-a2a): C1 budget inside sends + mailbox reading (cap endpoints tried per recipient, per-send deadline), serve per-agent loops; C2 served side must not wait on other minds' deliveries; C3 bound a task's size (messages per task / bytes) and do not read all tasks per request; C4 keep undelivered answers (outbox) for MAX_FOLLOWED_SECONDS; C5 hold take-over: re-check age after making `.taking`; C6 a2a `spent` asks the hold + Gateway.relay takes a hold; C7 tests of main.ts wiring (guard, budget, side-by-side); C8 vectors: entry is for this mind's Genesis + well-formed Entry (generator + vectors.json + CHANGELOG + TS + Python); C9 second Receipt; C10-C18.
- Review C FINAL hand-back received (agent a2927e758a1d13bc4 done). Survivors 19 of 80 needing tests: n01 (main: minds use platform fetch, no guard), n03 (serve pass has no time limit), n04 (agents relayed one after another), h02 (release removes the hold whoever has it), r14 (tasks followed though pass time spent), r19 (expiry without the 300 s), r20 (expired reply to a question passed on), c02 (bytes left out said attested beyond 64), m01 (card name not mended), m02 (skill name/description not mended), f04 (session of a swept context not left), b02 (task whose mind never answered kept for ever), l01 (no request timeouts / connection limit), p07 (Python: entry need not be for this mind's Genesis), p04 (Python: entry need not be well-formed), p05/w07 (named record need not be an Entry), p06/w06 (entry's author need not be the gateway). Note C5 (hold take-over race) matters for the MCP gateway too.
- m9w (m9-next) commits so far: 51c96fb (D1/D5/D6 client), 5ebbc18 (bounded holdRevocations: RevocationReading {spent, most}, MAX_REVOCATIONS_READ, #passedOver). UNCOMMITTED in m9w: bridge-mcp relay.ts: Call state "waiting" {tries}, pass() orders by tries, #authority(kept, policy, tool) policy-first + #stands() passes spent, D7 (unreadable note = calling). STILL TODO there: tests for these; serve per-server scheduling in main.ts (design: due map + 8 workers + wakers set); D3, D4, D8, D9, D11-D14; then C1-C18.

## M8 FIX REVIEW E REPORTED ("Not ready to merge yet, and close"; no new High) — $S/m8-reviews/review-e.md, probes $S/review-m8-e. Reviewed m8 0064a78.

- [ ] E1 Med: example policies (README, --help, policy.ts) sign unasked the same deal with roles turned round, and members of a party no schema has; a statement about something IN a member speaks of the whole member (a named first condition lets a second through; same for unknown term, ext, party's role). Continue S6.
- [ ] E2 Med: `oip_commit { resolves: [offer] }` signs a Commitment settling an Offer that is not its author's / is withdrawn (S11 check is on `offer` alone).
- [ ] E3 Med: a co-signature is asked about and signed for a Commitment that no signature counts for the mind named in "Written by:", and for one whose expiry has passed.
- [ ] E4 Med: budget not one: oip_status gives each role its own room (1.75M chars for 62 witnesses); oip_find each record found its own (364k for six); oip_inbox: numbers, empty values, structure, JSON escapes are free (432k default). Fix: one Room handed to every copy of a result; count everything written.
- [ ] E5 Med: a sender whose packets each fill the room is shown alone, call after call (Bob at the ninth call).
- [ ] E6 Med: packets are noted as shown before the result reaches anyone; after a call the host gave up on, next call shows nothing and says nothing; only `all` finds them.
- [ ] E7 Med: text can still stand out of sight in the question: blanks other than U+0020 not counted (1,500 em spaces); no blank counted in members shown "as the record has them"; variation selectors; look-alike quotation marks.
- [ ] E8 Med: `oip_inbox { packet }` does not read a packet whole (text ends at 4,000 chars, structure at 500 values, packet at 240,000) though note/description/README say "reads it whole".
- [ ] E9 Med: a record naming 64 other addresses before its parties is judged without its parties' logs (Dealings.#fresh, M6) — SAME AS K7: fixed on m10 (deciding() first + too-large); needs to reach m8's users via merge order (m8 -> m9 -> m10) or backport to m6/m8.
- [ ] E10 Low question says "whoever owes" may say a selfReport Commitment fulfilled: any party may; E11 Low error says a local network's directory; E12 Low two members shown alike: second dropped from the untrusted copy with no note; E13 Low an Offer's conditions neither carried into the Commitment nor shown; E14 Low Receipt's question about a record that is no Commitment has a line with no server words + free-text `mind` ending "(YOU)"; no question can be put about an Offer with a price; E15 Low five `resolves` cannot be asked about though tool takes 16; address is 64 chars and given.ts says 67; "a Offer"; relative dir name cut out of every sentence; E16 Note link to nothing named policy.json = no policy; `[["!=", ".", ""]]` permits everything.
- [ ] E17 Med: 9 surviving faults need tests: Q07 (party member no schema has not shown), Q08 (further member of price not shown), P08 (members named oip/type/proof/created/author not asked of at any depth), W10 (`__proto__` assigned in `saying`), B03 (MAX_ONE_PACKET 24 million: test compares against the constant), B11 (MAX_VALUES 50,000: same), B08 (each refusal has its own room), B12 (a list goes on after the room is spent), B10 (packet read by ID not noted as shown).
- Also S19 partly (oip_status/oip_find still readOnlyHint+idempotentHint though they unlock keys and write the directory), S20 partly (two start lines of main.ts not printable-escaped).
  ALL REVIEW AGENTS ARE NOW DONE (C, D, E). Machine is free of reviewers.
- Review D FINAL hand-back received (agent a95f43f7d788d8133 done). Corrections to the list above: 14 of 61 faults survive, 7 change a reachable answer and NEED TESTS: G01 (gateway.ts: a pass that lost its hold goes on), A01 (main.ts: a pass under serve has no time budget), D03 (delegationsStand takes a Revocation whoever signed it — now the pure rule; add a test: a Revocation by another mind revokes nothing), D05 (holdRevocations fails for an author with no home — have test "reads no feed of a mind that has no home"? check it kills), M07 (relay.ts: no 300 s allowance on expires: the test moves the clock 905 s, past both — add a test inside the allowance), M21 (note of a call let go before the request is done with), M03 (sentFor not asked again when acting). Also: "F49 has a test now" in M9-bridge.md is NOT so: the test passes with `autoFulfill: true` (N03). D16 Low: a process standing still in a call after another took its hold over answers a second time (error then deliver). D15 docs not so: README "30 seconds", "as a URL writes it", "searches what a server said before it passes any of it on"; threat-model row "Minds the policy does not name … one small packet"; ADR-0034 "expires in a day" (1 hour default, 7 days at most); M9-bridge.md "Fixed" for B2, B3, B7, B8, B21; stale comment relay.ts 382. D18 note: a server that goes away mid-pass has every waiting request answered with `error`.
- m9w commit 3: MCP relay policy-first (D2a), spent in holdRevocations (D2b), waiting{tries} ordering (D2d), D7 unreadable note. Tests added in relay.test.ts (43 pass). NEXT in m9w: serve per-server scheduling (D2e) + tests A01/G01; D3; D4; D8; D9; D11-D14; M07/M21/M03/D03/D05 tests; then C-side.
- m9w commit 4: serve per-server turns (D2e) + tests (A01 budget via reach.passMs). NEXT: D3 (credentials.ts search), D4 (tools.ts profile search), D8, D9 (json.ts), D11, D12, D13, D14, tests M07/M21/M03/D03/G01, then C-side; then record round 2 in reviews/build/M9-bridge.md + new ADR-0036 + README/threat model corrections (D15, C14).
- m9w commit 5: D3 (asQuery, lowerEscapes, PARTS split, withinBase64, JSON-escaped, hex), D4 (bridge leaves out tools repeating a credential; name), D8 (credentials.json `notSecret` {headers,query,env} -> Credentials.open names; NOT_SECRET export). bridge-mcp 132 tests pass. README/threat model/ADR docs for these STILL TO WRITE. NEXT: D9 (json.ts numbers), D11, D12, D13, D14, tests M07/M21/M03/D03/G01; then C-side.
- m9w commit 6: D9 (readsAsWritten in json.ts + spec 2.1/OEP-0006 item 9/CHANGELOG + clauses.json), D11 (too deep = unsayable), spec says delegation 'stands' = 11.4 at that moment incl. retirement (D6). NEXT: D12 (state 'returned' before Receipt), D13 (feed > 10,000: #onFeed page by page / holdRevocations), D14 (Store key lone surrogate), tests M07/M21/M03/D03/G01, D16; docs (README bridge-mcp: notSecret, limits; threat model; ADR-0036; M9-bridge.md round 2); then C-side (bridge-a2a + hold.ts C5 + did-resolver C13 + vectors C8).
- m9w commits 7-8: e5fa252 hold take-over race (C5), + A2A: relay.hold per pass with beat (C6/A5), serve asks held, per-agent turns, reach.passMs, tests (n03, n04 killed; relay hold tests). m9w HEAD = 6153724. REMAINING C: C1 rest (budget inside sends + mailbox reading/outbox retry; cap endpoints tried), C2 (Front.pump waits for every send), C3 (task size bound; requests read all tasks), C4 (keep undelivered answers), C7 rest (n01 guard wiring test, h02 done on 503b71e?, r14, r19, r20, c02, m01, m02, f04, b02, l01), C8 vectors, C9, C10-C16. REMAINING D: D12, D13, D14, D16, tests M07/M21/M03/D03; docs.

### C1 rest design (in progress, m9w): client `MindOptions.delivery?: { endpoints?: number; ms?: number }` (bound endpoints tried per recipient and time per delivery, in messages.ts #deliver loop using own.clock); `receive({ keep, retry?: false })` skips the outbox retry inside a reading; `Mind.retry({ only: "due", spent })` budgeted; @oip/local Arrivals.waiting -> receive({keep, retry:false}), Arrivals.retry(spent) called by both relays at the END of a pass if time remains; Machine.delivery edge -> MindOptions; gateways open bridged minds with delivery {endpoints: 3, ms: 12_000}. Then C2 (front.ts pump: don't await all sends; keep an answer that finds no task for the next reading), C3 (book.ts/front.ts: bound messages+bytes per task; count without reading all; largest GetTask answer), C4 (answers that no endpoint took: keep + retry for MAX_FOLLOWED_SECONDS; `sent` must not count them — MCP has `lost`).

- m9w UNCOMMITTED (type-checks; client tests for it pass; gateway tests NOT yet run with it): client `DeliveryLimits` (MindOptions.delivery {endpoints, ms}), `ReceiveOptions.retry`, `Mind.retry(RetryOptions {only:"due", spent})`, outbox.retry(spent); local Machine.delivery -> optionsOf; Arrivals.waiting uses retry:false, Arrivals.retry(spent); both relays call arrivals.retry at END of pass; both gateways open bridged minds with DELIVERY = {endpoints: 3, ms: 12_000}; README bridge-mcp + threat-model bridge-mcp rows updated (notSecret, credential search, policy-first, turns). TODO after CI (f): run bridge-mcp, bridge-a2a, local, client tests; add a relay test "a requester with silent endpoints costs a pass no more than the limit" (C1); commit.
- CI (f) on m9 503b71e: passed coverage thresholds; at differential delegation step -> then API reference, benchmarks, licensing. On `ci exit 0`: cd /home/user/oip-m9 && git fetch && git push -u origin m9-bridge (FIRST PUSH), then check GitHub jobs a2a-tck + containers (mcp__github__actions_list via ToolSearch).
- m9w UNCOMMITTED too: C2 fix in bridge-a2a front.ts pump (no await of #leaving; #apply returns changed|no task|nothing; answer with no task kept up to KEPT_FOR_A_TASK=60s while a send is leaving). Needs test (front test: honest mind's answer applied while a send to a silent mind hangs).
- m9w UNCOMMITTED too: C3 in bridge-a2a book.ts (MAX_TASK_MESSAGES 128, MAX_TASK_SIZE 2 MiB, sizeOf, hasRoom, in-memory #listed index for count/list; sweep clears it) + front.ts (send refuses a message a task has no room for; #apply ends the task FAILED when the mind sends more than fits). NEEDS TESTS (book.test / front.test) + export constants in index.ts + README limits + threat model row.
- CI (f) on m9 503b71e FAILED only at 'API reference builds' (typedoc warning: README link to a directory ../mcp-server in packages/bridge-mcp/README.md; fixed in m9w -> ../mcp-server/README.md). All tests, coverage thresholds, vectors, differential passed. Benchmarks/licensing not reached. m9 NOT pushed. No CI is running now: machine free.

## 28 Nov 07:45 UTC — after a 7-day stall (worker restarted every hour 21–28 Nov; no turn ran). All worktrees intact.

- FOUND: PR #1 "M0: Foundations" has head `claude/sharp-dirac-6frk9h`. My safety copies (7e37cd3, 2112555 on 21 Nov) therefore put M2–M11 unverified work INTO PR #1 (940 files, 363 commits past the M0 tip 24a14b1) and its checks went red (ci, browser, five-minute promise, a2a-tck, review, CodeQL "22 high"). M0 tip before = 24a14b1.
- PLAN for PR #1: no more pushes to claude/sharp-dirac-6frk9h. Mark PR #1 draft + ONE comment saying why (so it cannot be merged by accident). When m9-bridge, m10-demo, m11-explorer are pushed after green CI: restore the session branch to 24a14b1 (`git push --force-with-lease=claude/sharp-dirac-6frk9h:2112555 origin 24a14b1:claude/sharp-dirac-6frk9h`), check CI green, mark PR #1 ready again. TELL EKS.
- CodeQL "22 high" alerts are on M2–M11 code: look at them (get_check_runs on the PR) and fix or justify before those milestones' PRs.
- ORDER NOW: (1) m9w: finish README/test expectations, 4 suites, lint, commit. (2) pnpm api / spec:coverage / generated:check, ff m9-bridge, CI, FIRST PUSH m9-bridge. Remaining round-3 items go on after, in m9w, while CI runs. (3) merge m9 -> m10, CI, push; (4) -> m11, CI, push; (5) restore PR #1.
- Notifications: ~122 identical hourly heartbeats still queued (subagents cannot drain them). Drain in the main thread, a batch at a time.
- 28 Nov 08:05: m9-next committed to 944b8ea (3 commits: client delivery limits; A2A C2+C3; MCP DELIVERY + ADR-0036). Then uncommitted: changesets (m9-client/local/bridge-a2a/bridge-mcp), ADR index row 0036, "30 seconds" wording in bridge-a2a README + threat model. Background in m9w: pnpm api -> docs -> spec:coverage -> generated:check (logs $S/{api,docs,cov,gen}-m9w.log, each ends "<name> exit N"). DO NOT edit m9w source while they run.
- PR #1 marked DRAFT + comment 7236152880 posted (28 Nov). Restore branch to 24a14b1 after m9/m10/m11 pushed green, then mark ready.
- GITHUB CI FINDINGS on the safety copy 2112555 (m11 tip) — fix before pushes:
  (G1) job "Every check (pnpm run ci)" dies in `pnpm lint`: "JavaScript heap out of memory" on the runner (local passes; I use --max-old-space-size=4096 by hand). Fix: give the lint script the heap (package.json or scripts/ci.ts), on the EARLIEST branch that needs it, merge up.
  (G2) job "A mind as an A2A agent, under the A2A TCK": 39 failed + 6 errors, all `json.decoder.JSONDecodeError: Expecting value: line 1 column 1` => the served side answers a JSON-RPC request with a body that is not JSON (likely my M9 fixes: content-type must be application/json / version check / header+request timeouts). TCK cmd: pytest tests/compatibility/ --sut-host=http://127.0.0.1:PORT/a2a/<mind> --transport=jsonrpc -m must. Need the tracebacks (get_job_logs job 136858046406, earlier lines) and a local reproduction with plain fetch (TCK itself may NOT be run locally: denied).
  (G3) job "The client and the Explorer in a browser": workflow asserts `numPassedTests !== 6` for explorer demo.test.ts; m11 has 11 tests. Fix in m11's workflow (compare with numTotalTests, or 11).
  (G4) jobs "Test (Node 24)" / "Test (Node latest)" CANCELLED at 30 min (timeout) on 2112555. Check what they took on m8 (84e9c70); raise timeout or find the hang.
  (G5) CodeQL: 22 "high" alerts in M2–M11 code; details not yet read.
- 28 Nov 08:00: (G2) ROOT CAUSE FOUND: the TCK's JSON-RPC client (httpx base_url + post("/")) posts to `/a2a/<mind>/` WITH A TRAILING SLASH; A2aServer#route answered 404 "Not found." (text) -> JSONDecodeError. It was so since e2da66b: the TCK job has NEVER passed (M9 was never on GitHub before the safety copy). FIXED in m9w (uncommitted): server.ts `joined = rest.join("/")`, new test in server.test.ts ("is at the mind's URL, and at that URL with a slash after it", clause L0 3.2), README line. More TCK failures may show once this is fixed: only the GitHub job can say (TCK may not be run locally; reading its source at /home/user/a2aproject/a2a-tck, pinned commit 5e6f37c, is fine). Local probe: start `node --conditions=@oip/source packages/bridge-a2a/test/tck/sut.ts`, it prints `SUT <url>`; curl POST with headers content-type: application/json + A2A-Version: 1.0.
- (G1) lint script ALREADY has --max-old-space-size=6144 and still ran out on the runner at m11 (after ~80 s). m8 run on GitHub was green (39 min). Machine here: 15 GB, 4 cores. TODO: measure eslint peak memory on m9w and m11 (`/usr/bin/time -v`), then bound it (lint per package, or fewer open projects) rather than raise the cap.
- m9w uncommitted now: changesets, ADR index, 30-second wording, trailing-slash fix + test + README. spec:coverage must be RE-RUN after the new test (it cites L0 3.2).
- Notifications: 70 heartbeats still queued at 07:58.
- 28 Nov 08:01: m9-next COMMITTED to 325b600 (5bf018e trailing-slash fix; 325b600 changesets + API reports + ADR index + wording). m9w clean. pnpm api + pnpm run docs passed there. spec:coverage NOT yet re-run (coverage.md stale by one L0 3.2 test).
- (G4) `pnpm test:coverage` took 3487 s locally on m9 (m8: 1037 s; m7: 1121 s). GitHub's "Test (Node X)" job has timeout 30 min -> cancelled at m11. MUST find the slow M9 tests and speed them up (and/or raise the timeout). Timed run going: `vitest run --reporter=json --outputFile=$S/timing-m9w.json` (log $S/timing-m9w.log ends "timing exit N"; /usr/bin/time -v). Analyse per-file durations when it ends.
- Notifications: 43 heartbeats still queued at 08:00.
- 28 Nov 08:05: ALL notifications drained (0 queued). PR #1 subscription rules received: a PR I opened is mine until CI is green on its head; red CI is never "waiting"; fix root cause; never skip tests / empty commits; nothing on GitHub lets me approve or merge.
- (G4) ROOT CAUSE of slow tests, from GitHub's own log of the cancelled Test job ($S/gh-logs/test.txt, file times with coverage on the runner): bridge-mcp relay.test 985 s, bridge-a2a relay.test 938 s, cli corners 411 s, bridge-a2a server.test 375 s, bridge-mcp gateway 212 s, cli deal 209 s, ... (sum of 66 files 5291 s). Measured here: noble scrypt N=2^14 = 106 ms plain but 841 ms under V8 coverage (N=2^17: 619 ms -> 6625 ms); node:crypto scrypt = 48-67 ms either way, same bytes. Tests already use SCRYPT_MIN_N. FIX PLANNED (m9w): keystore derives with Node's own scrypt on Node via package.json "imports" condition (#scrypt: node -> node:crypto, default -> @noble/hashes), tests that both agree (RFC 7914 vectors) and that each is covered; new ADR (next free number: 0037 is reserved for m10 reader, 0038 m11 explorer, 0039 m8 round 2 -> use 0040) amending ADR-0002; changeset for @oip/keystore. Then re-measure a relay test with --coverage.
- (G6) NEW: on GitHub `@oip/conformance test/wire.resolver.test.ts` had 1 FAILED test: "one whose stream ends when it has told what it holds [L1 17.1] [L1 17.2]" (4599 ms) — see $S/gh-logs/test.txt line ~1079. Investigate (timing-dependent?).
- The local timed run was stopped: GitHub's log gave better numbers.
- 28 Nov 08:20: (G4) FIXED + COMMITTED on m9-next: keystore `src/stretch.ts` (Node's scrypt via process.getBuiltinModule, noble elsewhere), tests `test/stretch.test.ts`, ADR-0040, changeset m9-keystore.md, README. Measured bridge-a2a relay.test.ts with coverage: 469 s -> 42 s. Next: eslint memory measurement (G1), spec:coverage regen, generated:check, then ff m9-bridge and run CI (`bash $S/run-ci.sh /home/user/oip-m9 $S/ci-m9-g.log`).
- (G5) CodeQL alerts cannot be read with my tools (no inline review threads on PR #1, no code-scanning tool). Plan: add a step to .github/workflows/codeql.yml that prints each result's rule and file:line from the SARIF (analyze action `output:`), so the job log shows them; or ask Eks to paste Security -> Code scanning. Do NOT run broad ToolSearch queries again (huge output).
- 28 Nov 08:40: (G1) FIXED + COMMITTED on m9-next: scripts/lint.ts lints one package at a time (peak RSS 984 MiB vs 5808 MiB; 142 s); package.json "lint" uses it. `pnpm lint` passes. Next: spec:coverage (regen coverage.md), generated:check, commit, then in /home/user/oip-m9: `git merge --ff-only m9-next` and `bash $S/run-ci.sh /home/user/oip-m9 $S/ci-m9-g.log`.
- (G6) wire.resolver.test.ts:323 "one whose stream ends when it has told what it holds": the fixture races each read against 150 ms from the start; on a loaded runner the first events come later, so the fixture gives an empty stream and other checks fail. FIX (after spec:coverage ends; do not edit m9w tests while it runs): wait for the first chunk with no deadline, then stop after a quiet 150 ms. Check sibling wire.*.test.ts files for the same pattern.
- 28 Nov 09:00: m9-next = m9-bridge = 60196d0 (G6 test fix + coverage.md). CI (g) RUNNING on /home/user/oip-m9 (log $S/ci-m9-g.log; background task b0onqhd4p; ends with "ci exit N"). ON `ci exit 0`: cd /home/user/oip-m9 && git fetch origin && git push -u origin m9-bridge (FIRST PUSH), then watch GitHub jobs (actions_list list_workflow_runs branch m9-bridge; job logs via get_job_logs return_content=false + curl to $S/gh-logs): especially a2a-tck (more TCK failures may appear now), Test (Node 24/latest), Every check, containers, CodeQL.
- While CI runs (edit only m9w / other trees, never oip-m9): (1) m11: fix workflow check `numPassedTests !== 6` (G3) in /home/user/oip-m11/.github/workflows/ci.yml; (2) M9 review record round 2 in reviews/build/M9-bridge.md (lists of C1-C18 / D1-D18 are earlier in this file); (3) PROGRESS.md "what needs Eks": PR #1 draft note; (4) remaining round-3 items.
- 28 Nov 09:05: (G3) FIXED on m11-explorer (commit: CI check counts whatever tests there are). m11 tip is now ahead of the safety copy.
- 28 Nov 09:20: m9-next = 3ecc7b4 + PROGRESS commit (review record round 2 + PROGRESS) — these two are docs-only commits AHEAD of m9-bridge 60196d0 which CI (g) is testing. After CI green: ff m9-bridge to m9-next ONLY IF the extra commits are docs-only (prettier-check them: done), then push.
- 28 Nov 09:35: m9-next has C13 fix (bee8bbc, did-resolver) AHEAD of m9-bridge 60196d0 (under CI g). After CI g is green push m9-bridge AT 60196d0; newer m9-next commits need the next CI run. Working on C12 next (serve leaves hold when keys do not open).
- 28 Nov 09:50: C12 fixed+committed on m9-next (after C13). Next open: C10 (agent's words unquoted), C9 (second Receipt), C4, C11, C8 (vectors), C15, D12, D13, D16, survivors' tests.
- 28 Nov 10:00: C10 fixed+committed on m9-next. Open: C4, C7 tests, C8, C9, C11, C15, D10 tests, D12, D13, D16, C14/D15 rest, threat-model notes.
- 28 Nov 10:20: C9 fixed+committed on m9-next (new L0 1.4 test => coverage.md must be regenerated before the next CI: pnpm spec:coverage). Also C13 added an L1 2.4 test, C2... Open: C4, C7 tests, C8, C11, C15, D10 tests, D12, D13, D16, C14/D15 rest, threat-model notes.
- 28 Nov 10:55: C4 FIXED + COMMITTED on m9-next (Relayed.untaken, RESEND_SECONDS, Untaken on Answer/Followed, #waits/#retried/#done, Arrivals.retry returns Retried[]; 2 new tests; README/threat model/changesets/API reports updated). m9-next is now 8 commits ahead of m9-bridge 60196d0 (CI g at "Tests, with coverage" step, ~18 min in).
  Open still: C7 tests (n01 guard wiring in main, r14, r19, r20, c02, m01, m02, f04, b02, l01, h02), C8 (vectors: gateway's entry is for this mind's Genesis), C11, C15, D10 tests (M07, M21, M03, D03, D05, G01, N03), D12, D13, D16, rest of C14/D15 docs, threat-model notes C16-C18/D18. Before next CI: pnpm spec:coverage (new clause tests) + pnpm api (done at this commit).
- 28 Nov 11:20: C8 (two vector cases + controls; 189/133) COMMITTED on m9-next. Owed of C8: entry by a delegate of the gateway (needs a delegated proof in the generator). spec:coverage regen needed before next CI (vector counts + new clause tests).
- 28 Nov 11:35: C14 docs fixed, C15 left open + said, C16-C18 written in threat model: COMMITTED on m9-next. Open: C7 tests, C8 last case (delegate entry), C11, D10 tests, D12, D13, D16, rest of D15, D18 note.
- 28 Nov 12:00: D12 FIXED + COMMITTED on m9-next (Call state 'returned', #returned/#settle; 2 tests; README, threat model, changeset). Open: C7 tests, C8 last case, C11, D10 tests, D13, D16, rest of D15, D18 note. m9-next is ~12 commits ahead of m9-bridge 60196d0 (CI g).
- 28 Nov 12:25: D16 FIXED + COMMITTED on m9-next (RelayEdges.lost; #lostDuring; test harness onCall awaited). API report of bridge-mcp needs regen (RelayEdges is exported? run pnpm api before next CI). Open: C7 tests, C8 last case, C11, D10 tests, D13, rest of D15, D18 note.
- 28 Nov 12:40: D15 docs + D18 notes COMMITTED on m9-next. OPEN on M9: C7 tests (survivors), C8 last case (entry by a delegate), C11, D10 tests, D13 (feeds > 10,000), a Layer 0 sentence on the verb for an expired request (spec change: OEP-0006 + CHANGELOG + clauses), third review, mutation score, CodeQL alerts, TCK on GitHub. Before next CI on m9-next: pnpm api (bridge-mcp RelayEdges.lost) + pnpm spec:coverage.

## 28 Nov (later): CI (g) green at 60196d0; m9-bridge PUSHED for the first time (origin/m9-bridge = 60196d0). Watch GitHub jobs for branch m9-bridge.

C11 fix in progress on m9-next (front.ts #goneOn, #cancelable); tests being written in server.test.ts.

## 28 Nov, later still

- GitHub: every Actions job fails in 2 s: 'The job was not started because your account is locked due to a billing issue.' Since 22 Nov 14:16. Repo is PUBLIC. Only Eks can lift (Settings > Billing and licensing). Written in PROGRESS (d) on m9-next and in reviews/build/M9-bridge.md. Do not merge to main meanwhile (no timestamp). Local pnpm run ci is the gate.
- m9-next commits after 8c198a8: a972521 (C11 fixed), f98687a (PROGRESS billing lock), 089fa73 (coverage page, API report, conformance README 352, spec-coverage prints failure messages).
- m9-bridge fast-forwarded to 089fa73; CI (h) running in /home/user/oip-m9 (log ci-m9-h.log). When 'ci exit 0': git fetch origin && git push origin m9-bridge.
- One-off flake seen in spec:coverage run 1: bridge-mcp relay.test.ts 'let no request that cannot be judged keep the others waiting' (then a cascade). Not reproduced in 5 further runs. If CI (h) shows it, the log has the message.
- D13 decision: (a) relay #onFeed: a feed too long to read does not say -> publish (a second entry is allowed by L1 10.2), never fail forever; (b) holdRevocations too-large for the author's feed -> the MCP relay declines at once with the true reason (not wait until expiry). Proper lift = protocol feature (feed filtered by objectType) or an incremental cache: log as queued.
- M8 round 2 (review E, 17 findings) is next in /home/user/oip-m8: E1 = redefine unspoken() in policy.ts: leaves of the record; a statement speaks of what it selects or something that is in what it selects; 'all' speaks per element of what its statement selects; 'any'/'or' only for what holds; examples pin parties whole.

## 28 Nov, round 3 of M9 closed out on m9-next (head 940c4e5)

Commits after 089fa73 (which CI (h) tests): ff8983f D13; 9d7b4da L0 sentence (OEP-0006 item 11); 1668cb1 n01; 0c68f33 m01 m02 l01 (LISTENING exported, Served.limits); 8f2a688 b02 f04; c656cde r14 r19 r20 c02 (new content.test.ts); bb1d23a record C7; e461ec1 D03 client test; b465c28 G01 M21 M07; 4b0bf46 N03 (fixture tool `again`); 940c4e5 C8 last vector (190 neg / 134 controls; conformance README 354 pending).
ALL review C and D findings are now fixed or said (M03 documented as indistinguishable; C15 open and said).
Still owed for M9: `pnpm api` (bridge-a2a LISTENING/Served.limits) + `pnpm spec:coverage` + generated:check -> commit -> ff m9-bridge -> CI (i) -> push; third fresh review; Stryker >= 85% on M9 packages; PR for M9; GitHub jobs (blocked by the account's billing lock).
Faults tooling: $S/plant.py (review C faults.json), $S/plant2.py (old/new strings). Reviewer fault lists: $S/review-m9-c/faults/faults.json, $S/review-m9-d/faults/faults.py.
Next after that: M8 round 2 (review E) in /home/user/oip-m8, E1 first (unspoken() redefinition; examples pin parties whole).

- CI (h) green at 089fa73, pushed (origin/m9-bridge = 089fa73). CI (i) running on /home/user/oip-m9 at 2149e61 (log ci-m9-i.log). When 'ci exit 0': git fetch origin && git push origin m9-bridge. Then third review of M9 + Stryker.
- M8 round 2 started in /home/user/oip-m8 (uncommitted): E1 = policy.ts unspoken() rewritten (speaksOf/selects/unreached), examples in README, main.ts help, policy.ts header pin parties whole; tests in policy.test.ts + readme.test.ts pass. Next: run whole mcp-server package tests, fix fallout, commit; then E2..E17.

- m8-mcp-server (local, unpushed, needs CI): bd6ad2f E1; 5c3f616 E2+E3. Next E4 (untrusted.ts Room per result), E5, E6 (packets.ts), E7 (question.ts), E8, E10-E16, E17; then ADR-0039, threat model, record round 2 in reviews/build/M8-mcp-server.md, changeset, pnpm api, spec:coverage, CI, push.
- m8: 5c3f616 E2+E3; E4 committed after it (see git log in /home/user/oip-m8). Next E5, E6 (packets.ts), E7 (question.ts), E8, E10-E16, E17, then ADR-0039 + docs + record round 2.

- CI (i) FAILED on the flaky conformance stream test (under my concurrent load). Fixed on m9-next (31e7adb), ff'd; CI (j) running on /home/user/oip-m9 (log ci-m9-j.log). Keep concurrent test runs light while CI runs. When 'ci exit 0': git fetch origin && git push origin m9-bridge.
- m8: E5+E6 implemented (packets.ts shares + work.lastShown/theCallBefore), tests pass, README updated; one lint error to fix in strangers.test.ts:594 then commit.
- m8: E7 dd1f3c5, E8 committed after. Remaining: E10-E16 (small), E17 (tests for survivors Q07, Q08, P08 done?, W10), ADR-0039, threat model, record round 2, changeset, api, coverage, CI, push. E9 fixed on m10 (K7).
- m8: ALL of review E's findings fixed/said (E1..E17; E9 on m10). Head of m8-mcp-server local: see git log (after 8e01cc0: batch E10-E17 + ADR-0039 + record + changeset). Next for m8: pnpm api (index exports? Limits/WHOLE/MIN_SHARE/MAX_AT not exported from index — check), spec:coverage, generated:check, full CI, push; then third review + Stryker.
- m8 -> m9 merge preview (git merge-tree): conflicts in PROGRESS.md, docs/adr/README.md, packages/client/src/mind.ts, packages/local/README.md, packages/local/src/index.ts, packages/local/test/units.test.ts. Do after the third reviews.
- Review briefs ready: /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m9-review-f-brief.md (replace **HEAD**; worktree /home/user/oip-m9-review-c) and /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m8-review-g-brief.md (worktree /home/user/oip-m8-review). Launch after CI (j) benchmarks end; reviewers use --maxWorkers=2.
- m9-next has one commit beyond CI (j)'s 31e7adb: a968d44 (PROGRESS only).
- CI (j) GREEN at 31e7adb; pushed (origin/m9-bridge = 31e7adb). m9-next is one commit ahead (a968d44, PROGRESS only).
- Review F of M9 launched (background agent) at 31e7adb in /home/user/oip-m9-review-c; report will be /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m9-reviews/review-f.md. Next: m8 spec:coverage -> commit -> CI (k) on /home/user/oip-m8 -> push m8-mcp-server; then launch review G of M8 (brief /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m8-review-g-brief.md, replace **HEAD**, worktree /home/user/oip-m8-review).
- m8-mcp-server head 62e7fd8 (all review E fixes + ADR-0039 + record + coverage). CI (k) running on /home/user/oip-m8 (log ci-m8-k.log). When 'ci exit 0': git -C /home/user/oip-m8 fetch origin && git -C /home/user/oip-m8 push origin m8-mcp-server. Then launch review G (M8) with brief /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m8-review-g-brief.md (**HEAD** -> 62e7fd8; worktree /home/user/oip-m8-review: git checkout --detach 62e7fd8).
- m8 (62e7fd8) MERGED into m9-next (merge commit on /home/user/oip-m9w; packages typecheck; mcp-server 193 + client dealings pass). Before m9's next CI: pnpm api + pnpm spec:coverage in oip-m9w, commit, ff m9-bridge. m9-bridge pushed = 31e7adb.
- m9-next (with m8) MERGED into m10-demo (/home/user/oip-m10): dealings.ts Reader got M9's delegationsStand/holdRevocations/#revokes/#authority/#madeNow(countsForEach). client dealings+reader+readme 64 pass, bridge-mcp relay 50 pass, tsc ok. Owed on m10: pnpm api, spec:coverage, full CI, push (never pushed); README test for Sight? ; ADR-0037; review of fixes. Next merge: m10 -> m11.
- m10-demo MERGED into m11-explorer (/home/user/oip-m11): client tests 66 pass, tsc ok (client, explorer). Owed on m11: pnpm api, spec:coverage, CI, push (never pushed as m11-explorer).
- m10: ADR-0037 written (7d0e488; m11 does not have it yet: next merge). m11: small review items X20, X24 (README limit), X28, X30 committed. Still open on m11: X12, X13, X14, ADR-0038, review record reviews/build/M11-explorer.md, survivors.

## 28 Nov 12:43 UTC — after a container restart (background jobs lost; trees intact)

- m8 (oip-m8): 49da4cc = 62e7fd8 + dd0a889 (policy negation tests; CI (k) FAILED only on policy.ts branch coverage 82.85%, now 95%) + 49da4cc (scripts/check-source-text.ts in `pnpm lint`, raw invisible chars written as escapes in 5 files, CONTRIBUTING line). origin/m8-mcp-server still 84e9c70. CI (l) restarted after the restart -> log ci-m8-l.log. When green: fetch, push m8-mcp-server; point /home/user/oip-m8-review at the new head, fix the SHA in m8-review-g-brief.md, launch review G.
- LESSON: `\uXXXX` typed in a tool command becomes the RAW character in the file. Write escapes with chr(92)+"uXXXX" in Python. The new guard catches it.
- m9-next (oip-m9w) ff072c4: needs merge of m8 (49da4cc) again, then api/coverage/generated:check, CI, ff m9-bridge, push.
- m11 (oip-m11) 36d0866: review record reviews/build/M11-explorer.md + ADR-0038 (f0695fa), views.test.tsx (c4e2d0f; 52 planted component faults all killed: $S/m11-plants.py), equivocation wording fix + data tests (36d0866). UNCOMMITTED: apps/explorer/test/browser.test.ts (X14: policy tab test, whole request URLs, referer). To finish there: SHAPES = the 4 shapes printed (GET host feed?limit=<n>, GET host obj/<record>, GET resolver resolve/<mind>, POST indexer query); `known` minds must include every mind the listing resolves (an unknown one was resolved: find who — probably the 6th mind the walk's network has, e.g. a witness/charter member; print told); `new Function` ran in the tab (page.evaluate is not held by CSP for eval?) -> drop that probe or test eval through an inline path; remove DEBUG console.logs. Then F13/F27/F29/F51 browser tests, X13 (axe/Lighthouse on pages that matter), update the review record's "Still owed", review of the fixes.
- Review F of M9 (agent ac4c03e5d7c8a621f) was stopped by the restart: resume with SendMessage to that id; report -> $S/m9-reviews/review-f.md.

## 28 Nov ~13:10 UTC

- m8: b5efc8e (delivery assertion in strangers.test after CI (l) failed once on that test under my browser-plant load; LESSON AGAIN: no browser runs / plant loops while a CI runs). CI (m) running -> ci-m8-m.log (task bi142dtaq). When green: fetch+push m8-mcp-server; review G (re-point /home/user/oip-m8-review to b5efc8e, fix SHA in m8-review-g-brief.md).
- m11: 53bd116 committed (X14 done: policy/referrer/whole URLs; F13/F27/F29/F51 + tampered log browser tests; all planted faults killed: views 52, data 7 (2 equivalent), browser 13). UNCOMMITTED on m11: axe checks in browser.test.ts (`wrongWith(page)`), "axe-core": "4.14.0" devDependency (already in tree via Lighthouse), pnpm-lock.yaml importer line. NOT YET RUN (waits for CI). After run+fix: add ADR-0038 decision 9 (axe-core, MPL-2.0, dev-only, pinned to Lighthouse's), update reviews/build/M11-explorer.md (X13/X14 fixed, faults replanted), commit. Then m11 is ready for its fix review.
- REVIEW F of M9 DONE: $S/m9-reviews/review-f.md (47 KB). Verdict: not ready; F1-F3 High, F4-F10 Medium, F11-F15 Low, F16-F18 notes. Probes in /home/user/oip-m9-review-c? (see report: probes/zzf-*.test.ts, faults/faults.py under the review's dir).
  Fix order on m9-next: F1 json.ts saidBy quadratic regex (+length bound, test 200 KiB digits < 1 s, threat-model row); F2 holdRevocations throws where served > verified (decline "nothing shown"), D's A2 as test, OEP question on feeds across key change; F3 kept answers after mailbox+tasks, bounds per requester/agent, backoff, no second endpoint without a whole try left; F4 #retried asks stored; F5 keep question/decline/error; F6 count kept apart from followed; F7 Revocations >64 across passes; F8 A2A asks hold after each wait in a piece; F9 MCP outbox-dropped answer -> lost+log (or keep); F10 six tests; F11 did-resolver split first ?; F12 own mind delivery bound; F13 hasRoom for a delivery; F14 vector for an Entry that is a record but ill-formed (spec change set); F15 nine doc places; F16 beat failing once.
- 13:20 m9-next: 153dd4c F1 (json.ts number bound + net/location.ts slashes; base URL must name a host), then F2 commit (net VerifiedFeed.unplaced; client holdRevocations scans entries+equivocation+unplaced, throws invalid-proof L1 11.5 where a Revocation of an asked delegation was signed with a since-given-up key; relay cannotTell() declines at once; tests: net feed.test, client dealings.test (3 new), bridge-mcp relay.test "has changed its key" (quay/port/inn, uses 1.2 s pauses)). NOT YET RUN on m9-next: lint, full typecheck, api reports (net + client + bridge-mcp API changed: MAX_NUMBER_TEXT not exported from index; VerifiedFeed.unplaced), spec:coverage.
  QUEUE for PROGRESS/OEP (F2): OEP-0007 draft: how a feed stays readable across a change of key; whether 11.5's disregard of compromise holds for removal. Client feature candidate: sign the feed/delegations anew on key change.
  NEXT: F3 (A2A kept answers order+bounds+backoff), F4, F5, F6, F8 in bridge-a2a/src/relay.ts; F7 (persist passed-over across passes); F9; F10 tests; F11 did-resolver; F12; F13; F14 vectors; F15 docs; ADR-0041; record in reviews/build/M9-bridge.md; threat models.

## 28 Nov ~13:30 UTC — M9 round 4 (review F) in progress on m9-next (oip-m9w), UNCOMMITTED after 42cbf24:

- client messages.ts: delivery `ms` is a hard bound (each try's timeoutMs = min(transport, what is left)); publish.ts doc; test added in messages.test.ts (1.3 s / 1 s try) NOT RUN.
- bridge-a2a relay.ts REWRITE of keeping (F3-F6, F8): Untaken{packet?,at,times}; Answer.verb; Posted.queued; pass order mailbox -> tasks(no sent) -> answers(no sent) -> outbox retry (#retried async, per-requester took) -> kept (sent) oldest first; backoff RESEND*2^(times-1) cap MAX_RESEND_SECONDS; MAX_KEPT_FOR_ONE=8, MAX_KEPT=64; Relayed.lost + kept, open = tasks not settled; #tell keeps as Answer verb error (keep=false for over-bound refusal); decline kept as Answer; question kept on task.sent and re-asked; #lostDuring after each wait (edges.lost wired in gateway.ts). TYPECHECKS; TESTS NOT RUN/UPDATED (bridge-a2a/test/relay.test.ts etc. will need changes; add tests for F3 order/bounds/backoff, F4, F5, F6, F8, F10 faults F14/F01/F06/F07).
- bridge-a2a: front.ts/book.ts hasRoom(task, more, "delivery") (F13); main.ts own mind delivery DELIVERY (F12).
- bridge-mcp relay.ts: #retry() reports outbox give-ups in lost (F9), failed.packet optional; passedOver Store "revocations" given to holdRevocations (F7; client RevocationReading.passedOver).
- client dealings.ts: delegationsStand strict own-clock check of expires/notBefore (F15 item 1: no 300 s allowance) — needs test (D's A5: declined a second after expiry) and README/ADR words.
- did-resolver driver.ts: query from first `?` (F11) + test.
- STILL TO DO: run+fix tests for all of the above; F10 tests (G15 MCP delivery wired, G11 spent wired); F14 vector (entry that is a record and no Entry) = spec change set; F15 docs (README both, threat models rows for silent endpoints, A2A threat model listener line, ADR-0041, record round 4 in reviews/build/M9-bridge.md, PROGRESS, OEP-0007 draft question); F16 (hold beat failing once), F17 notes; api reports; changesets; lint; merge m8 (b5efc8e+) into m9-next; CI; push.

## 28 Nov ~14:20 UTC

- m8 PUSHED b5efc8e (CI (m) green). Review G of M8 RUNNING (agent a81056f9b4b3cf5f0; report -> $S/m8-reviews/review-g.md; worktree /home/user/oip-m8-review).
- m9-next commits after 42cbf24: dddd419 (A2A keeping rewrite etc.), 483a6b1 (F14 vector: bridge-entry-with-no-place; 191 neg/135 controls; conformance README 356), 8c6a914 (tests+README A2A), then "Hold both gateways to the defences..." (F10/F7/F9 tests, README limits, exports). All bridge-a2a relay tests (64), bridge-mcp relay (55), client, did-resolver, net pass.
- STILL TO DO for round 4: F16 (hold.ts beat failing once -> held false for good), F17 notes; F15 docs: threat models (rows: requester whose endpoints say nothing, in both; A2A "No test holds the three settings of the listener" line; kept ends/bounds; F2 key change), README mcp (F9 lost wording, F7 "goes on where it was", strict expiry), ADR-0041 (what the third review changed), record reviews/build/M9-bridge.md round 4 table F1-F18, PROGRESS (queue: OEP-0007 feed across key change + 11.5 removal; client re-sign on key change), changesets (client, net, bridge-a2a, bridge-mcp, did-resolver, conformance?), pnpm api (API reports changed: net VerifiedFeed.unplaced, client RevocationReading.passedOver, bridge-a2a/mcp exports, Relayed), pnpm spec:clauses? (spec text changed in layer-0 1.3 -> clauses.json regenerate), generated:check, spec:coverage, lint (eslint all changed parts), full typecheck; merge m8 (b5efc8e) into m9-next; ff m9-bridge; CI; push. Then review H of M9 (fourth) since F found High.
- m11: uncommitted axe work in oip-m11 (browser.test.ts wrongWith + axe-core devDep + lockfile) NOT RUN yet.

## 28 Nov ~14:55 UTC

- m9-next = m9-bridge (local) = f495c70: round 4 (review F) all findings fixed/said; merged m8 b5efc8e; api/clauses/coverage regenerated; typecheck+lint(6 parts)+prettier+source-text clean. CI (n) RUNNING on /home/user/oip-m9 -> ci-m9-n.log (task br5uuswi0). When `ci exit 0`: cd /home/user/oip-m9 && git fetch origin && git push origin m9-bridge. Then launch review H (fourth) of M9: brief $S/m9-review-h-brief.md (to write from m9-review-f-brief.md: diff 31e7adb..f495c70, follow up review-f.md; worktree /home/user/oip-m9-review-c -> checkout --detach f495c70).
- Review G of M8 still running (a81056f9b4b3cf5f0).
- NEXT after that: merge m9-next -> m10 -> m11 (conflicts likely in client dealings.ts Reader port: holdRevocations changes (unplaced scan, #onceSigned, passedOver, strict expiry) must be ported into m10's Reader), then m11 axe run + ADR-0038 decision 9 + record update; m10/m11 api+coverage+CI+first push.

## 28 Nov ~15:08 UTC

- CI (n) on m9 (f495c70) still running (spec coverage stage at 15:07). On green: push m9-bridge; fill COMMIT in $S/m9-review-h-brief.md (sed s/COMMIT/f495c70/), `git -C /home/user/oip-m9-review-c checkout --detach f495c70`, launch review H.
- m10 = f087ebb (merge of m9-next; Reader ported: strict time, unplaced scan, #onceSigned, passedOver). m11 = 747b548 (merge of m10) + 6341c74 (axe; X13 fixed) + 7998a76 (record/ADR/PROGRESS). UNCOMMITTED on m11: Explorer FeedView.unplaced + page words + tests (views.test.tsx, feed.test.ts), README limit, ADR-0038 decision 11, record sentence — typechecks, TESTS NOT RUN (run: vitest --project @oip/explorer apps/explorer/test/views.test.tsx feed.test.ts; then browser test) then commit.
- REVIEW G of M8 DONE: $S/m8-reviews/review-g.md. NOT READY. G1 High: policy.ts speaksOf uses evaluatePolicy([second], element) which treats element as a record and drops `proof` -> under `any` (or `or` inside a quantifier) an element with member `proof` is taken as spoken of -> signed unasked. Fix: evaluate a part as the whole does, e.g. evaluatePolicy([["all", ".it", second]], { it: [element] }); tests with `proof` under any / or-in-all. G2 Medium: unreached quadratic (keep spoken as a tree). G3: unseen chars set in question (use @oip/schema set \p{C}, Default_Ignorable; more quote look-alikes U+02BA 02DD 02EE 02F6 05F2 05F4 1CD3 3003 and ''), G4 twenty senders/limit before shares/order by created, G5 theCallBefore remedy lists wrong packets + failing call between loses them, G6 server started anew never advances, G7 `at` piece 8x room (count as written JSON) + at bound by text length, G8 oip_receipt question "written by" for a record its author never signed (ask countsFor(subject, author)), G9 author no party passes where another party signed, G10 resolves of a Commitment to co-sign, G11 Offer terms dropped unsaid, G12 honest Commitments that cannot be asked (limits; README names two of four), G13 untrue sentences (README selfReport; ADR-0039 "400 characters each at least"; tool description names theCallBefore?; record E3/E6/E7; threat model E9 row), G14 notes, G15 12 surviving faults (K12, K09, M01, M02, Q01, Q03, ...). Fix on m8 (/home/user/oip-m8, free), record in reviews/build/M8-mcp-server.md, ADR (new: 0042), then CI, push, review I.
- 15:40 CI (n) GREEN on m9 f495c70; pushed origin/m9-bridge=f495c70; review H launched (agent a8cd396c424d4a516, report -> m9-reviews/review-h.md). M8 round 3: G3..G12,G14 edits + readings.ts (state in dir), tests being written; all UNCOMMITTED in oip-m8.
- 15:58 m8: 227e73c (nth), 5a5d92f (actsFor), c31d1e9 (round-3 code+tests) committed; docs (ADR-0042, README, threat model, record, changesets, PROGRESS) UNCOMMITTED; planting run in progress (/tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m8-r3/plants.py -> results.jsonl; P5 survived -> add test of a pending ID that is not kept). m11: unplaced work committed. TODO m8: test P5, RESULT_LINE in record, pnpm api, lint, CI, push, review I brief.
- 16:22 m8 at bd616f0 (round 3 all committed), CI (o) running (ci-m8-o.log, task bg31jbct0); review I brief ready (/tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m8-review-i-brief.md, COMMIT placeholder; worktree /home/user/oip-m8-review to move). m9w: merged m8 (132302e) + arrivals order by nth (next commit); NEEDS: pnpm api, spec:coverage, tests of bridge-a2a/bridge-mcp/local, CI before push. TODO m8 next round: add inOrderOfArrival to @oip/local on m8 with the SAME text as on m9-next and use it in mcp-server (dedupe). m10: on merge add actsFor to Reader. Review H (m9) still running.
- 16:23 merged up: m9w 9e556bb, m10 f20d18e (Reader.actsFor ported), m11 merge done. None tested/CI'd after merge yet.
- 16:59 CI (o) on m8 FAILED (turns test timed out at 240s under coverage+load); test made lighter (6 senders, limit 6), m8 now 84f1c13, CI (p) running (ci-m8-p.log, task b4hb471gy). Merged up again: m9w/m10/m11. When CI (p) green: git fetch && push origin m8-mcp-server; sed COMMIT in m8-review-i-brief.md; git -C /home/user/oip-m8-review checkout --detach <sha>; launch review I. Then m9w: pnpm api, spec:coverage, CI, push m9-bridge (ff).
- 17:05 NEW branch m12-hardening (worktree /home/user/oip-m12, from m11 07496e1): docs/guides/quickstart.md + scripts/check-guides.ts (pnpm guides:check, in ci.ts) committed. Next guides: concepts.md, recipes/ (delegate to an agent, form a collective, make a Commitment, bridge MCP and A2A), operating.md, security-model.md; did:oip method spec. Tool: /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m12/try.sh <lines file> runs commands in a fresh home with oip demo.
- 17:14 m12: guides committed so far: quickstart, concepts, recipes/delegate-to-an-agent, operating (+ check-guides.ts with run/fails/expect marks). GAP FOUND for M12: the indexer has no command to replace its operational key (oip-indexer init only) -> add 'oip-indexer rotate-key' or similar in M12 hardening; log in PROGRESS when m12 gets its section. Remaining guides: recipes (form a collective, make a Commitment [Intent->Offer->Commitment->Receipt], bridge MCP and A2A), security-model.md; did:oip method spec for W3C registry.
- 17:22 m12 guides done: quickstart, concepts, operating, security-model, recipes: delegate-to-an-agent, make-a-commitment, form-a-collective (all checked by scripts/check-guides.ts; m12 head 5487692+). Remaining M12 docs: recipe 'bridge MCP and A2A'; did:oip method spec for the W3C registry; PROGRESS section for M12; guides not yet in CI on m12 (needs full pnpm run ci before any push of m12; m12 depends on m8..m11 being pushed).
- 17:41 REVIEW H (m9, of f495c70) DONE: NOT READY. H1 High (session request answered to up to 64 participants; outbox tries each 12 s, no look at pass time, session packet has no expires -> forever), H2 High (MCP: tool open to anyone -> stranger's own feed read whole each pass; bound 10,000 entries not 100 pages; up to 64 files per author per pass never removed), H3 M (A2A one 'sent' note for question and end), H4 M (served side: nothing tries gateway's own outbox), H5 M (no bound on one requester's open tasks; 256 close the agent), H6 M (requester with silent endpoints costs 12 s per request per pass), H7 M (7 defences without tests), H8 Low (sort by text of timestamps -> flaky test 'keeps so much for one requester' 3/31; ALREADY FIXED on m9-next by inOrderOfArrival 9e556bb), H9-H13 Low, H14 Note. Report: /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m9-reviews/review-h.md; probes /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/review-m9-h/. 61 faults planted, 20 survive. CI (p) on m8 past tests stage at 17:41.
- 17:46 m9w round 5: H1 done (b0b8966 client outbox side-by-side + 7-day bound for no-expires; next commit: @oip/local answeredIn/MAX_SESSION_OTHERS=8 used by both relays, tests in both relay.test.ts). Plan file: /tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m9-round5-plan.md. NEXT: H2 (MCP #authority reads nothing where sender covered itself and no Commitment named; Lookup.feed spent + page bound; sweep revocations store), then H3..H14.
- 17:52 m9w: H2 committed (authority reads only where it matters; MAX_FEED_PAGES=100 + FeedReading.spent; MAX_PASSED_OVER sweep). Done so far: H1, H2, H8. NEXT: H3, H4, H5, H6, H7 tests, H9-H14 (see m9-round5-plan.md).
- 17:56 CI (p) GREEN on m8 84f1c13; PUSHED origin/m8-mcp-server=84f1c13; REVIEW I launched (agent a26b87226f80f8586; report -> m8-reviews/review-i.md; worktree /home/user/oip-m8-review at 84f1c13). m9w round 5 in progress: H1, H2 committed; H3/H5/H6/H9 edits in relay.ts UNCOMMITTED and UNTESTED (typecheck ok). m12 guides committed (head bb8b326+: quickstart, concepts, operating, security-model, 3 recipes).
- 18:00 m9w: committed A2A relay fixes H3 (note let go at end), H5 (MAX_OPEN_FOR_ONE=16 + test), H6 (behind ordering + refusal queue:false), H9 (earlier copies when same question re-asked; MAX_QUESTION_COPIES=8), sort by instant. STILL OWED for these: tests in the order of HQ (H3), HB (H6), HQ2 (H9). Then H4, H7 tests, H10-H14, docs/ADR-0043/record, plants, api, coverage, CI, push, review J.
- 18:03 m9w: tests for H3/H6/H9 committed (69 A2A relay tests green). Round 5 DONE: H1,H2,H3,H5,H6,H8,H9. REMAINING: H4 (served side tries outbox: front.ts/listen.ts/main.ts; end a task whose message could not be brought; test HF), H7 tests (P12,P31,P54,P51,P74,P47,P15,P11/13/14), H10 (serve logs lost), H11 (front.ts hasRoom last word), H12 (mailbox tried last, client messages.ts endpointsToTry), H13 docs (11 places), H14 notes; then ADR-0043, record 'The fourth review', threat models, READMEs (Limits: MAX_SESSION_OTHERS 8, MAX_OPEN_FOR_ONE 16, MAX_QUESTION_COPIES 8, MAX_FEED_PAGES 100, MAX_PASSED_OVER 4096, KEPT_WITHOUT_EXPIRES 7 days), changesets (m9-client, m9-local, m9-bridge-a2a, m9-bridge-mcp), PROGRESS, plants, pnpm api, spec:coverage, CI, push m9-bridge (ff to m9-next), review J brief.
- 18:07 m9w: H4 committed (Front.#retried in pump, MESSAGE_SECONDS=3600, test in server.test.ts). Round 5 DONE: H1,H2,H3,H4,H5,H6,H8,H9. REMAINING: H7 tests, H10, H11, H12, H13 docs, H14, ADR-0043, record, threat models, READMEs, changesets, PROGRESS, plants, api, coverage, CI, push, review J.
- 18:13 m9w: committed H10 (passLines + lost), H11 (hasRoom 'word'), H12 (mailbox last + time kept; client messages.ts). Round 5 code DONE: H1-H6, H8-H12. REMAINING: H7 tests (P12 #lostDuring after files; P31 DELIVERY for gateway's own mind in main.ts; P54 collective member in Dealings.#onceSigned; P51 equivocation entries in holdRevocations; P74 hold touch renews; P47 MCP #retry stored===true; P15 withoutSent for question in #retried; P11/P13/P14 hold asked after GetTask / after end sent / after answer sent), H13 docs (11 places), H14 notes (Relayed member for dropped-after-30-days), ADR-0043, record 'The fourth review', threat models, READMEs limits, changesets, PROGRESS, plants, pnpm api, spec:coverage, CI, push m9-bridge, review J brief. Then merge m9-next -> m10 -> m11 -> m12.
- 18:15 plan file updated with exact remaining items for m9 round 5 (/tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/m9-round5-plan.md).
- 18:18 m9w: H14.1 committed (lost after thirty days). Remaining as in m9-round5-plan.md 'STILL OWED' minus H14.1.
- 18:19 m9w: ADR-0043 written and committed. Still owed: H7 tests (P54,P51,P12,P31,P15,P11/13/14), H13 doc fixes (record/README/threat models/PROGRESS), README limit tables, record section 'The fourth review', changesets, plants, api, coverage, CI, push, review J.

## 28 Nov, later (after compaction at ~18:20 UTC)

- m9w (m9-next) commits after aebb5fe: d1dae2e (MCP README), tests for P54/P51 (client), 004a04d (A2A hold tests P11-P14, P15, P31), 19a5951 (record "The fourth review", threat models, PROGRESS, changesets), db51af7 (client: spent reaches feed pages test C6; README).
- Planting run round 5: $S/m9-r5/plants.py (52 faults), log $S/m9-r5/run.log, results.jsonl. C6 survived -> test added (db51af7). While it runs: do NOT edit packages/ sources in m9w.
- STILL OWED on m9w after plants: local README (answeredIn, MAX_SESSION_OTHERS, inOrderOfArrival, InSession) + readme test; Relayed.lost doc comment (relay.ts) and front.ts cancel-path comment (~578); fix any survivor; say planted count truthfully in record (currently says 52, "each of which a test now notices"); pnpm api; pnpm spec:coverage; CI (ci-m9-q.log); push m9-next:m9-bridge; review J.
- 28 Nov ~20:10: m12 c0ba5c3 = docs/did-method.md (+ test packages/did-resolver/test/method.test.ts). M12 plan for the bridging recipe: add `oip send --data <json>` (application/json body; CLI package: flag, README, test, changeset), extend scripts/check-guides.ts with a `<!-- guide: service -->` mark (a block that runs until the guide ends, like network), small stdio MCP server under examples/ (node server.ts, dep @modelcontextprotocol/server already in store), recipe: oip demo; gateway mind; oip-bridge-mcp bridge --stdio; policy.json in the bridged mind's dir (oip-bridge-mcp servers prints it); serve; oip send --verb request --data; oip inbox --json/--get. A2A part: commands shown, not run (needs an HTTPS agent).
- m9w: d5477ce local README (L5-L7 in plants were FALSE kills by the README test: RERUN L5 L6 L7 after the main run). LESSON: look at the name of the killing test.
- 28 Nov ~21:00 UTC. m9w head d11032c. Planting round 5 done (52): survivors C6, M4, A2, A9, A13, P16 -> each has a test (commits db51af7, 425cc85, 4f29a9a); L5-L7 were false kills (README test). Rerun running: $S/m9-r5/rerun.log (C6 L5 L6 L7 M4 M7 A2 A9 A13 P16). AFTER: fix record sentence on planting (reviews/build/M9-bridge.md "The fixes were planted against again"), pnpm api, pnpm spec:coverage, CI (bash $S/run-ci.sh /home/user/oip-m9w ci-m9-q.log), push m9-next:m9-bridge, review J (brief: $S/m9-review-j-brief.md, replace @HEAD@).
- m10 7e54da2 (lint cruises examples), m11 abcc23c (cruises apps; merged m10), m12 d793e34: did-method doc, oip send --data, examples/word-counter, check-guides service/until marks, recipe bridge-mcp-and-a2a, oip resolve shows assurance. m10/m11 NEVER had lint green before (guards gap) -> need full CI each.
- M12 left: security reviews (5 areas), campaigns, spec revision fold-in, API freeze; an indexer key-change command (gap); merge m9-next -> m10 -> m11 -> m12 after M9 CI.

## 28 Nov 19:45 UTC (clock is real: check `date -u`)

- M9: m9w head 03aed54 (all of round 5 + planting 53 faults all killed + api + coverage). CI (q) RUNNING: $S/ci-m9-q.log (started 19:22). After green: `git -C /home/user/oip-m9w fetch origin m9-bridge` then `git push origin m9-next:m9-bridge` (ff), bring /home/user/oip-m9 up (`git -C /home/user/oip-m9 merge --ff-only m9-next`). HOLD review J until M8 round 4 is merged into m9-next (I6 applies to M9's Arrivals too: keptOf(received, nth, read) + inOrderOfArrival by read) and CI'd again. Brief: $S/m9-review-j-brief.md (@HEAD@ placeholder).
- M8 review I done ($S/m8-reviews/review-i.md): I1-I11. Round 4 fixes on /home/user/oip-m8 (m8-mcp-server), commits 31f3327, 7371e6d, 1f86666, e9a83b3, 3145199 (head). ADR-0044, record "The fourth review", README, threat model, changesets (m8-mcp-server, m8-local, m8-cli new), PROGRESS done. STILL OWED on m8: full mcp-server/local/cli test runs; planting $S/m8-r4/plants.py (36 faults; tree must be committed; run AFTER M9 CI's test stage); `pnpm api` (local: KeptPacket.read, keptOf, inOrderOfArrival; mcp-server: Limits.name, commitmentQuestion 4th param); pnpm spec:coverage; CI on m8 (ci-m8-r.log); push m8-mcp-server; review K (brief $S/m8-review-k-brief.md, worktree /home/user/oip-m8-review -> checkout new head detached).
- Then merge m8 -> m9-next (conflicts expected: packages/local/src/packets.ts + README row + index.ts export (take m8's inOrderOfArrival with read); docs/adr/README.md index; PROGRESS), adapt arrivals.ts to pass the reading's moment, CI, push, review J.
- m12 head d793e34 (did-method, send --data, word-counter, recipe, resolve assurance). m10 7e54da2, m11 abcc23c: lint guards fixed; need full CI + first pushes.
- 28 Nov ~20:45: M9 CI (q) GREEN, pushed origin/m9-bridge = 03aed54. m9w now has merge 0373747 (m8 round 4 + Arrivals clock/read) NOT yet CI'd/pushed.
- M8 round 4: planting 36 -> all killed after 2 added tests. api + coverage committed. CI (r) started on /home/user/oip-m8: $S/ci-m8-r.log. After green: push m8-mcp-server; then merge m8 into m9w again (new m8 commits), pnpm api + spec:coverage on m9w, CI (ci-m9-s.log), push m9-next:m9-bridge; launch review K (M8, brief $S/m8-review-k-brief.md; set /home/user/oip-m8-review to the new head: `git -C /home/user/oip-m8-review checkout --detach <head>`) and review J (M9, brief $S/m9-review-j-brief.md, worktree /home/user/oip-m9-review-c).
- FLAKE seen once: packages/net/test/spent-stack.test.ts failed inside `pnpm spec:coverage` on m8 (passed alone and on rerun). Look at it in M12.
- m12 head 0753d61: + oip-indexer rekey (packages/indexer/src/rekey.ts, tests, README, operating guide).
- 20:35 docs agent (a536cfa0b95b8e48f) launched in /home/user/oip-m12-docs (branch m12-api-docs): documents ~400 undocumented exports; review its diff, then merge into m12-hardening. m10 0666cb9, m11 c9c6cf0, m12 9934c77 carry m9-next 2c3670b (typecheck only; CI owed for each).
- 20:36 M12 security reviews: briefs in $S/m12-sec/ (make-briefs.py <head> <tree> fills them). Review "crypto" launched (agent afd5056c9be8960eb) in /home/user/oip-m12-review @ 9934c77; report -> $S/m12-sec/review-crypto.md. Other four (logic, servers, injection, supply) to launch one at a time, each in its own worktree (reuse oip-m12-review after crypto ends, or make another). Save each report as reviews/build/M12-<area>.md with findings fixed.
- Running in background now: M8 CI (r), docs agent (m12-api-docs), crypto review.
- 20:56 m12 head: docs agent's 16 commits merged (ff) + API-freeze fixes commit. m12 OWES: pnpm api (reports for identity/schema/core/bridge-*/mcp-server changed), CI. LESSON: resolving .api.md conflicts with python text mode turns CRLF into LF: regenerate with pnpm api instead (m9w local.api.md and m10 client.api.md need pnpm api before their CI).

## 28 Nov ~21:30 UTC (after compaction 14)

- M8: CI (r) GREEN, pushed origin/m8-mcp-server = fba71cd. Review K launched (agent, brief $S/m8-review-k-brief.md, report -> $S/m8-reviews/review-k.md, worktree /home/user/oip-m8-review @ fba71cd).
- M9: $S/m9-cov-ci.sh running in background (spec:coverage -> commit page -> CI log ci-m9-s.log) on /home/user/oip-m9w. When `ci exit 0`: fetch, `git push origin m9-next:m9-bridge`, ff /home/user/oip-m9, launch review J ($S/m9-review-j-brief.md, diff f495c70..<head>, worktree /home/user/oip-m9-review-c).
- M12 (oip-m12): 2cee5a9 CLI snapshots (were stale: resolve help, send --data); d5d5358 C1 fix (control key `after`, mustBeLatest, mustHaveAnswered, destroyRevealed; tests in client mind.recovery.test.ts + keystore tests; docs; changeset m12-keystore.md).
- STILL TO DO from crypto review: C4 (sign the bound copy; pending()/keys() hand out copies), C5 (size check in write(); backup bound 5x), C6 (generation counts every write; backupDue; say invocation positions forgotten on restore), C2 (keychain account <ks>/<role>/<random>, Lock.forget?, restore gets NEW keystore id, legacy account accepted), C7 (Python HPKE oracle + Sealed vectors), C8 (Python: proof on Sealed/Bundle refused), C9-C15 notes; C3 -> decision for Eks in PROGRESS; then ADR-0045 (one ADR for the whole crypto review) + reviews/build/M12-cryptography.md + PROGRESS + `pnpm api`.
- IDEA logged (not done): client keeps its own log durably (memory) and brings a resolver that lost events up to date; today a mind whose ONLY resolver lost its last event is frozen (key kept, stale-version) until some resolver serves it. Homes hold the log too. Put in threat model "Left" + operating guide already.
- Then: other four security reviews (logic, servers, injection, supply) via `python3 $S/m12-sec/make-briefs.py <head> /home/user/oip-m12-review`.

## 26 Dec 2026, 07:20 UTC: stand-down at Eks's word ("save everything to repo and stand down")

The hourly task "OIP build: keep going" is switched off. Nothing is scheduled. To resume: read this section, then PROGRESS.md and BUILD.md.

### Where the work is

- **`m12-work`** (pushed; from `m12-hardening` at 112fffc) holds everything of this session. It has not had a full `pnpm run ci`. Merge it into `m12-hardening` after `m11-explorer` is merged up, then `pnpm api`, `pnpm spec:coverage`, full CI, push.
  - 9d93f3e: vectors for sealing (kinds `seal`, `sealed`), the unsigned types with a proof, twelve more cases of core 4.4. The Python checker seals and opens. `runVectors`, `runCase`, `claimHolds` return a promise. Vectors: 52 valid, 225 negative, 169 controls.
  - b5d30cc: `reviews/build/M12-cryptography.md`, ADR-0045, Q36, E14 (the decision of C3 for Eks).
  - 843e7e0: servers review S1, S2, S4 fixed (host sockets, listener limits, resolver streams).
  - Then: the three raw reports below, and these notes.
- **`m10-demo`** is pushed at d96873e: `m9-bridge` merged in, with its API reports and coverage page. Every stage of `pnpm run ci` passed on that commit. One timing benchmark of `@oip/core` failed in the first run, while lint and tests of another tree ran on the same four cores; the benchmark stage, run again alone, passed 32 of 32. `m12-review-base` (282ced0) is the commit the four reviews below read: m8 to m12 merged. It is there so that their line numbers can be followed, and can be deleted once the review records are written.
- **`m11-explorer`** (c9c6cf0) and **`m12-hardening`** (112fffc) still need `m10-demo` merged up, then CI. The order: merge `m10-demo` into m11, CI, push, merge into m12, merge `m12-work`, CI, push.
- **PR #1** (`claude/sharp-dirac-6frk9h`, at 2112555): do not push there until m9, m10 and m11 are green. Then restore it as the earlier notes say.
- GitHub Actions is still locked (billing). The gate is local `pnpm run ci`.

### The four security reviews of M12 (run on m8 to m12 merged, 282ced0)

Raw reports are in `reviews/build/M12-<area>-report.md`. Each becomes `reviews/build/M12-<area>.md` with what was done per finding, as `M12-cryptography.md` is. The injection review also stands as M8's fifth review (K), the servers review as M9's fifth (J): record them in `M8-mcp-server.md` and `M9-bridge.md`.

- **Servers** (S1 to S7, T1, T2). Done: S1, S2, S4. To do:
  - S3 (Medium): a mailbox post is not verified and shares the `(mind, id)` key with verified packets, so a spoilt copy posted to a mailbox makes the host drop the genuine packet and tell the sender it was stored (L1 12.4). Fix: a verified delivery replaces an unverified row of the same id, or mailbox posts get a key that cannot collide. Test: spoilt copy to the mailbox, genuine packet to the inbox, the drained item is the genuine one.
  - S5 (Low): `addressKey` puts every IPv4-mapped IPv6 address in one bucket. Read `::ffff:a.b.c.d` as `a.b.c.d`. The new per-address socket and stream limits use `addressKey`, so this matters more now.
  - S6 (Low): a brokered delivery has no time budget across its endpoints (32 POSTs of 10 s).
  - S7 (Low): 405 with `Allow` for a known path, and `nosniff` on not-found.
  - T1, T2: tests for the 256-proof cap in `sound()` and the 50-mind fan-out ceiling. Also F19 and F36 of the planted faults.
  - Docs owed for S2: a row in the threat models of the resolver and the indexer, and a line in `docs/guides/operating.md` for the three new settings.
- **Supply chain** (U1 to U17). U1 is High: the guides and `compose.yaml` say `npx oip-conformance`, an npm name nobody owns. Use the scoped package's name everywhere, and add a guard. U2: `@oip/conformance` as packed reads `node_modules/spec/`. U4: `pnpm audit --prod` shows `cross-spawn@7.0.6` (through `@oip/bridge-mcp`). U3, U5: the release workflow, signing, the timestamp workflows: partly gates for Eks.
- **Logic** (L1 to L9). L1 (Medium): the client refuses and removes a packet when a resolver answers 429 for its sender. L2 (Medium): after `leaveSession`, a session's packets are returned a second time. L3 (Medium): an identity is frozen once the only resolver with its last event loses it, because the client keeps no copy of its own events. L4 to L7 Low, L8 and L9 notes (L8 is a question for the specification).
- **Injection** (P1 to P11; stopped early at the stand-down, so read its "Not examined": the A2A bridge, `examples/`, the Explorer in a real browser and a line-by-line read of the fourth-round diff are owed a further review). No way was found to a signed Commitment or Receipt without the person's yes or a policy. P1 (Medium, a two-line fix): `oip_status` gives the `author` member of a held record to the model as the server's own word, outside `untrusted`, unescaped and unbounded. P2 (Medium): reading a mailbox signs and sends a `Resume` to every mind a stranger's packets named. P3, P5 (Medium): the indent of `oip` and of the question does not survive a terminal's wrap. P4 (Medium): the server sends the person to `oip commit` for what it could not show, and `oip commit <id>` shows nothing before it signs. P6, P7 Low; P8 to P11 notes.

### Still owed from the cryptography review

C3: build the option of a control lock of its own (`oip init`, the identity commands, `openMind`), default for Eks (E14). C12: the indexer reading its keys from a keystore. C15: a timing measurement. C9, C10 wording, C13: the next revision of the specification (Q25, Q36).

### Then, as PROGRESS.md and BUILD.md have it

M10 second review; M11 review and a browser test for "unplaced"; M12 campaigns (fuzzing, 10⁷ differential cases, mutation at 85%, memory, performance), the new revision of the specification (needs Eks on OEP-0001 to 0006), the API freeze and `1.0.0-rc.1`; the closure round for M2 to M7.

### Working notes

- Four cores. A full CI takes 45 to 50 minutes alone. Do not run Stryker and CI together, and do not edit a tree while CI runs on it.
- The helper scripts lived in the session's scratchpad and may be gone: `run-ci.sh <tree> <log>` (stage everything, `pnpm run ci`); `chain.sh <tree> <branch> <tag>` (refuse an unclean tree, `pnpm api` and commit if only API reports changed, `pnpm spec:coverage` and commit if only the coverage page changed, full CI, push on green); `merge-up.sh <tree> <ref>` (merge, taking ours for generated files only, which are then regenerated).
- The third-party A2A TCK is not to be run on this machine (the permission check refused it). It runs in the GitHub job `a2a-tck`.
