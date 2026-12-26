# M12 security review: the supply chain

26 December 2026 · commit `282ced0` (detached worktree) · specification revision 2026-11-17 with the changes adopted since · Node.js 24.24.0, pnpm 12.19.0, npm 11.21.3 (its code was read, not run), Python 3.13.18 with `cryptography` 50.0.1 · no Docker and no access to GitHub on the review machine.

Every claim below says **ran** (a probe or a command produced it here) or **read** (the file was read and nothing was run). Probes and their outputs are in `/tmp/claude-0/s/410692982867/scratchpad/review-m12-supply/`.

## Verdict

I would not tag the release candidate with these open. Two findings touch people who are not the project: the operating guides send operators to `npx oip-conformance`, an npm name the project does not own and anyone can register today (U1); and `@oip/conformance`, once installed from a tarball, looks for its vectors and its Python checker in the directory of an unrelated npm package (U2). Three more are about the release itself: nothing that would publish, sign or let a user verify a release exists yet (U3), no step looks for advisories and the lockfile holds a critical one in a run-time dependency (U4), and the two timestamp workflows run unpinned code with a token that writes to `main` (U5; it adds to E9 and E10).

What held is the larger part. The lockfile is registry-only, hashed and frozen, and pnpm refuses one that disagrees with the registry. No dependency runs a script on install. Run-time dependencies are few and exact, with one exception. The six CI workflows give a pull request a read-only token, no secret and no way into a shell. The 19 tarballs hold what they should and import with only what they declare. `generated:check`, the API reports and the purity lint each caught the faults planted against them. The findings of Low are places where a guard is narrower than its name: 20 of 43 planted faults survived, most of them in what no guard was written for.

## Findings

| ID | Severity | Finding | Where |
|---|---|---|---|
| U1 | High | The guides and `compose.yaml` tell operators to run `npx oip-conformance`. That unscoped name is not the project's package and is unregistered on npm: whoever registers it has their code run by every operator who follows the guide. **Ran** (registry), **read** (npm's code, the guides). | `docs/guides/operating.md:68`, `docs/guides/containers.md:26`, `compose.yaml:8`, `packages/conformance/README.md:148` |
| U2 | Medium | `@oip/conformance`, as packed, reads its vectors and runs its Python checker from three directories above its own file. Installed, that is `node_modules/spec/`, the directory of an unrelated npm package. `loadVectors()` fails for every consumer, and `new PythonJudge()` runs a file found there. **Ran.** | `packages/conformance/src/node.ts:14`, `:24`, `:83` |
| U3 | Medium | Nothing that releases exists: no workflow publishes, signs or makes a bill of materials; no procedure; no way for a user to verify. The pending changesets would produce `0.1.0`, not `1.0.0-rc.1` under `next`. **Read**; the changesets were tallied (**ran**). | `.github/workflows/` (eight files, none releases), `BUILD.md:62`, `:442`, `:504`, `.changeset/` |
| U4 | Medium | No step audits the lockfile. `pnpm audit --prod` reports one critical and two high advisories in `cross-spawn@7.0.6`, a run-time dependency of `@oip/bridge-mcp`; the fix has been out for four weeks. **Ran.** | `scripts/ci.ts:34`, `pnpm-lock.yaml`, `BUILD.md:194` |
| U5 | Medium | The two timestamp workflows hold a token that writes to `main`, and run an action named by tag and a `pip install` with no version and no hashes. E9's remedy as worded leaves the `pip` closure and the token as they are, and E10's rule would stop the bot. **Read.** | `.github/workflows/bitcoin-timestamp.yml:15`, `:19`, `:24`; `bitcoin-timestamp-branches.yml:33`, `:37`, `:46` |
| U6 | Low | Nothing checks what a package would publish. An undeclared import, an install script, shipped tests, provenance switched off and a loosened pin all passed every guard. `typebox` is `^1.4.6` today. Every tarball ships `dist/.tsbuildinfo`. **Ran.** | `.dependency-cruiser.cjs:54`, `packages/schema/package.json:47`, `packages/core/tsconfig.build.json:7` |
| U7 | Low | The purity and layering guards have four gaps: the list of pure packages is held by nothing; `src/generated/` is outside the lint and `generated:check` ignores extra files there; three dependency rules have no fixture; `process.stderr.write` of a key passes. **Ran.** | `scripts/layers.cjs:30`, `scripts/check-guards.ts:126`, `:183`, `eslint.config.js:110`, `packages/schema/scripts/generate.ts:185` |
| U8 | Low | `check-source-text.ts` reads only files whose names end as its list says. An unseen character in `.dockerignore`, `CODEOWNERS` or a test snapshot passes. **Ran.** | `scripts/check-source-text.ts:30` |
| U9 | Low | The two bridges print and send a version from a constant that no test ties to the manifest, and CI asserts the literal `0.0.0`. **Ran.** | `packages/bridge-a2a/src/main.ts:46`, `packages/bridge-mcp/src/main.ts:44`, `.github/workflows/ci.yml:104` |
| U10 | Low | No guard in the repository holds the workflows or the Dockerfile to their rules; only Scorecard on GitHub, which scores and does not fail. The Dockerfile's frontend floats and pnpm is installed by version alone, under a comment that says the bases are pinned. **Ran** (planted), **read**. | `Dockerfile:1`, `:17`, `:29`, `package.json` (`packageManager`), `pnpm-workspace.yaml:8` |
| U11 | Low | Three CI jobs run third-party code that no lockfile of the project holds, and save the pnpm store cache that every other job installs from. **Read.** | `.github/workflows/ci.yml:239`, `:259`, `:181`; `scripts/mcp-inspector.ts:32`, `:144`; `scripts/a2a-tck.ts:98` |
| U12 | Note | Dependencies with no ADR entry: `@types/ws`, `@types/react`, `@types/react-dom`, the three `@fontsource/*` of `papers/build`. Stryker has a sentence and no row. ADR-0001 gives `typebox` as 1.4.6; the manifest has a range. **Ran** (grep). | `docs/adr/0001-tooling.md:37` |
| U13 | Note | `SECURITY.md` supports no pre-release, which would include the release candidate; says the threat models "will live in" a directory where they already are; says nothing on verifying a release. No threat model covers how the software reaches a user. **Read.** | `SECURITY.md:12`, `:90`; `docs/threat-models/README.md` |
| U14 | Note | No `.gitattributes`, with 20 API reports in CRLF and byte-exact generated files in LF. 70 `.ots.bak` files are tracked. Dependabot does not watch `papers/build`, the TCK commit or the Inspector version. `@oip/resolver` declares three workspace packages that neither its source nor its build imports. **Ran.** | `timestamps/`, `.github/dependabot.yml`, `packages/resolver/package.json` |
| U15 | Note | The development tree holds `sentry@0.49.0` under FSL-1.1-Apache-2.0, through `lighthouse`. It is not shipped, and the dependency review's deny list would not name it. Each tarball's `README.md` is CC BY 4.0 by `REUSE.toml`, and the tarball carries only the Apache licence. **Ran.** | `apps/explorer/package.json`, `REUSE.toml` |
| U16 | Note | Containers: the DID resolver's image inherits `VOLUME /data` under a comment that says it has none; no image carries a revision label; there is no image for `bridge-mcp`. **Read.** | `Dockerfile:52`, `:101` |
| U17 | Note | The unscoped npm name `oip` belongs to a stranger (version 0.0.1, last changed in 2022). Neither `@oip` nor `@openintelligence` shows a public package, so who owns either scope is not known from here. The fallback scope would rename 19 packages, every import, `server.json` and the Dockerfile's filters. **Ran** (registry). | `BUILD.md:504` |

## U1. The guides send operators to an npm name the project does not own (High)

**What it breaks.** The Operating guide is how an operator checks a deployment. It says to "run the conformance suite against it, from outside, through your proxy". BUILD.md 62 asks that a user get the project's code and be able to know it. The command given gets whatever is published under a name the project has not claimed.

**The code** (read). The package is `@oip/conformance` and its program is `oip-conformance` (`packages/conformance/package.json:61`). The guides write the program's name after `npx`:

- `docs/guides/operating.md:68-70`
- `docs/guides/containers.md:26-28`
- `compose.yaml:8-10`
- `packages/conformance/README.md:148-149`

`npx <name>` runs a program of that name only if the project in the current directory has it in `node_modules/.bin`. Otherwise it takes `<name>` as a package name and fetches it. npm 11.21.3, `libnpmexec/lib/index.js:302-304` (read): with no terminal, or in CI, it installs without asking; with a terminal it asks, and the default answer is yes.

**Reproduction** (ran). `names.out`: the registry answers 404 for `oip-conformance`, and also for `oip-mcp`, `oip-host`, `oip-resolver`, `oip-indexer`, `oip-bridge-a2a`, `oip-bridge-mcp` and `oip-did-resolver`. In the worktree, `ls node_modules/.bin | grep '^oip'` prints nothing, so the command leaves for the registry from a checkout too. Today it ends in E404, which also makes the guides false as they stand. I did not run `npx`. Planted fault 39 shows no guard reads such a line: `check-guides.ts` runs only the blocks a guide marks, and these are not marked.

**Who can reach it, and what they gain.** Anyone with an npm account can register `oip-conformance` now. From then on, each operator who follows the guide runs that person's code on the machine they administer a resolver, a host or an indexer from, with their shell's environment, and in a script or a pipeline with no question asked. Publishing `@oip/conformance` does not close it: the line still names the unscoped package. I grade it High and not Critical because the operator must run the line, and the software itself is not at fault.

**Suggested fix.**

- Write `npx @oip/conformance resolver …` in all four places. npx runs the one program of a scoped package. Until the packages are on npm, say what the quickstart says: `node packages/conformance/dist/bin.js …` from a built checkout.
- Hold it: have `check-guides.ts` read every fenced block of `docs/guides/`, `packages/*/README.md` and the comments of `compose.yaml`, and refuse `npx`, `npm exec` or `pnpm dlx` followed by a name that is not `@oip/<a package of this workspace>`. A fixture with `npx oip-doctor` is the test.
- For Eks at G1: consider registering the unscoped program names as empty placeholders that point to the scoped packages. That is an owner's act.

## U2. `@oip/conformance` reaches outside its own package once installed (Medium)

**What it breaks.** The package's README gives `runVectors(adapter, loadVectors())` as its first use (`packages/conformance/README.md:18-26`) and `PythonJudge` as the way to the Python checker (`:111`). Neither works from an installed package, and the path they take belongs to someone else.

**The code** (read). `packages/conformance/src/node.ts:14-21`:

```ts
export const VECTORS_DIRECTORY = join(
  dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "spec", "test-vectors",
);
```

`loadVectors(file = join(VECTORS_DIRECTORY, "vectors.json"))` (`:24`) and `new PythonJudge()` (`:83-84`, `spawn("python3", [join(VECTORS_DIRECTORY, "oip_vectors.py"), "--judge", "--lines"])`) use it by default. The package ships `dist` and `src` only (`package.json:30-33`): neither the vectors nor the checker. From `node_modules/@oip/conformance/dist/node.js`, three levels up is `node_modules`, so the path is `node_modules/spec/test-vectors/`.

**Reproduction** (ran). `conformance-escape.mjs` lays the 19 unpacked tarballs out as npm does and plants a stand-in package named `spec`, written by the probe. Output (`conformance-escape.out`):

```
[1] no package named spec installed
…/consumer-flat/node_modules/spec/test-vectors
loadVectors(): ENOENT
[2] a package named spec is in node_modules
marker written by node_modules/spec/test-vectors/oip_vectors.py: "argv=--judge --lines"
```

`spec` is a real npm package (1.0.1, last changed in 2022, one maintainer; ran `pnpm view spec`), unrelated to this project.

**Who can reach it, and what they gain.** Every implementer who installs the package: the documented first call throws. Under npm's flat layout, whoever controls the package `spec`, and has it anywhere in the tree of someone who constructs a `PythonJudge`, has a file of theirs run by `python3`. A package that is installed and never imported does not otherwise run. Under pnpm's layout the path lies in the store's directory for `@oip/conformance`, where only its own dependencies sit, so the call ends in ENOENT. The preconditions are unusual; the broken default is not.

**Suggested fix.** Ship the vectors with the package: copy `vectors.json` into it at build, held by `generated:check`, and read it with `new URL("../vectors/vectors.json", import.meta.url)`. Give `PythonJudge` no default script outside the repository: require `script`, or ship `oip_vectors.py` beside the vectors. Never build a path above the package's own root. The test is the packed-tarball check of U6, calling `loadVectors()` from an installed copy.

## U3. Nothing that releases exists (Medium)

**What it breaks.** BUILD.md 62 gives the supply chain's guarantees as "SBOMs; npm provenance through trusted publishing; signed container images", enforced by the "release workflow". BUILD.md 504 (G1) lists "package metadata and the publishing workflow" as prepared before Eks is asked. BUILD.md 442-445 has `1.0.0-rc.1` published under `next`.

**What is there** (read; manifests ran through `manifests.mjs`). All 19 publishable manifests have `publishConfig: { access: "public", provenance: true }`, `repository`, `files`, `exports` and `engines`. Changesets is configured, with 52 pending changesets covering every package.

**What is missing.**

- No workflow publishes. `.github/workflows/` holds eight files (two timestamp workflows, `ci`, `codeql`, `dependency-review`, `mutation`, `nightly`, `scorecard`). None calls `changeset publish`, builds or pushes an image, makes a bill of materials, or signs anything (ran: grep).
- The version. The highest pending bump of each of the 19 packages is `minor` (ran: tally of `.changeset/*.md`), so `changeset version` would give `0.1.0`, and `changeset publish` would put it under `latest`. There is no `.changeset/pre.json`. As I understand Changesets' pre-release mode, the tag given is both the version's suffix and the dist-tag, and counts from 0: it does not give `1.0.0-rc.1` under `next` without a major bump and an explicit `--tag`. I did not run it.
- Four programs print a version held in a constant, and `server.json` holds one more. Two of the four are tied to the manifest by a test (U9).
- No procedure is written: who tags, from which commit, in what order the 19 packages go, what is checked first. There are no tags (ran: `git tag -l`).
- Nothing tells a user how to verify: `SECURITY.md` is silent on it. 598 of 638 commits carry an SSH signature (ran), and the repository names no key to check them against.
- Images: nothing builds for more than one architecture, pushes to a registry, signs with cosign or attaches a bill of materials (BUILD.md 193). The images carry no revision label.
- Trusted publishing is set for each package on npm. As I understand npm's rules, a package must exist before a trusted publisher can be set for it, so the first publication of 19 packages needs another route, and `provenance: true` makes a publish from a laptop fail. That fails closed, which is right, and it means the first release has no prepared path. Check this at G1; I could not verify it from here.

**Who can reach it, and what they gain.** Nobody attacks this today. The cost falls at the release: either the workflow is written in the last hour and goes unreviewed, or the first publication is done by hand with a token. A user of the release candidate has no means to tell the project's package from another's.

**Suggested fix.** Write `release.yml` now and have it reviewed before G1: `workflow_dispatch` on `main` only, in a GitHub environment with Eks as required reviewer; `id-token: write` and no other write scope it does not need; no cache restored (U11); `pnpm install --frozen-lockfile`, `pnpm run ci`, the pack check of U6, then `changeset publish` with provenance; images built with a pinned frontend, signed with cosign and attested with a bill of materials. Write `docs/releasing.md` and a "Verifying a release" section in `SECURITY.md` (`npm audit signatures`, the provenance attestation, `cosign verify`). Decide the version and the dist-tag, and enter pre-release mode in the repository so the choice is reviewed. The test is a dry run in CI: `changeset status` and `pnpm -r publish --dry-run`.

## U4. No step audits the lockfile, and it holds a critical advisory (Medium)

**What it breaks.** BUILD.md 194 names "`pnpm audit` and OSV-Scanner" for the supply chain. Neither is run by any workflow or script (ran: `grep -rni "pnpm audit\|osv" .github scripts package.json` prints nothing). The dependency review looks only at what a pull request changes, and is red until E11. Dependabot's alerts need the dependency graph, which E11 records as off. So nothing tells the project about an advisory in what it already locks.

**Reproduction** (ran). `pnpm audit --prod --json` (`audit-prod.json`):

```
critical GHSA-ghv9-86vm-4v8m cross-spawn >=7.0.0 <7.1.0  Command injection on Windows when spawning batch files
high     GHSA-m6qr-m48x-3xhh cross-spawn >=7.0.4 <7.1.0  Argument injection on Windows via backslashes before a double quote
high     GHSA-w3gc-668g-rf8f cross-spawn >=7.0.0 <7.1.1  Command injection on Windows when the command is not a plain program name or path
low      GHSA-fchq-xxfc-3c5m hono <4.13.26               AWS Lambda adapters … (not used here)
path: packages/bridge-mcp > @modelcontextprotocol/client > cross-spawn
```

The whole tree (`audit.json`) adds seven moderate and one low, all in development tools: `qs` through Stryker, `minimatch` and `semver` through API Extractor and others. The registry dates `cross-spawn` 7.1.0 and 7.1.1 at 28 November 2026 (ran: `pnpm view`); the lockfile was last changed that day. The fix has been older than the seven-day gate since 5 December.

**Who can reach it, and what they gain.** No stranger reaches `cross-spawn` here. In `packages/bridge-mcp/src/connect.ts:225` the command and its arguments are the operator's own, from the command line (`main.ts:230`) (read). A consumer of the published package would resolve the fix, because `@modelcontextprotocol/client` asks for `^7.0.5`. What is exposed is the process: the release candidate would be cut from a lockfile with a known critical advisory, and no one would have been told.

**Suggested fix.** Add `pnpm audit --prod --audit-level high` as a step of `scripts/ci.ts` and of the nightly workflow, so that an advisory shows without a push. Keep a short file of accepted advisories, each with its reason. Add OSV-Scanner on GitHub, pinned. Then update `cross-spawn`, `hono` and `@hono/node-server` in the lockfile. The step is its own test; plant an old version to see it fail.

## U5. The timestamp workflows: a write token for `main`, and code nobody pinned (Medium)

**What it breaks.** BUILD.md 62 and 216: Actions pinned by commit. E9 records that these two workflows "use `actions/checkout@v4` and an unpinned `pip install`", and gives the cost as a lower Scorecard mark. The cost is larger, and the remedy as queued ("pin them by commit SHA, changing nothing else") does not reach it. That is why I report it.

**The code** (read).

- Both jobs have `permissions: contents: write` (`bitcoin-timestamp.yml:14-15`, `bitcoin-timestamp-branches.yml:32-33`).
- `actions/checkout@v4`, by tag, with credentials left in the checkout for every later step (`:19`, `:37`).
- `pip install opentimestamps-client` (`:24`, `:46`): no version, no hashes. It and everything it depends on arrive as PyPI serves them at that minute. The other three Python tools of the repository are installed with `--require-hashes`.
- The client then talks to public calendar servers and reads what they answer. Then `git push` to `main` (`:52`, `:90`).
- One runs on every push to `main`, the other every six hours.

The values that reach a shell are a commit hash, a date and the repository's name. Branch names go into a file and a log line only, and a ref name cannot hold a colon, so none can form a workflow command (read). That part holds.

**Who can reach it, and what they gain.** Whoever can publish a release of `opentimestamps-client` or of any package it pulls in. They gain commits on `main`, and on any branch or tag, of the canonical repository, in the bot's name. As I understand the token's limits, workflow files are out of its reach. The release is cut from `main`.

**Why E9 and E10 as worded do not close it.**

- A commit SHA pins the action. The `pip` closure needs a hashed requirements file, as `.github/requirements/` has for the others. The token stays in the checkout either way.
- E10 asks for required status checks on `main`. The bot pushes straight to `main`, and its commits touch only `timestamps/**`, which `ci.yml` ignores by path. The required checks would never report for them, and the push would be refused, unless the rule exempts the bot.

**Suggested fix.** Split each workflow in two jobs. The first has `contents: read`, installs from `.github/requirements/opentimestamps.txt` with `--require-hashes`, stamps, and uploads the proofs as an artefact. The second has `contents: write`, runs no third-party code, checks that every file it received lies under `timestamps/` with the expected name, and commits. Pin the checkout and set `persist-credentials: false` in the first. For E10, use a ruleset that lets the Actions app push to `main`, or have the bot commit to a `timestamps` branch. The check of U10 is the test.

## U6. Nothing checks what a package would publish (Low)

**What it breaks.** CLAUDE.md: "Dependencies. Keep them few and audited." The ADRs say run-time dependencies are pinned to exact versions (ADR-0028, ADR-0031, ADR-0032). BUILD.md asks that a package ship no install script.

**The code** (read). `.dependency-cruiser.cjs:54-69` forbids an undeclared npm package (`npm-no-pkg`) only from the six pure packages. `source-not-to-dev-dependencies` (`:79`) sees only a package's own development dependencies. No script reads a manifest's `scripts`, `files`, `publishConfig` or version ranges, and no step packs a package.

**Reproduction** (ran; `faults.out`).

- Fault 12: `packages/server/src/ip.ts` imports `fast-check`, which only the workspace root declares. dependency-cruiser classes it `npm-no-pkg` and passes it; `tsc` and ESLint pass.
- Fault 36: `packages/web/package.json` gains `postinstall`, adds `test` to `files` and sets `provenance: false`. Prettier, `check-guards.ts` and the frozen install pass. The tarball then holds 10 test files and the script.
- Fault 38: `ws` loosened to `^8.23.0` in the manifest and in the lockfile's record of it. The frozen install and the guards pass.
- As it stands: `packages/schema/package.json:47` has `"typebox": "^1.4.6"`, the one run-time dependency that is a range (ran: `manifests.mjs`). ADR-0001 line 37 gives 1.4.6.
- As it stands: every tarball holds `dist/.tsbuildinfo`, 116 to 168 kB, which lists paths into the build machine's `node_modules/.pnpm` (ran: `pnpm pack`). `.gitignore` leaves it out of git; `files: ["dist"]` puts it into the package.

**Who can reach it, and what they gain.** A contributor's slip, not an attacker. A consumer then gets a package that fails to load, or one that loads whatever package of that name their own tree has.

**Suggested fix.** A `pack:check` step in `scripts/ci.ts`: pack each publishable package, install the tarballs into an empty project with only declared dependencies and no network (`consumer-nm.mjs` does this), import every entry point and run each program with `--version`. Assert on the file list (`LICENSE`, `README.md`, `package.json`, `dist/**`, `src/**`, and `server.json` for the MCP server; no `.tsbuildinfo`), and on the manifest (no lifecycle script, exact versions, `provenance: true`). Extend the dependency rule to every `packages/*/src`. Move `tsBuildInfoFile` out of `dist`. Pin `typebox` or change the ADR.

## U7. Gaps in the purity and layering guards (Low)

**What it breaks.** CLAUDE.md, "Purity": the six pure packages do no I/O and never read the clock. `check-guards.ts` exists so that the rules "still catch what they are meant to catch".

**Reproduction** (ran; `faults.out`).

- Fault 10. `scripts/layers.cjs:30`: `net` taken out of `PURE`, and `Date.now()` added to `packages/net/src/dates.ts`. `check-guards.ts`, ESLint, dependency-cruiser and `tsc` all pass. `check-guards.ts:183` checks that each name in `PURE` is a layer; nothing checks that the six are in it.
- Fault 11. A hand-written `packages/schema/src/generated/clock.ts` with `Date.now()` and `new Function(text)`, exported from `index.ts`. ESLint says "File ignored because of a matching ignore pattern" (`eslint.config.js:110`). `generated:check` says "36 generated files are current": it compares the files it writes and looks for strays only among the files of `spec/schemas/` (`generate.ts:185`). Faults 4 and 5 show the same for `spec/schemas/extra/Forged.json` and `src/generated/extra.ts`.
- Faults 16 to 18. The rules `source-not-to-dev-dependencies`, `pure-dependencies-need-an-adr` and `no-unresolvable` deleted from `.dependency-cruiser.cjs`, one at a time. `check-guards.ts` passes each time: it has six fixtures, and none is for these three. Fault 19, the same for `source-not-to-tests`, is caught.
- Fault 23. `process.stderr.write` of a key's bytes in `packages/keystore/src/file.ts`. ESLint and `tsc` pass. `no-console` is the only lint behind "never log a secret", and the programs print through `process.stdout`.
- `check-guards.ts:126` probes its 26 impure snippets as `packages/schema/src/runtime.ts` only.

**Who can reach it, and what they gain.** A contributor, by one edit that a reviewer may not weigh. The gain is code in the innermost packages that the rules were meant to keep out. The tests that trap the clock at run time (`withAmbientTrapped`) catch only what a test calls.

**Suggested fix.** In `check-guards.ts`: assert `PURE` against the six names written in the check, and probe one snippet in each pure package's path. Fail when a rule named in `.dependency-cruiser.cjs` has no fixture, and add the three. Narrow the ESLint ignore to `packages/schema/src/generated/validators.ts`. Have `generate.ts --check` fail on any entry of `src/generated/` or under `spec/schemas/` that it did not write. For secrets, the product-level tests of the other reviews are the real guard; say so where `no-console` is configured.

## U8. `check-source-text.ts` reads only the endings on its list (Low)

**What it breaks.** The script's own claim: "the text of the repository has nothing in it that a reader does not see".

**The code** (read). `scripts/check-source-text.ts:30-31` is a list of file endings. It read 1,106 of 1,324 tracked files (ran). Not read, and text: `.dockerignore`, `.prettierignore`, `.editorconfig`, `.node-version`, `.github/CODEOWNERS`, `CITATION.cff`, ten `packages/cli/test/__snapshots__/*.snap`, and `examples/translation-demo/recording/translation-demo.cast`. File names are not checked.

**Reproduction** (ran; `faults.out`). Fault 24, a right-to-left override in `packages/core/src/time.ts`, is caught: "packages/core/src/time.ts:153:28 holds U+202E as it is". Fault 25, a zero-width space inside the pattern `**/.env` of `.dockerignore:21`, passes: "nothing unseen in 1106 files". Fault 26, the same inside `/.github/` in `.github/CODEOWNERS:15`, passes. Fault 27, an override in a test snapshot, passes.

**Who can reach it, and what they gain.** A pull request's author. In `.dockerignore` the change makes the pattern match nothing, so a `.env` file would enter the build stage through `COPY . .` (`Dockerfile:37`). In `CODEOWNERS` a path stops matching, though `*` still covers it here. A snapshot is the expected output of a test.

**Suggested fix.** Read every tracked file that decodes as UTF-8, less a short list of binary kinds (`.ots`, `.bak`, `.pdf`), and check the names too. Add the three planted cases to the script's self-test.

## U9. The bridges' version is a constant nothing ties to the manifest (Low)

**The code** (read). `packages/bridge-a2a/src/main.ts:46` and `packages/bridge-mcp/src/main.ts:44`: `export const VERSION = "0.0.0"`. It is printed by `--version`, sent as the `User-Agent` (`bridge-a2a/src/main.ts:153`, `bridge-mcp/src/main.ts:148`) and given to the gateway as its version (`bridge-a2a/src/main.ts:412`). The CLI and the MCP server have the same constant and a test that compares it with `package.json`. `ci.yml:104` asserts that the A2A image prints the literal `0.0.0`.

**Reproduction** (ran; `faults.out`). Fault 32: `packages/cli/package.json` set to `1.0.0-rc.1`; `test/readme.test.ts > the README > says the version the package has` fails. Faults 33 and 34: the same for `bridge-mcp` and `bridge-a2a`; `readme.test.ts` and `main.test.ts` pass (18 and 46 tests). `bridge-a2a/test/main.test.ts:113` asserts the literal.

**Who can reach it, and what they gain.** Nobody attacks it. After `changeset version` the two bridges would go on saying `0.0.0`, and the containers job would pass with the stale constant and fail with a correct one. An operator could not tell which release they run when an advisory names versions.

**Suggested fix.** The test the CLI has, in both bridges. Better, generate `src/version.ts` from the manifest, held by `generated:check`. In `ci.yml:104`, compare with the manifest's version.

## U10. No guard in the repository holds the workflows or the Dockerfile (Low)

**What it breaks.** BUILD.md 62 names Scorecard as what enforces "Actions pinned by commit SHA". Scorecard gives a score on GitHub; it fails no pull request. PROGRESS.md records that GitHub has run no job since 22 November.

**Reproduction** (ran; `faults.out`).

- Fault 31. A copy of `dependency-review.yml` with `pull_request_target`, `contents: write`, `actions/checkout@v7` and `persist-credentials: true`. Prettier, `check-guards.ts` and `check-source-text.ts` pass; no script in `scripts/` reads a workflow.
- Fault 42. The digest taken off `FROM node:24-slim` (`Dockerfile:21`). Nothing notices.
- Fault 40. `minimumReleaseAge` deleted from `pnpm-workspace.yaml:8`. The frozen install and the guards pass.

**As it stands** (read).

- `Dockerfile:1` is `# syntax=docker/dockerfile:1`. That names an image which the builder pulls by a floating tag and runs to drive the build. It sees the build context and the secret mount. `Dockerfile:17` says "Both base images are pinned by digest", which is true of the two `FROM` lines only.
- `Dockerfile:29` installs pnpm with `npm install --global pnpm@12.19.0`: by version, with npm's install scripts on. The lockfile's first document holds pnpm's integrity (ran: `lockfile.mjs`), and nothing compares the two. `packageManager` in `package.json` carries no hash.

**Who can reach it, and what they gain.** A pull request that adds or edits a workflow, reviewed by eye alone. For the frontend: whoever can move the tag `docker/dockerfile:1`.

**Suggested fix.** `scripts/check-workflows.ts`, run by `pnpm lint`, with fixtures as `check-guards.ts` has. Every `uses:` has a 40-hex ref. Top-level `permissions` is `contents: read`, and each job's write scope is on a list in the script. No `pull_request_target` or `workflow_run`. Every checkout sets `persist-credentials: false`. Every `pip install` has `--require-hashes`. No event field inside a `run:`. Every external `FROM` and the `# syntax=` line have a digest. `minimumReleaseAge` is at least 10080. Pin the frontend by digest, or drop the line. Install pnpm through Corepack with a hash in `packageManager`.

## U11. Jobs that run unlocked third-party code save the cache the others install from (Low)

**What it breaks.** Scope 2 asks about cache poisoning. The M8 review recorded as N1 that the Inspector "is fetched by `npx` at run time, pinned by version only". The cache is what this adds.

**The code** (read).

- `scripts/mcp-inspector.ts:32` and `:144-147`: `npx -y @modelcontextprotocol/inspector@2.16.0`. The top version is pinned. Its dependency tree is resolved afresh on each run, with no integrity record, no release-age gate, and npm's install scripts on. It runs on every push and pull request (`ci.yml:227-245`). `pnpm mcp:inspector` runs it on a developer's machine with their whole environment (`scripts/mcp-inspector.ts:163`).
- `scripts/a2a-tck.ts:98-110`: the kit is fetched at a full commit (`:35`, `:70`), which holds. It is run with `uv run` and no `--locked`. If the kit's lock file is absent or stale at that commit, uv resolves afresh. I could not see the kit.
- `ci.yml:186`: the browser job downloads Chromium through the locked `playwright-core`.
- All three jobs have `cache: pnpm` (`ci.yml:239`, `:259`, `:181`). As I understand `actions/setup-node`, a job with no exact hit saves the pnpm store when it ends, under a key made from the lockfile, and the first job to finish creates the entry. Entries made on `main` are read by every branch. pnpm's record of what each stored file should hash to lies in the same store.

**Who can reach it, and what they gain.** Whoever compromises any package in the Inspector's tree, or in the kit's. They could leave a changed store that later runs of every job install from. No job holds a secret or a write token today, so the gain is code in later CI runs and false results. It becomes a way into a release the day a release job restores that cache.

**Suggested fix.** No `cache:` in these three jobs. Make the Inspector a development dependency of a small private workspace package, so that the lockfile, the release-age gate and the refusal of install scripts apply to it. Use `uv run --locked`. The release job restores no cache (U3).

## What held

**Dependencies and the lockfile.**

- **Ran** (`lockfile.mjs`). The lockfile is two documents. The first pins pnpm itself, 16 entries, each with an integrity hash. The second has 585 package versions; every `resolution` is an integrity hash and nothing else. No git, tarball or file URL. No overrides and no patches.
- **Ran** (`integrity.mjs`). For all 32 packages of the run-time closure, the lockfile's integrity is what the registry states for that version.
- **Ran** (fault 37). pnpm 12 checks the lockfile against the registry before it installs. A `tarball:` URL added to `ws@8.23.0` ends in `ERR_PNPM_TARBALL_URL_MISMATCH`. The lockfile as it stands passes: "Lockfile passes supply-chain policies (585 entries)", the seven-day release age among them.
- **Ran** (faults 29, 30). A manifest that asks for another version than the lockfile holds, or for a package it does not hold, fails the frozen install.
- **Ran** (`install-scripts.mjs`). Of 531 installed package versions, none declares `preinstall`, `install` or `postinstall`. `node_modules/.modules.yaml` has `allowBuilds: {}`: nothing is allowed to build. Native code arrives prebuilt (`@napi-rs/keyring`, the oxc, rolldown and lightningcss bindings).
- **Ran** (`manifests.mjs`, `registry-meta.mjs`). 19 publishable packages. Their run-time dependencies outside the workspace are 14 direct packages, and the optional peer `@napi-rs/keyring`. All are exact but `typebox`. Their closure is 27 packages: the MCP client brings 12 of them, and core's seven bring one more. With the private test kit's and the Explorer's, the workspace's run-time closure is 32. On the registry none of the 32 declares an install script, 24 carry a provenance attestation and 25 have a single maintainer.
- **Ran** (`pnpm -r licenses list`). The run-time closure of 32 is MIT (26), Apache-2.0 (4) and ISC (2): all compatible with Apache-2.0. The development tree adds BSD, BlueOak, MPL-2.0 (tools only), CC-BY-4.0 (data), and the one FSL package of U15.
- **Ran** (grep, and the strict consumer below). No package imports what it does not declare. Every dependency is named in an ADR but those of U12. No ADR's adopted dependency is gone.

**Run-time code generation** (ran: grep over every `src`).

- No `eval`, no `new Function`, no `node:vm` in a published package. `node:vm` is in `@oip/testkit` only, which is private.
- One dynamic import, of a literal name: `import("@napi-rs/keyring")` (`packages/keystore/src/keychain.ts:51`).
- `child_process` in two places. `packages/conformance/src/node.ts:60` and `:84` run `python3` with an argument array and no shell (but see U2 for the path). The MCP gateway starts a server through the MCP client's own transport, with the operator's command.
- The compiled validators hold no `eval`, `new Function` or `require`. Ajv's two run-time helpers are replaced by the project's own (read: `generate.ts:108-113`).
- The Explorer's page loads no script, style or font from another origin.

**The workflows** (read, with greps ran).

- 59 `uses:` lines name a 40-hex commit with the version in a comment. The two that do not are the timestamp workflows' (U5).
- Six workflows start from `permissions: contents: read`. The write scopes are `security-events` (CodeQL, Scorecard) and `id-token` (Scorecard). All 17 checkouts in those six set `persist-credentials: false`.
- No `pull_request_target`, no `workflow_run`, no `issue_comment`. No `secrets.*` anywhere. No field of an event reaches a `run:` block or an expression: the only expressions in shell are a commit hash, a date, the repository's name and static matrix values. The nightly workflow's inputs go through `env:`.
- A pull request from a fork gets a read-only token, no secret, and a cache scoped to itself.
- Artefacts are uploaded (mutation reports, Scorecard results) and never downloaded by another job.
- Python tools are installed with `--require-hashes` from three files: `cryptography` 50.0.1 with `cffi` and `pycparser` (148 hashes), `reuse` 6.3.0 and nine more (169), `uv` 0.11.32 (1).
- The A2A kit is fetched at a full commit hash, in a job with no secret.
- Earlier fixes hold: pull requests run CI in their own right, REUSE no longer builds from a floating image, and workflows start read-only (M0 B16, B17).

**What a package would ship** (ran: `tsc -b`, then `pnpm pack` in each of the 19; `tarball-summary.out`).

- Each tarball holds `LICENSE`, `README.md`, `package.json`, `dist/` and `src/`, and `server.json` for the MCP server. From 29 files (56 kB) to 139 files (165 kB); the schema package is the heaviest at 326 kB.
- No test, fixture, snapshot, example or benchmark. No key, and no key-shaped text. No absolute path of the build machine in any file, source maps included (`sources` are `../src/…`).
- No `main` and no `types`: `exports` only, with `@oip/source`, `types` and `default`. `sideEffects: false`. `engines` is Node 24 or later. No lifecycle script.
- Every `workspace:*` is written as the exact version `0.0.0`. Nothing of `workspace:`, `link:` or `file:` is left.
- **Ran** (`consumer-nm.mjs`). With each package seeing only what it declares, all 20 entry points import from `dist` (19 packages and `@oip/keystore/node`). Nine programs have mode 755 and a `#!/usr/bin/env node` line.
- **Ran.** The `@oip/source` condition cannot redirect a consumer. Unless they ask for it, it is not used. If they do, Node refuses to strip types under `node_modules` (`ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`): it breaks and loads nothing else.
- **Read.** `provenance: true` in all 19 manifests means a publish from outside a supported pipeline fails and does not go out unattested.
- The MCP server's `server.json` and `mcpName` agree with its manifest, and a test holds them (read).

**Generated code** (ran: faults 1 to 3, 6, 7, 35, 43).

- `pnpm generated:check` fails on a hand-edited compiled validator, a hand-edited schema, a stray schema file, a hand-edited clause list, and a specification changed without regenerating the list. It writes nothing when it fails.
- `api:check` fails on a hand-edited API report.
- The clause-coverage gate fails on a report in which no test ran.

**The guards** (ran: faults 8, 9, 13 to 15, 19 to 22, 24, 28, 41).

- The lint refuses the clock and a Node.js built-in in a pure package, and `console.log` anywhere in a package. dependency-cruiser refuses a built-in in a pure package, a development dependency or the test kit in published source, an import that does not resolve, and a package that no layer names.
- `check-guards.ts` notices when the clock is taken off the lint's list, when comments are allowed to switch the rules off, and when `source-not-to-tests` is deleted.
- `check-source-text.ts` refuses a right-to-left override in a file it reads. `check-guides.ts --links` refuses a dead link.

**Containers** (read; nothing was built).

- Both `FROM` lines carry a digest. The run-time image is distroless, with no shell and no package manager, and runs as user 65532.
- The proxy's certificate is a secret mount. There is no `ARG`, and no secret in a layer.
- The build installs with `pnpm install --offline --frozen-lockfile` after `pnpm fetch`, and each service is written out with `pnpm deploy --prod`.
- `.dockerignore` leaves out `.git`, `.github`, `.env` files, databases and logs.
- `compose.yaml` binds every port to `127.0.0.1`, mounts the root read-only, drops all capabilities and sets `no-new-privileges`. Four of the five images have a health check. The images hold no key.

**The Python checker and the papers.**

- **Ran** (grep). `oip_vectors.py` imports the standard library and `cryptography`, and nothing else. No `subprocess`, no network.
- **Read.** The pipelines install `cryptography` by hash. `CONTRIBUTING.md:46` gives contributors an unpinned `pip install`.
- **Ran.** `papers/build` has three font packages, exact, with integrity in its own `package-lock.json`, under OFL-1.1. Nothing of `papers/` is in any tarball. Its other tools (pandoc, Mermaid, Playwright, pypdf) are the maintainer's own and unpinned.

**The repository.**

- **Ran.** No file with a secret-like name among the 1,324 tracked or the 1,399 ever added in 638 commits. No private key, token or cloud key pattern in the tree or in any diff of the history. The terminal recording holds no passphrase or home path. The only long hex constants in published source are public test values (`packages/core/src/ed25519.ts`).
- **Read.** `REUSE.toml` covers every file that has no SPDX header. `reuse lint` is not installed here and was not run.
- **Read.** `CODEOWNERS` names the owner for everything. `GOVERNANCE.md` says the maintainer alone merges and publishes. Branch protection is queued as E10, private reporting as E1, the sign-off as E3.

## Planted faults

43 faults, one at a time, each restored before the next. 23 killed, 20 survived. The full output is `faults.out`; its labels are in brackets.

| # | File:line | Fault | Killed? | Killing test |
|---|---|---|---|---|
| 1 [F1] | `packages/schema/src/generated/validators.ts:43` | First `return false;` made `return true;` | Yes | `pnpm generated:check`: "Out of date: packages/schema/src/generated/validators.ts" |
| 2 [F2] | `spec/schemas/Packet.json:56` | `maxItems` 64 made 999999 | Yes | `pnpm generated:check`: "Out of date: spec/schemas/Packet.json" |
| 3 [F3] | `spec/schemas/Forged.json` (new) | A schema nobody generates | Yes | `pnpm generated:check`: "Out of date: spec/schemas/Forged.json" |
| 4 [F3b] | `spec/schemas/extra/Forged.json` (new) | The same, one directory down | **No** | "36 generated files are current" |
| 5 [F3c] | `packages/schema/src/generated/extra.ts` (new) | A file beside the compiled validators | **No** | "36 generated files are current" |
| 6 [F4] | `spec/clauses.json:9` | A level `MUST` made `MAY` | Yes | `spec-clauses.ts --check`: "spec/clauses.json is out of date" |
| 7 [F5] | `spec/core.md:9` | `MUST NOT` made `MAY`, list not regenerated | Yes | `spec-clauses.ts --check`: "spec/clauses.json is out of date" |
| 8 [F6] | `packages/net/src/dates.ts:164` | `Date.now()` in a pure package | Yes | ESLint `no-restricted-globals` |
| 9 [F7] | `packages/core/src/time.ts:153` | `import … from "node:fs"` in a pure package | Yes | ESLint `no-restricted-imports`; dependency-cruiser `pure-no-node-builtins`; `tsc` TS2591 |
| 10 [F8] | `scripts/layers.cjs:30` | `net` dropped from `PURE`, with fault 8 | **No** | `check-guards.ts`, ESLint, dependency-cruiser and `tsc` pass |
| 11 [F9] | `packages/schema/src/generated/clock.ts` (new), `src/index.ts:118` | Hand-written `Date.now()` and `new Function`, exported | **No** | `generated:check`, ESLint (file ignored), dependency-cruiser, `tsc`, `check-guards.ts` pass |
| 12 [F10] | `packages/server/src/ip.ts:144` | Import of `fast-check`, which the package does not declare | **No** | dependency-cruiser, `tsc`, ESLint pass |
| 13 [F11] | `packages/keystore/src/stretch.ts:95` | Import of a development dependency | Yes | dependency-cruiser `source-not-to-dev-dependencies` |
| 14 [F12] | `packages/cli/src/run.ts:239` | Import of `@oip/testkit` | Yes | dependency-cruiser `source-not-to-tests` |
| 15 [F13] | `packages/core/src/time.ts:153` | Import of `@oip/identity`, a layer above | Yes | dependency-cruiser `no-unresolvable` and `tsc` TS2307. Not by `layer-core`: the import does not resolve. The fixture shows `layer-core` |
| 16 [F14] | `.dependency-cruiser.cjs:79` | Rule `source-not-to-dev-dependencies` deleted | **No** | `check-guards.ts`: "Guards hold" |
| 17 [F14] | `.dependency-cruiser.cjs:54` | Rule `pure-dependencies-need-an-adr` deleted | **No** | `check-guards.ts`: "Guards hold" |
| 18 [F14] | `.dependency-cruiser.cjs:94` | Rule `no-unresolvable` deleted | **No** | `check-guards.ts`: "Guards hold" |
| 19 [F14] | `.dependency-cruiser.cjs:72` | Rule `source-not-to-tests` deleted | Yes | `check-guards.ts`: "dependency-cruiser did not report source-not-to-tests for packages/core/src/imports-test.ts" |
| 20 [F15] | `eslint.config.js:24` | `Date` taken off the list of ambient names | Yes | `check-guards.ts`: "ESLint did not report no-restricted-globals for: export const x = Date.now();" and seven more |
| 21 [F15b] | `eslint.config.js:154` | `noInlineConfig` made `false` | Yes | `check-guards.ts`: three probes with `eslint-disable` comments |
| 22 [F16] | `packages/keystore/src/stretch.ts:96` | `console.log("key", secretKey)` | Yes | ESLint `no-console` |
| 23 [F16b] | `packages/keystore/src/file.ts:187` | The same through `process.stderr.write` | **No** | ESLint and `tsc` pass |
| 24 [F17] | `packages/core/src/time.ts:153` | U+202E in a comment | Yes | `check-source-text.ts`: "holds U+202E as it is" |
| 25 [F17b] | `.dockerignore:21` | U+200B inside `**/.env` | **No** | "nothing unseen in 1106 files". Prettier cannot parse the file |
| 26 [F17c] | `.github/CODEOWNERS:15` | U+200B inside `/.github/` | **No** | "nothing unseen in 1106 files" |
| 27 [F17d] | `packages/cli/test/__snapshots__/run.test.ts.snap:629` | U+202E | **No** | "nothing unseen in 1106 files" |
| 28 [F18] | `docs/guides/operating.md:143` | A link to a file that is not there | Yes | `check-guides.ts --links`: "it links to what is not there" |
| 29 [F19] | `packages/host/package.json:53` | `ws` 8.23.0 made 8.22.2 | Yes | `pnpm install --frozen-lockfile`: "ws (lockfile: 8.23.0, manifest: 8.22.2)" |
| 30 [F19b] | `packages/core/package.json` (dependencies) | `left-pad` added, lockfile untouched | Yes | `pnpm install --frozen-lockfile`: "1 dependency was added" |
| 31 [F20] | `.github/workflows/zz-planted.yml` (new) | `pull_request_target`, `contents: write`, `actions/checkout@v7`, credentials kept | **No** | Prettier, `check-guards.ts`, `check-source-text.ts` pass. No script reads a workflow |
| 32 [F21] | `packages/cli/package.json:3` | Version made `1.0.0-rc.1` | Yes | `@oip/cli` `test/readme.test.ts > the README > says the version the package has` |
| 33 [F22] | `packages/bridge-mcp/package.json:3` | The same | **No** | `readme.test.ts` and `main.test.ts`: 18 passed |
| 34 [F22b] | `packages/bridge-a2a/package.json:3` | The same | **No** | `readme.test.ts` and `main.test.ts`: 46 passed |
| 35 [F23] | `packages/net/etc/net.api.md:58` | One exported function removed from the report | Yes | `pnpm --filter @oip/net run api:check`: "You have changed the API signature" |
| 36 [F24] | `packages/web/package.json:31`, `:38`, `:44` | `postinstall` added, `test` in `files`, `provenance: false` | **No** | Prettier, `check-guards.ts`, frozen install pass. The tarball holds 10 test files |
| 37 [F25] | `pnpm-lock.yaml:3485` | `tarball:` URL of another host on `ws@8.23.0` | Yes | pnpm: `ERR_PNPM_TARBALL_URL_MISMATCH`. Run with `--lockfile-only`. Offline, the same step fails for want of metadata, which does not count |
| 38 [F26] | `packages/host/package.json:53`, `pnpm-lock.yaml:613` | `ws` made `^8.23.0` in both | **No** | Frozen install and `check-guards.ts` pass |
| 39 [F27] | `docs/guides/operating.md:144` | `npx oip-doctor --fix` in a shell block | **No** | `check-guides.ts --links`, Prettier, `check-source-text.ts` pass |
| 40 [F28] | `pnpm-workspace.yaml:8` | `minimumReleaseAge` deleted | **No** | Frozen install and `check-guards.ts` pass |
| 41 [F29] | `packages/zz-planted/` (new) | A package no layer names | Yes | `check-guards.ts`: "is not in scripts/layers.cjs"; dependency-cruiser `package-not-in-the-layers` |
| 42 [F30] | `Dockerfile:21` | Digest taken off `node:24-slim` | **No** | Nothing reads the Dockerfile but `check-source-text.ts`, for characters |
| 43 [F31] | `scripts/spec-coverage.ts --from` | A report in which no test ran | Yes | "L2 11.2 is owed by M3, and no passing test cites it"; "the report contains no golden-vector tests". It rewrote the tracked `docs/conformance/coverage.md` while failing; restored |

## Not examined

- **Anything on GitHub.** Branch protection, repository settings, Scorecard's and CodeQL's results, the 22 unread CodeQL alerts, whether a workflow has ever run as written. Whether each action's commit is the tag its comment names: the M0 review checked that for the pins of its day; these are newer.
- **Image digests.** Whether the two digests in the Dockerfile are the images their names say. No image was built, and `pnpm deploy --prod` was not run, so what an image holds is read from the Dockerfile and from `files`.
- **The A2A kit.** Its code, its lock file, and what `uv` would fetch. Not downloaded, by the brief.
- **`npx` itself.** I read npm's code and asked the registry about the names. I did not run `npx oip-conformance`.
- **Changesets and publishing.** `changeset version`, `changeset publish` and `pnpm publish --dry-run` were not run. What I say of pre-release mode, of npm's trusted publishing and of `setup-node`'s cache is from knowledge of those tools, not from a run.
- **Who owns the `@oip` scope.** The registry shows no public package in it; the organisation's page was not asked.
- **OSV-Scanner and `reuse lint`.** Neither is installed here.
- **The hashes in `.github/requirements/`.** Not compared with PyPI.
- **The development dependencies one by one.** 501 packages: licences and install scripts were listed, maintainers were not.
- **Licence texts.** I took each licence from the manifest's field, not from the files.
- **The Explorer's bundle.** `vite build` was not run; what it would put in a page is not examined.
- **Windows and macOS.** Line endings under `core.autocrlf`, and the behaviour of the programs' entry lines there.
- **Assumptions.** I took names (program names, scopes) to be within "asking a registry about dependencies". I ran two `pnpm install --frozen-lockfile --lockfile-only` with registry metadata for faults 37 and 38; no tarball was fetched. I built the workspace once to pack it and removed the build afterwards.
