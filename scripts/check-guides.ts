// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The guides, run as they stand (BUILD.md, M12).
 *
 * A guide that tells a reader to type a command is true only for as long as
 * the command does what the guide says. This runs every block of commands a
 * guide marks, in a shell, in a home directory that holds nothing, and
 * fails if a command fails or if the output lacks what the guide says it
 * prints.
 *
 * A guide marks three things, each with a comment on a line of its own:
 *
 *   <!-- guide: network -->        the block that follows starts the network
 *                                  on this machine (`oip demo`). It is started
 *                                  before anything is run, and stopped after.
 *   <!-- guide: run -->            the block that follows is run. All such
 *                                  blocks of one guide are run in one shell,
 *                                  in order, so a variable set in one is there
 *                                  in the next.
 *   <!-- guide: fails -->          the block that follows is run, and its last
 *                                  command ends with something other than 0:
 *                                  a verification that says no, say. It is run
 *                                  apart, so it sets no variable for the next.
 *   <!-- guide: expect "text" -->  the block that was run last printed this.
 *
 * Every guide is also asked where its links lead: a link to a file of the
 * repository that is not there fails the check.
 *
 * A block with no mark is not run: how to build the command, a sample of
 * what is printed, what a reader does once and not a machine.
 *
 * It needs the repository built (`pnpm build`): `oip` is the built command.
 *
 *   --links   ask only where the links lead, and run nothing
 *   <text>    look only at the guides whose path has this text in it
 */

import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";

import { repoRoot } from "./lib/spec.ts";

const GUIDES = join(repoRoot, "docs", "guides");
const BIN = join(repoRoot, "packages", "cli", "dist", "bin.js");

/** One thing a guide marks. */
type Marked =
  | { readonly kind: "network"; readonly block: string }
  | { readonly kind: "run"; readonly block: string }
  | { readonly kind: "fails"; readonly block: string }
  | { readonly kind: "expect"; readonly text: string };

const MARK = /^<!-- guide: (network|run|fails|expect)(?: "([^"\n]*)")? -->$/u;

/** What a guide marks, in the order it does. */
export function marksOf(guide: string, name: string): Marked[] {
  const lines = guide.split("\n");
  const marked: Marked[] = [];
  for (let at = 0; at < lines.length; at += 1) {
    const line = lines[at] ?? "";
    if (!line.startsWith("<!-- guide:")) continue;
    const mark = MARK.exec(line);
    if (mark === null) throw new Error(`${name}, line ${String(at + 1)}: no mark of a guide`);
    const [, kind, text] = mark;
    if (kind === "expect") {
      if (text === undefined || text === "") {
        throw new Error(`${name}, line ${String(at + 1)}: an expectation says what is printed`);
      }
      marked.push({ kind, text });
      continue;
    }
    // The block that follows: after blank lines alone, fenced as `sh`.
    let from = at + 1;
    while (lines[from] === "") from += 1;
    const to = lines.indexOf("```", from + 1);
    if (lines[from] !== "```sh" || to < 0) {
      throw new Error(`${name}, line ${String(at + 1)}: no block of commands follows the mark`);
    }
    marked.push({
      kind: kind === "network" ? "network" : kind === "fails" ? "fails" : "run",
      block: lines.slice(from + 1, to).join("\n"),
    });
    at = to;
  }
  return marked;
}

/**
 * The links of a guide that lead to no file of the repository. A link to
 * another site, and one to a place in the guide itself, are not followed.
 */
export function deadLinks(guide: string, path: string): string[] {
  const dead: string[] = [];
  // Outside fenced blocks: what a block shows is a sample, and no link.
  const prose = guide.replace(/^```[\s\S]*?^```$/gmu, "");
  for (const [, target] of prose.matchAll(/\]\(([^)\s]+)\)/gu)) {
    if (target === undefined || /^(?:[a-z][a-z0-9+.-]*:|#)/iu.test(target)) continue;
    const file = target.replace(/#.*$/u, "");
    if (!existsSync(resolve(dirname(path), file))) dead.push(target);
  }
  return dead;
}

/** Every guide, by its path. */
function guides(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true })
    .flatMap((entry) =>
      entry.isDirectory()
        ? guides(join(dir, entry.name))
        : entry.name.endsWith(".md")
          ? [join(dir, entry.name)]
          : [],
    )
    .sort();
}

/** What the shell ends with where a block that was to fail did not. */
const DID_NOT_FAIL = 96;

/** What separates the output of one block from that of the next. */
const between = (at: number): string => `@@ guide: block ${String(at)} is done @@`;

/**
 * Runs what one guide marks.
 *
 * @returns Why it does not hold, or nothing if it does.
 */
async function check(marked: readonly Marked[]): Promise<string | undefined> {
  const networks = marked.filter((mark) => mark.kind === "network");
  if (networks.some((mark) => mark.block.trim() !== "oip demo")) {
    return "it starts its network with something other than `oip demo`, which this does not know how to run";
  }
  // A home directory that holds nothing: no mind, no network, no configuration.
  const home = mkdtempSync(join(tmpdir(), "oip-guide-"));
  const env = { PATH: process.env["PATH"] ?? "", HOME: home, USERPROFILE: home };
  let network: ChildProcess | undefined;
  try {
    if (networks.length > 0) {
      network = spawn(process.execPath, [BIN, "demo"], { env, stdio: "ignore" });
      const from = Date.now();
      while (!existsSync(join(home, ".oip-demo", "network.json"))) {
        if (network.exitCode !== null) return "`oip demo` ended at once";
        if (Date.now() - from > 60_000) return "`oip demo` did not start within a minute";
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    }
    const blocks = marked.filter((mark) => mark.kind === "run" || mark.kind === "fails");
    const script = [
      // What a command says of a failure is printed with the rest, in its place.
      "exec 2>&1",
      `oip() { "${process.execPath}" "${BIN}" "$@"; }`,
      ...blocks.flatMap((mark, at) => [
        mark.kind === "fails"
          ? // Apart, in a shell of its own: what counts is how its last command ends.
            `if (\n${mark.block}\n); then exit ${String(DID_NOT_FAIL)}; fi`
          : mark.block,
        `printf '\\n%s\\n' '${between(at)}'`,
      ]),
    ].join("\n");
    const shell = spawnSync("bash", ["-euo", "pipefail", "-c", script], {
      cwd: home,
      env,
      encoding: "utf8",
      timeout: 300_000,
    });
    // What each block printed, on either stream: a reader sees both.
    const printed = shell.stdout.split(/\n@@ guide: block \d+ is done @@\n/u);
    const done = printed.length - 1;
    if (shell.status !== 0 || done < blocks.length) {
      const failed = blocks[done]?.block ?? "";
      return shell.status === DID_NOT_FAIL
        ? `its block ${String(done + 1)} was to fail, and did not:\n${failed}\n${printed[done] ?? ""}`
        : `a command of its block ${String(done + 1)} failed:\n${failed}\n${printed[done] ?? ""}`;
    }
    let block = -1;
    for (const mark of marked) {
      if (mark.kind === "run" || mark.kind === "fails") block += 1;
      if (mark.kind !== "expect") continue;
      if (block < 0) return `it expects "${mark.text}" before it has run anything`;
      if (!(printed[block] ?? "").includes(mark.text)) {
        return `its block ${String(block + 1)} did not print "${mark.text}". It printed:\n${printed[block] ?? ""}`;
      }
    }
    return undefined;
  } finally {
    network?.kill("SIGTERM");
    rmSync(home, { recursive: true, force: true });
  }
}

/**
 * The check, checked: a guide whose command fails, one that does not print
 * what it says, and marks that are no marks are each found. A check that
 * finds nothing wrong with these would find nothing wrong with a guide.
 */
async function itself(): Promise<void> {
  const fence = "```";
  const guide = (...parts: string[]): string => parts.join("\n\n");
  const run = (block: string): string => `<!-- guide: run -->\n\n${fence}sh\n${block}\n${fence}`;
  const fails = (block: string): string =>
    `<!-- guide: fails -->\n\n${fence}sh\n${block}\n${fence}`;
  const says = (text: string): string => `<!-- guide: expect "${text}" -->`;
  const holds = async (text: string): Promise<string | undefined> =>
    check(marksOf(text, "a sample"));
  const samples: [string, string, RegExp | undefined][] = [
    [
      "what holds",
      guide(run("X=one\necho $X"), says("one"), run("echo two $X"), says("two one")),
      undefined,
    ],
    [
      "a command that fails",
      guide(run("echo before"), run("false"), run("echo after")),
      /block 2 failed/u,
    ],
    ["what is not printed", guide(run("echo one"), says("two")), /block 1 did not print "two"/u],
    [
      "what an earlier block printed",
      guide(run("echo one"), run("echo two"), says("one")),
      /block 2 did not print "one"/u,
    ],
    [
      "an expectation before any block",
      guide(says("one"), run("echo one")),
      /before it has run anything/u,
    ],
    ["a variable that is not set", guide(run('echo "$NOT_SET"')), /block 1 failed/u],
    [
      "what fails as it is said to",
      guide(
        run("X=one"),
        fails("echo no $X\nfalse"),
        says("no one"),
        run("echo on $X"),
        says("on one"),
      ),
      undefined,
    ],
    ["what was to fail and did not", guide(fails("echo yes")), /block 1 was to fail, and did not/u],
    [
      "what a command says of its failure",
      guide(fails("echo why >&2\nfalse"), says("why")),
      undefined,
    ],
  ];
  for (const [what, text, problem] of samples) {
    const found = await holds(text);
    if (problem === undefined ? found !== undefined : found === undefined || !problem.test(found)) {
      throw new Error(`check-guides does not know ${what}: it said ${String(found)}`);
    }
  }
  const noMarks: [string, string][] = [
    ["a mark it does not know", "<!-- guide: ran -->"],
    ["an expectation of nothing", '<!-- guide: expect "" -->'],
    ["a mark with no block after it", "<!-- guide: run -->\n\nText, and no block."],
    [
      "a mark before a block that is no shell's",
      `<!-- guide: run -->\n\n${fence}text\nx\n${fence}`,
    ],
  ];
  const here = join(GUIDES, "README.md");
  const links =
    "[a](quickstart.md) [b](https://example.org/x) [c](#here) [d](no-such-guide.md) [e](../../README.md#build) [f](../nowhere/)";
  const dead = deadLinks(`${links}\n\n${fence}sh\necho "](not-a-link.md)"\n${fence}\n`, here);
  if (dead.join() !== "no-such-guide.md,../nowhere/") {
    throw new Error(
      `check-guides does not know a link that leads nowhere: it found ${dead.join()}`,
    );
  }
  for (const [what, text] of noMarks) {
    let refused = false;
    try {
      marksOf(text, "a sample");
    } catch {
      refused = true;
    }
    if (!refused) throw new Error(`check-guides takes ${what} for a mark`);
  }
}

if (process.argv[1] === import.meta.filename) {
  await itself();
  if (!existsSync(BIN)) {
    console.error(`check-guides: ${BIN} is not there: build the repository first (pnpm build)`);
    process.exit(1);
  }
  let ran = 0;
  let failed = 0;
  const only = process.argv.slice(2).filter((argument) => !argument.startsWith("--"));
  for (const path of guides(GUIDES)) {
    const name = relative(repoRoot, path);
    if (only.length > 0 && !only.some((part) => name.includes(part))) continue;
    const text = readFileSync(path, "utf8");
    const dead = deadLinks(text, path);
    if (dead.length > 0) {
      failed += 1;
      console.error(`  FAIL  ${name}: it links to what is not there: ${dead.join(", ")}`);
    }
    const marked = process.argv.includes("--links") ? [] : marksOf(text, name);
    if (!marked.some((mark) => mark.kind === "run" || mark.kind === "fails")) continue;
    const from = Date.now();
    const problem = await check(marked);
    ran += 1;
    const blocks = marked.filter((mark) => mark.kind === "run" || mark.kind === "fails").length;
    const expected = marked.filter((mark) => mark.kind === "expect").length;
    const took = ((Date.now() - from) / 1000).toFixed(1);
    if (problem === undefined) {
      console.log(
        `  ok    ${name}: ${String(blocks)} blocks run, ${String(expected)} things it says are printed were, in ${took} s`,
      );
    } else {
      failed += 1;
      console.error(`  FAIL  ${name}: ${problem}`);
    }
  }
  if (ran === 0 && !process.argv.includes("--links")) {
    console.error("check-guides: no guide marks a block to run");
    process.exit(1);
  }
  if (failed > 0) {
    console.error(`\ncheck-guides: ${String(failed)} things do not hold as the guides stand`);
    process.exit(1);
  }
  const every = `every link of ${String(guides(GUIDES).length)} leads somewhere`;
  console.log(
    process.argv.includes("--links")
      ? `\nGuides: ${every}.`
      : `\nGuides: the commands of ${String(ran)} run as they stand, and ${every}.`,
  );
}
