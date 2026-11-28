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
 *   <!-- guide: service -->        the block that follows is started where it
 *                                  stands and runs beside what follows it,
 *                                  until the guide is done: a program a reader
 *                                  leaves running in a terminal of its own.
 *   <!-- guide: until "text" -->   the block that follows is run again, a
 *                                  second apart, until it prints this: for
 *                                  what a service does in its own time. For a
 *                                  minute at most. Like a block that fails, it
 *                                  sets no variable for the next.
 *   <!-- guide: expect "text" -->  the block that was run last printed this.
 *
 * Every guide is also asked where its links lead: a link to a file of the
 * repository that is not there fails the check.
 *
 * A block with no mark is not run: how to build the command, a sample of
 * what is printed, what a reader does once and not a machine.
 *
 * It needs the repository built (`pnpm build`): `oip`, `oip-bridge-mcp` and
 * `oip-bridge-a2a` are the built commands, and `OIP_REPO` is the checkout.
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
/** The commands a guide may use, each with the package it is built in. */
const COMMANDS = { oip: "cli", "oip-bridge-mcp": "bridge-mcp", "oip-bridge-a2a": "bridge-a2a" };

/** One thing a guide marks. */
type Marked =
  | { readonly kind: "network"; readonly block: string }
  | { readonly kind: "run"; readonly block: string }
  | { readonly kind: "fails"; readonly block: string }
  | { readonly kind: "service"; readonly block: string }
  | { readonly kind: "until"; readonly block: string; readonly text: string }
  | { readonly kind: "expect"; readonly text: string };

const MARK = /^<!-- guide: (network|run|fails|service|until|expect)(?: "([^"\n]*)")? -->$/u;

/** What a guide runs and waits for the end of, as against what it starts and leaves running. */
type Block = Extract<Marked, { kind: "run" | "fails" | "until" }>;
const isBlock = (mark: Marked): mark is Block =>
  mark.kind === "run" || mark.kind === "fails" || mark.kind === "until";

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
    if (kind === "expect" || kind === "until") {
      if (text === undefined || text === "") {
        throw new Error(`${name}, line ${String(at + 1)}: an expectation says what is printed`);
      }
      if (kind === "expect") {
        marked.push({ kind, text });
        continue;
      }
    } else if (text !== undefined) {
      throw new Error(`${name}, line ${String(at + 1)}: only what is printed is given in quotes`);
    }
    // The block that follows: after blank lines alone, fenced as `sh`.
    let from = at + 1;
    while (lines[from] === "") from += 1;
    const to = lines.indexOf("```", from + 1);
    if (lines[from] !== "```sh" || to < 0) {
      throw new Error(`${name}, line ${String(at + 1)}: no block of commands follows the mark`);
    }
    const block = lines.slice(from + 1, to).join("\n");
    marked.push(
      kind === "until"
        ? { kind, block, text: text ?? "" }
        : { kind: kind as "network" | "run" | "fails" | "service", block },
    );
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
/** And where a block that was run again and again never printed what it was to. */
const NEVER_PRINTED = 97;

/** Text as a word of the shell that stands for itself, whatever it holds. */
const word = (text: string): string => `'${text.replaceAll("'", "'\\''")}'`;

/** What separates the output of one block from that of the next. */
const between = (at: number): string => `@@ guide: block ${String(at)} is done @@`;

/**
 * Runs what one guide marks.
 *
 * @param patience - How often a block that is run until it prints something is run at most.
 * @returns Why it does not hold, or nothing if it does.
 */
async function check(marked: readonly Marked[], patience = 60): Promise<string | undefined> {
  const networks = marked.filter((mark) => mark.kind === "network");
  if (networks.some((mark) => mark.block.trim() !== "oip demo")) {
    return "it starts its network with something other than `oip demo`, which this does not know how to run";
  }
  // A home directory that holds nothing: no mind, no network, no configuration.
  const home = mkdtempSync(join(tmpdir(), "oip-guide-"));
  const env = {
    PATH: process.env["PATH"] ?? "",
    HOME: home,
    USERPROFILE: home,
    OIP_REPO: repoRoot,
  };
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
    const blocks = marked.filter(isBlock);
    let done = 0;
    let services = 0;
    const script = [
      // What a command says of a failure is printed with the rest, in its place.
      "exec 2>&1",
      // Each thing left running is a group of processes of its own, to be stopped whole.
      "set -m",
      "__services=()",
      `trap 'for __pid in "\${__services[@]}"; do kill -TERM -- "-$__pid" 2>/dev/null || true; done; wait' EXIT`,
      ...Object.entries(COMMANDS).map(
        ([command, built]) =>
          `${command}() { "${process.execPath}" "${join(repoRoot, "packages", built, "dist", "bin.js")}" "$@"; }`,
      ),
      ...marked.flatMap((mark) => {
        if (mark.kind === "service") {
          services += 1;
          // What it prints is kept apart: it is shown where the guide does not hold.
          return [
            `(\n${mark.block}\n) > "$HOME/.guide-service-${String(services)}.log" 2>&1 &`,
            '__services+=("$!")',
          ];
        }
        if (!isBlock(mark)) return [];
        const ran =
          mark.kind === "fails"
            ? // Apart, in a shell of its own: what counts is how its last command ends.
              `if (\n${mark.block}\n); then exit ${String(DID_NOT_FAIL)}; fi`
            : mark.kind === "until"
              ? [
                  "__tries=0",
                  `__want=${word(mark.text)}`,
                  "while :; do",
                  `  __out=$( (\n${mark.block}\n) 2>&1 ) || true`,
                  '  case "$__out" in *"$__want"*) break ;; esac',
                  "  __tries=$((__tries + 1))",
                  `  if [ "$__tries" -ge ${String(patience)} ]; then printf '%s\\n' "$__out"; exit ${String(NEVER_PRINTED)}; fi`,
                  "  sleep 1",
                  "done",
                  "printf '%s\\n' \"$__out\"",
                ].join("\n")
              : mark.block;
        done += 1;
        return [ran, `printf '\\n%s\\n' '${between(done - 1)}'`];
      }),
    ].join("\n");
    const shell = spawnSync("bash", ["-euo", "pipefail", "-c", script], {
      cwd: home,
      env,
      encoding: "utf8",
      timeout: 300_000,
    });
    // What each block printed, on either stream: a reader sees both.
    const printed = shell.stdout.split(/\n@@ guide: block \d+ is done @@\n/u);
    const reached = printed.length - 1;
    /** What the programs it left running printed, for whoever reads why it does not hold. */
    const beside = (): string =>
      Array.from({ length: services }, (_, at) => {
        const log = join(home, `.guide-service-${String(at + 1)}.log`);
        const said = existsSync(log) ? readFileSync(log, "utf8") : "";
        return `\nWhat was left running (${String(at + 1)}) printed:\n${said}`;
      }).join("");
    if (shell.status !== 0 || reached < blocks.length) {
      const failed = blocks[reached];
      const text = failed?.block ?? "";
      const said = printed[reached] ?? "";
      const at = String(reached + 1);
      if (shell.status === DID_NOT_FAIL) {
        return `its block ${at} was to fail, and did not:\n${text}\n${said}`;
      }
      if (shell.status === NEVER_PRINTED && failed?.kind === "until") {
        return `its block ${at} did not print "${failed.text}" within ${String(patience)} tries:\n${text}\n${said}${beside()}`;
      }
      return `a command of its block ${at} failed:\n${text}\n${said}${beside()}`;
    }
    let block = -1;
    for (const mark of marked) {
      if (isBlock(mark)) block += 1;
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
  const service = (block: string): string =>
    `<!-- guide: service -->\n\n${fence}sh\n${block}\n${fence}`;
  const until = (text: string, block: string): string =>
    `<!-- guide: until "${text}" -->\n\n${fence}sh\n${block}\n${fence}`;
  const holds = async (text: string): Promise<string | undefined> =>
    check(marksOf(text, "a sample"), 3);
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
    [
      "what is left running, and what it does in its own time",
      guide(
        run('X="$HOME/ticks"'),
        service(`sleep 1.5\nwhile :; do echo "it's a tick" >> "$X"; sleep 0.2; done`),
        until("it's a tick", 'cat "$HOME/ticks"'),
        says("tick"),
        run("echo after $X"),
        says("ticks"),
      ),
      undefined,
    ],
    [
      "what is never printed, however often it is asked for",
      guide(service("echo started"), until("yes", "echo no")),
      /block 1 did not print "yes" within 3 tries:[\s\S]*no[\s\S]*left running \(1\) printed:\nstarted/u,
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
    [
      "a block to run again until nothing is said",
      `<!-- guide: until -->\n\n${fence}sh\nx\n${fence}`,
    ],
    [
      "a block that is run, with words in quotes",
      `<!-- guide: run "x" -->\n\n${fence}sh\nx\n${fence}`,
    ],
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
    if (!marked.some(isBlock)) continue;
    const from = Date.now();
    const problem = await check(marked);
    ran += 1;
    const blocks = marked.filter(isBlock).length;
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
