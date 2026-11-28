// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Runs ESLint over the repository, one part at a time.
 *
 * The rules need types, so ESLint keeps a TypeScript program for what it
 * lints. Over the whole repository in one process that took 5.8 GiB at M9,
 * and more than the 6 GiB it was given at M11, where the run on GitHub ended
 * with "JavaScript heap out of memory". Each package, app and example is
 * linted in a process of its own, and what is in none of them is linted last.
 * What a part takes does not grow with the number of parts.
 *
 * Every file ESLint would lint from the root is linted: the last run is of
 * the root with the parts left out, so a new directory at the root is in it.
 *
 *     node scripts/lint.ts            # everything
 *     node scripts/lint.ts --timings  # and say what each part took
 */

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import { repoRoot } from "./lib/spec.ts";

/** The directories whose children are each a part. */
const GROUPS = ["packages", "apps", "examples"];
/** The memory one run may take, in MiB: a third of what all of it took in one. */
const HEAP_MIB = 4096;

const eslint = join(repoRoot, "node_modules", "eslint", "bin", "eslint.js");
const timings = process.argv.includes("--timings");

const parts: string[] = [];
for (const group of GROUPS) {
  const directory = join(repoRoot, group);
  if (!existsSync(directory)) continue;
  for (const name of readdirSync(directory).sort()) {
    if (statSync(join(directory, name)).isDirectory()) parts.push(`${group}/${name}`);
  }
}

/** Lints what the arguments name. True if nothing was found wrong. */
function lint(name: string, args: readonly string[]): boolean {
  const started = Date.now();
  const done = spawnSync(
    process.execPath,
    [
      `--max-old-space-size=${String(HEAP_MIB)}`,
      eslint,
      "--no-error-on-unmatched-pattern",
      ...args,
    ],
    { cwd: repoRoot, stdio: "inherit" },
  );
  if (done.error !== undefined) {
    process.stderr.write(`ESLint could not be run for ${name}: ${done.error.message}\n`);
    return false;
  }
  if (timings) {
    process.stdout.write(`${name}: ${String(Math.round((Date.now() - started) / 1000))} s\n`);
  }
  if (done.status !== 0) process.stderr.write(`ESLint found problems in ${name}.\n`);
  return done.status === 0;
}

const failed: string[] = [];
for (const part of parts) {
  if (!lint(part, [part])) failed.push(part);
}
// What is in no part: the scripts, the configuration, and whatever is new at the root.
const rest = parts.flatMap((part) => ["--ignore-pattern", `${part}/`]);
if (!lint("the rest of the repository", [".", ...rest])) failed.push("the rest");

if (failed.length > 0) {
  process.stderr.write(`ESLint: problems in ${failed.join(", ")}.\n`);
  process.exit(1);
}
