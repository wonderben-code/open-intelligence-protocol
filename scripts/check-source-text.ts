// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Checks that the text of the repository has nothing in it that a reader
 * does not see.
 *
 * A character that turns the direction of a line, one that takes no room,
 * or a control character reads as nothing, or as something else, in an
 * editor and in a review. Source with one in it is not the source its
 * reviewer read. So every such character is written as its escape, in a
 * string, a pattern or a comment alike, and this script refuses a file that
 * holds one as it is.
 *
 * The set is the one the repository escapes in a stranger's text
 * (`@oip/schema`): control, format, private-use and unassigned characters,
 * the line and paragraph separators, what a display may leave out, the
 * blank of the Braille patterns, and every space but the plain one.
 *
 *     node scripts/check-source-text.ts
 */

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { repoRoot } from "./lib/spec.ts";

/** The files that are text people read and review, by how their names end. */
const TEXT =
  /\.(?:[cm]?[jt]sx?|json|md|ya?ml|html|css|py|sh|toml|txt|svg)$|(?:^|\/)(?:\.[a-z]+rc|\.gitignore|\.gitattributes|\.npmrc|Dockerfile|LICENSE|NOTICE)$/u;

/**
 * What is not seen, or acts on the text around it. A line feed ends a line
 * and a tab indents one: both are seen for what they are.
 */
const UNSEEN =
  /(?![\n\t])[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u{2800}]|(?! )\p{Zs}/gu;

/** Where a text holds what is not seen: the line, the column, and the character as its escape. */
export function unseenIn(text: string): { line: number; column: number; escape: string }[] {
  const found: { line: number; column: number; escape: string }[] = [];
  // A line may end in a carriage return and a line feed: the API reports are written so.
  const lines = text.split(/\r?\n/u);
  for (const [index, line] of lines.entries()) {
    for (const match of line.matchAll(UNSEEN)) {
      const code = (match[0].codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0");
      found.push({ line: index + 1, column: match.index + 1, escape: `U+${code}` });
    }
  }
  return found;
}

const problems: string[] = [];

// The rule itself first: one that stopped matching would look like a clean repository.
const SAMPLES: readonly (readonly [number, string])[] = [
  [0x202e, "a line turned round"],
  [0x200b, "a space of no width"],
  [0xfeff, "a byte order mark"],
  [0x0007, "a control character"],
  [0x000d, "a carriage return"],
  [0x2028, "a line separator"],
  [0x00a0, "a space that does not break"],
  [0x3000, "a wide space"],
  [0x034f, "a joiner of marks"],
  [0xfe0f, "a variation selector"],
  [0x2800, "the blank of the Braille patterns"],
  [0xe000, "a character for private use"],
  [0xffff, "a noncharacter"],
];
for (const [code, what] of SAMPLES) {
  const found = unseenIn(`const x = "a${String.fromCodePoint(code)}b";\n`);
  if (found.length !== 1 || found[0]?.column !== 13) {
    problems.push(`the check does not see ${what} (U+${code.toString(16).toUpperCase()})`);
  }
}
if (unseenIn('const x = "plain text, with a tab\tand an é, a → and a 語";\n').length > 0) {
  problems.push("the check refuses text that has nothing unseen in it");
}

const listed = spawnSync("git", ["ls-files", "-z"], {
  cwd: repoRoot,
  encoding: "utf8",
  maxBuffer: 64 * 1024 * 1024,
});
if (listed.error !== undefined) throw listed.error;
let checked = 0;
for (const file of listed.stdout.split("\0")) {
  if (file === "" || !TEXT.test(file)) continue;
  let text: string;
  try {
    text = readFileSync(join(repoRoot, file), "utf8");
  } catch {
    // Listed, and not there: a file deleted and not yet committed.
    continue;
  }
  checked += 1;
  for (const { line, column, escape } of unseenIn(text)) {
    problems.push(
      `${file}:${String(line)}:${String(column)} holds ${escape} as it is: write its escape`,
    );
  }
}

if (problems.length > 0) {
  process.stderr.write(`${problems.join("\n")}\n`);
  process.stderr.write(
    `Source text: ${String(problems.length)} ${problems.length === 1 ? "problem" : "problems"}.\n`,
  );
  process.exit(1);
}
process.stdout.write(`Source text: nothing unseen in ${String(checked)} files.\n`);
