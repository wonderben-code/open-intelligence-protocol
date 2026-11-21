// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * What the assistant may sign without asking.
 *
 * A Commitment binds the mind, so the person the mind belongs to is asked
 * before one is signed (Layer 0, 2.2). A Receipt is asked about as well:
 * it binds nobody, but it is the person's word on what became of a
 * promise, in public and for good, and a party that is owed something
 * gives its claim up by saying it was fulfilled.
 *
 * The person may say beforehand what need not be asked about: a policy,
 * in the language a delegation limits a delegate with (Layer 1, 11.3). A
 * record is signed without a question only if both of these hold:
 *
 * - every statement of the policy holds for it;
 * - the policy **speaks of everything the record says**: for each member
 *   the record has, a statement selects it, or something in it.
 *
 * The second rule is this server's own. A policy constrains only what it
 * selects, and a delegation's policy is safe all the same, because a
 * party that is bound through a delegate is bound to the delegation's
 * terms (Layer 2, 5.4). Here the mind signs with its own key, and all of
 * the record binds. A price limit says nothing of what is promised, and a
 * policy of a price limit alone would sign any promise at that price. So
 * what a policy does not speak of, the person is asked about.
 *
 * The policy is a file in the mind's directory, `policy.json`, written by
 * the person and never by this server:
 *
 * ```json
 * {
 *   "commit": [
 *     ["==", ".promise", "One page translated, Swahili to English."],
 *     ["all", ".parties", ["or", [["==", ".mind", "did:oip:…me"], ["==", ".mind", "did:oip:…them"]]]],
 *     ["==", ".terms.price.currency", "USD"],
 *     ["<=", ".terms.price.amount", "50"],
 *     ["==", ".terms.price.payer", "did:oip:…me"],
 *     ["==", ".terms.price.payee", "did:oip:…them"]
 *   ]
 * }
 * ```
 *
 * A statement that selects what a record does not have does not hold:
 * with the policy above, a Commitment that names no price is asked about.
 * So is one with a deadline, a condition or any other member the policy
 * does not speak of.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { type JsonObject, type JsonValue, parseJsonBytes } from "@oip/core";
import { checkPolicy, evaluatePolicy } from "@oip/delegation";
import { UsageError } from "@oip/local";
import { parseSelector, type SelectorStep } from "@oip/schema";

/** The name of the file, in the mind's directory. */
export const POLICY_FILE = "policy.json";

/** The kinds of record a policy speaks of: each is a member of the file. */
const KINDS = ["commit", "receipt"] as const;

/** What a mind's directory says may be signed without asking. */
export interface Policy {
  /** The statements a Commitment must meet to be signed unasked. Absent: every one is asked about. */
  readonly commit?: readonly JsonValue[];
  /** The statements a Receipt must meet to be signed unasked. Absent: every one is asked about. */
  readonly receipt?: readonly JsonValue[];
}

/**
 * Reads the policy of a mind's directory.
 *
 * @returns The policy, which permits nothing where there is no file.
 * @throws UsageError if the file is there and is no policy. A server that
 *   cannot read what it was told does not guess: it does not start.
 */
export function readPolicy(dir: string): Policy {
  const file = join(dir, POLICY_FILE);
  let bytes: Uint8Array;
  try {
    bytes = readFileSync(file);
  } catch (error) {
    // No file is no policy. A file that is there and cannot be read is not: the person wrote
    // something, and the server does not start as if they had not.
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "ENOENT") return {};
    throw new UsageError(
      `${file} is there and cannot be read as a file: ${typeof code === "string" ? code : "it could not be opened"}`,
    );
  }
  const parsed = parseJsonBytes(bytes);
  const value = parsed.ok ? parsed.value : undefined;
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new UsageError(`${file} is no policy: it holds a JSON object, as { "commit": [ … ] }`);
  }
  const said = value as JsonObject;
  const unknown = Object.keys(said).filter((name) => !KINDS.some((kind) => kind === name));
  if (unknown.length > 0) {
    throw new UsageError(
      `${file} says something of ${unknown.join(", ")}: a policy has ${KINDS.join(" and ")} alone`,
    );
  }
  const policy: { commit?: readonly JsonValue[]; receipt?: readonly JsonValue[] } = {};
  for (const kind of KINDS) {
    const statements = said[kind];
    if (statements === undefined) continue;
    if (!Array.isArray(statements) || statements.length === 0) {
      // No statement holds for every record: that would let any one be signed unasked.
      throw new UsageError(
        `${file} has no statement under \`${kind}\`: say what may be signed unasked, or remove it`,
      );
    }
    // A policy that is none would hold for nothing, silently. It is said now, and not found out later.
    const checked = checkPolicy(statements);
    if (!checked.ok) {
      const [{ message, clause, path }] = checked.issues;
      throw new UsageError(
        `${file} is no policy: under \`${kind}\`, ${message}, at ${path === "" ? "its top" : path} (${clause})`,
      );
    }
    policy[kind] = statements;
  }
  return policy;
}

const COMPARISONS = new Set(["==", "!=", "<", "<=", ">", ">="]);

/**
 * What the statements of a policy select in the record itself: the path of
 * every comparison, and of every quantifier. What a quantifier's own
 * statement selects is in an element, and is not followed: the quantifier
 * speaks of the array.
 */
function selected(statements: readonly JsonValue[]): SelectorStep[][] {
  const paths: SelectorStep[][] = [];
  const walk = (statement: JsonValue): void => {
    if (!Array.isArray(statement)) return;
    const [op, first] = statement as readonly JsonValue[];
    if (op === "not") {
      if (first !== undefined) walk(first);
    } else if (op === "and" || op === "or") {
      if (Array.isArray(first)) (first as readonly JsonValue[]).forEach(walk);
    } else if (op === "all" || op === "any" || (typeof op === "string" && COMPARISONS.has(op))) {
      const path = parseSelector(first);
      if (path !== undefined) paths.push(path);
    }
  };
  statements.forEach(walk);
  return paths;
}

/** The members of a record that are its form and its signatures, and who wrote it down. */
const NOT_SAID = new Set(["oip", "type", "proof", "created", "author"]);
/** The members that hold several things, each of which binds: each of their members is asked of. */
const OPENED: readonly (readonly string[])[] = [["terms"], ["terms", "price"]];

const isObject = (value: unknown): value is Readonly<Record<string, JsonValue>> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** Everything a record says, as the paths a policy must speak of. */
function said(record: JsonValue): string[][] {
  if (!isObject(record)) return [];
  const paths: string[][] = [];
  const open = (value: Readonly<Record<string, JsonValue>>, at: readonly string[]): void => {
    for (const [name, member] of Object.entries(value)) {
      if (at.length === 0 && NOT_SAID.has(name)) continue;
      const path = [...at, name];
      const opened = OPENED.some(
        (one) => one.length === path.length && one.every((step, i) => step === path[i]),
      );
      if (opened && isObject(member)) open(member, path);
      else paths.push(path);
    }
  };
  open(record, []);
  return paths;
}

/**
 * What a record says that a policy does not speak of: each as a path. A
 * policy speaks of a member where a statement selects it, something in it,
 * or something it is in.
 */
export function unspoken(statements: readonly JsonValue[], record: JsonValue): string[] {
  const paths = selected(statements);
  return said(record)
    .filter(
      (member) =>
        !paths.some((path) => {
          const shared = Math.min(path.length, member.length);
          return member.slice(0, shared).every((step, i) => step === path[i]);
        }),
    )
    .map((member) => `.${member.join(".")}`);
}

/**
 * Whether a record may be signed without asking: there are statements for
 * its kind, every one of them holds for the record, and they speak of
 * everything the record says.
 *
 * @param statements - What the policy says of records of this kind.
 */
export function permits(statements: readonly JsonValue[] | undefined, record: JsonValue): boolean {
  return (
    statements !== undefined &&
    evaluatePolicy(statements, record).ok &&
    unspoken(statements, record).length === 0
  );
}
