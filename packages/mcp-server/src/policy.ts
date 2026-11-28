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
 * - the policy **speaks of everything the record says**: for each thing
 *   the record says, a statement selects it, or something it is in.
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
 *     ["==", ".parties", [
 *       { "mind": "did:oip:…them", "role": "debtor", "required": true },
 *       { "mind": "did:oip:…me", "role": "creditor", "required": true }
 *     ]],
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
 *
 * A statement about something in a member says nothing of the rest of the
 * member. The parties are given whole above for that reason: a policy that
 * only named their minds would sign the same deal with the roles turned
 * round.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { type JsonObject, type JsonValue, parseJsonBytes } from "@oip/core";
import { checkPolicy, evaluatePolicy, select } from "@oip/delegation";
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

type Path = readonly SelectorStep[];

const isObject = (value: unknown): value is Readonly<Record<string, JsonValue>> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The statements a connective joins. */
const joined = (statements: JsonValue | undefined): readonly JsonValue[] =>
  Array.isArray(statements) ? (statements as readonly JsonValue[]) : [];

/**
 * Whether a statement holds for a value that is a part of a record, as the
 * evaluation of the whole policy finds it to.
 *
 * `evaluatePolicy` takes what it is given for a record, and judges it
 * without its `proof`. An element of a list is no record: a member of that
 * name in it is a member like any other, and the whole policy is judged
 * with it there. So the value is asked about as an element of a list, by
 * the same code that asks about the whole.
 */
const holdsFor = (statement: JsonValue, value: JsonValue): boolean =>
  evaluatePolicy([["all", ".it", statement]], { it: [value] }).ok;

/**
 * What a quantifier's own statement says of each element of its list, as
 * paths from the value the quantifier stands in. Of a list with nothing in
 * it, the quantifier speaks of the list.
 *
 * @param inner - What the statement says of one element, as paths from it.
 */
function inEach(
  selector: JsonValue | undefined,
  value: JsonValue,
  inner: (element: JsonValue) => readonly Path[] | undefined,
): Path[] {
  const path = parseSelector(selector);
  const list = path === undefined ? undefined : select(value, path);
  if (path === undefined || !Array.isArray(list)) return [];
  if (list.length === 0) return [path];
  return (list as readonly JsonValue[]).flatMap((element, index) =>
    (inner(element) ?? []).map((within) => [...path, index, ...within]),
  );
}

/**
 * Everything a statement selects in a value, whether or not it holds: the
 * path of every comparison in it, and for a quantifier what its own
 * statement selects in each element of its list.
 */
function selects(statement: JsonValue, value: JsonValue): Path[] {
  if (!Array.isArray(statement)) return [];
  const [op, first, second] = statement as readonly JsonValue[];
  if (op === "not") return first === undefined ? [] : selects(first, value);
  if (op === "and" || op === "or") return joined(first).flatMap((one) => selects(one, value));
  if (op === "all" || op === "any") {
    return inEach(first, value, (element) =>
      second === undefined ? [] : selects(second, element),
    );
  }
  if (typeof op === "string" && COMPARISONS.has(op)) {
    const path = parseSelector(first);
    return path === undefined ? [] : [path];
  }
  return [];
}

/**
 * What a statement that holds for a value speaks of in it, as paths.
 *
 * A comparison speaks of what it selects. `all` speaks, in each element of
 * its list, of what its own statement speaks of there, and of nothing else
 * in the element. `any` does so in the elements its statement holds for:
 * the others it lets be whatever they are. `or` speaks through those of
 * its statements that hold. A negation holds because its statement does
 * not, and speaks of all that the statement selects.
 */
function speaksOf(statement: JsonValue, value: JsonValue): Path[] {
  if (!Array.isArray(statement)) return [];
  const [op, first, second] = statement as readonly JsonValue[];
  if (op === "not") return first === undefined ? [] : selects(first, value);
  if (op === "and") return joined(first).flatMap((one) => speaksOf(one, value));
  if (op === "or") {
    return joined(first)
      .filter((one) => holdsFor(one, value))
      .flatMap((one) => speaksOf(one, value));
  }
  if (op === "all" || op === "any") {
    return inEach(first, value, (element) => {
      if (second === undefined) return [];
      if (op === "any" && !holdsFor(second, element)) return undefined;
      return speaksOf(second, element);
    });
  }
  return selects(statement, value);
}

/** The members of a record that are its form and its signatures, and who wrote it down. */
const NOT_SAID = new Set(["oip", "type", "proof", "created", "author"]);

/** A path as a selector is written: `.terms.price`, `.parties[1].role`, `.ext["com.example"]`. */
function written(path: Path): string {
  return path
    .map((step) =>
      typeof step === "number"
        ? `[${String(step)}]`
        : /^[A-Za-z_][A-Za-z0-9_]*$/u.test(step)
          ? `.${step}`
          : `[${JSON.stringify(step)}]`,
    )
    .join("");
}

/**
 * What a policy speaks of, as a tree of the steps of its paths: one walk
 * of a record then answers what of it is spoken of. Asked path by path, a
 * list of thirty thousand conditions that a quantifier goes over takes the
 * square of its length.
 */
interface Spoken {
  /** Whether a path ends here: this, and all that is in it, is spoken of. */
  ends: boolean;
  /** What paths that go further select in it, by their next step. */
  readonly below: Map<string | number, Spoken>;
}

/** The tree of some paths. */
function treeOf(paths: readonly Path[]): Spoken {
  const root: Spoken = { ends: false, below: new Map() };
  for (const path of paths) {
    let at = root;
    for (const step of path) {
      // Something it is in is spoken of already.
      if (at.ends) break;
      let next = at.below.get(step);
      if (next === undefined) {
        next = { ends: false, below: new Map() };
        at.below.set(step, next);
      }
      at = next;
    }
    at.ends = true;
  }
  return root;
}

/**
 * What a value at a path says that nothing spoken of reaches: each as a
 * path, the highest that holds nothing spoken of. `"whole"` where that is
 * the value itself.
 *
 * @param spoken - What is spoken of at this path and below it, if anything is.
 */
function unreached(value: JsonValue, at: Path, spoken: Spoken | undefined): Path[] | "whole" {
  // Nothing in it is selected: it is unspoken of whole.
  if (spoken === undefined) return "whole";
  // A statement selects it, or something it is in.
  if (spoken.ends) return [];
  const within: (readonly [string | number, JsonValue])[] = Array.isArray(value)
    ? (value as readonly JsonValue[]).map((element, index) => [index, element] as const)
    : isObject(value)
      ? Object.entries(value)
      : [];
  // Statements select what would be in it, and there is nothing in it.
  if (within.length === 0) return "whole";
  // Something in it is selected. That speaks of that thing, and of nothing beside it.
  return within.flatMap(([step, inner]) => {
    const below = unreached(inner, [...at, step], spoken.below.get(step));
    return below === "whole" ? [[...at, step]] : below;
  });
}

/**
 * What a record says that a policy does not speak of: each as a path.
 *
 * A policy speaks of a thing where a statement of it selects that thing, or
 * something it is in. A statement about something *in* a member says
 * nothing of the rest of the member: a policy that names the first of two
 * conditions has not spoken of the second, and one that names each party's
 * mind has not spoken of their roles.
 */
export function unspoken(statements: readonly JsonValue[], given: JsonValue): string[] {
  if (!isObject(given)) return [];
  // Without its proofs, as the evaluator reads a record (Layer 1, 11.3): whether a statement
  // holds for a part is asked of the same record as whether it holds for the whole.
  const { proof: _, ...record } = given;
  const spoken = treeOf(statements.flatMap((statement) => speaksOf(statement, record)));
  // A statement of the whole record speaks of all of it.
  if (spoken.ends) return [];
  return Object.entries(record)
    .filter(([name]) => !NOT_SAID.has(name))
    .flatMap(([name, member]) => {
      const below = unreached(member, [name], spoken.below.get(name));
      return below === "whole" ? [[name]] : below;
    })
    .map(written);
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
