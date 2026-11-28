// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * What the person is asked before a Commitment or a Receipt is signed in
 * their name.
 *
 * The question is written here, from the record that would be signed, and
 * from nothing the assistant says of it. An assistant that was talked into
 * a Commitment would describe it kindly: the person reads what binds them,
 * as it is, and not a description of it.
 *
 * Two rules hold for every question.
 *
 * - **All of it, or no question.** Every member of the record is shown, or
 *   named. Where the whole cannot be shown within what a person can read
 *   in a dialogue, no question is put, and nothing is signed: the person
 *   reads the record with the `oip` command, which can show any length.
 * - **Every line begins with the server's own words.** Whatever the record
 *   says is another's text, the roles and the currency too. Each such text
 *   is on one line, after words of the server's, with nothing in it that
 *   breaks the line, moves a cursor, turns the text round or hides.
 */

import { contentId, isMindAddress } from "@oip/core";
import { asciiJson, jsonText } from "@oip/local";

import { type JsonObject, printable, withoutQuoteLookalikes, withoutRuns } from "./text.ts";

/** The longest text shown whole, in characters: a promise, a statement. */
export const MAX_WORDS = 2000;
/** The longest of any other value of a record shown whole, written on one line. */
export const MAX_VALUE = 600;
/** The longest role that a record's writer made up, and the longest currency. */
export const MAX_LABEL = 64;
/** The longest question, in characters. A longer one is not put. */
export const MAX_QUESTION = 8000;

/** A question, or why none can be put: the record cannot be shown whole. */
export type Asking = { readonly text: string } | { readonly cannot: string };

/** Thrown inside this module where a record cannot be shown whole. */
class Unshowable extends Error {}

const isObject = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * A text of another's, on one line: with every character that would break
 * the line, move a cursor, reorder or hide written as its escape, and a run
 * of blanks counted and not shown, so that nothing stands far off to the
 * right where nobody looks. A blank is whatever shows as one: a space of
 * any width, and the letters that show as nothing.
 */
function line(text: string): string {
  return withoutRuns(printable(text));
}

/** A text of another's that is shown whole, or not at all. */
function words(text: string, what: string): string {
  if (text.length > MAX_WORDS) {
    throw new Unshowable(
      `${what} is ${String(text.length)} characters long, and a question shows ${String(MAX_WORDS)} at most`,
    );
  }
  return line(text);
}

/** Any value of a record, on one line, as the record has it: shown whole, or not at all. */
function shown(member: unknown, what: string): string {
  let text: string;
  try {
    // As the record has it, and as a person can read it: runs of blanks are counted in a
    // value as they are in the promise, and nothing in a text looks like the end of it.
    text = withoutRuns(withoutQuoteLookalikes(printable(jsonText(member))));
  } catch {
    throw new Unshowable(`${what} is nothing that can be written down`);
  }
  if (text.length > MAX_VALUE) {
    throw new Unshowable(
      `${what} takes ${String(text.length)} characters to show, and a question shows ${String(MAX_VALUE)} of such a member at most`,
    );
  }
  return text;
}

/** The roles the protocol defines (Layer 2, 5.1). Any other is its writer's own. */
const ROLES = new Set(["debtor", "creditor", "witness"]);

/** A role, as a question shows it. One that the record's writer made up is quoted, and said to be so. */
function roleOf(role: unknown): string {
  if (typeof role === "string" && ROLES.has(role)) return role;
  if (typeof role !== "string" || role.length > MAX_LABEL) {
    throw new Unshowable(
      `a party's role is longer than ${String(MAX_LABEL)} characters, or is no text`,
    );
  }
  // A string of JSON in ASCII: no text ends it early, breaks the line or looks like another.
  return `a role its writer made up, ${asciiJson(role)}`;
}

/** A plain code of a currency, as `USD`: shown as it is. Any other is quoted. */
const CODE = /^[A-Za-z][A-Za-z0-9]{0,11}$/u;

/** A price, as lines of a question. */
function priceOf(price: unknown, named: (mind: unknown) => string, lead: string): string[] {
  if (!isObject(price)) return [`${lead}: ${shown(price, "the price")}`];
  const { amount, currency, payer, payee, ...more } = price;
  if (typeof currency !== "string" || currency.length > MAX_LABEL) {
    throw new Unshowable(
      `the currency of the price is longer than ${String(MAX_LABEL)} characters, or is no text`,
    );
  }
  const sum = typeof amount === "string" ? line(amount) : shown(amount, "the amount");
  return [
    CODE.test(currency)
      ? `${lead}: ${sum} ${currency}`
      : `${lead}: ${sum}, counted in what the record calls ${asciiJson(currency)}`,
    // An Offer's price names nobody: who pays is whoever takes it up.
    `  paid by: ${payer === undefined ? "nobody is named" : named(payer)}`,
    `  paid to: ${payee === undefined ? "nobody is named" : named(payee)}`,
    ...Object.entries(more).map(
      ([name, member]) =>
        `  and of the price, ${asciiJson(name)}: ${shown(member, "a member of the price")}`,
    ),
  ];
}

/**
 * A mind, as a question names it: by its address, and marked where it is
 * the person's own. What stands where an address belongs and is none is
 * its writer's text: it is quoted and said to be no address, so that no
 * word of it reads as the server's, "(YOU)" least of all.
 */
const namer =
  (self: string) =>
  (mind: unknown): string =>
    isMindAddress(mind)
      ? mind === self
        ? `${mind} (YOU)`
        : mind
      : `what is no address of a mind, ${shown(mind, "the name of a mind")}`;

/** The parties of a record, as lines: none where it names none. */
function partiesOf(parties: unknown, named: (mind: unknown) => string): string[] {
  if (parties === undefined) return [];
  // What is no list of parties is shown as the record has it: nothing of a record is passed over.
  if (!Array.isArray(parties)) {
    return [`  its parties, as the record has them: ${shown(parties, "the parties")}`];
  }
  return (parties as readonly unknown[]).map((party) => {
    if (!isObject(party)) return `  a party, as the record has it: ${shown(party, "a party")}`;
    const { mind, role, required, ...more } = party;
    const extra = Object.entries(more).map(
      ([name, member]) => `, ${asciiJson(name)}: ${shown(member, "a member of a party")}`,
    );
    const must = required === true ? ", who must sign" : "";
    return `  ${roleOf(role)}: ${named(mind)}${must}${extra.join("")}`;
  });
}

/** The terms of a Commitment, as lines: every member of them. */
function termsOf(terms: unknown, named: (mind: unknown) => string): string[] {
  if (!isObject(terms)) return ["", `Its terms: ${shown(terms, "the terms")}`];
  const { price, deadline, conditions, deliverables, selfReport, ...more } = terms;
  const lines: string[] = [
    "",
    ...(price === undefined ? ["No price is named."] : priceOf(price, named, "Price")),
  ];
  if (deadline !== undefined) lines.push("", `Deadline: ${shown(deadline, "the deadline")}`);
  if (conditions !== undefined) {
    lines.push("", "Conditions, as the record has them:");
    const each = Array.isArray(conditions) ? (conditions as readonly unknown[]) : [conditions];
    each.forEach((condition, at) => {
      lines.push(`  ${String(at + 1)}. ${shown(condition, "a condition")}`);
    });
  }
  if (deliverables !== undefined) {
    lines.push(
      "",
      `Deliverables, as the record has them: ${shown(deliverables, "the deliverables")}`,
    );
  }
  if (selfReport === true) {
    lines.push(
      "",
      "Any party to it, a witness too, may say that it is fulfilled, and that settles it:",
      "the party that is owed is not asked (`selfReport`).",
    );
  } else if (selfReport !== undefined && selfReport !== false) {
    lines.push("", `Its \`selfReport\`: ${shown(selfReport, "selfReport")}`);
  }
  const names = Object.keys(more);
  if (names.length > 0) {
    lines.push("", "Further terms, which this server does not know. As the record has them:");
    for (const name of names) {
      lines.push(`  ${asciiJson(name)}: ${shown(more[name], "a member of the terms")}`);
    }
  }
  return lines;
}

/** The members of a record that are not what it says: its form, and its signatures. */
const FORM = new Set(["oip", "type", "proof", "created"]);

/**
 * What a record says besides what a question shows in words of its own:
 * every member that is left, each named and shown as the record has it.
 */
function restOf(record: Readonly<Record<string, unknown>>, said: ReadonlySet<string>): string[] {
  const names = Object.keys(record).filter((name) => !FORM.has(name) && !said.has(name));
  if (names.length === 0) return [];
  return [
    "",
    "It also says, as the record has it:",
    ...names.map(
      (name) => `  ${asciiJson(name)}: ${shown(record[name], "a member of the record")}`,
    ),
  ];
}

/** Puts a question together, or says why none can be put. */
function asking(lines: () => string[]): Asking {
  try {
    const text = lines().join("\n");
    if (text.length > MAX_QUESTION) {
      return {
        cannot: `the question would be ${String(text.length)} characters long, and one of ${String(MAX_QUESTION)} at most is put to a person`,
      };
    }
    return { text };
  } catch (error) {
    if (error instanceof Unshowable) return { cannot: error.message };
    throw error;
  }
}

/** The members of a Commitment that its question shows in words of its own. */
const COMMITMENT_SAID = new Set([
  "author",
  "parties",
  "promise",
  "terms",
  "expires",
  "closesIntent",
  "resolves",
  "supersedes",
]);

/**
 * The question before a Commitment is signed.
 *
 * @param record - The Commitment that would be signed, without proofs of this mind.
 * @param self - The address of the mind that would sign.
 * @param cosigning - Whether another mind wrote it, and this one is asked to sign it too.
 * @returns The question, or why none can be put: the record cannot be shown whole.
 */
export function commitmentQuestion(record: JsonObject, self: string, cosigning: boolean): Asking {
  return asking(() => {
    const named = namer(self);
    const { author, parties, promise, terms, expires, closesIntent, resolves, supersedes } =
      record as Readonly<Record<string, unknown>>;
    const mine = (Array.isArray(parties) ? (parties as readonly unknown[]) : [])
      .filter((party) => isObject(party) && party["mind"] === self)
      .map((party) => roleOf((party as { role?: unknown }).role));
    return [
      cosigning
        ? "Your assistant asks to SIGN a Commitment that another party wrote. Signing it binds you."
        : "Your assistant asks to WRITE AND SIGN a Commitment in your name. Signing it binds you.",
      "",
      mine.length === 0
        ? "You are not named as a party in it."
        : `In it you are: ${mine.join(", and ")}.`,
      ...(cosigning ? ["", `Written by: ${named(author)}`] : []),
      "",
      "Parties:",
      ...partiesOf(parties, named),
      "",
      "What is promised, word for word:",
      `  ${typeof promise === "string" ? words(promise, "the promise") : shown(promise, "the promise")}`,
      ...termsOf(terms, named),
      ...(Array.isArray(resolves) && resolves.length > 0
        ? [
            "",
            // Each on a line of its own: a Commitment may answer sixteen records.
            "It answers:",
            ...(resolves as readonly unknown[]).map(
              (one) => `  ${shown(one, "a record it answers")}`,
            ),
          ]
        : resolves === undefined || Array.isArray(resolves)
          ? []
          : ["", `Its \`resolves\`: ${shown(resolves, "what it answers")}`]),
      ...(closesIntent === true
        ? ["Once accepted, the Intent it answers is satisfied."]
        : closesIntent === undefined || closesIntent === false
          ? []
          : [`Its \`closesIntent\`: ${shown(closesIntent, "closesIntent")}`]),
      ...(supersedes === undefined
        ? []
        : [
            "",
            `It takes the place of an earlier record: ${shown(supersedes, "what it replaces")}`,
          ]),
      ...(expires === undefined
        ? []
        : ["", `It can be signed until: ${shown(expires, "its expiry")}`]),
      ...restOf(record, COMMITMENT_SAID),
      "",
      "A Commitment cannot be taken back once it is signed. Sign it?",
    ];
  });
}

/** What each outcome of a Receipt says, to the person who is asked to say it. */
const OUTCOMES: Readonly<Record<string, string>> = {
  accepted: "ACCEPTED: you take it on",
  progress: "IN PROGRESS: work on it has moved on",
  fulfilled: "FULFILLED: what was promised has been done",
  broken: "BROKEN: what was promised was not done",
  cancelled: "CANCELLED: it is called off",
  disputed: "DISPUTED: you contest it",
};

/** The members of a Receipt that its question shows in words of its own. */
const RECEIPT_SAID = new Set(["author", "about", "outcome", "statement", "rating"]);

/**
 * The question before a Receipt is signed.
 *
 * @param receipt - The Receipt that would be signed, without its proof.
 * @param about - The record it is about, which this mind holds.
 * @param self - The address of the mind that would sign.
 * @param stands - How the record it is about stands now, if it has a status.
 * @returns The question, or why none can be put.
 */
export function receiptQuestion(
  receipt: JsonObject,
  about: JsonObject,
  self: string,
  stands?: string,
): Asking {
  return asking(() => {
    const named = namer(self);
    const { outcome, statement, rating } = receipt as Readonly<Record<string, unknown>>;
    const { type, author, parties, promise, terms } = about as Readonly<Record<string, unknown>>;
    const owed = (Array.isArray(parties) ? (parties as readonly unknown[]) : []).some(
      (party) => isObject(party) && party["mind"] === self && party["role"] === "creditor",
    );
    const price = isObject(terms) ? terms["price"] : undefined;
    const deadline = isObject(terms) ? terms["deadline"] : undefined;
    const plain =
      isObject(rating) && typeof rating["score"] === "string" && Object.keys(rating).length === 1;
    return [
      "Your assistant asks to PUBLISH A RECEIPT in your name: a signed, public statement of what",
      "became of a record. It cannot be withdrawn.",
      "",
      `It says the record below is now ${
        typeof outcome === "string" && Object.hasOwn(OUTCOMES, outcome)
          ? (OUTCOMES[outcome] ?? "")
          : shown(outcome, "the outcome")
      }.`,
      ...(statement === undefined
        ? []
        : [
            "",
            "In your words, as the assistant wrote them:",
            `  ${typeof statement === "string" ? words(statement, "the statement") : shown(statement, "the statement")}`,
          ]),
      ...(rating === undefined
        ? []
        : [
            "",
            plain
              ? `Your rating: ${line(rating["score"] as string)} out of 1`
              : `Your rating: ${shown(rating, "the rating")}`,
          ]),
      ...restOf(receipt, RECEIPT_SAID),
      "",
      // Which record, so that two that read alike are told apart.
      `The record: ${typeof type === "string" ? `${/^[AEIOU]/iu.test(type) ? "an" : "a"} ${line(type)}` : "a record"}, ${contentId(about)}`,
      ...(typeof author === "string" ? [`  written by: ${named(author)}`] : []),
      ...(stands === undefined ? [] : [`  it stands now as: ${line(stands)}`]),
      ...partiesOf(parties, named),
      ...(typeof promise === "string"
        ? ["", "What it promises, word for word:", `  ${words(promise, "the promise")}`]
        : []),
      ...(price === undefined ? [] : ["", ...priceOf(price, named, "Its price")]),
      ...(deadline === undefined ? [] : ["", `Its deadline: ${shown(deadline, "the deadline")}`]),
      ...(owed && outcome === "fulfilled"
        ? ["", "You are owed what it promises. Saying it is fulfilled says you have received it."]
        : []),
      "",
      "Publish it?",
    ];
  });
}
