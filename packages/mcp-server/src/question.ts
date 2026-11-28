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
 *   says is another's text, the roles, the currency and the name of every
 *   member too. Each such text is on one line, after words of the server's,
 *   with nothing in it that breaks the line, moves a cursor, turns the text
 *   round or hides.
 *
 * Every text of another's is written by one of three functions here, and
 * by nothing else: `words` for a text that is shown as it reads, `shown`
 * for a value as the record has it, and `label` for a name. Each counts a
 * run of blanks and does not show it.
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
/** The longest name of a member that a record's writer made up. */
export const MAX_NAME = 128;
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
  return printable(withoutRuns(text));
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
    text = printable(withoutQuoteLookalikes(withoutRuns(jsonText(member), true)));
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

/**
 * A short text of another's that is no value: the name of a member, a role,
 * a currency. It is a string of JSON in ASCII, so that no text ends it
 * early, breaks the line or looks like another, with a run of blanks
 * counted and not shown as in a value: a name of a sentence, a screen of
 * blanks and another sentence would else put the second where nobody looks.
 *
 * @param most - The longest it may be, in characters.
 */
function label(text: string, what: string, most: number): string {
  if (text.length > most) {
    throw new Unshowable(
      `${what} is ${String(text.length)} characters long, and a question shows ${String(most)} of one at most`,
    );
  }
  return withoutQuoteLookalikes(withoutRuns(asciiJson(text), true));
}

/** The name of a member that the server has no words for, as a question shows it. */
const nameOf = (name: string, what: string): string => label(name, `the name of ${what}`, MAX_NAME);

/** The roles the protocol defines (Layer 2, 5.1). Any other is its writer's own. */
const ROLES = new Set(["debtor", "creditor", "witness"]);

/** A role, as a question shows it. One that the record's writer made up is quoted, and said to be so. */
function roleOf(role: unknown): string {
  if (typeof role === "string" && ROLES.has(role)) return role;
  if (typeof role !== "string") throw new Unshowable("a party's role is no text");
  return `a role its writer made up, ${label(role, "a party's role", MAX_LABEL)}`;
}

/**
 * A plain code of a currency, as `USD`: three to five capital letters,
 * shown as it is. Any other is quoted: beside an amount, `millionUSD` and
 * `kUSD` would read as words of the server's about how much.
 */
const CODE = /^[A-Z]{3,5}$/u;

/** A price, as lines of a question. */
function priceOf(price: unknown, named: (mind: unknown) => string, lead: string): string[] {
  if (!isObject(price)) return [`${lead}: ${shown(price, "the price")}`];
  const { amount, currency, payer, payee, ...more } = price;
  if (typeof currency !== "string") throw new Unshowable("the currency of the price is no text");
  const sum = typeof amount === "string" ? line(amount) : shown(amount, "the amount");
  return [
    CODE.test(currency)
      ? `${lead}: ${sum} ${currency}`
      : `${lead}: ${sum}, counted in what the record calls ${label(currency, "the currency of the price", MAX_LABEL)}`,
    // An Offer's price names nobody: who pays is whoever takes it up.
    `  paid by: ${payer === undefined ? "nobody is named" : named(payer)}`,
    `  paid to: ${payee === undefined ? "nobody is named" : named(payee)}`,
    // What a schema has no name for: a member to a line, and one too long for a line taken apart.
    ...Object.entries(more).flatMap(([name, member]) =>
      partsOf(name, member, "a member of the price", 1, "and of the price, "),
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
  return (parties as readonly unknown[]).flatMap((party) => {
    if (!isObject(party)) return [`  a party, as the record has it: ${shown(party, "a party")}`];
    const { mind, role, required, ...more } = party;
    const must = required === true ? ", who must sign" : "";
    return [
      `  ${roleOf(role)}: ${named(mind)}${must}`,
      // What a schema has no name for, beneath the party it is of.
      ...Object.entries(more).flatMap(([name, member]) =>
        partsOf(name, member, "a member of a party", 2, "and of this party, "),
      ),
    ];
  });
}

/**
 * The terms of a Commitment, as lines: every member of them.
 *
 * @param ofAnOffer - Whether this server wrote the Commitment to take an
 *   Offer up, and the terms carry the Offer's summary of itself.
 */
function termsOf(terms: unknown, named: (mind: unknown) => string, ofAnOffer: boolean): string[] {
  if (!isObject(terms)) return ["", `Its terms: ${shown(terms, "the terms")}`];
  const { price, deadline, conditions, deliverables, selfReport, ...rest } = terms;
  // A Commitment's terms have no summary by any schema. One that this server carried over
  // from an Offer is the Offer's writer's, and is said to be: as long as a promise may be,
  // and shown as one is. In a Commitment another wrote it is a member its writer made up,
  // and is shown among those, quoted: no heading of the server's vouches for it.
  const { summary, ...beside } = rest;
  const carried = ofAnOffer && typeof summary === "string";
  const more = carried ? beside : rest;
  const lines: string[] = [
    "",
    ...(price === undefined ? ["No price is named."] : priceOf(price, named, "Price")),
  ];
  if (carried) {
    lines.push(
      "",
      "The Offer's own summary of its terms, in its writer's words:",
      `  ${words(summary, "the summary of the terms")}`,
    );
  }
  if (deadline !== undefined) lines.push("", `Deadline: ${shown(deadline, "the deadline")}`);
  if (conditions !== undefined) {
    lines.push("", "Conditions, as the record has them:");
    const each = Array.isArray(conditions) ? (conditions as readonly unknown[]) : [conditions];
    each.forEach((condition, at) => {
      lines.push(...partsOf(at + 1, condition, "a condition"));
    });
  }
  if (Array.isArray(deliverables) && deliverables.length > 0) {
    // A line for each, as the conditions have: three deliverables are each as long as one
    // value may be, and not all three together.
    lines.push("", "Deliverables, as the record has them:");
    (deliverables as readonly unknown[]).forEach((deliverable, at) => {
      lines.push(...partsOf(at + 1, deliverable, "a deliverable"));
    });
  } else if (deliverables !== undefined) {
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
    for (const name of names) lines.push(...partsOf(name, more[name], "a member of the terms"));
  }
  return lines;
}

/** How deep a member is taken apart, a part to a line, before it is said to be too long to show. */
const MAX_PARTS_DEEP = 4;

/**
 * A member that the server has no words for, as lines. One that fits a
 * line is on one, as the record has it. One that does not, and is a list
 * or an object, is taken apart: a list an element to a line, an object a
 * member to a line, and each of those in the same way. Each line is shown
 * whole or not at all, so three deliverables, or ten lines of an invoice in
 * an extension, are each as long as one value may be, and not all together.
 *
 * @param name - The member's name, or its place in a list, from 1.
 * @param what - What it is to the record, for the reason no question is put.
 * @param deep - How far in it stands: 1 for a member of the record, or of its terms.
 * @param before - Words of the server's before the name, on the member's first line.
 */
function partsOf(
  name: string | number,
  member: unknown,
  what: string,
  deep = 1,
  before = "",
): string[] {
  const indent = "  ".repeat(deep);
  // A name is its writer's text: quoted, in ASCII, so that no name reads as a line of the server's.
  const lead = typeof name === "number" ? `${String(name)}.` : `${before}${nameOf(name, what)}`;
  try {
    const value = shown(member, what);
    return [typeof name === "number" ? `${indent}${lead} ${value}` : `${indent}${lead}: ${value}`];
  } catch (error) {
    const parts =
      (Array.isArray(member) && member.length > 0) ||
      (isObject(member) && Object.keys(member).length > 0);
    if (!(error instanceof Unshowable) || !parts || deep > MAX_PARTS_DEEP) throw error;
  }
  const opening = (kind: string): string =>
    typeof name === "number" ? `${indent}${lead} ${kind}:` : `${indent}${lead}, ${kind}:`;
  if (Array.isArray(member)) {
    return [
      opening(`a list of ${String(member.length)}`),
      ...(member as readonly unknown[]).flatMap((one, at) => partsOf(at + 1, one, what, deep + 1)),
    ];
  }
  return [
    opening("with these members"),
    ...Object.entries(member).flatMap(([within, one]) => partsOf(within, one, what, deep + 1)),
  ];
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
    ...names.flatMap((name) => partsOf(name, record[name], "a member of the record")),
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
 * @param ofAnOffer - Whether this server wrote it to take an Offer up: the
 *   summary in its terms is then the Offer's own, and is said to be.
 * @returns The question, or why none can be put: the record cannot be shown whole.
 */
export function commitmentQuestion(
  record: JsonObject,
  self: string,
  cosigning: boolean,
  ofAnOffer = false,
): Asking {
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
      ...termsOf(terms, named, ofAnOffer),
      ...(Array.isArray(resolves) && resolves.length > 0
        ? [
            "",
            // Each on a line of its own: a Commitment may answer sixteen records. Of one that
            // another mind wrote, what it answers is that mind's word: the server asks of
            // each record a Commitment of this mind's own would answer, and of these it has
            // not.
            cosigning
              ? "It says that it answers these records, which this server has not looked at:"
              : "It answers:",
            ...(resolves as readonly unknown[]).map(
              (one) => `  ${shown(one, "a record it answers")}`,
            ),
          ]
        : resolves === undefined || Array.isArray(resolves)
          ? []
          : ["", `Its \`resolves\`: ${shown(resolves, "what it answers")}`]),
      ...(closesIntent === true
        ? [
            cosigning
              ? "It says that once it is accepted, the Intent it answers is satisfied. That is so only if it answers an Intent that is open."
              : "Once accepted, the Intent it answers is satisfied.",
          ]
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
 * @param authored - Whether the record it is about counts for the mind it
 *   names as its author. "Written by" is said of such a record alone.
 * @returns The question, or why none can be put.
 */
export function receiptQuestion(
  receipt: JsonObject,
  about: JsonObject,
  self: string,
  stands?: string,
  authored = true,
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
      ...(typeof author !== "string"
        ? []
        : authored
          ? [`  written by: ${named(author)}`]
          : [
              `  it names as its writer: ${named(author)}`,
              "  NO SIGNATURE ON IT COUNTS FOR THAT MIND: it is not shown that the mind wrote it, or has seen it.",
            ]),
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
