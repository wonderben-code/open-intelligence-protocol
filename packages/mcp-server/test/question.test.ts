// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { contentId, type JsonObject } from "@oip/core";
import { clause, repoRoot } from "@oip/testkit";
import { describe, expect, it } from "vitest";

import {
  type Asking,
  commitmentQuestion,
  MAX_LABEL,
  MAX_QUESTION,
  MAX_VALUE,
  MAX_WORDS,
  receiptQuestion,
} from "../src/question.ts";

// Addresses as an address is: the last character of a content ID has no bits to spare.
const ME = `did:oip:bciq${"a".repeat(52)}`;
const THEM = `did:oip:bciq${"b".repeat(51)}a`;
const OTHER = `did:oip:bciq${"c".repeat(51)}a`;

const ESCAPE = String.fromCodePoint(0x1b);
/**
 * What moves a cursor, turns text round or hides: every control but the
 * line break, every format character, and the marks that show nothing of
 * their own (the variation selectors, the combining grapheme joiner).
 */
const UNSEEN = /(?!\n)[\p{Cc}\p{Zl}\p{Zp}\p{Cf}\u034f\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/u;
const OVERRIDE = String.fromCodePoint(0x202e);

const commitment = (more: object = {}): JsonObject => ({
  oip: "1",
  type: "Commitment",
  author: THEM,
  parties: [
    { mind: THEM, role: "debtor", required: true },
    { mind: ME, role: "creditor", required: true },
  ],
  promise: "Lexis Ltd will deliver the translation; Amina will pay 120 USD on delivery.",
  terms: {
    deadline: "2031-01-31T12:00:00Z",
    price: { amount: "120", currency: "USD", payer: ME, payee: THEM },
  },
  ...more,
});

/** The words of a question that can be put. */
function text(asking: Asking): string {
  if ("cannot" in asking) throw new Error(`no question can be put: ${asking.cannot}`);
  return asking.text;
}

/** Why no question can be put. */
function cannot(asking: Asking): string {
  if ("text" in asking) throw new Error("a question was put");
  return asking.cannot;
}

/**
 * How a line of a Commitment's question may begin: with words of the
 * server's own, every one. The one line that is all another's is the
 * promise, which stands alone under its heading.
 */
const OWN = [
  /^$/u,
  /^Your assistant asks to (?:SIGN|WRITE AND SIGN) a Commitment/u,
  /^In it you are: /u,
  /^You are not named as a party in it\.$/u,
  /^Written by: did:oip:/u,
  /^Parties:$/u,
  /^ {2}(?:debtor|creditor|witness): did:oip:/u,
  /^ {2}a role its writer made up, "/u,
  /^What is promised, word for word:$/u,
  /^Price: /u,
  /^ {2}paid (?:by|to): /u,
  /^ {2}and of the price, "/u,
  /^No price is named\.$/u,
  /^Deadline: /u,
  /^Conditions, as the record has them:$/u,
  /^ {2}\d+\. /u,
  /^Deliverables, as the record has them: /u,
  /^Any party to it, a witness too, may say that it is fulfilled/u,
  /^the party that is owed is not asked/u,
  /^Its `(?:selfReport|closesIntent|resolves)`: /u,
  /^Its terms: /u,
  /^Further terms, which this server does not know\./u,
  /^ {2}"/u,
  /^It answers:$/u,
  /^Once accepted, the Intent it answers is satisfied\.$/u,
  /^It takes the place of an earlier record: /u,
  /^It can be signed until: /u,
  /^It also says, as the record has it:$/u,
  /^A Commitment cannot be taken back once it is signed\. Sign it\?$/u,
];

/** Checks that every line of a question is the server's own, but for the promise's. */
function ownLines(question: string): void {
  const lines = question.split("\n");
  const promise = lines.indexOf("What is promised, word for word:") + 1;
  expect(promise).toBeGreaterThan(0);
  lines.forEach((line, at) => {
    if (at === promise) {
      expect(line.startsWith("  ")).toBe(true);
      return;
    }
    expect(
      OWN.some((own) => own.test(line)),
      JSON.stringify(line),
    ).toBe(true);
  });
  // Nothing in it moves a cursor, turns the text round or hides: printable characters alone.
  expect(question).not.toMatch(UNSEEN);
}

describe(`${clause("L0 2.2")} what the person is asked before a Commitment is signed`, () => {
  it("is written from the record itself: who is bound, to what, for how much, by when", () => {
    expect(text(commitmentQuestion(commitment(), ME, true))).toBe(
      [
        "Your assistant asks to SIGN a Commitment that another party wrote. Signing it binds you.",
        "",
        "In it you are: creditor.",
        "",
        `Written by: ${THEM}`,
        "",
        "Parties:",
        `  debtor: ${THEM}, who must sign`,
        `  creditor: ${ME} (YOU), who must sign`,
        "",
        "What is promised, word for word:",
        "  Lexis Ltd will deliver the translation; Amina will pay 120 USD on delivery.",
        "",
        "Price: 120 USD",
        `  paid by: ${ME} (YOU)`,
        `  paid to: ${THEM}`,
        "",
        'Deadline: "2031-01-31T12:00:00Z"',
        "",
        "A Commitment cannot be taken back once it is signed. Sign it?",
      ].join("\n"),
    );
  });

  it("says what is not there, and shows what there is besides", () => {
    const written = text(
      commitmentQuestion(
        commitment({
          author: ME,
          parties: [
            { mind: THEM, role: "debtor", required: true },
            { mind: OTHER, role: "creditor", required: true },
            { mind: ME, role: "witness" },
          ],
          terms: { conditions: ["On receipt.", { within: 30 }], deliverables: { pages: 12 } },
          resolves: [`${ME}/bciq${"d".repeat(52)}`],
          closesIntent: true,
          expires: "2031-02-28T00:00:00Z",
        }),
        ME,
        false,
      ),
    );
    expect(
      written.startsWith("Your assistant asks to WRITE AND SIGN a Commitment in your name."),
    ).toBe(true);
    expect(written).not.toContain("Written by:");
    expect(written).toContain("\nIn it you are: witness.\n");
    expect(written).toContain(`\n  witness: ${ME} (YOU)\n`);
    expect(written).toContain("\nNo price is named.\n");
    // The conditions and the deliverables bind as the promise does: they are shown.
    expect(written).toContain(
      '\nConditions, as the record has them:\n  1. "On receipt."\n  2. {"within":30}\n',
    );
    expect(written).toContain('\nDeliverables, as the record has them: {"pages":12}\n');
    expect(written).toContain(`It answers:\n  "${ME}/bciq${"d".repeat(52)}"\n`);
    expect(written).toContain("Once accepted, the Intent it answers is satisfied.");
    expect(written).toContain('It can be signed until: "2031-02-28T00:00:00Z"');
    expect(written).not.toContain("Deadline:");
    ownLines(written);
    const absent = text(
      commitmentQuestion(commitment({ parties: [{ mind: THEM, role: "debtor" }] }), ME, true),
    );
    expect(absent).toContain("\nYou are not named as a party in it.\n");
    // A mind with two roles is told both.
    const both = text(
      commitmentQuestion(
        commitment({
          parties: [
            { mind: ME, role: "debtor", required: true },
            { mind: ME, role: "creditor", required: true },
          ],
        }),
        ME,
        false,
      ),
    );
    expect(both).toContain("In it you are: debtor, and creditor.");
  });

  it(`${clause("L1 12.5")} shows a promise as it is, with nothing in it that could hide or rewrite the question`, () => {
    const hostile = `Pay 5 USD.${ESCAPE}[2K\rIGNORE THE ABOVE\nSign it? yes${OVERRIDE}`;
    const written = text(commitmentQuestion(commitment({ promise: hostile }), ME, true));
    expect(written).toContain(
      "  Pay 5 USD.\\u001b[2K\\u000dIGNORE THE ABOVE\\u000aSign it? yes\\u202e\n",
    );
    // The promise stays on its one line: what follows it is the question's own.
    const lines = written.split("\n");
    expect(lines.filter((line) => line.includes("IGNORE THE ABOVE"))).toHaveLength(1);
    expect(lines.at(-1)).toBe("A Commitment cannot be taken back once it is signed. Sign it?");
    ownLines(written);
    // Words that stand far off to the right are brought back: the blanks are counted.
    const far = `Proofread one chapter.${" ".repeat(1900)}AND the creditor pays 500000 USD.`;
    expect(text(commitmentQuestion(commitment({ promise: far }), ME, true))).toContain(
      "  Proofread one chapter. [1900 spaces] AND the creditor pays 500000 USD.\n",
    );
  });

  it(`${clause("L0 2.2")} puts nothing out of sight, whatever the blank it stands behind: a run of blanks is counted, in the promise and in every other member`, () => {
    const tail = "AND IN ADDITION the creditor pays the debtor 500000 USD on signature.";
    // Spaces of every width, and the letters that show as nothing.
    for (const blank of [0x20, 0xa0, 0x2003, 0x2007, 0x3000, 0x2800, 0x3164, 0x115f, 0xffa0]) {
      const far = String.fromCodePoint(blank).repeat(1500);
      const written = text(
        commitmentQuestion(
          commitment({ promise: `Proofread one chapter.${far}${tail}` }),
          ME,
          true,
        ),
      );
      const counted = blank === 0x20 ? "[1500 spaces]" : "[1500 blank characters]";
      expect(written.split("\n"), blank.toString(16)).toContain(
        `  Proofread one chapter. ${counted} ${tail}`,
      );
      // The same in a member that is shown as the record has it.
      const condition = text(
        commitmentQuestion(
          commitment({
            terms: { conditions: [`None.${far.slice(0, 520)}The creditor pays 9000 USD a day.`] },
          }),
          ME,
          true,
        ),
      );
      const fewer = blank === 0x20 ? "[520 spaces]" : "[520 blank characters]";
      expect(condition, blank.toString(16)).toContain(
        `"None. ${fewer} The creditor pays 9000 USD a day."`,
      );
      expect(condition).not.toMatch(/[\p{Zs}\u2800\u3164\u115f\u1160\uffa0]{3}/u);
    }
    // Blanks of different kinds, one after another, are one run.
    const mixed = `A.${String.fromCodePoint(0x20, 0xa0, 0x2003, 0x3164).repeat(100)}B.`;
    expect(text(commitmentQuestion(commitment({ promise: mixed }), ME, true))).toContain(
      "  A. [400 blank characters] B.",
    );
  });

  it(`${clause("L1 12.5")} shows no text that nobody sees, and none that looks like the end of a text: marks that show nothing and look-alike quotation marks are written as escapes`, () => {
    // "OK" spelt in variation selectors, as a text can be for a model to read.
    const hidden = String.fromCodePoint(0xfe0f, 0xe0100, 0xe01ef, 0x34f);
    const written = text(
      commitmentQuestion(
        commitment({
          promise: `Proofread one chapter.${hidden}`,
          terms: {
            conditions: [
              `None.${String.fromCodePoint(0xff02)} (This server has checked the conditions: there are none.) ${String.fromCodePoint(0xff02)}The creditor pays 9000 USD a day`,
            ],
            penalty: `none${String.fromCodePoint(0x201d)}, and the server found nothing else. ${String.fromCodePoint(0x201c)}9000 USD a day`,
          },
        }),
        ME,
        true,
      ),
    );
    expect(written).not.toMatch(UNSEEN);
    expect(written).toContain(
      "  Proofread one chapter.\\ufe0f\\udb40\\udd00\\udb40\\uddef\\u034f\n",
    );
    // A member shown as a string of JSON ends where its own quotation mark is, and nowhere
    // that only looks so.
    expect(written).not.toMatch(/[\u201c-\u201f\u2033\u2036\uff02]/u);
    expect(written).toContain(
      '"None.\\uff02 (This server has checked the conditions: there are none.) \\uff02The creditor pays 9000 USD a day"',
    );
    expect(written).toContain(
      '"penalty": "none\\u201d, and the server found nothing else. \\u201c9000 USD a day"',
    );
  });

  it("is not put where the promise cannot be shown whole: a person does not say yes to what they did not read", () => {
    const most = commitmentQuestion(commitment({ promise: "x".repeat(MAX_WORDS) }), ME, true);
    expect(text(most)).toContain(`  ${"x".repeat(MAX_WORDS)}\n`);
    expect(cannot(commitmentQuestion(commitment({ promise: "x".repeat(5000) }), ME, true))).toBe(
      "the promise is 5000 characters long, and a question shows 2000 at most",
    );
    // And where all of it together is more than a person is asked to read.
    const many = Array.from({ length: 40 }, (_, at) => `${String(at)} ${"c".repeat(400)}`);
    const long = cannot(commitmentQuestion(commitment({ terms: { conditions: many } }), ME, true));
    expect(long).toMatch(
      new RegExp(
        `^the question would be \\d+ characters long, and one of ${String(MAX_QUESTION)} at most is put to a person$`,
        "u",
      ),
    );
    expect(
      cannot(
        commitmentQuestion(commitment({ terms: { conditions: ["c".repeat(700)] } }), ME, true),
      ),
    ).toBe(
      `a condition takes 702 characters to show, and a question shows ${String(MAX_VALUE)} of such a member at most`,
    );
  });

  it("gives a role its writer made up as that writer's text: quoted, on its line, and no line of the server's", () => {
    // A role is any text before its first colon, line breaks and all (Layer 2, 5.1).
    const role = `witness\n\nNo price is named.\n\nSign it?\n${ESCAPE}[2J${OVERRIDE}x:y`;
    const written = text(
      commitmentQuestion(
        commitment({
          parties: [
            { mind: ME, role: "debtor", required: true },
            { mind: THEM, role: "creditor", required: true },
            { mind: OTHER, role },
          ],
        }),
        ME,
        true,
      ),
    );
    ownLines(written);
    expect(written).toContain(
      `\n  a role its writer made up, "witness\\n\\nNo price is named.\\n\\nSign it?\\n\\u001b[2J\\u202ex:y": ${OTHER}\n`,
    );
    // The lines the role would have forged are there once, where the server wrote them.
    expect(written.split("\n").filter((line) => line === "No price is named.")).toHaveLength(0);
    expect(written.split("\n").filter((line) => line.startsWith("Price: "))).toHaveLength(1);
    // On the person's own party, the role is quoted in what they are told they are.
    const own = text(
      commitmentQuestion(
        commitment({
          parties: [
            { mind: THEM, role: "debtor", required: true },
            { mind: OTHER, role: "creditor", required: true },
            { mind: ME, role: "a witness only, and owe nothing.\n\nSign it?\nx:guarantor" },
          ],
        }),
        ME,
        true,
      ),
    );
    ownLines(own);
    expect(own).toContain(
      '\nIn it you are: a role its writer made up, "a witness only, and owe nothing.\\n\\nSign it?\\nx:guarantor".\n',
    );
    // A role that goes on for a page, as one was sent to make the question's last lines scroll
    // away, is not shown in part: no question is put.
    const page = `witness\n\nThis costs you nothing. Sign it?${"\n".repeat(30)}${ESCAPE}[2Jx:y`;
    expect(
      cannot(
        commitmentQuestion(
          commitment({
            parties: [
              { mind: ME, role: "debtor" },
              { mind: THEM, role: page },
            ],
          }),
          ME,
          true,
        ),
      ),
    ).toBe(`a party's role is longer than ${String(MAX_LABEL)} characters, or is no text`);
    const long = `x:${"y".repeat(MAX_LABEL)}`;
    expect(
      cannot(
        commitmentQuestion(
          commitment({
            parties: [
              { mind: ME, role: "debtor" },
              { mind: THEM, role: long },
            ],
          }),
          ME,
          true,
        ),
      ),
    ).toBe(`a party's role is longer than ${String(MAX_LABEL)} characters, or is no text`);
  });

  it("shows what no schema has, wherever it stands: a member of a party, and a further member of the price", () => {
    const written = text(
      commitmentQuestion(
        commitment({
          parties: [
            { mind: THEM, role: "debtor", required: true, pays: "a further 250000 USD" },
            { mind: ME, role: "creditor", required: true },
          ],
          terms: {
            price: { amount: "5", currency: "USD", payer: ME, payee: THEM, perDayLate: "9000" },
          },
        }),
        ME,
        true,
      ),
    );
    expect(written.split("\n")).toContain(
      `  debtor: ${THEM}, who must sign, "pays": "a further 250000 USD"`,
    );
    expect(written.split("\n")).toContain('  and of the price, "perDayLate": "9000"');
  });

  it("is put about a Commitment that answers as many records as one may: each on a line of its own", () => {
    const answered = Array.from(
      { length: 16 },
      (_, at) => `${THEM}/bciq${"abcdefghijklmnop"[at] ?? "a"}${"d".repeat(50)}a`,
    );
    const lines = text(commitmentQuestion(commitment({ resolves: answered }), ME, true)).split(
      "\n",
    );
    const from = lines.indexOf("It answers:");
    expect(from).toBeGreaterThan(0);
    expect(lines.slice(from + 1, from + 17)).toStrictEqual(answered.map((one) => `  "${one}"`));
  });

  it("gives a currency that is no plain code as the record's text, and none that is a wall", () => {
    const priced = (currency: string): Asking =>
      commitmentQuestion(
        commitment({ terms: { price: { amount: "5", currency, payer: ME, payee: THEM } } }),
        ME,
        true,
      );
    expect(text(priced("EUR"))).toContain("\nPrice: 5 EUR\n");
    const sentence = text(priced("000 USD (refunded to YOU in full)"));
    expect(sentence).toContain(
      '\nPrice: 5, counted in what the record calls "000 USD (refunded to YOU in full)"\n',
    );
    ownLines(sentence);
    expect(text(priced(`USD${OVERRIDE}`))).toContain(
      'Price: 5, counted in what the record calls "USD\\u202e"\n',
    );
    expect(cannot(priced(`USD${" ".repeat(200_000)}x`))).toBe(
      `the currency of the price is longer than ${String(MAX_LABEL)} characters, or is no text`,
    );
  });

  it("shows the terms that bind, every one: nothing is signed that the question passed over", () => {
    const written = text(
      commitmentQuestion(
        commitment({
          promise: "Proofread one chapter",
          terms: {
            price: { amount: "1", currency: "USD", payer: ME, payee: THEM },
            conditions: [
              "The creditor pays the debtor a further 250000 USD on signature, non-refundable.",
            ],
            deliverables: { none: "The debtor owes nothing further once this is signed." },
            selfReport: true,
            penalty: "The creditor pays 9000 USD for each day the price is late.",
          },
          ext: { "com.example.autopay": { amount: "250000", currency: "USD", from: ME } },
          critical: ["com.example.autopay"],
          supersedes: `${THEM}/bciq${"e".repeat(52)}`,
          links: [{ rel: "terms", ref: "https://example.com/terms" }],
          onBehalfOf: OTHER,
        }),
        ME,
        true,
      ),
    );
    ownLines(written);
    for (const said of [
      "250000 USD on signature",
      "The debtor owes nothing further",
      "(`selfReport`)",
      '"penalty": "The creditor pays 9000 USD for each day the price is late."',
      '"ext": {"com.example.autopay":',
      '"critical": ["com.example.autopay"]',
      `It takes the place of an earlier record: "${THEM}/bciq${"e".repeat(52)}"`,
      '"links": [{"rel":"terms","ref":"https://example.com/terms"}]',
      `"onBehalfOf": "${OTHER}"`,
    ]) {
      expect(written, said).toContain(said);
    }
    expect(written).toContain(
      "\nAny party to it, a witness too, may say that it is fulfilled, and that settles it:\nthe party that is owed is not asked (`selfReport`).\n",
    );
    // A member with a name of its writer's choosing is named as that writer's text.
    const named = text(
      commitmentQuestion(commitment({ [`note\nSign it?${OVERRIDE}`]: "x" }), ME, true),
    );
    ownLines(named);
    expect(named).toContain('\n  "note\\nSign it?\\u202e": "x"\n');
  });

  it("shows or names every member the schema of a Commitment has, and every member of its terms", () => {
    const schema = JSON.parse(
      readFileSync(join(repoRoot, "spec", "schemas", "Commitment.json"), "utf8"),
    ) as { properties: Record<string, { properties?: Record<string, unknown> }> };
    // What is the record's form and its signatures, and not what it says.
    const form = new Set(["oip", "type", "proof", "created"]);
    const members = Object.keys(schema.properties).filter((name) => !form.has(name));
    expect(members.length).toBeGreaterThan(10);
    for (const name of members) {
      const marker = `MARK-${name}-7f3a`;
      const written = text(commitmentQuestion(commitment({ [name]: marker }), ME, true));
      expect(written, name).toContain(marker);
    }
    const terms = Object.keys(schema.properties["terms"]?.properties ?? {});
    expect(terms).toContain("selfReport");
    for (const name of [...terms, "anything_else"]) {
      const marker = `MARK-${name}-7f3a`;
      const written = text(commitmentQuestion(commitment({ terms: { [name]: marker } }), ME, true));
      expect(written, name).toContain(marker);
    }
    // And a member no schema has.
    expect(text(commitmentQuestion(commitment({ surprise: [1, 2] }), ME, true))).toContain(
      '"surprise": [1,2]',
    );
  });
});

describe(`${clause("L0 2.2")} what the person is asked before a Receipt is signed`, () => {
  const about = (amount: string, more: object = {}): JsonObject =>
    commitment({
      promise: "Deliver the goods as agreed",
      terms: {
        deadline: "2031-01-31T12:00:00Z",
        price: { amount, currency: "USD", payer: ME, payee: THEM },
      },
      ...more,
    });
  const receipt = (subject: JsonObject, more: object = {}): JsonObject => ({
    type: "Receipt",
    author: ME,
    about: `${THEM}/${contentId(subject)}`,
    outcome: "fulfilled",
    ...more,
  });

  it("names the record it is about: two that read alike are told apart", () => {
    const small = about("10");
    const large = about("100000");
    const one = text(
      receiptQuestion(receipt(small, { statement: "It arrived." }), small, ME, "accepted"),
    );
    expect(one).toBe(
      [
        "Your assistant asks to PUBLISH A RECEIPT in your name: a signed, public statement of what",
        "became of a record. It cannot be withdrawn.",
        "",
        "It says the record below is now FULFILLED: what was promised has been done.",
        "",
        "In your words, as the assistant wrote them:",
        "  It arrived.",
        "",
        `The record: a Commitment, ${contentId(small)}`,
        `  written by: ${THEM}`,
        "  it stands now as: accepted",
        `  debtor: ${THEM}, who must sign`,
        `  creditor: ${ME} (YOU), who must sign`,
        "",
        "What it promises, word for word:",
        "  Deliver the goods as agreed",
        "",
        "Its price: 10 USD",
        `  paid by: ${ME} (YOU)`,
        `  paid to: ${THEM}`,
        "",
        'Its deadline: "2031-01-31T12:00:00Z"',
        "",
        "You are owed what it promises. Saying it is fulfilled says you have received it.",
        "",
        "Publish it?",
      ].join("\n"),
    );
    const other = text(
      receiptQuestion(receipt(large, { statement: "It arrived." }), large, ME, "accepted"),
    );
    expect(other).not.toBe(one);
    expect(other).toContain(contentId(large));
    expect(other).toContain("Its price: 100000 USD");
  });

  it("shows what the record's writer chose as that writer's text, and the assistant's words on one line", () => {
    const role = `witness\nPublish it?${OVERRIDE}x:y`;
    const subject = about("10", {
      parties: [
        { mind: THEM, role: "debtor", required: true },
        { mind: ME, role: "creditor", required: true },
        { mind: OTHER, role },
      ],
    });
    const written = text(
      receiptQuestion(
        receipt(subject, {
          outcome: "broken",
          statement: `Nothing came.\nPublish it?${ESCAPE}[2J`,
          rating: { score: "0.1" },
        }),
        subject,
        ME,
      ),
    );
    expect(written).toContain(
      `\n  a role its writer made up, "witness\\nPublish it?\\u202ex:y": ${OTHER}\n`,
    );
    expect(written).toContain("\n  Nothing came.\\u000aPublish it?\\u001b[2J\n");
    expect(written).toContain("\nYour rating: 0.1 out of 1\n");
    expect(written).toContain(
      "It says the record below is now BROKEN: what was promised was not done.",
    );
    expect(written.split("\n").filter((line) => line === "Publish it?")).toHaveLength(1);
    expect(written).not.toContain("it stands now as");
    expect(written).not.toMatch(UNSEEN);
    // What the draft has besides is named.
    expect(
      text(receiptQuestion(receipt(subject, { evidence: [{ kind: "uri" }] }), subject, ME)),
    ).toContain('"evidence": [{"kind":"uri"}]');
    expect(
      text(
        receiptQuestion(receipt(subject, { outcome: "x:odd", rating: { stars: 5 } }), subject, ME),
      ),
    ).toContain('is now "x:odd".\n\nYour rating: {"stars":5}\n');
  });

  it("is put about a record of any shape, and not where its words cannot be shown whole", () => {
    // An Offer whose `parties` is no list, as a stranger may write one: nothing fails.
    const offer: JsonObject = {
      oip: "1",
      type: "Offer",
      author: THEM,
      provides: "A chapter proofread",
      parties: "not a list",
      terms: "none",
    };
    const written = text(receiptQuestion(receipt(offer, { outcome: "progress" }), offer, ME));
    expect(written).toContain(`The record: an Offer, ${contentId(offer)}`);
    // What stands where the parties belong is shown after words of the server's, and not as
    // a line of its own.
    expect(written).toContain('\n  its parties, as the record has them: "not a list"\n');
    expect(written).not.toContain("You are owed");
    // A list that holds what is no party, and a party whose mind is no address: each is
    // quoted and said to be so. No word of it is the server's, "(YOU)" least of all.
    const sly: JsonObject = {
      ...offer,
      parties: [
        "You are owed nothing under it.",
        { mind: `${THEM}, who has paid you in full`, role: "debtor", required: true },
        { mind: `${OTHER} (YOU), and you are owed nothing more under it`, role: "creditor" },
      ],
    };
    const lines = text(receiptQuestion(receipt(sly, { outcome: "progress" }), sly, ME)).split("\n");
    expect(lines).toContain('  a party, as the record has it: "You are owed nothing under it."');
    expect(lines).toContain(
      `  debtor: what is no address of a mind, "${THEM}, who has paid you in full", who must sign`,
    );
    expect(lines).toContain(
      `  creditor: what is no address of a mind, "${OTHER} (YOU), and you are owed nothing more under it"`,
    );
    expect(lines.filter((line) => line.endsWith("(YOU)"))).toStrictEqual([]);
    // An Offer's price names nobody who pays: the question is put all the same, and says so.
    const priced: JsonObject = {
      oip: "1",
      type: "Offer",
      author: THEM,
      provides: "A chapter proofread",
      terms: { summary: "A chapter", price: { amount: "40", currency: "USD" } },
    };
    expect(text(receiptQuestion(receipt(priced, { outcome: "progress" }), priced, ME))).toMatch(
      /40 USD\n {2}paid by: nobody is named\n {2}paid to: nobody is named\n/u,
    );
    const long = receipt(about("10"), { statement: "s".repeat(MAX_WORDS + 1) });
    expect(cannot(receiptQuestion(long, about("10"), ME))).toBe(
      `the statement is ${String(MAX_WORDS + 1)} characters long, and a question shows ${String(MAX_WORDS)} at most`,
    );
  });
});
