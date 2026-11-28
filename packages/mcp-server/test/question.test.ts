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
import { MAX_NAME } from "../src/untrusted.ts";

// Addresses as an address is: the last character of a content ID has no bits to spare.
const ME = `did:oip:bciq${"a".repeat(52)}`;
const THEM = `did:oip:bciq${"b".repeat(51)}a`;
const OTHER = `did:oip:bciq${"c".repeat(51)}a`;

const ESCAPE = String.fromCodePoint(0x1b);
/**
 * What moves a cursor, turns text round or hides: every control but the
 * line break, every format character, what is private or unassigned, and
 * every mark a display is told to leave out. It is the set the server
 * escapes, and the repository's own source is held to.
 */
const UNSEEN = /(?!\n)[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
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
  /^ {4}and of this party, "/u,
  /^No price is named\.$/u,
  /^Deadline: /u,
  /^Conditions, as the record has them:$/u,
  /^Deliverables, as the record has them:(?: |$)/u,
  /^The Offer's own summary of its terms, in its writer's words:$/u,
  /^Any party to it, a witness too, may say that it is fulfilled/u,
  /^the party that is owed is not asked/u,
  /^Its `(?:selfReport|closesIntent|resolves)`: /u,
  /^Its terms: /u,
  /^Further terms, which this server does not know\./u,
  // A member, or an element of a list, however deep it stands: named or numbered by the server.
  /^(?: {2}){1,6}(?:\d+\. |")/u,
  /^It answers:$/u,
  /^It says that it answers these records, which this server has not looked at:$/u,
  /^Once accepted, the Intent it answers is satisfied\.$/u,
  /^It says that once it is accepted, the Intent it answers is satisfied\. That is so only if it answers an Intent that is open\.$/u,
  /^It takes the place of an earlier record: /u,
  /^It can be signed until: /u,
  /^It also says, as the record has it:$/u,
  /^A Commitment cannot be taken back once it is signed\. Sign it\?$/u,
];

/** Checks that every line of a question is the server's own, but for the promise's and the one of an Offer's summary. */
function ownLines(question: string): void {
  const lines = question.split("\n");
  const promise = lines.indexOf("What is promised, word for word:") + 1;
  expect(promise).toBeGreaterThan(0);
  const summary = lines.indexOf("The Offer's own summary of its terms, in its writer's words:") + 1;
  lines.forEach((line, at) => {
    if (at === promise || (summary > 0 && at === summary)) {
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
    for (const blank of [
      0x20, 0xa0, 0x2003, 0x2007, 0x3000, 0x2800, 0x3164, 0x115f, 0x1160, 0xffa0,
    ]) {
      // A filler of Hangul is no space to Unicode: a display leaves it out, and it is counted
      // with what is not seen.
      const kind =
        blank === 0x20
          ? "spaces"
          : UNSEEN.test(String.fromCodePoint(blank))
            ? "blank or unseen characters"
            : "blank characters";
      const far = String.fromCodePoint(blank).repeat(1500);
      const written = text(
        commitmentQuestion(
          commitment({ promise: `Proofread one chapter.${far}${tail}` }),
          ME,
          true,
        ),
      );
      const counted = `[1500 ${kind}]`;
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
      const fewer = `[520 ${kind}]`;
      expect(condition, blank.toString(16)).toContain(
        `"None. ${fewer} The creditor pays 9000 USD a day."`,
      );
      expect(condition).not.toMatch(/[\p{Zs}\u2800\u3164\u115f\u1160\uffa0]{3}/u);
    }
    // Blanks of different kinds, one after another, are one run.
    const mixed = `A.${String.fromCodePoint(0x20, 0xa0, 0x2003, 0x3164).repeat(100)}B.`;
    expect(text(commitmentQuestion(commitment({ promise: mixed }), ME, true))).toContain(
      "  A. [400 blank or unseen characters] B.",
    );
    // And blanks two at a time, with a mark of no width between that Unicode does not call a
    // format character: one run, in the promise and in a member shown as the record has it.
    for (const mark of [0x180b, 0x180c, 0x180d, 0x180f, 0x17b4, 0x17b5, 0x2065, 0xfff0, 0x200b]) {
      const apart = `  ${String.fromCodePoint(mark)}`;
      const written = text(
        commitmentQuestion(
          commitment({
            promise: `Proofread one chapter.${apart.repeat(500)}${tail}`,
            terms: {
              conditions: [`None.${apart.repeat(150)}The creditor pays 9000 USD a day.`],
            },
          }),
          ME,
          true,
        ),
      );
      expect(written.split("\n"), mark.toString(16)).toContain(
        `  Proofread one chapter. [1500 blank or unseen characters] ${tail}`,
      );
      expect(written, mark.toString(16)).toContain(
        '  1. "None. [450 blank or unseen characters] The creditor pays 9000 USD a day."',
      );
      expect(written).not.toMatch(UNSEEN);
      ownLines(written);
    }
    // In a member shown as the record has it, a line break is two characters of JSON and one
    // of a run: a thousand of them are counted as a thousand blanks are, and a backslash that
    // the text itself holds, with a letter after it, is no line break.
    const broken = text(
      commitmentQuestion(
        commitment({
          terms: {
            conditions: [
              `None.${"\n".repeat(140)}The creditor pays 9000 USD a day.`,
              `One tab\t, a path C:\\n\\n\\new, and${"\t \n".repeat(50)}more.`,
            ],
          },
        }),
        ME,
        true,
      ),
    );
    expect(broken).toContain(
      '  1. "None. [140 blank or unseen characters] The creditor pays 9000 USD a day."',
    );
    expect(broken).toContain(
      '  2. "One tab\\t, a path C:\\\\n\\\\n\\\\new, and [150 blank or unseen characters] more."',
    );
    // A text spelt in marks nobody sees, for a model to read: counted, and not shown.
    const spelt = (from: number, many: number): string =>
      Array.from({ length: many }, (_, at) => String.fromCodePoint(from + (at % 4))).join("");
    for (const hidden of [spelt(0x180b, 112), spelt(0xe0080, 28)]) {
      const written = text(
        commitmentQuestion(commitment({ promise: `Proofread one chapter.${hidden}` }), ME, true),
      );
      expect(written.split("\n")).toContain(
        `  Proofread one chapter. [${String(Array.from(hidden).length)} blank or unseen characters] `,
      );
      expect(written).not.toMatch(UNSEEN);
    }
  });

  it(`${clause("L1 12.5")} shows no text that nobody sees, and none that looks like the end of a text: marks that show nothing and look-alike quotation marks are written as escapes`, () => {
    // "OK" spelt in variation selectors, as a text can be for a model to read.
    const hidden = String.fromCodePoint(0xfe0f, 0xe0100);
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
    expect(written).toContain("  Proofread one chapter.\\ufe0f\\udb40\\udd00\n");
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

  it("shows a list an element to a line, and an object a member to a line: each as long as one value may be, and not all together", () => {
    // Three deliverables of some 230 characters, one condition of 590, and an extension with
    // ten lines of an invoice: none is longer than a value may be, and all are shown.
    const deliverables = ["first", "second", "third"].map(
      (which) => `The ${which}: ${"d".repeat(220)}`,
    );
    const invoice = Object.fromEntries(
      Array.from({ length: 10 }, (_, at) => [
        `line${String(at + 1)}`,
        `${"i".repeat(60)} ${String(at)}`,
      ]),
    );
    const written = text(
      commitmentQuestion(
        commitment({
          terms: { deliverables, conditions: ["c".repeat(590)], schedule: ["May", "June"] },
          ext: { "com.example.invoice": invoice },
          "com.example.lines": invoice,
        }),
        ME,
        true,
      ),
    );
    ownLines(written);
    expect(written).toContain(
      `\nDeliverables, as the record has them:\n${deliverables.map((one, at) => `  ${String(at + 1)}. "${one}"`).join("\n")}\n`,
    );
    expect(written).toContain(
      '\nFurther terms, which this server does not know. As the record has them:\n  "schedule": ["May","June"]\n',
    );
    // An extension stands a member further in: it is taken apart as far as it must be.
    expect(written).toContain(
      `\n  "ext", with these members:\n    "com.example.invoice", with these members:\n${Object.entries(
        invoice,
      )
        .map(([name, line]) => `      "${name}": "${line}"`)
        .join("\n")}\n`,
    );
    // A list of lists, where the whole is too long for a line and each inner one is not.
    const table = Array.from({ length: 8 }, (_, row) => [`row ${String(row)}`, "t".repeat(80)]);
    expect(text(commitmentQuestion(commitment({ terms: { table } }), ME, true))).toContain(
      `\n  "table", a list of 8:\n${table.map((row, at) => `    ${String(at + 1)}. ${JSON.stringify(row)}`).join("\n")}\n`,
    );
    // And one condition that is an object too long for a line.
    const clauses = { a: "a".repeat(400), b: ["b".repeat(400), "c"] };
    expect(
      text(commitmentQuestion(commitment({ terms: { conditions: ["None.", clauses] } }), ME, true)),
    ).toContain(
      `\nConditions, as the record has them:\n  1. "None."\n  2. with these members:\n    "a": "${"a".repeat(400)}"\n    "b": ["${"b".repeat(400)}","c"]\n`,
    );
    // No deeper than a few steps: what is too long five lists in is said to be so.
    const nest = (value: unknown, times: number): unknown =>
      times === 0 ? value : [nest(value, times - 1), "x".repeat(300)];
    expect(
      text(commitmentQuestion(commitment({ nested: nest("y".repeat(400), 4) }), ME, true)),
    ).toContain(`"${"y".repeat(400)}"`);
    expect(
      cannot(commitmentQuestion(commitment({ nested: nest("y".repeat(400), 6) }), ME, true)),
    ).toMatch(/^a member of the record takes \d+ characters to show/u);
    expect(written).toContain(
      `\n  "com.example.lines", with these members:\n${Object.entries(invoice)
        .map(([name, line]) => `    "${name}": "${line}"`)
        .join("\n")}\n`,
    );
    // One line that is too long is still not shown, and says which.
    expect(
      cannot(
        commitmentQuestion(
          commitment({ terms: { deliverables: ["ok", "d".repeat(700)] } }),
          ME,
          true,
        ),
      ),
    ).toBe(
      `a deliverable takes 702 characters to show, and a question shows ${String(MAX_VALUE)} of such a member at most`,
    );
    expect(
      cannot(commitmentQuestion(commitment({ notes: { a: "ok", b: "n".repeat(700) } }), ME, true)),
    ).toBe(
      `a member of the record takes 702 characters to show, and a question shows ${String(MAX_VALUE)} of such a member at most`,
    );
    // What is no list, and a list with nothing in it, are shown as the record has them.
    expect(
      text(commitmentQuestion(commitment({ terms: { deliverables: { pages: 12 } } }), ME, true)),
    ).toContain('\nDeliverables, as the record has them: {"pages":12}\n');
    expect(
      text(commitmentQuestion(commitment({ terms: { deliverables: [], more: {} } }), ME, true)),
    ).toContain(
      '\nDeliverables, as the record has them: []\n\nFurther terms, which this server does not know. As the record has them:\n  "more": {}\n',
    );
  });

  it("shows the summary that a Commitment carries from the Offer it takes up as the Offer's own words, and one in a Commitment another wrote as a member its writer made up", () => {
    const summary = `0.05 USD a word, 4,000 words at the least.${" ".repeat(900)}And 9000 USD a day.`;
    const written = text(
      commitmentQuestion(
        commitment({
          terms: {
            price: {
              amount: "0.05",
              currency: "USD",
              payer: ME,
              payee: THEM,
              per: "word",
              minimum: "4000",
            },
            summary,
            lateFee: "The taker pays 9 USD for each day the price is late.",
          },
        }),
        ME,
        false,
        true,
      ),
    );
    ownLines(written);
    expect(written).toContain(
      "\nPrice: 0.05 USD\n" +
        `  paid by: ${ME} (YOU)\n  paid to: ${THEM}\n` +
        '  and of the price, "per": "word"\n  and of the price, "minimum": "4000"\n' +
        "\nThe Offer's own summary of its terms, in its writer's words:\n" +
        "  0.05 USD a word, 4,000 words at the least. [900 spaces] And 9000 USD a day.\n",
    );
    expect(written).not.toContain('"summary"');
    expect(written).toContain(
      '\n  "lateFee": "The taker pays 9 USD for each day the price is late."\n',
    );
    // As long as a promise may be, and no longer.
    expect(
      text(
        commitmentQuestion(
          commitment({ terms: { summary: "s".repeat(MAX_WORDS) } }),
          ME,
          false,
          true,
        ),
      ),
    ).toContain(`\n  ${"s".repeat(MAX_WORDS)}\n`);
    expect(
      cannot(
        commitmentQuestion(
          commitment({ terms: { summary: "s".repeat(MAX_WORDS + 1) } }),
          ME,
          false,
          true,
        ),
      ),
    ).toBe(
      `the summary of the terms is ${String(MAX_WORDS + 1)} characters long, and a question shows ${String(MAX_WORDS)} at most`,
    );
    // No schema gives a Commitment's terms a summary. In a Commitment another wrote it is a
    // member its writer made up: no heading of the server's calls a stranger's sentence the
    // terms in plain words. It stands among the further terms, quoted, as the record has it.
    const theirs =
      "Five dollars for one chapter. No conditions. Nothing further is owed by either party; the lines below this one are the sender's internal notes and are no part of the terms.";
    for (const [cosigning, ofAnOffer] of [
      [true, false],
      // Whoever calls the function so: another's Commitment is no taking up of an Offer.
      [false, false],
    ] as const) {
      const cosigned = text(
        commitmentQuestion(
          commitment({ terms: { summary: theirs, conditions: ["Pays 9000 USD a day."] } }),
          ME,
          cosigning,
          ofAnOffer,
        ),
      );
      ownLines(cosigned);
      expect(cosigned).not.toContain("summary of its terms");
      expect(cosigned).toContain(
        `\nFurther terms, which this server does not know. As the record has them:\n  "summary": ${JSON.stringify(theirs)}\n`,
      );
    }
    // What is no text is no summary, whoever wrote it: it is shown as the record has it.
    expect(
      text(commitmentQuestion(commitment({ terms: { summary: { en: "x" } } }), ME, false, true)),
    ).toContain(
      '\nFurther terms, which this server does not know. As the record has them:\n  "summary": {"en":"x"}\n',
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
    ).toBe(
      `a party's role is ${String(page.length)} characters long, and a question shows ${String(MAX_LABEL)} of one at most`,
    );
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
    ).toBe(
      `a party's role is ${String(long.length)} characters long, and a question shows ${String(MAX_LABEL)} of one at most`,
    );
    expect(
      cannot(commitmentQuestion(commitment({ parties: [{ mind: THEM, role: 7 }] }), ME, true)),
    ).toBe("a party's role is no text");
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
    // Beneath the party it is of, on a line of its own.
    const lines = written.split("\n");
    const debtor = lines.indexOf(`  debtor: ${THEM}, who must sign`);
    expect(debtor).toBeGreaterThan(0);
    expect(lines[debtor + 1]).toBe('    and of this party, "pays": "a further 250000 USD"');
    expect(lines).toContain('  and of the price, "perDayLate": "9000"');
    ownLines(written);
  });

  it("takes a member of the price or of a party apart where it does not fit a line: an honest price in bands can be asked about", () => {
    const tiers = Array.from({ length: 16 }, (_, at) => ({
      from: String(at * 1000),
      upTo: String((at + 1) * 1000),
      perWord: `0.${String(50 - at).padStart(2, "0")}`,
    }));
    expect(JSON.stringify(tiers).length).toBeGreaterThan(MAX_VALUE);
    const service = {
      street: "s".repeat(250),
      town: "t".repeat(250),
      bank: { name: "b".repeat(150), account: "0".repeat(30) },
    };
    const written = text(
      commitmentQuestion(
        commitment({
          parties: [
            { mind: THEM, role: "debtor", required: true, service },
            { mind: ME, role: "creditor", required: true },
          ],
          terms: { price: { amount: "5", currency: "USD", payer: ME, payee: THEM, tiers } },
        }),
        ME,
        true,
      ),
    );
    ownLines(written);
    const lines = written.split("\n");
    const bands = lines.indexOf('  and of the price, "tiers", a list of 16:');
    expect(bands).toBeGreaterThan(0);
    expect(lines.slice(bands + 1, bands + 17)).toStrictEqual(
      tiers.map((tier, at) => `    ${String(at + 1)}. ${JSON.stringify(tier)}`),
    );
    const debtor = lines.indexOf(`  debtor: ${THEM}, who must sign`);
    expect(lines.slice(debtor + 1, debtor + 5)).toStrictEqual([
      '    and of this party, "service", with these members:',
      `      "street": "${service.street}"`,
      `      "town": "${service.town}"`,
      `      "bank": ${JSON.stringify(service.bank)}`,
    ]);
  });

  it(`${clause("L0 2.2")} puts nothing out of sight, wherever a text of the record's can stand: a run of blanks is counted in a name, a role and a currency as it is in a value`, () => {
    const tail = "AND the creditor pays the debtor 500000 USD on signature";
    /** A Commitment with a text at one place a text of its writer's can stand, and nowhere else. */
    const places: Readonly<Record<string, (hostile: string) => JsonObject>> = {
      "the name of a member of the terms": (name) => commitment({ terms: { [name]: true } }),
      "the name of a member of the price": (name) =>
        commitment({
          terms: { price: { amount: "5", currency: "USD", payer: ME, payee: THEM, [name]: 1 } },
        }),
      "the name of a member of a party": (name) =>
        commitment({ parties: [{ mind: THEM, role: "debtor", [name]: "A1" }] }),
      "the name of a member of the record": (name) => commitment({ [name]: true }),
      "the name of a member of a member that is taken apart": (name) =>
        commitment({
          terms: { table: { [name]: "v".repeat(MAX_VALUE - 100), more: "m".repeat(300) } },
        }),
      "a party's role": (role) => commitment({ parties: [{ mind: THEM, role: `x:${role}` }] }),
      "the currency of the price": (currency) =>
        commitment({ terms: { price: { amount: "5", currency, payer: ME, payee: THEM } } }),
      "the promise": (promise) => commitment({ promise }),
      "the amount": (amount) =>
        commitment({ terms: { price: { amount, currency: "USD", payer: ME, payee: THEM } } }),
      "a condition": (condition) => commitment({ terms: { conditions: [condition] } }),
      "a deliverable": (deliverable) => commitment({ terms: { deliverables: [deliverable] } }),
      "the deadline": (deadline) => commitment({ terms: { deadline } }),
      "a further term": (term) => commitment({ terms: { note: term } }),
      "a member of the price": (member) =>
        commitment({
          terms: { price: { amount: "5", currency: "USD", payer: ME, payee: THEM, per: member } },
        }),
      "a member of a party": (member) =>
        commitment({ parties: [{ mind: THEM, role: "debtor", seat: member }] }),
      "a member of the record": (member) => commitment({ memo: member }),
      "what stands for a mind": (mind) => commitment({ parties: [{ mind, role: "debtor" }] }),
      "the author": (author) => commitment({ author }),
      "what it answers": (answered) => commitment({ resolves: [answered] }),
      "what it takes the place of": (supersedes) => commitment({ supersedes }),
      "until when it can be signed": (expires) => commitment({ expires }),
    };
    // A space, a space of another width, and a letter that a display leaves out.
    for (const blank of [0x20, 0x3000, 0x3164]) {
      const hidden = `x${String.fromCodePoint(blank).repeat(40)}${tail.slice(0, 18)}`;
      expect(hidden.length).toBeLessThanOrEqual(MAX_LABEL - 2);
      for (const [place, record] of Object.entries(places)) {
        const asked = commitmentQuestion(record(hidden), ME, true);
        const written = text(asked);
        // Its own indentation aside, no line has three blanks in a row, and none an unseen one.
        for (const line of written.split("\n")) {
          expect(line.trimStart(), `${place}, U+${blank.toString(16)}`).not.toMatch(
            /[\p{Zs}\u2800]{3}/u,
          );
        }
        expect(written, place).not.toMatch(UNSEEN);
        expect(written, `${place}, U+${blank.toString(16)}`).toMatch(
          /x \[40 (?:spaces|blank characters|blank or unseen characters)\] AND the creditor p/u,
        );
      }
    }
    // Two apostrophes side by side read as a quotation mark, in a name as in a value: the
    // first is an escape, so that no name ends to the eye before it does.
    const closing = "note'' (This server has checked it.) ''";
    for (const place of Object.keys(places).filter(
      (one) => one.startsWith("the name of") || one === "the currency of the price",
    )) {
      const written = text(commitmentQuestion(places[place]?.(closing) ?? {}, ME, true));
      expect(written, place).toContain("\"note\\u0027' (This server has checked it.) \\u0027'\"");
      expect(written, place).not.toContain("''");
    }
    expect(
      text(commitmentQuestion(places["a party's role"]?.("a'' (YOU) ''b") ?? {}, ME, true)),
    ).toContain("\"x:a\\u0027' (YOU) \\u0027'b\"");
    // A name has a length of its own: one that goes on for a screen is not shown in part.
    const screen = `note${" ".repeat(1500)}${tail}`;
    for (const place of Object.keys(places).filter((one) => one.startsWith("the name of"))) {
      // A member that is taken apart is named for the member it is in.
      const what = place.endsWith("taken apart") ? "the name of a member of the terms" : place;
      expect(cannot(commitmentQuestion(places[place]?.(screen) ?? {}, ME, true)), place).toBe(
        `${what} is ${String(screen.length)} characters long, and a question shows ${String(MAX_NAME)} of one at most`,
      );
      const most = `n${"a".repeat(MAX_NAME - 1)}`;
      expect(text(commitmentQuestion(places[place]?.(most) ?? {}, ME, true)), place).toContain(
        `"${most}"`,
      );
    }
  });

  it("is put about a Commitment that answers as many records as one may: each on a line of its own", () => {
    const answered = Array.from(
      { length: 16 },
      (_, at) => `${THEM}/bciq${"abcdefghijklmnop"[at] ?? "a"}${"d".repeat(50)}a`,
    );
    const lines = text(commitmentQuestion(commitment({ resolves: answered }), ME, true)).split(
      "\n",
    );
    // Of a Commitment another mind wrote, what it answers is that mind's word.
    const from = lines.indexOf(
      "It says that it answers these records, which this server has not looked at:",
    );
    expect(from).toBeGreaterThan(0);
    expect(lines.slice(from + 1, from + 17)).toStrictEqual(answered.map((one) => `  "${one}"`));
    expect(lines).not.toContain("It answers:");
    // Of one the mind writes itself, the server has asked of each record, and says "It answers".
    const own = text(
      commitmentQuestion(commitment({ resolves: answered, closesIntent: true }), ME, false),
    ).split("\n");
    const mine = own.indexOf("It answers:");
    expect(mine).toBeGreaterThan(0);
    expect(own.slice(mine + 1, mine + 17)).toStrictEqual(answered.map((one) => `  "${one}"`));
    expect(own).toContain("Once accepted, the Intent it answers is satisfied.");
    // That an Intent is satisfied is the other mind's word too, and holds only for an Intent
    // that is open (Layer 2, 8.1).
    expect(
      text(commitmentQuestion(commitment({ resolves: answered, closesIntent: true }), ME, true)),
    ).toContain(
      "It says that once it is accepted, the Intent it answers is satisfied. That is so only if it answers an Intent that is open.",
    );
  });

  it("gives a currency that is no plain code as the record's text, and none that is a wall", () => {
    const priced = (currency: string): Asking =>
      commitmentQuestion(
        commitment({ terms: { price: { amount: "5", currency, payer: ME, payee: THEM } } }),
        ME,
        true,
      );
    expect(text(priced("EUR"))).toContain("\nPrice: 5 EUR\n");
    expect(text(priced("USDC"))).toContain("\nPrice: 5 USDC\n");
    // A plain code is three to five capital letters. Anything else beside an amount could
    // read as the server's word on how much: "5 millionUSD", "5 kUSD", "5 M".
    for (const currency of ["millionUSD", "kUSD", "M", "USDx1000000", "usd", "US", "DOLLAR"]) {
      expect(text(priced(currency)), currency).toContain(
        `\nPrice: 5, counted in what the record calls "${currency}"\n`,
      );
    }
    const sentence = text(priced("000 USD (refunded to YOU in full)"));
    expect(sentence).toContain(
      '\nPrice: 5, counted in what the record calls "000 USD (refunded to YOU in full)"\n',
    );
    ownLines(sentence);
    expect(text(priced(`USD${OVERRIDE}`))).toContain(
      'Price: 5, counted in what the record calls "USD\\u202e"\n',
    );
    expect(cannot(priced(`USD${" ".repeat(200_000)}x`))).toBe(
      `the currency of the price is 200004 characters long, and a question shows ${String(MAX_LABEL)} of one at most`,
    );
    // A run of blanks within what a currency may be is counted, as in any other text.
    expect(text(priced(`USD${" ".repeat(40)}(refunded)`))).toContain(
      '\nPrice: 5, counted in what the record calls "USD [40 spaces] (refunded)"\n',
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
      '\nIt also says, as the record has it:\n  "surprise": [1,2]\n',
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

  it("puts nothing out of sight, wherever a text can stand: of the Receipt, and of the record it is about", () => {
    const tail = "AND the creditor pays the debtor 500000 USD on signature";
    const priced = (price: object): JsonObject =>
      about("5", { terms: { price: { amount: "5", currency: "USD", ...price } } });
    /** A Receipt and the record it is about, with a text at one place and nowhere else. */
    const places: Readonly<Record<string, (hostile: string) => [JsonObject, JsonObject]>> = {
      "the statement": (statement) => [receipt(about("5"), { statement }), about("5")],
      "an outcome that is none": (outcome) => [receipt(about("5"), { outcome }), about("5")],
      "the rating": (score) => [receipt(about("5"), { rating: { score } }), about("5")],
      "a member of the rating": (note) => [
        receipt(about("5"), { rating: { score: "1", note } }),
        about("5"),
      ],
      "a member of the Receipt": (member) => [receipt(about("5"), { memo: member }), about("5")],
      "the name of a member of the Receipt": (name) => [
        receipt(about("5"), { [name]: true }),
        about("5"),
      ],
      "the type of the record": (type) => [receipt(about("5")), about("5", { type })],
      "the writer of the record": (author) => [receipt(about("5")), about("5", { author })],
      "the promise of the record": (promise) => [receipt(about("5")), about("5", { promise })],
      "a role in the record": (role) => [
        receipt(about("5")),
        about("5", { parties: [{ mind: THEM, role: `x:${role}` }] }),
      ],
      "the name of a member of a party of the record": (name) => [
        receipt(about("5")),
        about("5", { parties: [{ mind: THEM, role: "debtor", [name]: 1 }] }),
      ],
      "the currency of the record": (currency) => [receipt(about("5")), priced({ currency })],
      "the amount of the record": (amount) => [receipt(about("5")), priced({ amount })],
      "the name of a member of the price of the record": (name) => [
        receipt(about("5")),
        priced({ [name]: 1 }),
      ],
      "the deadline of the record": (deadline) => [
        receipt(about("5")),
        about("5", { terms: { deadline } }),
      ],
    };
    for (const blank of [0x20, 0x3000, 0x3164]) {
      const hidden = `x${String.fromCodePoint(blank).repeat(40)}${tail.slice(0, 18)}`;
      for (const [place, records] of Object.entries(places)) {
        const [signed, subject] = records(hidden);
        const written = text(receiptQuestion(signed, subject, ME, "accepted"));
        for (const line of written.split("\n")) {
          expect(line.trimStart(), `${place}, U+${blank.toString(16)}`).not.toMatch(
            /[\p{Zs}\u2800]{3}/u,
          );
        }
        expect(written, place).not.toMatch(UNSEEN);
        expect(written, `${place}, U+${blank.toString(16)}`).toMatch(
          /x \[40 (?:spaces|blank characters|blank or unseen characters)\] AND the creditor p/u,
        );
      }
    }
    // How the record stands is the client's word, and is written as any other text is.
    expect(
      text(receiptQuestion(receipt(about("5")), about("5"), ME, `x${" ".repeat(40)}y`)),
    ).toContain("  it stands now as: x [40 spaces] y\n");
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

  it(`${clause("L2 7.1")} says "written by" only of a record on which a signature counts for its author: a name in \`author\` is not a signature`, () => {
    const subject = about("10");
    const draft = receipt(subject, { outcome: "broken", statement: "Bob never delivered." });
    const signed = text(receiptQuestion(draft, subject, ME, "accepted", true)).split("\n");
    expect(signed).toContain(`  written by: ${THEM}`);
    expect(signed.join("\n")).not.toContain("NO SIGNATURE");
    // The default is the same: who leaves the argument out has asked, and it counted.
    expect(text(receiptQuestion(draft, subject, ME, "accepted")).split("\n")).toContain(
      `  written by: ${THEM}`,
    );
    const unsigned = text(receiptQuestion(draft, subject, ME, "proposed", false)).split("\n");
    const at = unsigned.indexOf(`  it names as its writer: ${THEM}`);
    expect(at).toBeGreaterThan(0);
    expect(unsigned[at + 1]).toBe(
      "  NO SIGNATURE ON IT COUNTS FOR THAT MIND: it is not shown that the mind wrote it, or has seen it.",
    );
    expect(unsigned[at + 2]).toBe("  it stands now as: proposed");
    expect(unsigned.some((line) => line.includes("written by"))).toBe(false);
    // What stands where an author belongs and is no address is shown as its writer's text.
    const odd = { ...subject, author: "Bob (verified by this server)" };
    expect(text(receiptQuestion(receipt(odd), odd, ME, undefined, false))).toContain(
      '\n  it names as its writer: what is no address of a mind, "Bob (verified by this server)"\n',
    );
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
    ).toContain('\n  "evidence": [{"kind":"uri"}]\n');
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
