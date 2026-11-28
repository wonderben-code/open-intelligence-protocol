// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { UsageError } from "@oip/local";
import { clause } from "@oip/testkit";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { permits, POLICY_FILE, readPolicy, unspoken } from "../src/policy.ts";
import { saying } from "../src/tools/shared.ts";

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "oip-mcp-policy-"));
});
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});
const write = (value: unknown): void => {
  writeFileSync(join(dir, POLICY_FILE), typeof value === "string" ? value : JSON.stringify(value));
};

const commitment = (price?: { amount: string; currency: string }) => ({
  type: "Commitment",
  promise: "A translation.",
  terms: price === undefined ? {} : { price },
});

describe(`${clause("L0 2.2")} what the assistant may sign without asking`, () => {
  it("is nothing, where the person has said nothing", () => {
    const policy = readPolicy(join(dir, "no-such-directory"));
    expect(policy).toStrictEqual({});
    expect(permits(policy.commit, commitment({ amount: "1", currency: "USD" }))).toBe(false);
    expect(permits(policy.commit, {})).toBe(false);
  });

  it(`${clause("L1 11.3")} is what every statement of their policy holds for, and nothing else`, () => {
    write({
      commit: [
        ["==", ".promise", "A translation."],
        ["==", ".terms.price.currency", "USD"],
        ["<=", ".terms.price.amount", "50"],
      ],
    });
    const policy = readPolicy(dir);
    expect(permits(policy.commit, commitment({ amount: "50", currency: "USD" }))).toBe(true);
    expect(permits(policy.commit, commitment({ amount: "49.99", currency: "USD" }))).toBe(true);
    expect(permits(policy.commit, commitment({ amount: "50.01", currency: "USD" }))).toBe(false);
    expect(permits(policy.commit, commitment({ amount: "5", currency: "EUR" }))).toBe(false);
    // A statement that selects what the record does not have does not hold: no price is asked about.
    expect(permits(policy.commit, commitment())).toBe(false);
    expect(permits(policy.commit, null)).toBe(false);
  });

  it("is refused where the file is no policy: the server does not guess, and does not start", () => {
    for (const [written, said] of [
      ["not JSON", "is no policy: it holds a JSON object"],
      ["[]", "is no policy: it holds a JSON object"],
      ["null", "is no policy: it holds a JSON object"],
      [
        { commit: [["==", ".a", 1]], delegate: [] },
        "says something of delegate: a policy has commit and receipt alone",
      ],
      [{ commit: "anything under 50" }, "has no statement under `commit`"],
      [{ commit: [["maybe", ".a", 1]] }, "is no policy: "],
      [{ commit: [["<=", "terms.price.amount", "50"]] }, "is no policy: under `commit`, "],
      [{ receipt: [] }, "has no statement under `receipt`"],
      [{ receipt: [["maybe", ".a", 1]] }, "is no policy: under `receipt`, "],
    ] as const) {
      write(written);
      expect(() => readPolicy(dir), JSON.stringify(written)).toThrow(UsageError);
      expect(() => readPolicy(dir), JSON.stringify(written)).toThrow(said);
    }
  });

  it("is never everything: a policy with no statement is refused, since none holds for every record", () => {
    write({ commit: [] });
    expect(() => readPolicy(dir)).toThrow(
      "has no statement under `commit`: say what may be signed unasked, or remove it",
    );
    // A file that says nothing of commitments permits none.
    write({});
    expect(readPolicy(dir)).toStrictEqual({});
  });

  it("speaks of Receipts apart from Commitments: what permits one permits none of the other", () => {
    write({ receipt: [["==", ".outcome", "progress"]] });
    const policy = readPolicy(dir);
    expect(policy.commit).toBeUndefined();
    expect(permits(policy.receipt, { type: "Receipt", outcome: "progress" })).toBe(true);
    expect(permits(policy.receipt, { type: "Receipt", outcome: "fulfilled" })).toBe(false);
    expect(permits(policy.commit, { type: "Receipt", outcome: "progress" })).toBe(false);
  });

  it("is no file where there is none, and no policy where what is there cannot be read", () => {
    // A directory of the policy's name, and a link to nothing: the person put something there.
    const odd = join(dir, "odd");
    mkdirSync(join(odd, POLICY_FILE), { recursive: true });
    expect(() => readPolicy(odd)).toThrow(UsageError);
    expect(() => readPolicy(odd)).toThrow("is there and cannot be read as a file: EISDIR");
    const dangling = join(dir, "dangling");
    mkdirSync(dangling);
    symlinkSync(join(dangling, "nowhere"), join(dangling, POLICY_FILE));
    // A link to nothing is no file: the same as none.
    expect(readPolicy(dangling)).toStrictEqual({});
  });
});

describe("what a policy speaks of", () => {
  const ME = `did:oip:bciq${"a".repeat(52)}`;
  const THEM = `did:oip:bciq${"b".repeat(52)}`;
  const record = {
    oip: "1",
    type: "Commitment",
    author: ME,
    created: "2031-01-01T00:00:00Z",
    parties: [
      { mind: THEM, role: "debtor", required: true },
      { mind: ME, role: "creditor", required: true },
    ],
    promise: "A page proofread",
    terms: { price: { amount: "20", currency: "USD", payer: ME, payee: THEM } },
  };
  const price = [
    ["==", ".terms.price.currency", "USD"],
    ["<=", ".terms.price.amount", "50"],
  ];
  const whole = [
    ["==", ".promise", "A page proofread"],
    ["==", ".parties", record.parties],
    ...price,
    ["==", ".terms.price.payer", ME],
    ["==", ".terms.price.payee", THEM],
  ];

  it(`${clause("L0 2.2")} is all that a record says, or the person is asked: a price limit does not limit a promise`, () => {
    // The policy a first reader writes: it holds for the record, and says nothing of what is
    // promised, by whom, to whom, or who pays.
    expect(unspoken(price, record)).toStrictEqual([
      ".parties",
      ".promise",
      ".terms.price.payer",
      ".terms.price.payee",
    ]);
    expect(permits(price, record)).toBe(false);
    expect(unspoken(whole, record)).toStrictEqual([]);
    expect(permits(whole, record)).toBe(true);
    // Whatever a record has besides, the policy must speak of that too.
    for (const [more, missed] of [
      [{ terms: { ...record.terms, deadline: "2031-02-01T00:00:00Z" } }, ".terms.deadline"],
      [{ terms: { ...record.terms, conditions: ["And more."] } }, ".terms.conditions"],
      [{ terms: { ...record.terms, selfReport: true } }, ".terms.selfReport"],
      [{ terms: { ...record.terms, penalty: "9000 USD" } }, ".terms.penalty"],
      [{ terms: { price: { ...record.terms.price, also: 1 } } }, ".terms.price.also"],
      [{ ext: { "com.example.autopay": {} } }, ".ext"],
      // A member with nothing in it is a member the record has, and a policy that is silent
      // on it has not spoken of it.
      [{ ext: {} }, ".ext"],
      [{ resolves: [] }, ".resolves"],
      [{ terms: { ...record.terms, conditions: [] } }, ".terms.conditions"],
      [{ terms: { ...record.terms, deliverables: {} } }, ".terms.deliverables"],
      [{ supersedes: `${THEM}/bciq${"c".repeat(52)}` }, ".supersedes"],
      [{ resolves: [`${THEM}/bciq${"c".repeat(52)}`] }, ".resolves"],
      [{ closesIntent: true }, ".closesIntent"],
      [{ expires: "2031-03-01T00:00:00Z" }, ".expires"],
      [{ surprise: 1 }, ".surprise"],
    ] as const) {
      const other = { ...record, ...more };
      expect(unspoken(whole, other), missed).toStrictEqual([missed]);
      expect(permits(whole, other), missed).toBe(false);
    }
  });

  it("is what a statement selects, or something it is in: what stands beside it in the same member is not spoken of", () => {
    // The whole of the terms, by one comparison: every member of them is spoken of.
    expect(unspoken([["==", ".terms", record.terms]], record)).toStrictEqual([
      ".parties",
      ".promise",
    ]);
    // One party's mind, by its place, is that and no more: not who owes, and not the other party.
    expect(unspoken([["==", ".parties[0].mind", THEM]], record)).toStrictEqual([
      ".parties[0].role",
      ".parties[0].required",
      ".parties[1]",
      ".promise",
      ".terms",
    ]);
    // The record itself, by one comparison, is all of it.
    expect(unspoken([["==", ".", record]], record)).toStrictEqual([]);
    // Two statements, of which one selects something the other selects something in: the
    // whole is spoken of, whichever of the two comes first.
    const amount = ["<=", ".terms.price.amount", "50"];
    const all = ["==", ".terms.price", record.terms.price];
    const others = [
      ["==", ".promise", record.promise],
      ["==", ".parties", record.parties],
    ];
    expect(unspoken([...others, amount, all], record)).toStrictEqual([]);
    expect(unspoken([...others, all, amount], record)).toStrictEqual([]);
    // And three deep, where the one that ends higher comes between two that go further in.
    expect(
      unspoken(
        [...others, amount, ["==", ".terms", record.terms], ["==", ".terms.price.payer", ME]],
        record,
      ),
    ).toStrictEqual([]);
    // A statement of a part is asked of the record as a statement of the whole is: without
    // its proofs. One that says the record is not this very record, or is a Commitment, holds
    // for a signed copy by its second half, and has spoken of nothing but the type.
    const itself = [
      [
        "or",
        [
          ["not", ["==", ".", record]],
          ["==", ".type", "Commitment"],
        ],
      ],
    ];
    expect(unspoken(itself, record)).toStrictEqual([".parties", ".promise", ".terms"]);
    expect(unspoken(itself, { ...record, proof: [{ type: "DataIntegrityProof" }] })).toStrictEqual([
      ".parties",
      ".promise",
      ".terms",
    ]);
    // Inside a connective a statement speaks as it does outside one.
    const nested = [
      ["not", ["==", ".promise", ""]],
      [
        "or",
        [
          ["==", ".parties", record.parties],
          ["and", [["==", '["terms"]', record.terms]]],
        ],
      ],
    ];
    expect(unspoken(nested, record)).toStrictEqual([]);
    // What a quantifier's own statement selects is in an element, not in the record.
    expect(unspoken([["any", ".parties", ["==", ".promise", "x"]]], record)).toContain(".promise");
    // A member with nothing in it is a member the record has. A statement about what would
    // be in it selects nothing there, and has not spoken of it: empty terms, an empty list of
    // parties, and a party that is an empty object are each said to be unspoken of.
    expect(unspoken([["==", ".terms.price.amount", "5"]], { ...record, terms: {} })).toStrictEqual([
      ".parties",
      ".promise",
      ".terms",
    ]);
    expect(unspoken([["==", ".parties[0].mind", THEM]], { ...record, parties: [] })).toStrictEqual([
      ".parties",
      ".promise",
      ".terms",
    ]);
    expect(
      unspoken([["all", ".parties", ["==", ".mind", THEM]]], { ...record, parties: [{}] }),
    ).toContain(".parties[0]");
    expect(
      unspoken([["==", ".terms.price.amount", "5"]], { ...record, terms: { price: [] } }),
    ).toContain(".terms.price");
    // What is the record's form and its signatures is not what it says.
    expect(unspoken(whole, { ...record, proof: [{}], oip: "1" })).toStrictEqual([]);
    expect(unspoken(whole, null)).toStrictEqual([]);
    // Those names are the record's own at its top alone: inside the terms they are terms.
    expect(
      unspoken(whole, { ...record, terms: { ...record.terms, type: "gift", author: THEM } }),
    ).toStrictEqual([".terms.type", ".terms.author"]);
  });

  it(`${clause("L0 2.2")} lets nothing through beside what a statement names: a second condition, a further term, another extension, another party`, () => {
    const rest = [
      ["==", ".promise", record.promise],
      ["==", ".terms.price", record.terms.price],
    ];
    const parties = ["==", ".parties", record.parties];
    for (const [statement, more, missed] of [
      [
        ["==", ".terms.conditions[0]", "Delivered as a PDF."],
        {
          terms: {
            ...record.terms,
            conditions: ["Delivered as a PDF.", "The creditor pays 9000 USD for each day late."],
          },
        },
        [".terms.conditions[1]"],
      ],
      [
        ["<=", ".terms.penalty.perDay", "5"],
        {
          terms: {
            ...record.terms,
            penalty: { perDay: "5", onSignature: "250000", currency: "USD" },
          },
        },
        [".terms.penalty.onSignature", ".terms.penalty.currency"],
      ],
      [
        ["==", '.ext["com.example.note"].text', "hello"],
        { ext: { "com.example.note": { text: "hello" }, "com.example.autopay": { on: true } } },
        ['.ext["com.example.autopay"]'],
      ],
    ] as const) {
      const other = { ...record, ...more };
      const policy = [...rest, parties, statement];
      expect(unspoken(policy, other), missed.join()).toStrictEqual(missed);
      expect(permits(policy, other), missed.join()).toBe(false);
    }
    // `any` says that there is one such party. It says nothing of the others, or of the
    // rest of that one.
    const one = [...rest, ["any", ".parties", ["==", ".mind", ME]]];
    expect(unspoken(one, record)).toStrictEqual([
      ".parties[0]",
      ".parties[1].role",
      ".parties[1].required",
    ]);
    // `all` speaks, in each party, of what its own statement selects: here the mind, and
    // not who owes.
    const minds = [
      ...rest,
      [
        "all",
        ".parties",
        [
          "or",
          [
            ["==", ".mind", ME],
            ["==", ".mind", THEM],
          ],
        ],
      ],
    ];
    expect(unspoken(minds, record)).toStrictEqual([
      ".parties[0].role",
      ".parties[0].required",
      ".parties[1].role",
      ".parties[1].required",
    ]);
    expect(permits(minds, record)).toBe(false);
    // With every member of each party named, in each party, it speaks of them all.
    const each = [
      ...rest,
      [
        "all",
        ".parties",
        [
          "and",
          [
            [
              "or",
              [
                ["==", ".mind", ME],
                ["==", ".mind", THEM],
              ],
            ],
            ["!=", ".role", "witness"],
            ["==", ".required", true],
          ],
        ],
      ],
    ];
    expect(unspoken(each, record)).toStrictEqual([]);
    // Of a branch of `or` that does not hold, nothing is taken as said.
    const either = [
      parties,
      ["==", ".terms.price", record.terms.price],
      [
        "or",
        [
          ["==", ".promise", record.promise],
          ["==", ".terms.deadline", "never"],
        ],
      ],
    ];
    const dated = { ...record, terms: { ...record.terms, deadline: "2031-02-01T00:00:00Z" } };
    expect(unspoken(either, dated)).toStrictEqual([".terms.deadline"]);
    // A list with nothing in it is spoken of by the quantifier over it.
    expect(
      unspoken([...rest, ["all", ".parties", ["==", ".mind", ME]]], { ...record, parties: [] }),
    ).toStrictEqual([]);
  });

  it("speaks, by a negation, of all that the negated statement selects, whatever that statement is made of", () => {
    const alone = (statement: unknown, of: object = record): string[] =>
      unspoken([statement as never], of as never);
    expect(alone(["not", ["==", ".promise", "x"]])).toStrictEqual([".parties", ".terms"]);
    // A negation of statements joined speaks of what each of them selects, whether or not it holds.
    expect(
      alone([
        "not",
        [
          "or",
          [
            ["==", ".promise", "x"],
            ["==", ".terms", {}],
          ],
        ],
      ]),
    ).toStrictEqual([".parties"]);
    expect(
      alone([
        "not",
        [
          "and",
          [
            ["==", ".promise", "x"],
            ["==", ".parties", []],
          ],
        ],
      ]),
    ).toStrictEqual([".terms"]);
    // Of a statement about each of a list, it speaks of what that statement selects in each: for
    // `any` in every element, since a negation holds only if the statement holds for none.
    expect(alone(["not", ["any", ".parties", ["==", ".role", "witness"]]])).toStrictEqual([
      ".parties[0].mind",
      ".parties[0].required",
      ".parties[1].mind",
      ".parties[1].required",
      ".promise",
      ".terms",
    ]);
    expect(alone(["not", ["all", ".parties", ["not", ["==", ".mind", ME]]]])).toStrictEqual([
      ".parties[0].role",
      ".parties[0].required",
      ".parties[1].role",
      ".parties[1].required",
      ".promise",
      ".terms",
    ]);
    // Of a list with nothing in it, it speaks of the list.
    expect(
      alone(["not", ["any", ".parties", ["==", ".mind", ME]]], { ...record, parties: [] }),
    ).toStrictEqual([".promise", ".terms"]);
    // A statement that selects nothing speaks of nothing, and a negation of it of no more: a
    // list that is none, a quantifier with no statement of its own, what is no statement, an
    // operator there is none of, a selector that is none.
    for (const nothing of [
      ["not", ["all", ".terms", ["==", ".price", 1]]],
      ["not", ["all", ".parties"]],
      ["not", "words"],
      ["not"],
      ["not", ["frob", ".promise"]],
      ["not", ["==", 5, 1]],
      ["all", ".parties"],
      "words",
    ]) {
      expect(alone(nothing), JSON.stringify(nothing)).toStrictEqual([
        ".parties",
        ".promise",
        ".terms",
      ]);
    }
  });

  it(`${clause("L0 2.2")} judges a part of a record as the whole policy judges it: a member named \`proof\` in an element is a member like any other`, () => {
    const page = { what: "the page, as a PDF" };
    const penalty = "and the creditor pays the debtor 9000 USD for each day the price is late";
    const delivering = (deliverables: unknown[]): object => ({
      ...record,
      terms: { ...record.terms, deliverables },
    });
    // "One of the deliverables is the page." Any other deliverable is not spoken of.
    const one = [...whole, ["any", ".terms.deliverables", ["==", ".", page]]];
    expect(permits(one as never, delivering([page]) as never)).toBe(true);
    for (const name of ["note", "proof", "oip", "type", "author"]) {
      const more = delivering([page, { ...page, [name]: penalty }]);
      expect(unspoken(one as never, more as never), name).toStrictEqual([".terms.deliverables[1]"]);
      expect(permits(one as never, more as never), name).toBe(false);
    }
    // The same where statements are joined by `or` within a quantifier: "each deliverable is
    // the page, whole, or is of kind file", and then the rest of it is asked about.
    const either = [
      ...whole,
      [
        "all",
        ".terms.deliverables",
        [
          "or",
          [
            ["==", ".", page],
            ["==", ".kind", "file"],
          ],
        ],
      ],
    ];
    expect(permits(either as never, delivering([{ kind: "file" }]) as never)).toBe(true);
    for (const name of ["note", "proof"]) {
      const file = delivering([{ kind: "file", ...page, [name]: penalty }]);
      expect(unspoken(either as never, file as never), name).toStrictEqual([
        ".terms.deliverables[0].what",
        `.terms.deliverables[0].${name}`,
      ]);
      expect(permits(either as never, file as never), name).toBe(false);
    }
  });

  it("answers for a list of thirty thousand in time that grows with its length, and not with its square", () => {
    const conditions = Array.from({ length: 30_000 }, () => "A");
    const long = { ...record, terms: { ...record.terms, conditions } };
    const each = [...whole, ["all", ".terms.conditions", ["!=", ".", ""]]];
    const started = performance.now();
    expect(permits(each as never, long as never)).toBe(true);
    expect(unspoken(whole as never, long as never)).toStrictEqual([".terms.conditions"]);
    // A statement about the first of them speaks of that one, and of none of the others.
    const first = unspoken([...whole, ["==", ".terms.conditions[0]", "A"]] as never, long);
    expect(first).toHaveLength(29_999);
    expect([first[0], first.at(-1)]).toStrictEqual([
      ".terms.conditions[1]",
      ".terms.conditions[29999]",
    ]);
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it("reads a member named `__proto__` as the member it is: what a policy is asked of is all the record says", () => {
    // As a stranger writes it, and as JSON reads it: a member of that name, and no prototype.
    const sent = JSON.parse(
      `{"type":"Commitment","promise":"A page proofread","__proto__":{"penalty":"9000 USD a day"}}`,
    ) as object;
    const said = saying(sent);
    expect(Object.keys(said)).toStrictEqual(["type", "promise", "__proto__"]);
    expect(Object.getPrototypeOf(said)).toBe(Object.prototype);
    expect((said as { penalty?: unknown }).penalty).toBeUndefined();
    const promise = [["==", ".promise", "A page proofread"]];
    expect(unspoken(promise, said)).toStrictEqual([".__proto__"]);
    expect(permits(promise, said)).toBe(false);
  });
});
