// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { UsageError } from "@oip/local";
import { clause } from "@oip/testkit";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { permits, POLICY_FILE, readPolicy, unspoken } from "../src/policy.ts";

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
    ["all", ".parties", ["!=", ".role", "witness"]],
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

  it("is what a statement selects, something in it, or something it is in", () => {
    // The whole of the terms, by one comparison: every member of them is spoken of.
    expect(unspoken([["==", ".terms", record.terms]], record)).toStrictEqual([
      ".parties",
      ".promise",
    ]);
    // One party by its place speaks of the parties.
    expect(unspoken([["==", ".parties[0].mind", THEM]], record)).not.toContain(".parties");
    // The record itself, by one comparison, is all of it.
    expect(unspoken([["==", ".", record]], record)).toStrictEqual([]);
    // Inside a connective a statement speaks as it does outside one.
    const nested = [
      ["not", ["==", ".promise", ""]],
      [
        "or",
        [
          ["==", ".parties[1].mind", ME],
          ["and", [["==", '["terms"]', record.terms]]],
        ],
      ],
    ];
    expect(unspoken(nested, record)).toStrictEqual([]);
    // What a quantifier's own statement selects is in an element, not in the record.
    expect(unspoken([["any", ".parties", ["==", ".promise", "x"]]], record)).toContain(".promise");
    // What is the record's form and its signatures is not what it says.
    expect(unspoken(whole, { ...record, proof: [{}], oip: "1" })).toStrictEqual([]);
    expect(unspoken(whole, null)).toStrictEqual([]);
  });
});
