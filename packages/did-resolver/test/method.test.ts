// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** The `did:oip` method document says what the specification and its vectors say. */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { clause } from "@oip/testkit";
import { describe, expect, it } from "vitest";

const read = (path: string): string =>
  readFileSync(fileURLToPath(new URL(`../../../${path}`, import.meta.url)), "utf8");

const method = read("docs/did-method.md");
const vectors = JSON.parse(read("spec/test-vectors/vectors.json")) as {
  cases: Record<string, Record<string, unknown>>;
};

/** The JSON blocks of the document that say which value of the vectors they show. */
const shown = [...method.matchAll(/<!-- vector: (\w+)\.(\w+) -->\n\n```json\n([\s\S]*?)\n```/gu)];

describe("the did:oip method document", () => {
  it(`${clause("L1 5.2")} shows documents that are the vectors' own, member for member`, () => {
    expect(shown.map(([, name, member]) => `${name ?? ""}.${member ?? ""}`)).toStrictEqual([
      "did_document_amina_at_genesis.didDocument",
      "did_document_amina_at_genesis.didDocumentMetadata",
    ]);
    for (const [, name = "", member = "", text = ""] of shown) {
      expect(JSON.parse(text), `${name}.${member}`).toStrictEqual(vectors.cases[name]?.[member]);
    }
  });

  it(`${clause("core 6.1", "core 3.2")} gives the grammar of an address as the core specification has it`, () => {
    const core = read("spec/core.md");
    const [, grammar = ""] = /```abnf\n([\s\S]*?)\n```/u.exec(method) ?? [];
    const rules = grammar.split("\n").map((line) => line.replace(/\s+/gu, " ").trim());
    expect(rules).toHaveLength(4);
    const theirs = core.split("\n").map((line) => line.replace(/\s+/gu, " ").trim());
    // The address itself is named `mind-address` there. The other three rules are the same text,
    // but for a comment of the last.
    expect(rules[0]).toBe('oip-did = "did:oip:" content-id');
    expect(theirs).toContain('mind-address = "did:oip:" content-id');
    for (const rule of rules.slice(1)) {
      expect(
        theirs.some((line) => line.startsWith(rule)),
        rule,
      ).toBe(true);
    }
    // The pattern, and an example that matches it.
    const [, pattern = ""] = /matches `(\^bciq[^`]+)`/u.exec(method) ?? [];
    expect(core).toContain(`MUST match \`${pattern}\``);
    const [, example = ""] = /```text\n(did:oip:\w+)\n```/u.exec(method) ?? [];
    expect(example.slice("did:oip:".length)).toMatch(new RegExp(pattern, "u"));
  });

  it("holds an entry for the registry that is JSON, and names the method", () => {
    const [, entry = ""] =
      /## 9\. The registry entry[\s\S]*?```json\n([\s\S]*?)\n```/u.exec(method) ?? [];
    expect(JSON.parse(entry)).toMatchObject({ name: "oip", status: "registered" });
  });
});
