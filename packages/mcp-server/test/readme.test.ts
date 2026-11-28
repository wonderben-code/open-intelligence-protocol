// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** The README says what is so: its snippets work, its tables name what there is, and its policy does what it says. */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { JsonObject } from "@oip/core";
import { repoRoot } from "@oip/testkit";
import { describe, expect, it } from "vitest";

import { ANSWER_SECONDS } from "../src/confirm.ts";
import * as server from "../src/index.ts";
import { permits, POLICY_FILE, readPolicy, TOOLS } from "../src/index.ts";
import { MAX_LABEL, MAX_QUESTION, MAX_VALUE, MAX_WORDS } from "../src/question.ts";
import { READINGS_FILE } from "../src/readings.ts";
import { MAX_ONE_PACKET } from "../src/tools/packets.ts";
import { MAX_CHARACTERS, MAX_NAME } from "../src/untrusted.ts";

const directory = join(repoRoot, "packages", "mcp-server");
const readme = readFileSync(join(directory, "README.md"), "utf8");
const manifest = JSON.parse(readFileSync(join(directory, "package.json"), "utf8")) as {
  bin: Record<string, string>;
};

/** The code block that follows a marker, as `<!-- host: other -->`. */
function after(marker: string, language: string): string {
  const [, rest = ""] = readme.split(`<!-- ${marker} -->`);
  const [, block = ""] =
    new RegExp(`\`\`\`${language}\\n([\\s\\S]*?)\\n\`\`\``, "u").exec(rest) ?? [];
  return block;
}

/** The rows of the table under a heading, each as its cells. */
function table(heading: string): string[][] {
  const [, rest = ""] = readme.split(`\n${heading}\n`);
  const [section = ""] = rest.split("\n## ");
  return section
    .split("\n")
    .filter((line) => line.startsWith("| `"))
    .map((line) =>
      line
        .split("|")
        .slice(1, -1)
        .map((cell) => cell.trim()),
    );
}

describe("the README", () => {
  it("configures a host with a command that is the program, and options the program has", () => {
    const program = manifest.bin["oip-mcp"]?.replace(/^\.\//u, "");
    expect(program).toBe("dist/bin.js");
    for (const marker of ["host: claude-desktop", "host: other"]) {
      const { mcpServers } = JSON.parse(after(marker, "json")) as {
        mcpServers: Record<
          string,
          { command: string; args: string[]; env?: Record<string, string> }
        >;
      };
      expect(Object.keys(mcpServers)).toStrictEqual(["oip"]);
      const { command, args, env = {} } = mcpServers["oip"] ?? { command: "", args: [] };
      expect(command).toBe("node");
      const [path = "", ...options] = args;
      expect(path.endsWith(`/packages/mcp-server/${String(program)}`)).toBe(true);
      // What follows the program is `--dir` and a directory, or nothing.
      expect(options.length === 0 || (options.length === 2 && options[0] === "--dir")).toBe(true);
      for (const name of Object.keys(env)) expect(["OIP_DIR", "OIP_PASSPHRASE"]).toContain(name);
    }
    expect(readme).toContain(
      "claude mcp add oip -- node /path/to/open-intelligence-protocol/packages/mcp-server/dist/bin.js",
    );
  });

  it("gives no example of a policy, here, in the help or in the source, that signs the same deal with the roles turned round", () => {
    const me = `did:oip:bciq${"a".repeat(52)}`;
    const them = `did:oip:bciq${"b".repeat(52)}`;
    const written = { out: "" };
    server.main(
      ["--help"],
      {
        env: {},
        stdout: { write: (text) => (written.out += text) },
        stderr: { write: () => undefined },
        once: () => undefined,
      },
      () => ({ close: () => Promise.resolve() }),
    );
    const source = readFileSync(join(directory, "src", "policy.ts"), "utf8");
    /** The first JSON object in a text that has a member `commit`, with the addresses put in. */
    const exampleIn = (text: string, mine: string, theirs: string): JsonObject => {
      const inline = text.indexOf('{ "commit"');
      const from = inline === -1 ? text.indexOf("{\n") : inline;
      let depth = 0;
      for (let at = from; at < text.length; at++) {
        if (text[at] === "{") depth += 1;
        if (text[at] === "}" && --depth === 0) {
          return JSON.parse(
            text
              .slice(from, at + 1)
              .replaceAll(mine, me)
              .replaceAll(theirs, them),
          ) as JsonObject;
        }
      }
      throw new Error("no example of a policy is there");
    };
    const examples: Record<string, JsonObject> = {
      "the README": JSON.parse(after("policy", "json")) as JsonObject,
      "the help": exampleIn(written.out, "<you>", "<them>"),
      // The comment's lines begin with ` * `.
      "the source": exampleIn(
        source
          .slice(source.indexOf("```json"), source.indexOf("```", source.indexOf("```json") + 7))
          .replace(/^ \* ?/gmu, ""),
        "did:oip:…me",
        "did:oip:…them",
      ),
    };
    for (const [where, example] of Object.entries(examples)) {
      const commit = example["commit"] as JsonObject[];
      const promise = (commit[0] as unknown as [string, string, string])[2];
      const deal = (debtor: string, creditor: string, more: object = {}): JsonObject => ({
        type: "Commitment",
        author: me,
        parties: [
          { mind: debtor, role: "debtor", required: true, ...more },
          { mind: creditor, role: "creditor", required: true },
        ],
        promise,
        terms: { price: { amount: "50", currency: "USD", payer: me, payee: them } },
      });
      // As it is meant: they owe, and I pay.
      expect(permits(commit, deal(them, me)), where).toBe(true);
      // I owe what they promised, and pay for it as well.
      expect(permits(commit, deal(me, them)), where).toBe(false);
      expect(permits(commit, deal(them, me, { note: "and more" })), where).toBe(false);
    }
  });

  it("says what the program takes, as the program's own help does", () => {
    const written = { out: "" };
    server.main(
      ["--help"],
      {
        env: {},
        stdout: { write: (text) => (written.out += text) },
        stderr: { write: () => undefined },
        once: () => undefined,
      },
      () => ({ close: () => Promise.resolve() }),
    );
    const settings = table("### What the program takes").map(([name = ""]) =>
      name.replace(/`/gu, "").replace(" <path>", ""),
    );
    expect(settings).toStrictEqual(["--dir", "OIP_DIR", "OIP_PASSPHRASE", "--help", "--version"]);
    for (const setting of settings) expect(written.out).toContain(setting);
  });

  it("lists the nine tools in the order a host is given them, and says which ask the person", () => {
    const rows = table("## The tools");
    expect(rows.map(([name = ""]) => name.replace(/`/gu, ""))).toStrictEqual(
      TOOLS.map(({ name }) => name),
    );
    for (const [name = "", , asks = ""] of rows) {
      const tool = TOOLS.find((one) => `\`${one.name}\`` === name);
      const confirmed = tool?.name === "oip_commit" || tool?.name === "oip_receipt";
      expect(asks.startsWith("yes"), name).toBe(confirmed);
      // What is asked about is said to be in the tool's own description too.
      expect((tool?.description ?? "").includes("asks them to confirm"), name).toBe(confirmed);
    }
  });

  it("shows a policy that is one, and that permits what it is said to", () => {
    const dir = mkdtempSync(join(tmpdir(), "oip-mcp-readme-"));
    try {
      writeFileSync(join(dir, POLICY_FILE), after("policy", "json"));
      const policy = readPolicy(dir);
      const me = `did:oip:bciq${"a".repeat(52)}`;
      const them = `did:oip:bciq${"b".repeat(52)}`;
      const price = { amount: "50", currency: "USD", payer: me, payee: them };
      const deal = (more: object = {}): JsonObject => ({
        type: "Commitment",
        author: me,
        parties: [
          { mind: them, role: "debtor", required: true },
          { mind: me, role: "creditor", required: true },
        ],
        promise: "One page translated, Swahili to English.",
        terms: { price },
        ...more,
      });
      // That promise, between those two, at up to 50 USD, paid by the one to the other.
      expect(permits(policy.commit, deal())).toBe(true);
      // And anything else is asked about, as the README says.
      for (const [other, what] of [
        [{ promise: "The car, handed over." }, "another promise"],
        [
          {
            parties: [
              { mind: me, role: "debtor", required: true },
              { mind: them, role: "creditor", required: true },
            ],
          },
          "the roles turned round",
        ],
        [
          {
            parties: [
              ...(deal()["parties"] as JsonObject[]),
              { mind: me.replace("a", "c"), role: "witness" },
            ],
          },
          "a third party",
        ],
        [
          {
            parties: [
              { mind: them, role: "debtor", required: true, note: "and pays 9000 USD a day late" },
              { mind: me, role: "creditor", required: true },
            ],
          },
          "a member of a party that the policy does not give",
        ],
        [{ terms: { price: { ...price, currency: "EUR" } } }, "another currency"],
        [{ terms: { price: { ...price, amount: "50.01" } } }, "a higher amount"],
        [{ terms: {} }, "no price at all"],
        [{ terms: { price, deadline: "2031-01-31T12:00:00Z" } }, "a deadline"],
        [{ terms: { price, conditions: ["And more."] } }, "a condition"],
        [{ ext: { "com.example.more": {} } }, "any other member"],
      ] as const) {
        expect(permits(policy.commit, deal(other)), what).toBe(false);
      }
      const report = (more: object = {}): JsonObject => ({
        type: "Receipt",
        author: me,
        about: `${them}/bciq${"c".repeat(52)}`,
        outcome: "progress",
        ...more,
      });
      expect(permits(policy.receipt, report())).toBe(true);
      expect(permits(policy.receipt, report({ outcome: "fulfilled" }))).toBe(false);
      expect(permits(policy.receipt, report({ statement: "And more." }))).toBe(false);
      expect(permits(policy.receipt, report({ about: `${them}/bciq${"d".repeat(52)}` }))).toBe(
        false,
      );
      // A statement that speaks of a member without limiting it lets any such member through.
      const any = [["!=", ".promise", ""], ...(policy.commit ?? []).slice(1)];
      expect(permits(any, deal({ promise: "Anything." }))).toBe(true);
      // The numbers the text gives are the server's.
      // The five limits of a question, and the room of one packet and of one piece of it.
      const number = (n: number): string => n.toLocaleString("en-GB");
      expect(readme).toContain(
        `where the promise, or an Offer's summary of its terms, is longer than ${number(MAX_WORDS)} characters; where a line of any other member is longer than ${number(MAX_VALUE)} once the member has been taken apart; where the name of a member is longer than ${number(MAX_NAME)}; where a role or a currency is longer than ${number(MAX_LABEL)}; or where the whole question is longer than ${number(MAX_QUESTION)}.`,
      );
      expect(readme).toContain(
        `in a result with four times the room, ${number(MAX_ONE_PACKET)} characters`,
      );
      expect(MAX_ONE_PACKET).toBe(4 * MAX_CHARACTERS);
      expect(readme).toContain(
        `A piece is as much of the text as takes ${number(MAX_ONE_PACKET)} characters where it is written in the result`,
      );
      expect(readme).toContain(`(\`${READINGS_FILE}\`)`);
      expect(readme).toContain(
        `room for ${MAX_CHARACTERS.toLocaleString("en-GB")} characters of other parties' words`,
      );
      expect(ANSWER_SECONDS).toBe(600);
      expect(readme).toContain("A question stands for ten minutes.");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("shows a result as the server gives one: the notice, and another's words under `untrusted`", () => {
    const [, example = ""] = /## The tools[\s\S]*?```json\n([\s\S]*?)\n```/u.exec(readme) ?? [];
    const shown = JSON.parse(example) as { notice: string; packets: Record<string, unknown>[] };
    expect(server.NOTICE.startsWith(shown.notice.replace(/ …$/u, ""))).toBe(true);
    expect(Object.keys(shown.packets[0] ?? {})).toStrictEqual([
      "packet",
      "from",
      "receivedAt",
      "sealed",
      "untrusted",
    ]);
  });

  it("names only things the package exports, and every one of them", () => {
    const named = table("## What it exports").flatMap(([names = ""]) =>
      [...names.matchAll(/`([A-Za-z_]+)`/gu)].map(([, name = ""]) => name),
    );
    const values = Object.keys(server);
    for (const value of values) expect(named, value).toContain(value);
    // What is named besides is a type, which leaves nothing in the module to see.
    expect(named.filter((name) => !values.includes(name)).sort()).toStrictEqual(
      [
        "Asking",
        "Confirming",
        "Given",
        "Host",
        "Limits",
        "Policy",
        "Question",
        "Reading",
        "Room",
        "Said",
        "Serve",
        "ServerOptions",
        "Tool",
        "Untrusted",
      ].sort(),
    );
    expect(new Set(named).size).toBe(named.length);
  });

  it("shows a program that uses what the package has", () => {
    const [, example = ""] = /```ts\n([\s\S]*?)\n```/u.exec(readme) ?? [];
    const [, imported = ""] = /import \{([^}]*)\} from "@oip\/mcp-server";/u.exec(example) ?? [];
    expect(imported.split(",").map((name) => name.trim())).toStrictEqual([
      "readPolicy",
      "serverFactory",
      "Work",
    ]);
    expect(typeof server.readPolicy).toBe("function");
    expect(typeof server.serverFactory).toBe("function");
    expect(typeof server.Work).toBe("function");
  });
});
