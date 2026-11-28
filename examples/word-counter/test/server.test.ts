// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** The word counter, asked as the gateway asks an MCP server: in this process, and as a command. */

import { fileURLToPath } from "node:url";

import { createMcpHandler } from "@modelcontextprotocol/server";
import { connector, NONE } from "@oip/bridge-mcp";
import { describe, expect, it } from "vitest";

import { countWords, factory } from "../src/index.ts";

const connect = connector({
  version: "0.0.0",
  stderr: "ignore",
  // A request to the server's URL is handed to the server in this process.
  fetch: (input, init = {}) =>
    createMcpHandler(factory).fetch(
      new Request(input instanceof Request ? input.url : String(input), init),
    ),
});

describe("the word counter", () => {
  it("counts runs of characters with white space between them", () => {
    expect(countWords("")).toBe(0);
    expect(countWords("   ")).toBe(0);
    expect(countWords("one")).toBe(1);
    expect(countWords("  The lease,\n in\tEnglish. ")).toBe(4);
  });

  it("lists one tool and answers a call, as text and as data", async () => {
    const server = await connect({ kind: "http", url: "https://tools.example/mcp" }, NONE);
    try {
      expect(server.name).toBe("word-counter");
      const tools = await server.tools();
      expect(tools).toHaveLength(1);
      expect(tools).toMatchObject([
        { name: "count_words", description: "Counts the words of a text." },
      ]);
      expect(await server.call("count_words", { text: "A lease in English." })).toMatchObject({
        content: [{ type: "text", text: "4 words" }],
        structuredContent: { words: 4 },
      });
      expect(await server.call("count_words", { text: "Lease." })).toMatchObject({
        content: [{ type: "text", text: "1 word" }],
      });
    } finally {
      await server.close();
    }
  });

  it("runs as a command, as the guide starts it", async () => {
    const server = await connect(
      {
        kind: "stdio",
        label: "words",
        command: process.execPath,
        args: [fileURLToPath(new URL("../src/bin.ts", import.meta.url))],
      },
      NONE,
    );
    try {
      expect(await server.call("count_words", { text: "one two three" })).toMatchObject({
        structuredContent: { words: 3 },
      });
    } finally {
      await server.close();
    }
  });
});
