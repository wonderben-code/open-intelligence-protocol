// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * A small MCP server with one tool, `count_words`. It is the server that
 * the guide "bridge MCP and A2A" bridges: something to call that needs no
 * account, no network and no key.
 */

import { fromJsonSchema, McpServer, type McpServerFactory } from "@modelcontextprotocol/server";

/** How many words a text has: runs of characters with white space between them. */
export function countWords(text: string): number {
  return text.split(/\s+/u).filter((word) => word !== "").length;
}

/** The server: one tool, which counts the words of a text. */
export const factory: McpServerFactory = () => {
  const server = new McpServer(
    { name: "word-counter", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  server.registerTool(
    "count_words",
    {
      description: "Counts the words of a text.",
      inputSchema: fromJsonSchema<{ text: string }>({
        type: "object",
        properties: { text: { type: "string" } },
        required: ["text"],
      }),
    },
    ({ text }) => {
      const words = countWords(text);
      return {
        content: [{ type: "text", text: `${String(words)} ${words === 1 ? "word" : "words"}` }],
        structuredContent: { words },
      };
    },
  );
  return server;
};
