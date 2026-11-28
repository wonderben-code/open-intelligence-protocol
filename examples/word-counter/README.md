# The word counter

A small [MCP](https://modelcontextprotocol.io/) server with one tool, `count_words`, which says how many words a text has.

It is here to be bridged. The guide [Bridge MCP and A2A](../../docs/guides/recipes/bridge-mcp-and-a2a.md) makes it a mind with [`oip-bridge-mcp`](../../packages/bridge-mcp/README.md), and another mind then asks it for its tool. It needs no account, no network and no key.

```sh
node examples/word-counter/src/bin.ts
```

It speaks MCP over its standard streams, as a server that is a command does, until its input ends.
