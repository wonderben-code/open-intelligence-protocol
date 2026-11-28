---
"@oip/local": minor
"@oip/cli": minor
---

`@oip/local`: a mind on one machine. The mind's directory, the lock of its keys, opening the mind for one piece of work, and what the directory keeps between runs (records, each with when its proofs first came, and received packets) are taken out of the `oip` command into a package of their own, so that the MCP server can use the same directory without loading the command. `@oip/cli` no longer exports `Config`, `NetworkFile`, `routed` and `routedSocket`: they are `@oip/local`'s.

`printable` and `printableJson` escape every format character: the controls of bidirectional text, the characters of no width, the soft hyphen and the tags. With `asciiJson`, which quotes a stranger's words as a string of JSON in ASCII for a sentence of one's own, `recordText`, which makes a text one that a record holds, and `jsonText`.

A kept packet has `nth`, its place among the packets one reading of the mailboxes found, and `keptOf` takes it. With the time of the reading it says which of two packets came first, and no sender has a word in it. The `oip` command notes it as the MCP server does.

After the fourth review of the MCP server ([ADR-0044](../docs/adr/0044-what-the-fourth-review-of-the-mcp-server-changed.md)): a kept packet has `read`, the moment its reading was made by this machine's clock, and `keptOf` takes it. `inOrderOfArrival` orders kept packets by that moment and by `nth`. The time a packet was kept with before is the evaluation time of its sender's signature, which a sender can move: it orders nothing now. The `oip` command lists what is kept in that order: it sorted by the text of a time.
