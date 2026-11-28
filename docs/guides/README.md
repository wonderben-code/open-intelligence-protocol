# Guides

How to use the Open Intelligence Protocol's reference implementation. The [specification](../../spec/README.md) says what the protocol is. These say how to work with it.

| Guide                                                           | What it is for                                                                                                    |
| --------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| [Quickstart](quickstart.md)                                     | Ten minutes, on your own machine: two minds, a message between them, and a promise both have signed               |
| [Concepts](concepts.md)                                         | The ideas the other guides use, each defined once: a mind, a record, the services, a promise, acting for another  |
| [Recipe: make a Commitment](recipes/make-a-commitment.md)       | A whole deal: an Intent, an Offer that answers it, a Commitment both sign, and the Receipts that settle it        |
| [Recipe: delegate to an agent](recipes/delegate-to-an-agent.md) | A firm lets its agent make Offers within a limit, a customer checks one, and the firm takes the delegation back   |
| [Recipe: form a collective](recipes/form-a-collective.md)       | Three founders make a mind that acts by any two of them, and two of them speak in its name                        |
| [Recipe: bridge MCP and A2A](recipes/bridge-mcp-and-a2a.md)     | A gateway gives an MCP server a mind, another mind asks it for its tool, and the same for an A2A agent            |
| [Containers](containers.md)                                     | The images of the resolver, the host and the indexer, and a stack of all three for one machine                    |
| [Operating the services](operating.md)                          | For whoever runs a resolver, a host or an indexer for others: what to decide, what to watch, backups and upgrades |
| [The security model](security-model.md)                         | What the protocol lets you rely on, what it does not, and what is yours to protect                                |

Where a guide gives commands to type, [`scripts/check-guides.ts`](../../scripts/check-guides.ts) runs them as they stand, in a home directory that holds nothing, and CI fails if one of them fails or does not print what the guide says. A guide marks the blocks it wants run:

- `<!-- guide: network -->` before the block that starts the network on this machine;
- `<!-- guide: run -->` before a block of commands;
- `<!-- guide: fails -->` before a block whose last command is to end with something other than 0, as a verification that says no;
- `<!-- guide: service -->` before a block that is started and left running beside what follows, as a reader leaves a program running in a terminal of its own;
- `<!-- guide: until "text" -->` before a block that is run again, a second apart, until it prints the text: for what such a program does in its own time;
- `<!-- guide: expect "text" -->` after any of them, for what that block prints.

The [`did:oip` method](../did-method.md) describes a mind's address as a DID method, in the form the W3C registry asks for, for implementers of DID tooling.

Each package has a README of its own, with a reference of what it exports. The decisions behind the design are in [docs/adr](../adr/README.md), and what each part defends against is in [docs/threat-models](../threat-models/README.md).
