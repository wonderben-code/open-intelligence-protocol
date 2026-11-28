# Guides

How to use the Open Intelligence Protocol's reference implementation. The [specification](../../spec/README.md) says what the protocol is. These say how to work with it.

| Guide                       | What it is for                                                                                                   |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| [Quickstart](quickstart.md) | Ten minutes, on your own machine: two minds, a message between them, and a promise both have signed              |
| [Concepts](concepts.md)     | The ideas the other guides use, each defined once: a mind, a record, the services, a promise, acting for another |
| [Containers](containers.md) | The images of the resolver, the host and the indexer, and a stack of all three for one machine                   |

Where a guide gives commands to type, [`scripts/check-guides.ts`](../../scripts/check-guides.ts) runs them as they stand, in a home directory that holds nothing, and CI fails if one of them fails or does not print what the guide says. A guide marks the blocks it wants run:

- `<!-- guide: network -->` before the block that starts the network on this machine;
- `<!-- guide: run -->` before a block of commands;
- `<!-- guide: expect "text" -->` after it, for what that block prints.

Each package has a README of its own, with a reference of what it exports. The decisions behind the design are in [docs/adr](../adr/README.md), and what each part defends against is in [docs/threat-models](../threat-models/README.md).
