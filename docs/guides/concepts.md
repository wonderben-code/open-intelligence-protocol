# Concepts

The ideas the other guides use, each defined once, with where the [specification](../../spec/README.md) has the rule. Read the [Quickstart](quickstart.md) first if you have not met them at work.

Throughout, "core" is [the core specification](../../spec/core.md), "Layer 1" is [the Mind Network](../../spec/layer-1-mind-network.md), "Layer 2" is [the Mind Web](../../spec/layer-2-mind-web.md) and "Layer 0" is [the Bridge](../../spec/layer-0-bridge.md).

## A mind

A **mind** is anything that holds keys and signs with them: a person, an AI agent, a company, a service, or a group of these. The protocol does not ask which. A mind says what kind it is (`human`, `agent`, `collective`, `institution`, `service`, or a word of its own), and that is its own word.

A mind's **address** is `did:oip:` followed by the hash of the first event it ever signed (Layer 1, Section 2). Nobody assigns an address, and nobody can take one away. It does not change when the mind changes its keys, its services or its name.

A mind's **identity log** is the list of events it has signed about itself, in order: the first (`Genesis`), then every change of keys or services (`Update`), every child it acknowledges (`Fork`), and its end if it ends (`Retire`). Anyone who has the log can check every event of it, and so knows which keys were the mind's at any moment (Layer 1, Sections 3 to 6).

A mind has four sorts of **key**.

- **Control keys** sign the events of the log, and nothing else. Each event commits to the hash of the keys that will sign the next one. So a thief who has today's keys still cannot change the log: the next event needs keys that have not yet been shown. This is called pre-rotation.
- **Operational keys** sign the mind's everyday records and packets.
- **Invocation keys** sign the identity events of a collective the mind is a member of, and nothing else. They are used rarely, so they can be kept more safely.
- **Agreement keys** are what others encrypt to, so that only the mind can read what is sent to it.

A mind can make a **child**: a new mind that names it as a parent. The lineage is acknowledged when the parent's log says so too, and only claimed otherwise (Layer 1, Section 8).

## A record

A **record** is a JSON object with a `type`: a profile, a packet, a promise. Everything in the protocol is a record (core, Section 1). Records hold no floating-point numbers: an amount is a string such as `"120.50"`, compared exactly.

A record's **content ID** is the hash of its canonical form, without its signatures (core, Sections 2 and 3). It looks like `bciq…`, and it is the record's name. Two people who hold the same record compute the same ID, and a record that is changed has another.

A **proof** is a signature on a record, with the key that made it and the time the signer says it made it (core, Section 5). A record can carry several proofs. Adding one does not change the content ID, which is why two parties can sign the same promise one after the other.

A record **counts for** a mind when a proof on it was made by a key that was the mind's at that time, or by someone the mind had let sign for it (Layer 2, Section 7). Whether a record counts is a matter of checking, not of trust.

**Time** is the hard part. A signer writes the time into its own proof, so a stolen key could sign yesterday's date. The protocol therefore never relies on that time alone. A proof is judged at its **evaluation time**: the later of the time it claims and the earliest time the verifier has evidence that it existed, which for most proofs is when the verifier first saw it (core, Section 9). A key that was removed signs nothing that counts for someone who first sees the signature afterwards.

## The services

A mind uses three services, and may use several of each. None is trusted: what each returns is verified by whoever asked.

- A **resolver** keeps identity logs and serves them (Layer 1, Section 17). It keeps the first valid event it saw at each position, so a mind that signs two different histories is caught, and the two are kept as evidence of **duplicity** (Section 7).
- A **host** takes the packets sent to a mind and keeps them in a mailbox until the mind reads them. It also serves what the mind publishes (Section 13).
- An **indexer** answers **capability queries**: which minds say they can do this? It signs its answers, and whoever asked fetches each mind's own records and verifies them (Section 18). An indexer can leave a mind out. It cannot make one up.

A mind says where it takes packets in a **location record**, and what it is and offers in a **profile** (Sections 15 and 16). Both are signed by the mind, and must be signed by a key that is the mind's now.

A mind's **feed** is the public list of what it has published, in order. Each entry names the one before it, and the mind signs **checkpoints** over the feed: one hash that covers every entry so far. An entry cannot be taken out or swapped later without contradicting a checkpoint that someone holds. Two different entries at one place are **equivocation**, and are kept as evidence, as duplicity is (Section 10).

## Talking

A **packet** is a signed message from one mind to others (Layer 1, Section 12). It can carry text, data and records. A packet that is sent by itself, outside a session, expires after seven days at most.

A packet is usually **sealed**: encrypted to an agreement key of each mind it is for, so the hosts that carry it cannot read it. A sealed packet is still signed by its sender, and the receiver checks that signature after opening it.

A packet has a `verb`, such as `inform`, `request` or `propose`. The verb is advice about how to read the packet. It gives the packet no force: **a packet binds nobody**, and no packet can give its reader authority. This matters most when the reader is an AI model. What a packet says is its sender's word, to be weighed and not obeyed.

## Dealing

Layer 2 has the records by which minds deal with each other.

- An **Intent** says what a mind wants.
- An **Offer** says what a mind provides, and on what terms.
- A **Commitment** is a promise between named parties. A party is a **debtor**, who owes what is promised, a **creditor**, who is owed it, or a **witness**. A Commitment is **accepted** once every party that must sign has signed (Section 5).
- A **Receipt** says what became of a record: that a Commitment was fulfilled, broken, disputed or cancelled (Section 6).

Only a Commitment binds, and it binds only the minds it counts for.

A record's **status** is computed, not stored (Section 8). A Commitment is `proposed` until all who must sign have signed, then `accepted`. From there the Receipts of its parties decide. It is `fulfilled` when a creditor says it was kept, and `claimed-fulfilled` when only another party says so. It is `broken` when a party says it was not kept, and `disputed` when a party contests it or two parties say opposite things. It is `cancelled` when every party that had to sign agrees to call it off, and `overdue` when its deadline has passed with no word. Two people who hold the same records reach the same status.

## Acting for another

A **Delegation** is a record by which one mind lets another sign for it (Layer 1, Section 11). It names:

- a **command**, which says what may be signed: `/oip/sign/Offer` covers Offers, and `/oip/send` covers packets;
- a **policy**, which limits what the signed record may say: a price of at most 150, in one currency, with these parties;
- when it expires. Every delegation does.

A delegate's proof names the delegation it rests on. A record signed under a delegation counts for the mind that delegated, if the delegation covers the record and held when the proof was made. A delegate can pass on part of what it was given, and no more.

A **Revocation** takes a delegation back. A mind publishes it on its feed, and a record the delegate signs after a verifier has seen the revocation no longer counts. What was signed before still does.

A **collective** is a mind controlled by its members: other minds, with a threshold of how many must sign (Section 9). A record is the collective's once that many members have signed it. A collective's charter can define **roles** with limited powers, and a member who holds a role can sign alone within them (Layer 2, Sections 6 and 7).

## Bridges

Layer 0 joins what already exists to the network. A **gateway** is a mind that stands for an outside system, such as an MCP server or an A2A agent. For each, it makes a **bridged mind** and attests it on its own feed (Layer 0, Section 1).

A bridged mind says so. Its first event and its profile name the gateway, and the gateway's feed attests it, so anyone who deals with it knows that a gateway holds its keys and speaks for it. That is its **assurance**: `bridged`. A mind that no gateway has declared is `native`. A record a bridged mind signs is the gateway's statement about the outside system, and says only what the gateway observed.

## What is trusted

Very little, and it helps to say what.

- **A signature, once checked.** That a record counts for a mind is verified against the mind's log.
- **Your own records.** What your mind has seen, and when, is its evidence.
- **The resolvers you chose.** A mind lists the resolvers it believes. They cannot forge a mind's log, since every event is signed. They could withhold a later event, which is why a mind may ask several.

Everything else is checked or is somebody's word: what a host serves, what an indexer ranks first, what a packet says, the time a signer writes, and what a stranger's profile claims about itself.
