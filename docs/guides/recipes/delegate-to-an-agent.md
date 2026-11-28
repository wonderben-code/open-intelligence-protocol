# Recipe: delegate to an agent

A firm lets its agent make Offers in the firm's name, up to a price, for a month. A customer checks that an Offer really is the firm's. Then the firm takes the delegation back.

It takes five minutes, on the network of `oip demo`. If the words are new, read [Concepts](../concepts.md#acting-for-another) first.

<!-- guide: network -->

```sh
oip demo
```

## The three minds

One directory is one mind. Make the firm, its agent and a customer, and note their addresses:

<!-- guide: run -->

```sh
export OIP_PASSPHRASE="correct horse battery staple"

oip init --local --kind institution
oip init --local --kind agent --dir ~/.oip-agent
oip init --local --kind human --dir ~/.oip-amina

FIRM=$(oip show --get mind)
AGENT=$(oip show --dir ~/.oip-agent --get mind)
AMINA=$(oip show --dir ~/.oip-amina --get mind)
```

## The firm delegates

A delegation has three parts: what may be signed, what must hold of each record that is signed so, and until when.

The second part is the **policy**: a list of statements about the record. Write it to a file. This one lets through an Offer of at most 150 USD:

<!-- guide: run -->

```sh
cat > policy.json <<'JSON'
[
  ["<=", ".terms.price.amount", "150"],
  ["==", ".terms.price.currency", "USD"]
]
JSON

GRANT=$(oip delegate "$AGENT" --command /oip/sign/Offer --days 30 \
  --policy policy.json --send-to "$AGENT" --get id)
```

- `--command /oip/sign/Offer` lets the agent sign Offers for the firm, and nothing else: no Commitment, no packet.
- `--policy` limits what such an Offer may say. A policy constrains only what it names. This one says nothing about what is offered, so the agent may offer anything at up to 150 USD. Name every term that matters to you.
- `--days 30` is when it ends. Every delegation ends. Give it no longer than its purpose needs: a revocation can be missed, and an expiry cannot.
- `--send-to` gives the delegation to the agent, sealed. `GRANT` holds its content ID.

## The agent signs for the firm

The agent reads its mailbox, which is how it comes to hold the delegation. Then it makes an Offer for the firm, and names the delegation it rests on:

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-agent

OFFER=$(oip offer --dir ~/.oip-agent --for "$FIRM" --authority "$GRANT" \
  --provides "An English translation of a lease" --price 120 --currency USD \
  --send-to "$AMINA" --get id)
```

<!-- guide: expect "Delegation" -->

The Offer's author is the firm. The signature on it is the agent's, and it carries the delegation, so whoever receives the Offer has what they need to check it.

## The customer checks

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-amina
oip verify "$OFFER" --dir ~/.oip-amina
```

<!-- guide: expect "through the delegations it names (L1 11.4)" -->

```text
Offer bciqasor…
  ok         it is a well-formed Offer (core 2.1)
  ok         proof 0 is a good signature by the key z6MkkYJ8… (core 5.4)
  ok         proof 0 is by a key of did:oip:bciqi52x… that was valid at 2026-11-28T17:08:45.231Z (L1 6.1)
  ok         proof 0 counts for did:oip:bciqjozh… through the delegations it names (L1 11.4)
  ok         it counts for did:oip:bciqjozh… (L2 7.1)
It verifies.
```

The fourth line is the delegation at work: the agent's signature counts for the firm. The customer asked neither the firm nor the agent. She checked the delegation's own signature against the firm's identity, the command, the policy and the dates.

## What the policy does not allow

Nothing stops the agent from signing an Offer of 500 USD. It simply does not count for the firm:

<!-- guide: run -->

```sh
DEAR=$(oip offer --dir ~/.oip-agent --for "$FIRM" --authority "$GRANT" \
  --provides "A rush translation" --price 500 --currency USD \
  --send-to "$AMINA" --get id)
oip inbox --dir ~/.oip-amina
```

<!-- guide: fails -->

```sh
oip verify "$DEAR" --dir ~/.oip-amina
```

<!-- guide: expect "the delegation's policy does not hold for the record" -->

```text
  FAILS      proof 0 does not count for did:oip:bciqmk2d… through a delegation: the delegation's policy does not hold for the record: the statement does not hold for the record (L1 11.3)
  no         it does not count for did:oip:bciqmk2d…: no signature on it is that mind's, or made for it (L2 7.1)
It does not verify.
```

`oip verify` ends with 1 when a record does not verify, so a script can act on it. The firm is bound by what its delegate signs within the delegation, and by nothing its delegate signs outside it. The limit is enforced by everyone who verifies, and not by the agent's good behaviour.

## The firm takes it back

<!-- guide: run -->

```sh
oip revoke "$GRANT" --send-to "$AMINA"
oip inbox --dir ~/.oip-amina
```

<!-- guide: expect "Revocation" -->

A **Revocation** goes on the firm's public feed, where anyone who checks finds it. Send it as well to whoever relies on the delegate: a verifier applies a revocation from when it first sees it.

An Offer the agent signs now no longer counts:

<!-- guide: run -->

```sh
LATE=$(oip offer --dir ~/.oip-agent --for "$FIRM" --authority "$GRANT" \
  --provides "A second translation" --price 100 --currency USD \
  --send-to "$AMINA" --get id)
oip inbox --dir ~/.oip-amina
```

<!-- guide: fails -->

```sh
oip verify "$LATE" --dir ~/.oip-amina
```

<!-- guide: expect "the delegation was revoked before the proof that relies on it (L1 11.5)" -->

What the agent signed before the revocation still stands. The first Offer verifies as it did:

<!-- guide: run -->

```sh
oip verify "$OFFER" --dir ~/.oip-amina
```

<!-- guide: expect "It verifies." -->

This is why each mind keeps when it first saw each signature. The customer can show that the first Offer reached her before the revocation did, so it counts, and no later change of mind by the firm can undo it.

## Going further

- **Commitments.** `--command /oip/sign/Commitment` lets a delegate bind you. In its policy, name who pays whom (`.terms.price.payer`, `.terms.price.payee`), the amount and the currency, and exclude the delegate itself as a party.
- **Sending.** `--command /oip/send` lets a delegate send packets for you. The receiver sees whom a packet was sent for only where the delegation holds.
- **Passing it on.** A delegate can give another mind part of what it was given: `oip delegate <mind> --authority "$GRANT" …`. The chain can only narrow.
- **From a program.** `Mind.delegate`, `Mind.offer` with `{ chain }`, and `Mind.countsFor` do the same: see [`@oip/client`](../../../packages/client/README.md#delegation).
- **The rules.** Layer 1, Section 11 of the [specification](../../../spec/layer-1-mind-network.md): commands, the policy language, chains and revocation.
