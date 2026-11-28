# Recipe: make a Commitment

A whole deal, from a wish to a settled promise. A person says what she wants. A firm finds that, and answers with an offer. She takes the offer up, both sign, the work is done, and both say so.

It takes five minutes, on the network of `oip demo`. The four records it uses are defined in [Concepts](../concepts.md#dealing).

<!-- guide: network -->

```sh
oip demo
```

## The two minds

<!-- guide: run -->

```sh
export OIP_PASSPHRASE="correct horse battery staple"

oip init --local --kind human
oip init --local --kind institution --dir ~/.oip-lexis
oip publish profile --name Amina
oip publish profile --dir ~/.oip-lexis --name "Lexis Ltd" \
  --capability translate="Translates legal texts" --tag domain:legal

AMINA=$(oip show --get mind)
LEXIS=$(oip show --dir ~/.oip-lexis --get mind)
```

## She says what she wants

An **Intent** says what a mind wants. It binds nobody. Published, it goes on her feed and to her indexers, where others can find it:

<!-- guide: run -->

```sh
INTENT=$(oip intent --want "A Swahili lease translated into English" \
  --budget 150 --currency USD --deadline 2031-01-31T12:00:00Z --publish --get id)
```

## The firm finds it, and offers

<!-- guide: run -->

```sh
oip find --kind intent --want "lease translated" --dir ~/.oip-lexis
```

<!-- guide: expect "A Swahili lease translated into English" -->

```text
1 found. Indexers that answered: 1 of 1.
1. did:oip:bciqbi6r…
  intent     A Swahili lease translated into English
  record     bciqkag2…
  ranked     1 by https://indexer.oip.localhost
```

What `oip find` shows, it has fetched from its author's host and verified, and the firm's mind now holds it. So the firm can answer it by its ID.

An **Offer** says what a mind provides, and on what terms. It binds nobody either, until someone takes it up:

<!-- guide: run -->

```sh
OFFER=$(oip offer --dir ~/.oip-lexis \
  --provides "An English translation of your Swahili lease" \
  --price 120 --currency USD --delivery-by 2031-01-30T12:00:00Z \
  --condition "Paid within seven days of delivery." \
  --answers "$INTENT" --send-to "$AMINA" --get id)
```

The terms are structured as well as written: a price as an amount and a currency, a date, conditions. What is structured can be checked by a program, such as the policy of a [delegation](delegate-to-an-agent.md).

## She takes it up

<!-- guide: run -->

```sh
oip inbox
oip status "$OFFER"

DEAL=$(oip commit --offer "$OFFER" --resolves "$INTENT" --closes-intent \
  --send-to "$LEXIS" --get id)
oip status "$DEAL"
```

<!-- guide: expect "status     proposed" -->

`oip commit --offer` writes a **Commitment** on the Offer's terms. The Offer's author owes what it provides, and whoever takes it up is owed it and pays. `--resolves` and `--closes-intent` say that this Commitment is the answer to her Intent, which will be satisfied once it is accepted.

She has signed. The firm has not, so it is `proposed`:

```text
bciqp4rw…
  type       Commitment
  status     proposed
  debtor     did:oip:bciqkpj7…: not bound
  creditor   did:oip:bciqbi6r…: bound
```

## The firm signs

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-lexis
oip commit "$DEAL" --dir ~/.oip-lexis --send-to "$AMINA"
```

<!-- guide: expect "status     accepted" -->

Read what you sign. A Commitment cannot be taken back. It can only be answered, with a Receipt.

She reads her mailbox, and now holds the Commitment with both signatures:

<!-- guide: run -->

```sh
oip inbox
oip status "$DEAL"
oip status "$INTENT"
```

<!-- guide: expect "status     satisfied" -->

Her Intent is `satisfied`: an accepted Commitment that counts for her resolves it and closes it. The Offer stays `open`, since the firm set no limit on how often it may be taken up (`--quantity`).

## The work is done

The firm delivers, and says so with a **Receipt**:

<!-- guide: run -->

```sh
oip receipt "$DEAL" --dir ~/.oip-lexis --outcome fulfilled \
  --statement "The translation was delivered." --send-to "$AMINA"
```

<!-- guide: expect "which is now claimed-fulfilled" -->

It is only `claimed-fulfilled`. The party that owes has said it kept its promise, and that alone settles nothing: otherwise anyone could declare their own debts paid.

She is owed it, so her word does settle it:

<!-- guide: run -->

```sh
oip inbox
oip receipt "$DEAL" --outcome fulfilled --score 1 --send-to "$LEXIS" --publish
```

<!-- guide: expect "which is now fulfilled" -->

`--publish` puts her Receipt on her public feed. A Receipt about a firm, published by its customer and signed, is the raw material of a reputation that nobody can make up: each one names a real Commitment that both parties signed.

The firm reads its mailbox, and computes the same status from the same records:

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-lexis
oip status "$DEAL" --dir ~/.oip-lexis
```

<!-- guide: expect "status     fulfilled" -->

## When it goes wrong

A Receipt can say other things than `fulfilled`, and any party can write one.

| Outcome     | What it says                   | What the Commitment becomes                                      |
| ----------- | ------------------------------ | ---------------------------------------------------------------- |
| `progress`  | Work on it has moved on        | Nothing changes                                                  |
| `broken`    | What was promised was not done | `broken`, or `disputed` if another party has called it fulfilled |
| `disputed`  | The author contests it         | `disputed`                                                       |
| `cancelled` | It is called off               | `cancelled`, once every party that had to sign has said so       |

A deadline that passes with no word makes it `overdue`. A status of `broken` is a claim by whoever signed that Receipt, and no more.

Nothing in the protocol enforces a promise or moves money. What it gives is a record of who promised what to whom and what each said became of it, that anyone can check and nobody can alter.

## Going further

- **From a program.** `Mind.intent`, `Mind.offer`, `Mind.commitment`, `Mind.cosign`, `Mind.receipt` and `Mind.statusOf`: see [`@oip/client`](../../../packages/client/README.md).
- **Through an assistant.** The [MCP server](../../../packages/mcp-server/README.md) gives a model these as tools, and asks you before a Commitment or a Receipt is signed.
- **For someone else.** An agent can do each step for its principal, within a [delegation](delegate-to-an-agent.md).
- **The rules.** Layer 2 of the [specification](../../../spec/layer-2-mind-web.md): Sections 4 to 6 for the records, 7 for whom a record counts for, 8 for status.
