# Recipe: form a collective

Three people found a club that acts by any two of them. Then two of them say something in the club's name, and a third party checks that it is the club's word.

It takes five minutes, on the network of `oip demo`. A collective is defined in [Concepts](../concepts.md#acting-for-another).

<!-- guide: network -->

```sh
oip demo
```

## The founders

<!-- guide: run -->

```sh
export OIP_PASSPHRASE="correct horse battery staple"

oip init --local --kind human
oip init --local --kind human --dir ~/.oip-bo
oip init --local --kind human --dir ~/.oip-cy

ADA=$(oip show --get mind)
BO=$(oip show --dir ~/.oip-bo --get mind)
CY=$(oip show --dir ~/.oip-cy --get mind)
```

## One founder drafts the first event

A collective is a mind. It has an address and an identity log, as any mind has. It has no keys of its own: its members sign for it.

The first founder drafts the collective's first event, signs it, and sends it to the others:

<!-- guide: run -->

```sh
FIRST=$(oip collective create --member "$BO" --member "$CY" --threshold 2 \
  --host https://host.oip.localhost --send-to "$BO" --send-to "$CY" --get id)
CLUB="did:oip:$FIRST"
```

- `--member` names each founder besides the one who drafts.
- `--threshold 2` is how many members act for the collective. It must be a majority, so that two groups of members can never both act.
- `--host` is a host that will serve what the collective publishes.

The collective's address is `did:oip:` and the content ID of this event, as for every mind. It does not exist yet.

## Every founder signs

Nobody can be made a member of a collective. It exists once every founder has signed its first event:

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-bo
oip collective sign "$FIRST" --dir ~/.oip-bo --send-to "$CY"
```

<!-- guide: expect "waiting" -->

```text
The event is bciqi2z3…
  signed     did:oip:bciqb3s5…
  signed     did:oip:bciqbluk…
  waiting    did:oip:bciqhgmq…
  acts by    2 of 3 members
```

The last founder signs, and publishes the collective's log to the resolvers:

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-cy
oip collective sign "$FIRST" --dir ~/.oip-cy --publish
oip resolve "$CLUB"
```

<!-- guide: expect "kind       collective" -->

Each copy of the event a member receives may carry different signatures. `oip collective sign` puts together the signatures of every copy the mind has received, and adds its own.

A member signs a collective's events with an **invocation key**, which is kept apart from the key it signs everyday records with. Stealing a member's everyday key changes nothing about any collective.

## Two members speak for it

A record is the collective's once as many members as its threshold have signed it. One member writes it in the collective's name:

<!-- guide: run -->

```sh
WANT=$(oip intent --for "$CLUB" --want "A venue for forty people in May" \
  --budget 900 --currency USD --send-to "$BO" --get id)
oip status "$WANT"
```

<!-- guide: expect "not shown to be its own" -->

```text
bciqdz3e…
  type       Intent
  status     open
  author     did:oip:bciqi2z3…: not shown to be its own
```

One signature of three is not the club's word. A second member reads it, signs it, and publishes it:

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-bo
oip collective sign "$WANT" --dir ~/.oip-bo --publish --send-to "$ADA" --send-to "$CY"
```

<!-- guide: expect "counts     yes: enough of its members have signed" -->

## Anyone can check

The third founder took no part in it. She verifies it as a stranger would:

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-cy
oip verify "$WANT" --dir ~/.oip-cy
```

<!-- guide: expect "it counts for did:oip:" -->

```text
Intent bciqdz3e…
  ok         it is a well-formed Intent (core 2.1)
  ok         proof 0 is a good signature by the key z6MkrARs… (core 5.4)
  ok         proof 1 is a good signature by the key z6Mkq988… (core 5.4)
  ok         proof 0 is by a key of did:oip:bciqb3s5… that was valid at 2026-11-28T17:21:08.196Z (L1 6.1)
  ok         proof 1 is by a key of did:oip:bciqbluk… that was valid at 2026-11-28T17:21:08.196Z (L1 6.1)
  ok         it counts for did:oip:bciqi2z3… (L2 7.1)
It verifies.
```

The verifier fetched the collective's log, read who its members are and how many must sign, and found two valid signatures by members. It asked no member whether they meant it.

## What a collective can do

Whatever a mind can. It can make Offers and Commitments, be a party to a deal, and be a member of another collective.

It changes as it was made: by events its members sign. Adding a member needs the threshold of the current members and the new member's own signature. Nobody is added against their will, and no minority can change who the members are.

## What to know before you rely on one

- **A threshold is a threshold.** Whoever holds enough members' invocation keys acts as the collective. Choose members, and a threshold, with that in mind.
- **A collective cannot lose its keys, having none.** It can lose its members. If too few remain to reach the threshold, it can never act or change again.
- **One member cannot speak for it** unless its charter gives that member a role with powers of its own. The charter is a record the collective signs, and `--charter` names it where a member signs alone (Layer 2, Sections 6 and 7).

## Going further

- **From a program.** `Mind.foundCollective`, `Mind.signEvent`, `Mind.publishLog`, `Mind.cosign`, `Mind.charter` and `Mind.countsFor`: see [`@oip/client`](../../../packages/client/README.md).
- **The rules.** Layer 1, Section 9 of the [specification](../../../spec/layer-1-mind-network.md) for collectives, and Section 3.4 for thresholds.
