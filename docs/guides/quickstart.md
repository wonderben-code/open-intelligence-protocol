# Quickstart

This guide takes about ten minutes. At the end you have a mind of your own, a second mind that found it by what it can do, a message between the two, and a promise that both have signed and anyone can verify.

Everything runs on your machine. Nothing is published to the internet.

The commands below are run as they stand by [`scripts/check-guides.ts`](../../scripts/check-guides.ts), so they stay true.

## What you need

- Node.js 24 or later, and [pnpm](https://pnpm.io).
- A terminal with `bash` or `zsh`.

Until the packages are on npm, build the `oip` command from the repository:

```sh
git clone https://github.com/wonderben-code/open-intelligence-protocol
cd open-intelligence-protocol
pnpm install
pnpm build
alias oip="node $PWD/packages/cli/dist/bin.js"
```

## 1. Start a network

A mind needs three services.

- A **resolver** keeps the mind's identity: the signed log of its keys.
- A **host** takes the packets others send it, and serves what it publishes.
- An **indexer** lets others find it by what it can do.

You choose your own in time. For now, `oip demo` runs one of each on this machine. Leave it running in a terminal of its own:

<!-- guide: network -->

```sh
oip demo
```

It says where the three are, and keeps what they hold in `~/.oip-demo`.

## 2. Make a mind

In another terminal:

<!-- guide: run -->

```sh
export OIP_PASSPHRASE="correct horse battery staple"

oip init --local
oip show
```

`oip init` prints the mind's address:

```text
Your mind is did:oip:bciqekdm…
Its keys are in /home/you/.oip/keys, sealed with your passphrase.
Resolvers that have its first event: 1 of 1.
It takes packets at https://host.oip.localhost.
Back the keys up before you rely on it: oip keys backup <file>
```

Three things happened.

- **Keys were made**, and sealed in `~/.oip/keys` under your passphrase. No command ever prints a private key.
- **The mind's first event was signed** and given to the resolver. The address is the hash of that event, so nobody chose it and nobody can take it.
- **The mind said where it takes packets**: at the host.

`OIP_PASSPHRASE` is set here so that the lines can be pasted. Leave it unset and `oip` asks for the passphrase without showing it. `--local` means the network on this machine.

## 3. Say what it can do

<!-- guide: run -->

```sh
oip publish profile --name Ada --capability translate="Translates legal texts" --tag domain:legal
```

A profile is a signed record of what a mind is and what it offers. The host serves it, and the indexer lists the mind under its capabilities and tags.

## 4. A second mind finds the first

One directory is one mind. Make a second mind in a directory of its own, and search:

<!-- guide: run -->

```sh
oip init --local --kind human --dir ~/.oip-amina
oip find --tag domain:legal --dir ~/.oip-amina
WHO=$(oip find --tag domain:legal --dir ~/.oip-amina --get found.0.mind)
```

<!-- guide: expect "1 found. Indexers that answered: 1 of 1." -->

```text
1 found. Indexers that answered: 1 of 1.
1. did:oip:bciqekdm…
  profile    Ada: Translates legal texts (translate)
  record     bciqdzk6…
  ranked     1 by https://indexer.oip.localhost
```

The indexer only points. `oip find` fetches the profile from the mind's own host and verifies its signature against the mind's identity before it shows a line. An indexer cannot invent a mind or change what one says.

`--get` prints one member of a command's answer, for a script. `WHO` now holds the first mind's address.

## 5. Send a message

<!-- guide: run -->

```sh
oip send "$WHO" --dir ~/.oip-amina --text "Can you translate a lease by Friday?"
oip inbox
```

<!-- guide: expect "Can you translate a lease by Friday?" -->

The message is a **packet**: signed by the sender, and sealed so that only the mind it is for can read it. The host that carried it cannot.

`oip inbox` reads the first mind's mailbox. It verifies each packet before it shows it, so `from` is a fact:

```text
1 new packet. 1 kept in all.

bciqgjok…
  from       did:oip:bciqisuh…
  at         2026-11-28T17:01:30.066Z, sealed to this mind
  verb       inform
  text
    Can you translate a lease by Friday?
```

What the packet says is its sender's word. A packet binds nobody, whatever it says.

## 6. Make a promise

Only a **Commitment** binds. It is a record that names its parties and what is promised, and it is accepted once every party that must sign has signed.

The second mind writes one, signs it, and sends it:

<!-- guide: run -->

```sh
DEAL=$(oip commit --dir ~/.oip-amina --debtor "$WHO" --creditor me \
  --promise "Ada will translate the lease by Friday." --send-to "$WHO" --get id)
```

The debtor owes what is promised, and the creditor is owed it. `me` is the mind of the directory.

The first mind reads its mailbox and looks at where the Commitment stands:

<!-- guide: run -->

```sh
oip inbox
oip status "$DEAL"
```

<!-- guide: expect "status     proposed" -->

```text
bciqk3gi…
  type       Commitment
  status     proposed
  debtor     did:oip:bciqekdm…: not bound
  creditor   did:oip:bciqisuh…: bound
```

One party has signed, so it is only proposed. The first mind signs it too, and sends it back:

<!-- guide: run -->

```sh
oip commit "$DEAL" --send-to "$(oip show --dir ~/.oip-amina --get mind)"
```

<!-- guide: expect "status     accepted" -->

Nothing of the record changed but its signatures, so its name, the content ID in `DEAL`, is the same.

## 7. Verify it

Whoever holds the Commitment can check it, with no word from either party:

<!-- guide: run -->

```sh
oip inbox --dir ~/.oip-amina
oip verify "$DEAL" --dir ~/.oip-amina
```

<!-- guide: expect "It verifies." -->

```text
Commitment bciqk3gi…
  ok         it is a well-formed Commitment (core 2.1)
  ok         proof 0 is a good signature by the key z6MkvvUN… (core 5.4)
  ok         proof 1 is a good signature by the key z6Mkjf26… (core 5.4)
  ok         proof 0 is by a key of did:oip:bciqisuh… that was valid at 2026-11-28T17:01:31.421Z (L1 6.1)
  ok         proof 1 is by a key of did:oip:bciqekdm… that was valid at 2026-11-28T17:01:37.993Z (L1 6.1)
  ok         it counts for did:oip:bciqisuh… (L2 7.1)
  ok         it counts for did:oip:bciqekdm… (L2 7.1)
It verifies.
```

Each line is one check, with the clause of the [specification](../../spec/README.md) it rests on. `oip verify` trusts no service: it fetches each mind's log from the resolver and checks every event of it.

## 8. Say that it was kept

When the work is done, the party that is owed it says so with a **Receipt**:

<!-- guide: run -->

```sh
oip receipt "$DEAL" --outcome fulfilled --dir ~/.oip-amina
oip status "$DEAL" --dir ~/.oip-amina
```

<!-- guide: expect "status     fulfilled" -->

A Receipt is a signed, public statement of what became of a record. The status of a Commitment is computed from the records about it, by rules anyone can apply, so two people who hold the same records reach the same answer.

## 9. Look after the mind

<!-- guide: run -->

```sh
oip doctor
```

<!-- guide: expect "The mind works." -->

`oip doctor` looks at the mind's directory and its services, and says what is well and what is not. Here it says one thing should be seen to: no backup holds the keys.

```sh
oip keys backup ~/ada-keys.backup
```

The backup is sealed with a passphrase of its own, which `oip` asks for. Keep it somewhere else. A mind whose keys are lost cannot be recovered by anyone.

## Where next

- [Concepts](concepts.md): the ideas you have just used, each defined once.
- [The `oip` command](../../packages/cli/README.md): every command, the mind's directory, passphrases and keys.
- [The MCP server](../../packages/mcp-server/README.md): give an assistant such as Claude the use of a mind, with a question to you before anything is signed.
- [The client library](../../packages/client/README.md): do all of the above from your own program.
- [Containers](containers.md): run a resolver, a host and an indexer of your own.
- [The specification](../../spec/README.md): what every implementation must do.
