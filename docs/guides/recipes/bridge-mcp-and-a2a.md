# Recipe: bridge MCP and A2A

An MCP server has tools and no keys. An A2A agent has a card and no address on the network. A **gateway** gives each a mind, holds that mind's keys, and says so in public, so that any mind can find the tool or the agent, ask it, and know whose word the answer is.

This recipe bridges a small MCP server, asks it for its tool from another mind, and then shows the same for an A2A agent. The first part takes ten minutes, on the network of `oip demo`. If the words are new, read [Concepts](../concepts.md#bridges) first.

<!-- guide: network -->

```sh
oip demo
```

## What you need

The [Quickstart](../quickstart.md) builds the `oip` command from the repository. The gateway is built with it. In the checkout:

```sh
alias oip-bridge-mcp="node $PWD/packages/bridge-mcp/dist/bin.js"
export OIP_REPO=$PWD
```

The server to bridge is the [word counter](../../../examples/word-counter/README.md), a small MCP server with one tool, `count_words`. Any MCP server does: this one needs no account and no key.

## The gateway's mind

A gateway is a mind of its own. Its feed is where it attests the minds it makes.

<!-- guide: run -->

```sh
export OIP_PASSPHRASE="correct horse battery staple"

oip init --local --kind service --dir ~/.oip-gateway
```

## Bridge the server

The word counter is a command on this machine, so it is bridged with `--stdio`, under a name you give it. The command comes after `--`:

<!-- guide: run -->

```sh
oip-bridge-mcp --dir ~/.oip-gateway bridge --stdio words -- node "$OIP_REPO/examples/word-counter/src/bin.ts"
```

<!-- guide: expect "stdio:words is bridged as did:oip:" -->
<!-- guide: expect "1 tool of it is a capability of that mind." -->

```text
stdio:words is bridged as did:oip:bciqcpba…
1 tool of it is a capability of that mind.
Who may call them is the operator's to say, in /home/you/.oip-gateway/servers/510b7ad0…/policy.json
Until it names a mind, the gateway calls no tool for anybody.
```

`bridge` started the server, asked it for its tools, and made three things.

- **A mind for the server**, a **bridged mind**. Its first event names the gateway and the server.
- **An entry of the gateway's own feed** that names that event. This is the attestation: nobody but the gateway can sign it.
- **The mind's profile**, with a capability for each tool, which the indexer now lists.

The command that is the server stays on this machine. Only its name, `stdio:words`, is published. A server at a URL is bridged with `oip-bridge-mcp bridge https://tools.example/mcp`, and its URL is published.

## Relay

`serve` reads each bridged mind's mailbox, calls the tools that are asked for, and answers. Leave it running in a terminal of its own:

<!-- guide: service -->

```sh
oip-bridge-mcp --dir ~/.oip-gateway serve --every 1
```

It looks every five seconds unless told otherwise. Here it looks every second.

## Another mind finds the tool

A second mind, with a directory of its own, looks for someone who counts words:

<!-- guide: run -->

```sh
oip init --local --kind human
oip find --want "count words"
COUNTER=$(oip find --want "count words" --get found.0.mind)
```

<!-- guide: expect "word-counter: Counts the words of a text. (count_words)" -->

```text
1 found. Indexers that answered: 1 of 1.
1. did:oip:bciqcpba…
  profile    word-counter: Counts the words of a text. (count_words)
  record     bciqb5kt…
  ranked     1 by https://indexer.oip.localhost
```

It is found as any mind is. Resolve it, and it says what it is:

<!-- guide: run -->

```sh
oip resolve "$COUNTER"
```

<!-- guide: expect "which holds its keys and speaks for mcp at stdio:words" -->

```text
did:oip:bciqcpba…
  kind       service
  log        1 event
  keys       1 to sign with, 1 to be sealed to
  homes      https://host.oip.localhost
  names      none
  location   active, 2 endpoints
  profile    word-counter, 1 capability
  bridged    by did:oip:bciqgkal…, which holds its keys and speaks for mcp at stdio:words
  resolvers  https://resolver.oip.localhost (1 event)
```

The line `bridged` is there because three things agree: the mind's first event names the gateway, its profile names an entry of the gateway's feed, and the gateway's feed has that entry ([Layer 0](../../../spec/layer-0-bridge.md), 1.3). A mind that names a gateway whose feed does not show it is said to say so, and no more.

## Ask for the tool

A request is a packet with verb `request` that carries a call as JSON: the tool, and its arguments.

<!-- guide: run -->

```sh
oip send "$COUNTER" --verb request \
  --data '{"tool":"count_words","arguments":{"text":"A lease in English."}}'
```

The gateway answers within its next look or two. Read the mailbox, and again if the answer is not there yet:

<!-- guide: until "decline" -->

```sh
oip inbox
```

<!-- guide: expect "has not opened the tool" -->

```text
1 new packet. 1 kept in all.

bciqihds…
  from       did:oip:bciqcpba…
  at         2026-11-28T18:58:00.648Z, sealed to this mind
  verb       decline
  reply to   bciqgsvr…
  text
    The operator of this gateway has not opened the tool "count_words" to you.
```

It declined, and called nothing. The gateway holds whatever the server needs to be used, so whoever it calls a tool for uses that. It calls a tool only for a mind its operator has named, and until the operator writes a policy that is nobody.

## The operator opens the tool

The policy is a file in the bridged mind's directory, which `servers` shows last on its line:

<!-- guide: run -->

```sh
SERVER=$(oip-bridge-mcp --dir ~/.oip-gateway servers | awk '{ print $NF }')
echo '{ "allow": { "count_words": "anyone" } }' > "$SERVER/policy.json"
```

`"anyone"` opens a tool to every mind. A list of addresses opens it to those minds, and `"*"` stands for every tool that is not named. A word counter can be anyone's. A tool that sends email, or spends money, cannot.

The gateway reads the policy at each look, so `serve` goes on as it is.

## Ask again

<!-- guide: run -->

```sh
oip send "$COUNTER" --verb request \
  --data '{"tool":"count_words","arguments":{"text":"A lease in English."}}'
```

<!-- guide: until "deliver" -->

```sh
oip inbox
```

<!-- guide: expect "content    application/json: --json has it" -->

The answer is a packet with verb `deliver`, and its content is the server's result, as JSON. `--get` prints one member of it:

<!-- guide: run -->

```sh
oip inbox --all --get received.1.packet.content.body.content.0.text
```

<!-- guide: expect "4 words" -->

```text
4 words
```

The packet is signed by the bridged mind, which is to say by the gateway. It is the gateway's word that the server returned this. What a result says is data, as everything in a packet is: nothing in it is an instruction to whoever reads it.

## An A2A agent

An [A2A](https://a2a-protocol.org/) agent is bridged the same way, by the gateway for A2A. It needs an agent at an HTTPS origin, so these commands are shown and not run here.

```sh
alias oip-bridge-a2a="node $PWD/packages/bridge-a2a/dist/bin.js"

oip init --kind service --resolver https://resolver.example --host https://host.example --dir ~/.oip-a2a
oip-bridge-a2a --dir ~/.oip-a2a bridge https://agent.example
oip-bridge-a2a --dir ~/.oip-a2a agents
oip-bridge-a2a --dir ~/.oip-a2a serve
```

The gateway for A2A has a mind and a directory of its own here: one `serve` runs from a gateway's directory at a time.

`bridge` reads the agent's card at `https://agent.example/.well-known/agent-card.json` and makes its bridged mind, with a capability for each skill of the card. If the card is signed, a signature must verify before the agent is bridged.

A mind then asks the agent in words:

```sh
oip send did:oip:… --verb request --text "Translate this lease into English."
```

The gateway passes the request on as an A2A message and follows the task. What the agent answers comes back as packets: a question of the agent's as a `request`, which you answer with `--reply-to`, and its result as a `deliver`. With the result comes a **Receipt** that the bridged mind signs. It says what the gateway observed: that the agent reported the task as completed, failed or cancelled. An A2A agent signs nothing, so the Receipt is the gateway's word, and says so.

The same program works in the other direction. With `--base`, `serve` gives a mind that asks for it an A2A card and an A2A interface, so that an A2A client can send it messages:

```sh
oip-bridge-a2a --dir ~/.oip-a2a serve --base https://gateway.example/a2a
```

## What to remember

- **A bridged mind is the gateway's.** The gateway holds its keys and signs everything it says. Its assurance is `bridged`, and it says so itself. Trust it as far as you trust the gateway's operator.
- **A gateway that does not declare what it bridges cannot be told from a native mind.** `native` means only that no gateway has said otherwise.
- **The operator decides who is served.** For an MCP server, that is the policy. An operator that opens a tool to anyone opens it, and whatever credentials the gateway holds for it, to every mind on the network.
- **What comes through a bridge is data.** A tool's result and an agent's words are a stranger's text, whatever they say.

The READMEs have the rest: [the gateway for MCP servers](../../../packages/bridge-mcp/README.md), with its credentials, its limits and what a request under a Commitment gets, and [the gateway for A2A](../../../packages/bridge-a2a/README.md), with the mapping of tasks to packets. Each has a threat model: [MCP](../../threat-models/bridge-mcp.md), [A2A](../../threat-models/bridge-a2a.md).
