# @oip/bridge-mcp

A gateway that makes MCP servers participants of the Open Intelligence Protocol (Layer 0, 2.1).

An MCP server has tools and no keys. The gateway makes a mind for it, a **bridged mind**, and holds that mind's keys. Each tool of the server is a capability of the mind. A mind that wants a tool sends the bridged mind a request, and the gateway calls the tool and answers with the result.

Everything a bridged mind signs is the gateway's word about the server. A verifier sees that from the mind's assurance level, `bridged` (Layer 0, 1.3).

The other direction, a mind for an MCP host such as an assistant, is [`@oip/mcp-server`](../mcp-server/README.md).

## Run it

The gateway's mind is made with [`oip init`](../cli/README.md), with a home: its feed is where it attests the minds it makes. Its keys, and the keys of the minds it makes, are opened by `OIP_PASSPHRASE` or by the machine's keychain.

```sh
oip init --kind service --resolver https://resolver.example --host https://host.example
oip-bridge-mcp bridge https://tools.example/mcp
oip-bridge-mcp bridge --stdio files -- npx a-files-server /srv/files
oip-bridge-mcp servers
oip-bridge-mcp serve
```

`bridge` lists the server's tools and makes its mind. `serve` reads each bridged mind's mailbox and answers what is asked of it, until it is told to stop.

### What the program takes

| Setting                  | What it is                                                                                                                              |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------- |
| `bridge <url>`           | Lists the tools of the MCP server at a URL and makes its bridged mind, or brings the mind up to the tools                               |
| `bridge --stdio <label>` | The same for a server that is a command on this machine, given after `--`. The label names it in records                                |
| `servers`                | Lists the servers the gateway bridges, each with its mind and its directory                                                             |
| `serve`                  | Relays for every bridged server                                                                                                         |
| `--dir <path>`           | The directory of the gateway's own mind. Default: `OIP_DIR`, or `~/.oip`                                                                |
| `--name <name>`          | The name the bridged mind's profile gives. Default: what the server calls itself                                                        |
| `--credentials <file>`   | What the server asks of whoever calls it. The gateway takes a copy into the bridged mind's directory                                    |
| `--every <seconds>`      | The rest between two readings of the mailboxes. Default: 5                                                                              |
| `OIP_PASSPHRASE`         | Opens the keys, where the minds are not kept under the machine's keychain                                                               |
| `OIP_BRIDGE_FETCH_ALLOW` | Address ranges the gateway's minds may reach beside the public ones, as `10.0.0.0/8,fd00::/8`. For a test network of the operator's own |
| `--help`                 | Shows what the program takes                                                                                                            |
| `--version`              | Prints the version                                                                                                                      |

A server at a URL is reached over HTTPS. Plain HTTP is for a server on this machine alone: `localhost`, `127.0.0.1` or `[::1]`.

The URL carries no query, no name and no password. The whole URL is published in the bridged mind's records, and cannot be taken back. What the server wants in its query goes in the [credentials](#credentials), under `query`.

One `serve` runs from a gateway's directory at a time. A second is refused, and says why. The commands that end, `bridge` and `servers`, run beside it.

### What the gateway's minds reach

A bridged mind sends its answers where the requester's own records say the requester is reached, and reads feeds where their authors' records say they are served. Strangers chose those URLs, and a gateway often runs on a network that strangers are not to reach. So the minds ask under the guard of `@oip/server`: public addresses only, and no redirect followed. `OIP_BRIDGE_FETCH_ALLOW` names further ranges for a test network. The MCP server itself is the operator's choice, and is not under the guard.

## An MCP server as a mind

`bridge` connects to the server, asks for its tools (`tools/list`), and makes the bridged mind in three steps, each done once:

1. The mind's `Genesis` names the gateway, the protocol (`mcp`) and the server, in an `oip.bridge` block.
2. An entry of the gateway's own feed names that `Genesis`. This is the attestation.
3. The mind's profile carries the block with the reference to that entry, and a capability for each tool.

A capability has the tool's name as its `id`, the tool's description as its `summary`, and the tool's input schema under `ext["oip.mcp"].inputSchema`. A tool without a description is summarised by its title, or else by its name.

A server at a URL is named by that URL, and the profile lists it under `interfaces.mcp`. A server that is a command is named `stdio:<label>`. The command and its arguments stay on the machine: nothing of them is published.

Done again, `bridge` makes no second mind. It publishes a new profile if the tools have changed.

### What a profile does not hold

- A tool whose name is longer than 128 characters, or is the name of a tool before it, is no capability. `bridge` says which.
- A profile has 256 capabilities at most.
- An input schema larger than 16 KiB is left out, and so is any schema once those of one profile fill 128 KiB. The tool is a capability all the same.
- Everything a server wrote takes 224 KiB of a profile at most, so that the profile stays a record every implementation accepts (core 1.6). Where the tools need more, schemas are left out from the last tool backwards, then summaries are cut to 256 characters, then tools are left out from the end. `bridge` says which.
- A list of tools is read for 32 pages and 4,096 tools at most. A server whose list has not ended by then is not bridged.
- The MCP client library leaves a tool out of the list where the tool declares headers in a way the library finds wrong. The gateway never sees such a tool, and `bridge` does not name it.

A name and a summary are a stranger's text. The gateway makes them text that a record holds, and no more. A reader makes them safe to show, as it does with every profile.

## Asking for a tool

A request is a packet with verb `request` whose content is a call (Layer 0, 2.1):

```json
{
  "mediaType": "application/json",
  "body": { "tool": "search", "arguments": { "query": "leases" } }
}
```

The gateway answers with a packet whose `replyTo` is the request's content ID:

| Verb      | When                                                                                        | Content                                            |
| --------- | ------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| `deliver` | The tool returned a result                                                                  | The result, as the body of `application/json`      |
| `error`   | The tool failed: the server marked its result as an error                                   | That result, in the same form                      |
| `error`   | No result: the content is no call, the server answered with an error, or the call broke off | Why, as `text/plain`, in the gateway's own words   |
| `error`   | A result the gateway does not carry: too large, not JSON, or one that repeats a credential  | That the tool ran, and why its result is not there |
| `error`   | The request waited until it was too old to act on. No tool was called                       | That it is so, as `text/plain`                     |
| `decline` | The operator's policy does not cover the requester. No tool was called                      | That it is so, as `text/plain`                     |

The result is the server's own `tools/call` result, whole: its `content`, and its `structuredContent` if it has one.

Where the server answers a call with an error and no result, the gateway quotes the server's words and says that it does not know whether the tool ran. The words are a string of JSON in ASCII, so nothing in them reads as the gateway's. Where a call breaks off, nothing the transport said is passed on.

A packet with any other verb is read and not answered.

### JSON that a record cannot hold

A record has no number with a fraction (core 1.2). MCP's JSON has. So a body is carried in one of two forms:

- as it is, where a record can hold it;
- as its JSON text, a string, where it cannot.

A requester whose arguments hold a fraction writes the whole body as text:

```json
{ "mediaType": "application/json", "body": "{\"tool\":\"scale\",\"arguments\":{\"by\":0.25}}" }
```

The gateway takes either form. It answers in whichever form the result needs, so a requester reads a `body` that is a string as JSON text. An input schema in a profile follows the same rule.

Four kinds of JSON text are no call, and are answered with `error`:

- text in which an object names a member twice. One reader would take the first and another the last, and they would call different tools;
- text with a number that is not finite once it is read, such as `1e999`;
- text with a number that a program holds as another number: a whole number past 2<sup>53</sup>, such as an identifier of 64 bits, or a fraction with more digits than a double keeps. A reader with numbers of any length would call the tool with what was written, and this one with its neighbour. Send such a value as a string, where the tool takes one;
- text with a number of more than 1,024 characters. Every number a program holds is written in fewer than 400, and the work of reading a number is bounded before any of it is done.

A result with such a number is not carried either: JSON would write it as `null`.

### Who may ask

The gateway holds the server's credentials, so whoever it calls a tool for uses them. It calls a tool only for a mind its operator has named. The operator's checks are a file in the bridged mind's directory, `policy.json`:

```json
{ "allow": { "search": "anyone", "send_email": ["did:oip:…"], "*": ["did:oip:…"] } }
```

- A tool's own entry decides for it. `*` decides for every tool that has none.
- `"anyone"` opens a tool to every mind. A list opens it to the minds it names.
- A request has the authority of its sender. A request sent for another mind has that mind's authority too, where the sender's proof carries a chain of delegations that lets it send for that mind (Layer 1, 11.2).
- A delegation must stand when the gateway acts. Before it calls a tool for such a request, the gateway reads the feeds of the delegations' authors for Revocations (Layer 1, 11.5), and asks the rule of Layer 1, 11.4 of that moment. A delegation that was taken back, has run out, or is of a mind that has retired gives no authority, even to a request that arrived before. Whether one has run out is asked by the gateway's own clock, with nothing allowed for a second one: the 300 seconds of Layer 1, 11.4, item 5 are for the clock of whoever made a proof. Whose feed is read, the delegation itself says: the address a reference to it begins with is whoever wrote the reference.
- The policy is asked before anything is read, and a feed is read only where it can change the answer. That is in two cases: the tool is open to the mind a request was sent for and not to its sender, or the request names a Commitment that the bridged mind owes that mind and not the sender. Where a tool is open to the sender itself, by name or because it is open to anyone, nothing is read: a stranger with two minds of its own, one sending for the other, has no feed read for it, whatever the policy. Where a tool is open to neither, the request is declined at once.
- The reading keeps to the pass's time, page by page and record by record, and fetches 64 Revocations of one feed at most. Only a Revocation of a delegation the request rests on is kept. Where a feed cannot be read in that time, the request waits, behind those that were tried less often. A feed that lists more Revocations than one reading fetches is read in the passes it takes: what a pass fetched and had no use for is written down in the bridged mind's directory, and the next goes on where it stopped. A feed of more entries than a client reads (10,000), or served in more pages than a client asks one home for (100), is another matter: it will be as long at the next pass. A request that rests on a delegation of such a mind is declined at once, and told why.
- A mind that changes its key leaves a feed that a reader who comes after cannot verify: a signature of a key that was given up does not count where it is first seen later (core 9.3), and what follows such an entry has no place either. The gateway looks for Revocations in every entry the mind's homes serve in its name all the same. A Revocation that the mind's present key signed counts. One that a key since given up signed, and that the gateway first read after that, may be the mind's own, made while the key was. The gateway cannot tell: it declines the request at once, and says so. A delegation that the old key signed is in the same case, at a gateway that first sees it after the change. A mind that changes its key signs its delegations anew.

`bridge` writes the file with nobody in it. Until the operator names a mind, the gateway calls no tool for anybody. A policy that cannot be read stops the relay for that server: the requests wait, and no tool is called on a guess.

### Credentials

What the server asks of whoever calls it is in `credentials.json`, in the bridged mind's directory, readable by its owner alone:

```json
{ "headers": { "Authorization": "Bearer …" }, "query": { "api_key": "…" } }
```

for a server at a URL, or `{ "env": { "API_KEY": "…" } }` for a command. `bridge --credentials <file>` takes a copy of a file into place. The gateway refuses a file that others on the machine can read. An error about the file names a member by its place, and quotes nothing of the file.

Every value in the file is taken for a secret, and searched for in what a server says. What a server needs and is no secret, a version or a region, goes under `notSecret`, which has `headers`, `query` and `env` as the file itself has:

```json
{
  "query": { "api_key": "…" },
  "notSecret": { "query": { "api-version": "2024-10-01" }, "env": { "NODE_ENV": "production" } }
}
```

It is sent the same way, and is not searched for. A name stands in one of the two places. Without `notSecret`, a result that holds the word `production` would be refused where `NODE_ENV` is `production`.

Headers and the query go with each request to the server's own origin, and nowhere else: a redirect is an error. A command is started with the operator's variables and without the gateway's own environment, where the passphrase is.

The gateway writes no value of a credential anywhere: not in a log, an error or a packet. A server may say a credential back, so the gateway searches what a server said before it passes any of it on:

- in the words of a server's error, each credential is replaced by `[a credential of the gateway's operator]`;
- a result that repeats a credential is not passed on. The requester is told that the tool ran;
- a tool that repeats a credential where the server lists it, in its description or its schema, is left out of the bridged mind's profile, and `bridge` says that it was. A profile is published, and for good. A server's name for itself that repeats one is not used: the mind is named by where the server is;
- the search covers each value, and each part of a value: the token after `Bearer`, the value after `sid=` or within quotation marks, and what `Basic` hides. Each of these is searched for as it is, as base64 writes it, wherever it falls within what base64 writes of something longer, as a URL writes it in a path and in a query with its escapes in either case, as JSON text writes it, and in hexadecimal. A text shorter than 8 characters is not searched for.

The search is a second line of defence. A server that transforms a credential in another way before it repeats it is not caught: one that gives only a part of it, or changes its case. Bridge only servers you trust with the credentials you give them.

### A tool is called at most once

A tool may do something in the world. The gateway writes down that it is about to call before it calls, and what came of the call before it answers.

- One pass at a time relays for a bridged mind. A pass holds the mind's directory while it runs (`relay.hold`), and `serve` holds the gateway's (`serve.hold`). A hold that nobody has touched for 30 seconds was left by a process that ended, and is taken over.
- A request that waits because the server cannot be reached is tried again by the next pass: nothing was called. A server that is away is asked once in a pass. A request that a pass could not deal with stands behind those that were tried less often.
- Where something is written of a request and cannot be read, no tool is called for it: it may be that the tool was being called. The requester gets the same `error`.
- A request does not wait for ever. Past its own `expires`, or after a day where it names none, no tool is called for it, and the requester gets an `error`.
- A pass that stops in the middle of a call is not made good by calling again. The requester gets an `error` that says the gateway does not know whether the tool ran.
- A process that stood still while its call was out, and finds on waking that another has taken its hold, writes and sends nothing more. The pass that took over has told the requester what it found, and a request has one answer.
- A pass that stops once the tool has returned loses nothing. What the tool returned is written down before anything is signed of it, and the next pass makes the answer of that, with the one Receipt of the call.
- A request has one answer. A pass that stops after the answer was written down sends that answer.
- An answer is brought to three of the endpoints its requester names, for twelve seconds in all. The last of the three is a mailbox, if the requester has one, and a share of the time is kept for it. Where none takes it, the outbox keeps the packet and tries it again for an hour. An answer that no endpoint took by then, or that the endpoint now refuses, will not arrive: the pass's result and the log say that it was lost, once. The tool ran. A requester whose home was away that long asks again.
- A request of a session is answered in the session where it has at most eight other participants, and to whoever asked alone, outside the session, where it has more: a session is whatever its opener wrote, and names up to sixty-four minds with or without their leave. What is said in a session may be delivered for an hour, as what is said outside one.

"At most once" is of the gateway's own calls. The MCP client library sends `tools/call` a second time by itself in one case: the server answered the first with a header-mismatch error, which a server that keeps to MCP sends before it runs a tool.

Do not read a bridged mind's mailbox with another program, such as `oip inbox` in the mind's directory. A mailbox gives a packet once, and the gateway would never see the request.

## Receipts

A gateway signs a Receipt about a Commitment the bridged mind entered into, with the digest of the tool's result as evidence (Layer 0, 2.1).

The gateway enters into nothing by itself. Its operator signs for the bridged mind, in the mind's own directory, which is a directory as the `oip` command keeps one:

```sh
oip commit <commitment.json> --dir <the bridged mind's directory>
```

A request names the Commitment it is made under in `context.refs`. The gateway signs a Receipt for the call if:

- the bridged mind holds the Commitment, and owes under it (`debtor`);
- the requester, or the mind the request was sent for, is owed under it (`creditor`);
- the Commitment stands accepted and is not yet settled;
- the tool returned a result that is no error.

The gateway looks at the first eight entries of `context.refs`, and takes the first Commitment that qualifies.

The Receipt has outcome `progress`, and a statement of what the gateway saw: that the server returned a result for the tool, for that request (Layer 0, 1.4). The gateway saw a result. Whether the result keeps the promise is not the gateway's to say, so the Receipt settles nothing: the Commitment stands as it stood, and each further call under it gets a Receipt of its own. The operator, or the creditor, says when the promise is kept.

The Receipt's evidence is one item of kind `hash`, whose `ref` is the request and whose `digest` is of the body that was returned: of the body's canonical form, or of its bytes where it is JSON text. The requester holds that body, so it can check the digest.

The Receipt is published in the bridged mind's feed, once. (After a stop, the feed is asked whether it has the Receipt. A bridged mind whose feed has more entries than a client reads cannot be asked: its Receipt is published again, and may have a second entry there, as Layer 1, 10.2 lets a record have.) With a Receipt, the content of the `deliver` packet has two parts: the result, and the Receipt.

## What it does not do

- **It enters into no Commitment by itself.** A stranger's words are not signed for the bridged mind. See [OEP-0006](../../oeps/oep-0006-bridge-clarifications.md), open question 2.
- **It maps tools only.** Resources and prompts, which Layer 0, 2.1 says a gateway MAY map, are not mapped.
- **It answers nothing a tool asks.** The gateway has no person and no model. A tool that asks for input, or to sample from a model, does not get it: the call ends, and the requester is told.
- **It does not sign in to a server.** Credentials are what the operator puts in the file. An OAuth flow is not run.
- **It is no proxy for bytes.** A result larger than 192 KiB is not carried. The requester is told that the tool ran, and how large the result was.

## Limits

| Limit                                                                                                                               | Value  |
| ----------------------------------------------------------------------------------------------------------------------------------- | ------ |
| Capabilities of one profile                                                                                                         | 256    |
| Characters of a tool's name                                                                                                         | 128    |
| Characters of a capability's summary                                                                                                | 1024   |
| Bytes of one input schema                                                                                                           | 16384  |
| Bytes of all the schemas of a profile                                                                                               | 131072 |
| Bytes of all a server wrote, in a profile                                                                                           | 229376 |
| Pages of a list of tools                                                                                                            | 32     |
| Tools of a list that are looked at                                                                                                  | 4096   |
| Bytes of a result a packet carries                                                                                                  | 196608 |
| Depth of JSON text in a request                                                                                                     | 64     |
| Characters of one number in JSON text of a request                                                                                  | 1024   |
| References of a request that are looked at                                                                                          | 8      |
| Seconds a request with no `expires` waits                                                                                           | 86400  |
| Seconds after which a pass for one server begins nothing more, under `serve`. A call or a request that is under way ends as it ends | 30     |
| Revocations of one feed that one reading fetches                                                                                    | 64     |
| Pages of one feed that are asked of one home                                                                                        | 100    |
| Notes kept of Revocations that readings passed over                                                                                 | 4096   |
| Other participants of a session in which a bridged mind answers                                                                     | 8      |
| Endpoints of a requester that an answer is brought to                                                                               | 3      |
| Seconds the delivery of one answer to one requester takes at most                                                                   | 12     |
| Servers relayed for side by side, under `serve`                                                                                     | 8      |

## Conformance

The tests cite the clauses they test, Layer 0, 2.1 above all (`pnpm spec:coverage`). The connection is tested against a server made with the MCP project's own library, over HTTP and as a command.

## In a program

```ts
import { connector, Gateway, VERSION } from "@oip/bridge-mcp";

const gateway = new Gateway(where, { connect: connector({ version: VERSION }) });
const bridged = await gateway.bridge({ kind: "http", url: "https://tools.example/mcp" });
const did = await gateway.relay(bridged.endpoint);
```

`where` is the machine and the directory of the gateway's own mind, as `@oip/local` has them.

## What it exports

| Export                                                                                                                 | What it is                                                                                                                             |
| ---------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `main`, `Host`, `Reach`, `Serving`, `VERSION`                                                                          | The program, and what it has of the process it runs in                                                                                 |
| `mindsFetch`, `ALLOW_VARIABLE`, `HOLD_FILE`                                                                            | How the gateway's minds ask under the guard, the variable that widens it, and the file that says a process serves                      |
| `Gateway`, `GatewayEdges`, `Bridged`, `BridgedNow`, `BridgeError`, `PROTOCOL`, `RELAY_HOLD_FILE`, `DELIVERY`           | The gateway: bridges a server, lists what it bridges, and relays once, one pass at a time                                              |
| `Relay`, `Relayed`, `RelayEdges`, `readCall`, `MAX_RESULT_BYTES`, `MAX_REFS`, `MAX_PASSED_OVER`, `MAX_WAITING_SECONDS` | One pass of relaying for one bridged mind, what it did, how a request is read as a call, and its bounds                                |
| `connector`, `Connect`, `Server`, `Target`, `endpointOf`, `Refused`                                                    | The connection to an MCP server, with the MCP project's client, and how a mind names its server                                        |
| `capabilitiesOf`, `Mapped`, `ToolCapability`, `MCP_NAMESPACE`                                                          | The tools a server lists, as capabilities                                                                                              |
| `MAX_CAPABILITIES`, `MAX_CAPABILITIES_BYTES`, `MAX_NAME`, `MAX_SUMMARY`, `MAX_SCHEMA_BYTES`, `MAX_SCHEMAS_BYTES`       | The limits of that mapping                                                                                                             |
| `holds`, `carriedJson`, `jsonText`, `readJsonText`, `MAX_NUMBER_TEXT`, `digestOf`                                      | JSON as MCP has it, in a record: as it is or as its text, and the digest a Receipt gives of a body                                     |
| `readPolicy`, `allows`, `Policy`, `POLICY_FILE`, `ANYONE`, `EVERY_TOOL`, `NOBODY`                                      | The operator's checks: who may call which tool                                                                                         |
| `readCredentials`, `credentialsIn`, `Credentials`, `CREDENTIALS_FILE`, `NONE`, `NOT_SECRET`, `WITHHELD`                | What the server asks of whoever calls it, from a file that is its owner's alone, and what stands where a server said a credential back |

## Notes

- The design, and what was decided against, is in [ADR-0031](../../docs/adr/0031-the-mcp-gateway.md). What its review changed is in [ADR-0034](../../docs/adr/0034-what-the-gateway-reviews-changed.md).
- What the gateway defends, and what it leaves open, is in its [threat model](../../docs/threat-models/bridge-mcp.md).
- The gateway's directory holds the keys of every mind it made, and the credentials of every server it bridges. Keep it as you would keep a keystore.
