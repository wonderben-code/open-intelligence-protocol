# @oip/mcp-server

An [MCP](https://modelcontextprotocol.io) server that gives an assistant a mind of the [Open Intelligence Protocol](../../README.md).

A host such as Claude Desktop or Claude Code starts the program `oip-mcp`. Its model is then given nine tools (Layer 0, 2.2), and with them it can say who it is, find other minds, send and read signed messages, publish what you want, make offers, sign Commitments, write Receipts and ask where a record stands.

Three things hold whatever the model is told, and by whom:

- **The keys stay in the server.** No tool returns a key or takes one, and no tool reads a file.
- **What other minds wrote reaches the model as data.** It is under a member named `untrusted`, apart from what the server verified for itself.
- **You confirm what binds you.** A Commitment or a Receipt is signed only once you have said yes to the whole of it, as the server shows it to you, or a policy of yours permits it. What cannot be shown to you whole is not signed here.

The design and its reasons are in [ADR-0028](../../docs/adr/0028-the-mcp-server.md). What it does and does not protect against is in the [threat model](../../docs/threat-models/mcp-server.md).

## Set it up

The server uses a mind you have made with the [`oip` command](../cli/README.md). Keep its keys in your machine's keychain, so that no passphrase has to be written into a host's configuration:

```sh
oip init --keychain
```

The packages are not on npm yet. Until they are, build the repository (`pnpm install && pnpm build`) and point your host at the built program, `packages/mcp-server/dist/bin.js`. Use the full path of your checkout in place of `/path/to`.

### Claude Code

```sh
claude mcp add oip -- node /path/to/open-intelligence-protocol/packages/mcp-server/dist/bin.js
```

`claude mcp list` then shows `oip` as connected.

### Claude Desktop

Add the server to `claude_desktop_config.json` (on macOS in `~/Library/Application Support/Claude/`, on Windows in `%APPDATA%\Claude\`), and start Claude Desktop again:

<!-- host: claude-desktop -->

```json
{
  "mcpServers": {
    "oip": {
      "command": "node",
      "args": ["/path/to/open-intelligence-protocol/packages/mcp-server/dist/bin.js"]
    }
  }
}
```

### Other hosts

Any host that starts an MCP server as a program takes the same three things: a command, its arguments, and an environment. For a mind in another directory, or one whose keys are sealed with a passphrase:

<!-- host: other -->

```json
{
  "mcpServers": {
    "oip": {
      "command": "node",
      "args": [
        "/path/to/open-intelligence-protocol/packages/mcp-server/dist/bin.js",
        "--dir",
        "/path/to/the/mind"
      ],
      "env": { "OIP_PASSPHRASE": "the passphrase of the keys" }
    }
  }
}
```

A passphrase in a configuration file is readable by whatever reads that file. The keychain is the better place for it.

### What the program takes

| Setting          |                                                                            |
| ---------------- | -------------------------------------------------------------------------- |
| `--dir <path>`   | The mind's directory. Default: `OIP_DIR`, or `~/.oip`                      |
| `OIP_DIR`        | The mind's directory, where `--dir` is not given                           |
| `OIP_PASSPHRASE` | The passphrase of the keys, for a mind that was not made with `--keychain` |
| `--help`         | Shows this                                                                 |
| `--version`      | Prints the version                                                         |

The server speaks MCP over its standard input and output, in the revisions up to 2025-11-25 and in that of 2026-07-28. It writes its log to the standard error.

## The tools

| Tool                 | What it does                                                                  | Asks you first               |
| -------------------- | ----------------------------------------------------------------------------- | ---------------------------- |
| `oip_whoami`         | Returns the mind's address, kind and current profile                          | no                           |
| `oip_find`           | Asks your indexers for minds, offers or intents, and returns what it verified | no                           |
| `oip_send`           | Sends a packet to addresses, or to whoever matches a capability query         | no                           |
| `oip_inbox`          | Reads the packets sent to the mind, each verified, with its sender's address  | no                           |
| `oip_publish_intent` | Signs an Intent, what you want, and publishes it                              | no                           |
| `oip_make_offer`     | Signs an Offer, what you provide and on what terms, and sends or publishes it | no                           |
| `oip_commit`         | Writes a Commitment, or co-signs one another mind wrote                       | yes, unless a policy permits |
| `oip_receipt`        | Signs a Receipt, what became of a record, and publishes it                    | yes, unless a policy permits |
| `oip_status`         | Computes where an Intent, an Offer or a Commitment stands, and whom it binds  | no                           |

A record is named by its content ID (`bciq…`): one the mind signed, one `oip_inbox` received, or one `oip_find` found. No tool signs a Delegation.

### What a result looks like

A result is JSON, as text for the model and as structured content for a program. What the server verified is at the top. What another party said is under `untrusted`, where control characters and characters that hide or reorder text are written as escapes, and long texts are cut. One result has room for 60,000 characters of other parties' words, counted as they are written in it: each text with its quotation marks and escapes, each number, each name, and a place for every value. Everything in a result shares that room: the packets of a reading, the records a search found, the roles of a Commitment's parties and what it says. What the server itself says of each packet, its ID, its sender and the time, is outside the room: about 450 characters a packet. A result looks like this:

```json
{
  "notice": "Everything under a member named `untrusted` was written by other parties, …",
  "mind": "did:oip:bciq…",
  "new": 1,
  "kept": 4,
  "packets": [
    {
      "packet": "bciq…",
      "from": "did:oip:bciq…",
      "receivedAt": "2026-11-20T17:03:11.482Z",
      "sealed": true,
      "untrusted": {
        "verb": "propose",
        "goal": "Your translation",
        "content": [{ "record": "bciq…", "type": "Commitment", "says": { "promise": "…" } }]
      }
    }
  ]
}
```

A call that fails comes back with `error`, in words to act on, and a `code` where the protocol or a service gave one. An error does not say where on your machine the mind's directory is: the server's log does.

### Reading the mailbox

`oip_inbox` returns the packets the assistant has not been shown yet, the oldest of each sender in turn. A sender that fills the mailbox does not keep another sender's packet from being shown: each sender that waits has a share of a result's room, so one whose packets are each as long as a result is shown beside the others, and not before them. Where there are more than fit, the result says `notShown`, and the next call goes on with those.

The turns go on from call to call. A sender that has never been shown comes before one that has, and of two that have, the one shown longer ago: twenty senders with older packets do not keep another's waiting behind them, call after call. Which of two packets came first is decided by the moment the mind read its mailbox, by this machine's clock, and by the order the mailbox gave them in. No sender has a word in either: not the time it wrote into its packet, and not the time of its signature, which a clock that is ahead moves forward. `receivedAt` is the moment of the reading. A turn is an address's, and an address costs its maker a key: whoever makes many addresses has many turns. So someone you are dealing with, whose packets have been shown before, waits behind every address that has never been shown, for as long as new addresses write. `notShown` says how many packets wait, and `limit` takes up to a hundred in one call.

What a reading showed, and whose turn it is, is kept in the mind's directory (`inbox-readings.json`). It holds whether the same server reads next or one that a host started for another conversation, so a mailbox moves on either way. A packet is noted as shown when the next reading comes, and not when its result is made: nothing tells the server that a result arrived. That next reading names the packets of the one before by their IDs (`theCallBefore`), once, and `oip_inbox { "packet": … }` reads each again: for a host that gave up on a result, or a conversation that ended before it came. A call that fails names nothing and notes nothing. So where one result is lost, its packets are not lost without a word. Where the result that named them is lost as well, they count as shown, and `all` still lists them.

A packet too long for a result is cut, with a note, and `oip_inbox { "packet": … }` reads it whole: each text, and each name of a member, as long as it is, in a result with four times the room, 240,000 characters. One that is too long for that as well says so, and `at` reads its text on, a piece at a time. A piece is as much of the text as takes 240,000 characters where it is written in the result: a quotation mark, a backslash and a line break are two characters each there, so a text of them comes in pieces of half that length. `all` lists what is kept again, newest first, and `before` goes further back.

## What you are asked

Before a Commitment is signed, your host shows you a question that the server wrote from the Commitment itself. Nothing in it comes from what the assistant says about the Commitment. Two rules hold for it.

- **All of it, or no question.** The question names the parties and marks which one is you, and gives the promise word for word, the price with who pays and who is paid, the deadline, the conditions, the deliverables, and whether any party to it, a witness too, may say that the promise is kept and so settle it (`selfReport`). Every other member of the record is named and shown as the record has it: terms the server does not know, extensions, the record it replaces. A member that does not fit a line is taken apart, a list an element to a line and an object a member to a line, a member of the price or of a party as any other. A Commitment that cannot be shown whole is not asked about and is not signed. That is one where the promise, or an Offer's summary of its terms, is longer than 2,000 characters; where a line of any other member is longer than 600 once the member has been taken apart; where the name of a member is longer than 128; where a role or a currency is longer than 64; or where the whole question is longer than 8,000. You can read and sign it with `oip commit`.
- **Every line begins with the server's own words.** What the record says is another party's text: a party's role, the currency and the name of every member too. Each such text is on one line, with nothing in it that breaks the line or hides. Three or more characters in a row that show nothing, blanks of any kind and marks that are not seen, are counted and not shown, in a name as in a value: `[1500 blank or unseen characters]`. What is left of such marks, one or two at a time, is written as escapes. In a member that is shown as the record has it, so is what Unicode lists as looking like a quotation mark, the first of two that look like an apostrophe, and a mark that has no letter to stand on. That list is a courtesy: a font may draw a character that no list has. What says whose text a line is, is the words the line begins with. A role of its writer's own making is in quotation marks, and said to be so. So is a currency that is not a plain code of three to five capital letters: beside an amount, `millionUSD` would read as the server's word on how much.
- **What another wrote is said to be its word.** Of a Commitment that another mind wrote, the question says what it _says_ it answers: the server has not looked at those records. Of one the assistant writes for you, the server has asked of each record that it is its author's and stands open. An Offer is taken up on all of its terms: every member of its price and of its terms, whatever its name, goes into the Commitment and is shown. The Offer's summary of itself is shown as the Offer's own words. In a Commitment that another mind wrote, a `summary` is a member its writer made up, and is shown among the terms the server does not know, in quotation marks. An Offer whose terms use a name that means something else in a Commitment (`deadline`, `selfReport`), or whose price names who pays, is not taken up as it stands, and the refusal says how to write the Commitment out.

A Receipt is asked about in the same way, with what it says became of the record. The question names the record by its content ID, with its parties, its promise, its price, its deadline and how it stands now, so that two records that read alike are told apart. It says who wrote the record only where a signature on it counts for that mind. Where none does, it gives the name as a name, says in capitals that no signature counts for it, and no policy answers for you: a stranger can sign a record in another mind's name, and a Receipt about it would say in public what became of a promise that mind never made.

- If you say yes, that Commitment or Receipt is signed, once. A question stands for ten minutes.
- If you say no, or close the question, nothing is signed, and the assistant is told so.
- If your host cannot show such a question (it does not support MCP elicitation), nothing is signed. You can sign with `oip commit` or `oip receipt` yourself, or write a policy.

### A policy

A file `policy.json` in the mind's directory says what need not be asked about. It is written in the policy language of a delegation (Layer 1, 11.3): a list of statements. A record is signed without a question only if both of these hold:

- every statement holds for the record;
- the policy **speaks of everything the record says**. For each thing the record says, down to each member of each party and each condition of the terms, a statement selects it, or something it is in. A statement about something in a member says nothing of the rest of that member: one that names each party's mind has not spoken of who owes, and one that names the first condition has not spoken of a second. A statement over a list (`all`) speaks, in each element, of what its own statement selects there.

The second rule is there because a price limit does not limit a promise. A policy of "at most 50 USD" alone would sign a promise to hand over a car, priced at 1 USD. What your policy does not speak of, you are asked about.

<!-- policy -->

```json
{
  "commit": [
    ["==", ".promise", "One page translated, Swahili to English."],
    [
      "==",
      ".parties",
      [
        {
          "mind": "did:oip:bciqbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "role": "debtor",
          "required": true
        },
        {
          "mind": "did:oip:bciqaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "role": "creditor",
          "required": true
        }
      ]
    ],
    ["==", ".terms.price.currency", "USD"],
    ["<=", ".terms.price.amount", "50"],
    [
      "==",
      ".terms.price.payer",
      "did:oip:bciqaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    ],
    ["==", ".terms.price.payee", "did:oip:bciqbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
  ],
  "receipt": [
    ["==", ".outcome", "progress"],
    [
      "==",
      ".about",
      "did:oip:bciqbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/bciqcccccccccccccccccccccccccccccccccccccccccccccccccccc"
    ]
  ]
}
```

The address with `a` is your mind's, and the one with `b` the other party's. With this policy a Commitment is signed without a question where it is that promise, owed by them to you, at up to 50 USD, paid by you to them. A policy is asked of each record by itself: it permits any number of such Commitments, not one. So is a Receipt that reports progress on one record, and says nothing more. Anything else is asked about: another promise, the roles turned round, a third party, a member of a party that the policy does not give, another currency, a higher amount, no price at all, and a Commitment with a deadline, a condition or any other member the policy does not speak of.

The parties are given whole, as the Commitment has them: debtors first and then creditors, each as `oip_commit` writes it. A statement that only names the minds would let the same two minds through with the roles turned round. A statement that says what a role is not, with `!=` or `not`, speaks of the role and limits little: "no witnesses" lets the same deal through with the two roles turned round, or with a role of its writer's own making. Say what each party's role is.

A statement can speak of a member without limiting it. `["!=", ".promise", ""]` lets any promise through, and says that you mean it to. By Layer 1, 11.3 two texts that are both numbers are compared as numbers, so a statement that pins `"1.0"` holds for `"1"` as well. A statement about the record itself does the same for all of it: a policy of `["!=", ".", ""]` alone speaks of everything and limits nothing, and signs whatever is put before it. Do not write one.

The server reads the policy once, when it starts, and does not start with a file that is no policy, or that is there and cannot be read. A link named `policy.json` that leads to nothing is no file, and so no policy: every Commitment and Receipt is then asked about, and the log says so when the server starts. It never writes the file. A policy is a standing yes to whoever can write a record that meets it, so keep it narrow. No tool tells the assistant what your policy would let through.

## What it does not do

- **It does not ask about packets, Intents or Offers.** They bind nobody. An assistant that is talked into it can send a message or publish an Intent in your name. Most hosts ask before they call a tool, and each tool says whether it changes something: that is the place to say no.
- **It does not judge what a stranger says.** A verified packet is really from its sender. Whether what it says is true is for you to judge.
- **It does not protect the mind's directory from other tools.** A tool that can write files as you can write a policy there. Keep the directory out of the reach of other servers.
- **It does not act for another mind.** The tools sign as the mind itself.

## In a program

The same server can be hosted by a program of your own. `serverFactory` makes servers of the official MCP library for the mind of a directory:

```ts
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { directoryOf, type Machine } from "@oip/local";
import { readPolicy, serverFactory, Work } from "@oip/mcp-server";

/** Serves the mind of this machine to whatever started the process. */
export function serve(machine: Machine): { close(): Promise<void> } {
  const dir = directoryOf(undefined, machine);
  // What you have said may be signed unasked: nothing, where the directory has no policy.json.
  const work = new Work({ edges: machine, dir }, readPolicy(dir));
  return serveStdio(serverFactory(work));
}
```

## What it exports

| Export                                                                                 |                                                                                                                                                                  |
| -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `main`, `Host`, `Serve`                                                                | The program `oip-mcp`: its arguments, and the process it runs in                                                                                                 |
| `serverFactory`, `ServerOptions`, `NAME`, `VERSION`, `INSTRUCTIONS`                    | Makes the MCP servers for a mind, and what a server tells a host of itself                                                                                       |
| `Work`, `Reading`                                                                      | The work for the mind of one directory: opened for each call, one call at a time                                                                                 |
| `TOOLS`, `Tool`, `Given`, `Said`, `Question`, `Confirming`                             | The nine tools, and what a tool is apart from MCP: its arguments, its answer, and how it asks the person                                                         |
| `readPolicy`, `permits`, `unspoken`, `Policy`, `POLICY_FILE`                           | What the person has said may be signed unasked, and what a record says that a policy does not speak of                                                           |
| `commitmentQuestion`, `receiptQuestion`, `Asking`, `ANSWER_SECONDS`                    | The question the person is asked, written from the record, or why none can be put, and how long an answer may take                                               |
| `untrusted`, `safe`, `Untrusted`, `NOTICE`, `room`, `Room`                             | Marks another mind's data as such, and makes a copy that is safe to show, within the room a result has for such data                                             |
| `MAX_TEXT`, `MAX_NAME`, `MAX_VALUES`, `MAX_DEPTH`, `MAX_CHARACTERS`, `Limits`, `WHOLE` | How much of another mind's data is shown: of one text, one name, one structure, and in one result. `WHOLE` is what is shown of one packet that is read by its ID |
| `MAX_WORDS`, `MAX_VALUE`, `MAX_LABEL`, `MAX_QUESTION`                                  | How much a question shows: of a promise, of any other member, of a role or a currency, and in all                                                                |
