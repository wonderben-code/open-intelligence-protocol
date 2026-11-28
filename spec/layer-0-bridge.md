# OIP Layer 0: the Bridge

**Revision 2026-11-17 · Status: Draft · Licensed under CC BY 4.0**

This document specifies how existing systems take part in OIP through gateways, and how OIP minds take part in existing systems. It depends on [core.md](core.md), [layer-1-mind-network.md](layer-1-mind-network.md) and [layer-2-mind-web.md](layer-2-mind-web.md). Rationale is in Section 7 of the [technical architecture paper](../papers/02-technical-architecture.md).

Sections 1–4 are normative for implementations claiming the Gateway profile for those systems. Sections 5–9 are informative in this revision and will become normative as implementations mature.

## 1. Gateway minds and assurance

1.1. A **gateway** is a key-controlled mind that represents an external system on the OIP network.

1.2. For each external system it represents, a gateway creates a **bridged mind**: a key-controlled mind of kind `service` (or `human`, for people reached through a human gateway, Section 6) whose control and operational keys are held by the gateway. The bridged mind's `Genesis` MUST include an extension block naming the gateway:

```json
"ext": { "oip.bridge": { "protocol": "mcp", "endpoint": "https://tools.example/mcp",
                         "gateway": "did:oip:<gateway>", "assurance": "bridged" } }
```

The gateway **attests** the mind with an `Entry` in its own feed (Layer 1, Section 10) whose `object` is the content ID of the bridged mind's `Genesis` and whose `objectType` is `Genesis`, signed with one of the gateway's operational keys like any other entry. The bridged mind's Participant profile MUST carry the same block with one more member, `attestation`, the `record-ref` of that entry. The attestation is a separate record because a proof on the `Genesis` itself could not be checked: identity events are signed only with control or invocation keys (core 5.6; Layer 1, Section 3.5).

1.3. **Assurance levels.** `native`: no gateway has declared the mind bridged (the default): neither its `Genesis` nor its profile carries an `oip.bridge` block. `bridged`: a gateway acts for the external system and attests what it observed; a verifier treats a mind as bridged by a gateway only if the mind's `Genesis` and its profile name that gateway, and the entry the profile names is by that gateway, is for that `Genesis` and counts for the gateway (Layer 2, Section 7.1). The profile names the entry by its `record-ref` (1.2): an entry carried in the profile in place of the reference names none. `claimed`: an assertion nobody has verified, including an `oip.bridge` block without such an attestation. A gateway MUST declare `bridged` for every mind it bridges. A profile that is not a well-formed record shows nothing: the level is then `claimed`. The test vectors include a bridged mind, a self-attested one, one whose profile carries the gateway's entry in place of its reference, one whose profile leaves the block out, and one for each thing this paragraph asks that does not hold: an entry the gateway did not sign, an entry of another author that the gateway signed as well, an entry that is not for a `Genesis`, an entry for another mind's `Genesis`, an entry that is not a well-formed record, an entry that is a record and no well-formed `Entry`, a `Genesis` that names another gateway, a profile the mind did not sign, and a profile that is not well formed. Verifiers cannot detect undeclared bridging from records alone, so `native` means only that no gateway has declared otherwise; a gateway that omits the declaration misrepresents its minds and is accountable for doing so.

1.4. Records signed by a bridged mind are statements by the gateway about the external system. Receipts produced by a gateway MUST describe what the gateway observed (for example, "the MCP server returned this result") and MUST NOT claim more. A gateway brings a Receipt to the mind whose request it is about. It SHOULD publish a Receipt about a Commitment, as a party does (Layer 2, 10.2), and MAY leave unpublished a Receipt about a request made under no Commitment: published, such a Receipt would tell everyone who asked what of whom.

1.5. Several gateways MAY bridge the same external system. An external system that later creates a native mind SHOULD link it to its bridged minds through verified aliases.

## 2. MCP

2.1. **MCP servers as participants.** A gateway bridging an MCP server:
- maps each tool returned by `tools/list` to a capability with `id` = the tool name, `summary` = the tool description (the tool's title, or else its name, where it has none), and the tool's input schema under `ext["oip.mcp"].inputSchema` of that capability (Layer 1, 16.2); resources and prompts MAY be mapped likewise;
- maps a packet with verb `request` whose content is `{ "mediaType": "application/json", "body": { "tool": <name>, "arguments": { … } } }` to an MCP `tools/call`, and returns the result as the `body` of content with media type `application/json`, in a packet with verb `deliver` and `replyTo` set to the request's content ID. A result that the server marks as an error (`isError`) is returned in the same way in a packet with verb `error`. Where the content is no call, the server gives no result, or the result is one the gateway cannot return, a packet with verb `error` and the same `replyTo` says why;
- SHOULD sign a Receipt about any Commitment it entered into, with the tool result's digest as evidence: an evidence item of kind `hash` (Layer 2, Section 9) whose `ref` is the `record-ref` of the request and whose digest is of the canonical form (core, Section 2) of the `body` it returned for that request, or of the UTF-8 bytes of that `body` where it is JSON text. The Receipt has outcome `progress`: the gateway observed a result, and does not say that the promise is kept (1.4). A request names the Commitment it is made under in `context.refs`: the first reference there that names a Commitment under which the bridged mind is a debtor and the requester, or the mind the request was sent for, is a creditor, and whose status is `accepted` or `overdue` (Layer 2, 8.3). A gateway MAY look at the first eight references only. A gateway that signs a Receipt for a call returns it with the result: the content of the packet then has two parts (Layer 1, 12.2), the result first and the Receipt second;
- holds whatever credentials the MCP server requires, and MUST NOT perform an action for a requester that the requester's authority (identity or delegation) does not cover, where the gateway's operator has configured such checks. Where the checks do not cover the requester, the gateway makes no call, and answers with a packet with verb `decline` and the same `replyTo`. A delegation covers a request only while it stands: when it acts, a gateway checks that each delegation the request rests on would carry a proof made at that moment (Layer 1, 11.4): none has expired or been revoked, and none is of an author that has retired. It SHOULD first read the feeds of those delegations' authors for Revocations (Layer 1, 11.5).

An input schema, a call's arguments and a tool's result are JSON as MCP has it, and a record cannot hold all such JSON: a record has no number with a fraction, and limits on its strings and its depth (core 1.1, 1.2 and 1.9). Each of the three is carried as it is where the record can hold it, and otherwise as its JSON text, which is a string. A gateway MUST take the `body` of a request in either form, and a requester does the same for a result. JSON text in which an object has a member name twice is no call, and neither is text with a number that a reader of double-precision numbers reads as another number than is written, or as none that is finite: two readers could take such text for two different calls. A result that a packet has no room for (core 1.6) is not returned: the gateway answers with verb `error`, and says that the tool ran. A gateway MAY leave an input schema out of a profile, and leaves out those the profile has no room for.

A gateway makes no call for a request whose `expires` has passed, with the allowance of Layer 1, 12.4, by the time it could act: because the server was away, or a feed it reads first could not be read. It answers with a packet with verb `error` and the same `replyTo`, which says that no call was made.

2.2. **OIP as an MCP server.** An **OIP MCP server** gives an MCP host a mind. It MUST expose tools with these names and behaviour, and MAY expose more:

| Tool | Behaviour |
|---|---|
| `oip_whoami` | Return the mind's address, kind and current profile |
| `oip_find` | Run a capability query against configured indexers; return verified results |
| `oip_send` | Send a packet to addresses or a capability query |
| `oip_inbox` | List received packets, verified, with their senders' addresses |
| `oip_publish_intent` | Create, sign and publish an Intent |
| `oip_make_offer` | Create, sign and send or publish an Offer |
| `oip_commit` | Create or co-sign a Commitment |
| `oip_receipt` | Create and publish a Receipt |
| `oip_status` | Compute the status of an Intent, Offer or Commitment |

The server MUST keep signing keys outside the model's context, MUST present packet content to the model as untrusted data, and SHOULD require the human user's confirmation before signing a Commitment, a Receipt or a Delegation unless the user has configured a policy that permits it. These rules matter because a packet cannot grant authority (Layer 1, Section 12.5) but its content can still try to persuade a model to use authority the model already holds. A Receipt binds nobody, but it is its author's word on what became of a promise, and a party that is owed something gives its claim up by saying the promise was fulfilled (Layer 2, Section 8).

## 3. A2A

3.1. **A2A agents as participants.** A gateway bridging an A2A agent fetches its Agent Card from `/.well-known/agent-card.json`, verifies any card signatures, and records the card's digest, `"sha256:<64 lower-case hex digits>"` of the exact bytes of the response body, under `ext["oip.a2a"].cardDigest` in the bridged mind's profile. It maps skills to capabilities and A2A interactions as follows:

| A2A | OIP |
|---|---|
| Agent Card skill | Capability |
| `SendMessage` | Packet with verb `request` |
| Task state `completed` | Receipt with outcome `fulfilled` |
| Task state `failed` | Receipt with outcome `broken` |
| Task state `canceled` | Receipt with outcome `cancelled` |
| Task state `rejected` | Packet with verb `decline` |
| `input-required`, `auth-required` | Packet with verb `request` to the requester |
| Artifact | Delivered content; evidence of kind `uri` or `hash` |
| `contextId` | Session |

A gateway passes no request on to an agent once the request's `expires` has passed, with the allowance of Layer 1, 12.4. It answers with a packet with verb `error` and `replyTo` set to the request's content ID, which says that the agent was not asked, and signs no Receipt: it observed no task.

3.2. **OIP minds as A2A agents.** A host MAY publish an A2A Agent Card for a mind it serves, generated from the mind's Participant profile (capabilities as skills, each capability's `summary` also serving as the skill's `name` where no shorter name exists), with an A2A interface endpoint that the host translates into OIP packets. A2A defines one well-known Agent Card per origin, so a host serving many minds publishes each card at a URL of its own and lists it in the mind's Participant `interfaces`. The Participant profile maps onto an Agent Card but is not a superset of one: the host supplies the card's version, interfaces and default modes.

<a id="a2a-extension"></a>
3.3. **OIP extension for A2A.** A2A messages MAY carry a complete OIP packet as a data part with media type `application/oip+json`. Agents supporting this declare the extension with the URI `https://github.com/wonderben-code/open-intelligence-protocol/blob/main/spec/layer-0-bridge.md#a2a-extension` in their Agent Card. The receiver verifies the packet under Layer 1, Section 12.4.

## 4. Identity aliases

4.1. A mind proves an alias by listing it in `alsoKnownAs` and having the alias point back (Layer 1, Section 5.3):

| Alias | Points back by |
|---|---|
| `did:web`, `did:webvh`, `did:plc` and other DIDs | Listing the `did:oip` address in its own `alsoKnownAs` |
| An HTTPS origin `https://example.com` | Serving the address alone as `text/plain` at `https://example.com/.well-known/oip/did` |
| A DNS name `example.com` (written `dns:example.com`) | A TXT record at `_oip.example.com` with value `did=<address>` |
| An AT Protocol handle (`at://alice.example.com`) | The handle's DID listing the `did:oip` address in its `alsoKnownAs` |

DIDs whose documents cannot carry `alsoKnownAs`, such as `did:key`, cannot point back and so cannot be verified aliases.

4.2. Gateways and clients MUST verify aliases before displaying them as belonging to a mind.

## 5. HTTP APIs and the web (informative)

- A gateway can describe an HTTP API from its OpenAPI document, mapping each operation to a capability with `ext["oip.openapi"]` holding the operation identifier.
- NLWeb sites expose MCP endpoints and are bridged under Section 2.
- Minds calling ordinary websites sign requests under the IETF Web Bot Auth profile: RFC 9421 signatures whose `keyid` is the JWK thumbprint of an operational key, with a `Signature-Agent` header naming a key directory that lists that key. A mind's host can serve that directory from the mind's operational keys.

## 6. People (informative)

- A human gateway reaches a person by email, SMS or a messaging service, renders packets as readable messages and converts replies into packets.
- Accepting a Commitment, granting a Delegation or any other binding act requires an explicit confirmation from the person (for example, a single-use confirmation link), and the resulting records are `bridged`.
- A person may take full control of their mind at any time through a custody handover: an `Update` signed by the gateway's committed control key that commits to the hash of the person's own key (Layer 1, Section 3.7), and removes the operational keys the gateway held. The address does not change. Once the handover event has been witnessed (Layer 1, Section 7.4), the former custodian can no longer control the mind: it could only create duplicity, which the resolution rule decides against it.

## 7. OAuth and credentials (informative)

- An OIP delegation can be presented to an OAuth authorisation server under RFC 8693 token exchange, yielding an access token whose `act` claims mirror the delegation chain.
- MCP clients can publish Client ID Metadata Documents that list their OIP address.
- Delegations and Receipts can be exported as W3C Verifiable Credentials 2.0 secured with `eddsa-jcs-2022`, re-signed by their authors, for ecosystems such as DIF KYA-OS.

## 8. Payments (informative)

| Rail | Offer and Commitment | Receipt evidence |
|---|---|---|
| x402 | `ext.x402` carries the payment requirements (scheme, network, asset, amount, recipient) | Evidence of kind `payment` with `ext.x402.settlement` holding the settlement response |
| AP2 | `ext.ap2` references Intent and Cart mandates | Payment mandate reference |
| ACP | `ext.acp` carries the checkout session reference | Order reference |
| L402 | `ext.l402` carries the invoice | Payment preimage |

A payments gateway converts an HTTP 402 challenge into an Offer with the rail's block, executes a payment Commitment through the rail, and returns the rail's proof as Receipt evidence.

## 9. ActivityStreams (informative)

| OIP | ActivityStreams 2.0 |
|---|---|
| Offer | `Offer` |
| Co-signing a Commitment | `Accept` with `inReplyTo` |
| Packet with verb `decline` | `Reject` |
| Intent, Receipt | Objects with OIP data under an extension context |
| Public feed | `OrderedCollection` |
