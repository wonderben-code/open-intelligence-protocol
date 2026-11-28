# The `did:oip` DID method

**Status: Draft, for specification revision 2026-11-17 · Licensed under CC BY 4.0**

This document describes the `did:oip` method in the form that [DID Core](https://www.w3.org/TR/did-core/), Section 8, asks of a DID method specification. It is written for the W3C [DID Extensions](https://github.com/w3c/did-extensions) registry and for implementers of DID tooling.

It adds no rule. Every requirement of the method is in the [OIP specification](../spec/README.md), which is normative, and this document cites the clause for each. "Core" is [core.md](../spec/core.md) and "Layer 1" is [layer-1-mind-network.md](../spec/layer-1-mind-network.md). Where this document and the specification differ, the specification wins.

The key words MUST, MUST NOT, SHOULD and MAY are used here only where a cited clause uses them.

## 1. Summary

A `did:oip` DID names a **mind**: anything that holds keys and signs with them, such as a person, an AI agent, a service or a group. The Open Intelligence Protocol calls the DID the mind's **address**.

- **The identifier is self-certifying.** It is the hash of the first event the mind signed. Nobody assigns it, and no registry or ledger is needed to create it.
- **The identity is a log.** Every change of keys is an event that is signed with keys the event before committed to, by their hashes. This is pre-rotation, as in KERI.
- **Resolution is verification.** A resolver serves the log. Whoever resolves verifies every event of it and replays it into a DID document. Nothing is taken on a resolver's word.
- **Two histories are evidence.** A mind that signs two events for one position of its log has made proof of it, and resolvers keep and publish both.

The method was defined after a survey of existing methods, which is in Section 5.1 of the [technical architecture paper](../papers/02-technical-architecture.md). No existing method had all of: key rotation without a domain or a ledger, group control with a threshold, and a rule for time that does not rest on what a signer writes.

## 2. Method name

The method name is `oip` (Layer 1, 2.1). A DID of this method begins with `did:oip:`, in lower case.

## 3. Method-specific identifier

The method-specific identifier is a **content ID**: the SHA-256 digest of a record's canonical form, as a multibase-encoded multihash (Core, Section 3). For a DID it is the content ID of the mind's `Genesis` event (Layer 1, 2.2).

```abnf
oip-did      = "did:oip:" content-id
content-id   = "bciq" %x61-70 50base32char final-char
base32char   = %x61-7A / %x32-37            ; a-z, 2-7
final-char   = "a" / "i" / "q" / "y"
```

This is the grammar of Core, 6.1. A content ID is 56 characters, lower case only, and matches `^bciq[a-p][a-z2-7]{50}[aiqy]$` (Core, 3.2). The pattern admits exactly one spelling of each digest, and identifiers are compared as strings. A spelling that decodes to the same bytes and does not match the pattern is rejected.

An example:

```text
did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna
```

The content ID is computed as follows (Core, 3.1), where `JCS` is the JSON Canonicalization Scheme of RFC 8785 under the JSON profile of Core, Section 1, and `base32lower` is the RFC 4648 base32 alphabet in lower case without padding:

```text
contentId(r) = "b" + base32lower( 0x12 ‖ 0x20 ‖ SHA-256( JCS( r without member "proof" ) ) )
```

The identifier never changes. It does not change when the mind changes its keys, its services or its name. Two minds have the same identifier only if their genesis events are the same record, or SHA-256 has a collision.

### 3.1. DID URLs

| Form                                                 | Names                                                                                       | Clause               |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------- | -------------------- |
| `did:oip:<id>?versionId=<seq>-<content-id>`          | The mind as its log stood at one event. `seq` is the event's position, and 0 is the genesis | Layer 1, 2.4 and 3.3 |
| `did:oip:<id>#<multikey>`                            | A verification method: a key of the mind, by its Multikey string                            | Layer 1, 5.2         |
| `did:oip:<id>?versionId=<version-id>#<multikey>`     | The same key, at one version. Every proof by an operational key names its key in this form  | Core, 6.2            |
| `did:oip:<id>#home-<n>`, `did:oip:<id>#endpoint-<n>` | A service of the document                                                                   | Layer 1, 5.2         |
| `did:oip:<id>/<content-id>`                          | A record, by its content ID, with the mind whose homes are asked for it                     | Core, 6.3            |

The DID parameter `versionId` is supported, and resolution MUST support it (Layer 1, 2.4). `versionTime` is not: a version is named by its identifier, and a time that a signer wrote proves nothing (Core, 9.2).

## 4. Operations

A mind is controlled in one of two ways, fixed at its creation (Layer 1, 3.4).

- A **key-controlled** mind is changed by control keys. Each event reveals the keys that sign it and commits to the hashes of the keys that will sign the next (`next`), with a threshold that is a majority of them.
- A **member-controlled** mind, a collective, is changed by a majority threshold of its members, which are other minds. Each member signs with an invocation key of its own (Layer 1, Section 9).

Control keys sign identity events and nothing else. The keys in the DID document sign the mind's everyday records, and can never change its identity.

### 4.1. Create

A mind is created by making and signing a `Genesis` event (Layer 1, 2.3 and 3.6). The event states:

- the mind's `kind`, which is its own word: `human`, `agent`, `collective`, `institution`, `service`, or another short string;
- its controller: the first control keys and the commitment to the next, or the members and their threshold;
- optionally its operational, invocation and agreement keys, up to eight homes that serve its records, aliases and parents.

A key-controlled genesis is signed by every control key it reveals. A member-controlled genesis is signed by every member it names (Layer 1, 4.1). The DID is `did:oip:` followed by the content ID of the event.

Creation needs no permission and no network. The mind exists for a verifier once the verifier holds the genesis. To be found, the mind publishes its log to one or more resolvers, with `PUT /oip/v1/resolve/<id>` (Layer 1, 17.1). A mind SHOULD publish each event to at least two independent resolvers (Layer 1, 7.4).

### 4.2. Read (resolve)

Resolution has three steps.

1. **Fetch the log.** A resolver serves it as a `Bundle` at `GET /oip/v1/resolve/<id>` (Layer 1, 17.1). A home of the mind serves the same at `GET /.well-known/oip/mind/<id>` (Layer 1, 13.1). A bundle carries the events and, from a resolver, the time the resolver first saw each.
2. **Verify the log** (Layer 1, Section 4). Every event is a well-formed record of its type, follows the event before it by `seq` and `prev`, and carries the proofs its controller requires. A log with an event that fails is rejected. The time of each event is not the time its signer wrote: it is the later of that and the earliest time for which the verifier has evidence that the event existed (Core, 9.5).
3. **Replay it** into the identity state, and project the state as a DID document (Layer 1, Section 5, and [Section 5](#5-the-did-document) below).

With `versionId`, the document is produced from the log up to and including that event (Layer 1, 2.4).

A resolver is not trusted for what the log says: each event is signed. It is trusted, where a verifier chooses to trust it, as a witness of when it first saw each event (Core, 9.4). It can withhold a later event, which is why a verifier that relies on something new resolves again and asks more than one resolver (Layer 1, 6.3).

The reference driver, [`@oip/did-resolver`](../packages/did-resolver/README.md), implements DID resolution for the DIF `did-resolver` library and for the Universal Resolver. Its README lists the resolution errors it gives. Among them: `notFound` where no resolver holds the mind, `invalidDid` for a name that is no `did:oip` address, and `invalidDidUrl` for a `versionTime`.

### 4.3. Update

A mind is updated by appending an `Update` event to its log, or a `Fork` event, which also records a child mind (Layer 1, 2.3, 3.7 and 3.8). An event may replace the mind's operational, invocation and agreement keys, its homes and its aliases, and may list keys as revoked, with the time since which each was compromised.

Authority to update is checked by every verifier (Layer 1, 4.3 and 4.4):

- For a key-controlled mind, the event reveals control keys whose hashes the event before committed to, at least as many as its threshold, and each of them signs the event. The event commits to the next keys in turn.
- For a member-controlled mind, at least the threshold of the current members sign the event, and so does every member the event adds.

An implementation MUST destroy the private part of a control key once the event it signs is published (Layer 1, 7.4). A used control key can then sign no second event for the same position.

An `Update` with an empty `next` makes the log final: it can never be extended (Layer 1, 3.4). `Merge` is reserved, and a log that contains one is rejected in this revision (Layer 1, 3.9).

### 4.4. Deactivate

A mind is deactivated by appending a `Retire` event (Layer 1, 2.3 and 3.10). No event may follow it, and after it the mind's keys can sign nothing (Layer 1, Section 6). The event may name a successor.

A retired mind still resolves. Its document carries `deactivated: true` in its metadata, whichever version is asked for (Layer 1, 5.2). What the mind signed before it retired stays valid for a verifier that has evidence of when it was signed (Core, 9.7).

## 5. The DID document

Resolving a `did:oip` DID produces a DID Core document in the JSON representation, `application/did+json` (Layer 1, 5.2).

| Member                                                      | Value                                                                                                               |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `id`                                                        | The DID                                                                                                             |
| `verificationMethod`                                        | One `Multikey` entry for each operational, invocation and agreement key, in that order. Control keys are not listed |
| `authentication`, `assertionMethod`, `capabilityDelegation` | The operational keys                                                                                                |
| `capabilityInvocation`                                      | The invocation keys                                                                                                 |
| `keyAgreement`                                              | The agreement keys (X25519)                                                                                         |
| `service`                                                   | One `OIPHome` entry for each home, and one `OIPEndpoint` entry for each endpoint of a current location record       |
| `alsoKnownAs`                                               | The aliases that were verified in both directions (Layer 1, 5.3). An unverified alias is not shown as verified      |

Signing keys are Ed25519 and agreement keys are X25519, each as a Multikey string (Core, Section 4).

The document metadata carries `versionId`, `deactivated`, `parents` and `children`, and the controller state: `nextKeyHashes` and `nextThreshold` for a key-controlled mind, or `members` and `threshold` for a collective. Where the mind is duplicitous for the resolver ([Section 6.3](#63-two-histories)), the document is of the state before its branches part, and the metadata carries `duplicitous: true`.

The specification defines no JSON-LD context for `OIPHome` and `OIPEndpoint`, so there is no `application/did+ld+json` representation in this revision.

### 5.1. Example

This is the document of a mind at its genesis, from the specification's [test vectors](../spec/test-vectors/README.md) (case `did_document_amina_at_genesis`). It was asked for with `versionId`, so each key is named by the version.

<!-- vector: did_document_amina_at_genesis.didDocument -->

```json
{
  "id": "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna",
  "verificationMethod": [
    {
      "id": "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna?versionId=0-bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna#z6MkmokLxc16RJMiTUQKhefcXr7DYqCFFDNecG6ww1vDopBx",
      "type": "Multikey",
      "controller": "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna",
      "publicKeyMultibase": "z6MkmokLxc16RJMiTUQKhefcXr7DYqCFFDNecG6ww1vDopBx"
    },
    {
      "id": "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna?versionId=0-bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna#z6LSjppgRXVWAtPcdxjNBvYC64TQB2KZkRCKZxiHkvVCVmT3",
      "type": "Multikey",
      "controller": "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna",
      "publicKeyMultibase": "z6LSjppgRXVWAtPcdxjNBvYC64TQB2KZkRCKZxiHkvVCVmT3"
    }
  ],
  "authentication": [
    "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna?versionId=0-bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna#z6MkmokLxc16RJMiTUQKhefcXr7DYqCFFDNecG6ww1vDopBx"
  ],
  "assertionMethod": [
    "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna?versionId=0-bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna#z6MkmokLxc16RJMiTUQKhefcXr7DYqCFFDNecG6ww1vDopBx"
  ],
  "capabilityDelegation": [
    "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna?versionId=0-bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna#z6MkmokLxc16RJMiTUQKhefcXr7DYqCFFDNecG6ww1vDopBx"
  ],
  "capabilityInvocation": [],
  "keyAgreement": [
    "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna?versionId=0-bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna#z6LSjppgRXVWAtPcdxjNBvYC64TQB2KZkRCKZxiHkvVCVmT3"
  ],
  "service": [
    {
      "id": "did:oip:bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna#home-0",
      "type": "OIPHome",
      "serviceEndpoint": "https://amina.example"
    }
  ]
}
```

Its metadata:

<!-- vector: did_document_amina_at_genesis.didDocumentMetadata -->

```json
{
  "versionId": "0-bciqmwrzo6zt2xnoga2rkp77b7p2yicceqwiljl2d7dxoa4xpiugbgna",
  "deactivated": false,
  "parents": [],
  "children": [],
  "nextKeyHashes": ["bciql2w5qzxzapmnxorm7uwqusj4qu4njwwze34ii4e4hz3vc4hu6eda"],
  "nextThreshold": 1
}
```

## 6. Security considerations

This section follows RFC 3552, as DID Core, 8.3, asks. Section 8 of the [technical architecture paper](../papers/02-technical-architecture.md) has the analysis in full, and the resolver has a [threat model](threat-models/resolver.md) of its own.

### 6.1. What the method rests on

- **Ed25519 and SHA-256**, and for agreement keys X25519. Ed25519 verification is strict: `S` below the group order, canonical encodings, and a public key and `R` of full order (Core, 4.4). A signature that a lenient verifier would accept and a strict one would not is rejected by all.
- **A clock within 300 seconds** of true time on the machine that verifies (Core, 9.1).
- **Evidence of when an event existed**, from the verifier's own records or from a resolver it trusts as a witness (Core, 9.4).

No rule that protects anyone depends on a time a signer wrote (Core, 9.2).

### 6.2. Who may change a DID

Only the holders of the next control keys, or a majority of the members. An operational key that is stolen can sign records until the mind removes it, and cannot append an event to the log. A control key that was used is destroyed, and the next keys are known to the world only by their hashes until they are used, so an attacker has no public key to attack.

Thresholds are majorities (Layer 1, 3.4). Any two valid events for one position therefore share a signer, and a second history always names a key or a member that signed twice.

A mind that marks a key as compromised since a time withdraws what the key signed from that time on. This is the one statement a mind can make about its own past signatures, and it is public and attributable (Layer 1, 6.2).

### 6.3. Two histories

Two different valid events at one position of a log are **duplicity** (Layer 1, Section 7). A resolver keeps the first valid event it saw at each position, records when, and publishes any conflicting valid event as evidence. A verifier never chooses between branches by their length or by which is newer. The branch with the earlier evidence at the point where they part wins. Where the evidence cannot tell, the mind is duplicitous for that verifier, which accepts nothing of the mind that is pinned to a version after that point.

### 6.4. Attacks on the channel

| Attack                    | What the method does                                                                                                                                                         |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Eavesdropping             | A log is public. Nothing in it is secret                                                                                                                                     |
| Replay                    | An event is bound to its position by `seq` and `prev`, and to its content by its content ID. An old event shown again is the event the verifier already holds                |
| Insertion or modification | Every event is signed, and the identifier is the hash of the first. A changed event has another content ID, and does not follow its predecessor                              |
| Deletion                  | A resolver can withhold a later event. A verifier asks more than one resolver, and resolves again before it relies on something new (Layer 1, 6.3)                           |
| Man in the middle         | Services are reached over HTTPS, and integrity does not rest on it: whoever sits in the middle can withhold, as a resolver can, and can forge nothing                        |
| Denial of service         | Every size and count is bounded (Core, 1.6; Layer 1, Section 19). Verifying a collective needs at most four levels of member logs (Layer 1, 4.7). A resolver limits requests |
| Amplification             | A resolver answers the requester alone, with a log of bounded size                                                                                                           |

### 6.5. Residual risks

- **Lost control keys cannot be replaced.** If the keys that the latest event committed to are lost, the log can never be extended, and a stolen operational key could never be removed. The member name `recovery` is reserved for a later revision (Layer 1, 3.12). Until then, a mind backs up its next control keys after every identity event.
- **A verifier that has not seen the latest event cannot apply it.** A removed key signs nothing that counts for a verifier that has seen the removal. A verifier with a stale view, whose resolvers all withhold the event, is not protected.
- **A majority of a collective's members is the collective.** Whoever holds enough members' invocation keys changes its identity.
- **A resolver's clock is evidence.** A verifier that trusts a resolver as a witness trusts its first-seen times. A resolver with a wrong clock gives wrong evidence.
- **The algorithms are fixed in this revision.** A content ID is SHA-256 and a signing key is Ed25519. Every proof names its cryptosuite, and a later revision can add others. A new hash function changes the pattern of the identifier (Core, 3.2).

### 6.6. Secrets

A mind's private keys never leave its key store. No operation of this method sends a private key or any other secret to a resolver, a host or another mind.

## 7. Privacy considerations

This section follows RFC 6973, as DID Core, 8.4, asks.

- **A DID is a long-lived pseudonym.** Everything a mind signs is linked to its DID, for good. Someone who wants two activities kept apart uses two minds. Creating one costs nothing.
- **A log is public and cannot be taken back.** Resolvers keep the first event they saw at each position, by design. Put no personal data in an identity event. Nothing in an event asks for any: `kind` is a word of the mind's own choosing, and labels, homes and aliases are optional.
- **Aliases link identifiers.** An entry of `alsoKnownAs` ties the DID to a domain, a handle or another DID, and is shown as verified only when the other side points back. A mind that wants no such link lists none.
- **Lineage links minds.** A child names its parents, and a parent may acknowledge a child (Layer 1, Section 8). Both are public.
- **A resolver sees who asks about whom.** A verifier that minds this runs a resolver of its own, which can follow the stream of another (Layer 1, 17.1), or keeps what it resolved.
- **Services invite traffic.** The homes and endpoints in a document say where the mind is reached, and anyone may write there. A host bounds what it keeps for a mind, and a mind verifies what arrives before it uses it.
- **Nothing says who is behind a mind.** The method has no registration, and asks for no name, address or credential. A mind that a gateway holds the keys of says so in its genesis, so that nobody takes the gateway's word for the word of the system behind it ([Layer 0](../spec/layer-0-bridge.md), Section 1).
- **Deactivation is not erasure.** A retired mind's log is still served, with `deactivated: true`.

## 8. Implementations and conformance

- **The reference implementation**, in TypeScript, is in this repository: [`@oip/identity`](../packages/identity/README.md) verifies and replays logs, [`@oip/resolver`](../packages/resolver/README.md) is a resolver, and [`@oip/did-resolver`](../packages/did-resolver/README.md) is the driver for DID tooling.
- **A second implementation**, in Python, checks the test vectors independently: [`oip_vectors.py`](../spec/test-vectors/oip_vectors.py).
- **The test vectors** hold logs, DID documents for a person and a collective, a document of an earlier version of a retired mind, and negative cases for each rule of Layer 1, Section 4.
- **The conformance suite**, [`@oip/conformance`](../packages/conformance/README.md), checks a resolver over the wire against every requirement of Layer 1, Section 17, that can be checked so.

## 9. The registry entry

The entry for the DID Extensions registry is prepared below. Submitting it is a pull request to another organisation's repository, which is the project owner's to make. The contact is his to fill in.

```json
{
  "name": "oip",
  "status": "registered",
  "verifiableDataRegistry": "Self-certifying identity logs, served by resolvers",
  "contactName": "",
  "contactEmail": "",
  "contactWebsite": "https://github.com/wonderben-code/open-intelligence-protocol",
  "specification": "https://github.com/wonderben-code/open-intelligence-protocol/blob/main/docs/did-method.md"
}
```
