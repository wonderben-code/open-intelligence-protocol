# M12 security review: cryptography and encodings

**Reviewed:** 28 November 2026 · **Commit:** `9934c77` on `m12-hardening` · **Fixes:** `d5d5358`, `b54a119`, `44db2a7`, `635f209`, and the vectors of 26 December · **Specification revision:** 2026-11-17, with [OEP-0001](../../oeps/oep-0001-core-clarifications.md) to [OEP-0006](../../oeps/oep-0006-bridge-clarifications.md)

[BUILD.md](../../BUILD.md), M12, asks for security reviews by fresh agents, each with one area. This is the first: the cryptography and the encodings. The reviewer had the repository and the specification, changed nothing, and attacked with programs of its own.

This file records every finding and what was done about it, and then the report as it was written. Nothing was waived: a finding is **fixed**, or it is **queued** with where it goes, or it is **noted** where a reader will find it. [ADR-0045](../../docs/adr/0045-what-the-security-review-of-the-cryptography-changed.md) has the decisions.

## Verdict

"There is one finding of High severity, and I would not release with it open. It is not in the arithmetic: I could not forge a signature, a record or an identity, get a key or a signature past core 4.4 by either verification path, make one record have two content IDs or two records one, open a sealed packet as the wrong recipient, or read a key out of the keystore."

The High finding (C1) is fixed. One Medium finding (C3) waits for a decision of the maintainer's, and is said in the threat models meanwhile.

## What was done

| ID | Severity | Finding | What was done |
|---|---|---|---|
| C1 | High | A client destroyed the mind's next control key when the resolvers that answered served the log one event short | **Fixed.** A control key remembers the event that commits to it. The client refuses to extend a log that lacks that event, before it signs, publishes or destroys anything, and destroys a key only where the log shows that it signed. A key restored from a backup needs every resolver to answer before the first identity change. Tests cite Layer 1, 3.11 and 7.4 |
| C2 | Medium | A keychain lock overwrote its only copy of a role's key before the document sealed under the new key was stored | **Fixed.** Each key has an account of its own, and the key before is let go of only once the role is stored under the new one. A restored keystore has an identifier of its own |
| C3 | Medium | The lock of the everyday keys is the lock of the control keys, in every program shipped | **Queued, and noted.** The keystore and the client can keep the control keys under a lock and in a place of their own, and no program offers it. An option for it (a second lock that only the identity commands ask for) is M12's work. Whether it becomes the default is the maintainer's decision ([PROGRESS.md](../../PROGRESS.md), E14). Until then the threat models of the command, the MCP server and the two gateways say that what opens the process's keys opens the identity |
| C4 | Low | `ControlKeys.sign` bound a copy of the event and signed the caller's object, after a wait | **Fixed.** The keystore checks, binds and signs one copy of its own. `InvocationKeys.sign` the same |
| C5 | Low | The keystore wrote a role document longer than it reads | **Fixed.** Nothing longer than is read is sealed: the change is refused before a key is bound. A backup is read up to 20 MiB |
| C6 | Low | What a key remembers was in no count, so a backup that `backupDue` called current lacked it | **Fixed.** Every write is counted. `oip keys restore` names the resolvers that did not answer |
| C7 | Low | Sealing had no independent check | **Fixed.** The Python checker seals and opens, by a construction of its own held to RFC 9180's test vector. The vectors have two new kinds of case, `seal` and `sealed`: 3 must-accept cases and 19 negative cases with their controls. The differential tests compare the two implementations on sealings, byte for byte, and on sealed records. They found one difference, in the checker, which is fixed |
| C8 | Low | The Python checker accepted a `proof` member on the unsigned types | **Fixed.** It refuses one on all eight (core 11). Three negative cases with their controls: a `Session`, a `Bundle` and a `Sealed` record with a valid proof |
| C9 | Note | How far a `Sealed` record may pass 1 MiB is not in core 1.6 | **Queued:** Q25, for the next revision of the specification. The checker follows the reference implementation's number once the revision states one |
| C10 | Note | What OpenSSL accepts by itself differs by version | **Fixed** in the code: an engine is tried on forty honest signatures besides the seven fixed trials. **Queued** for the revision: the sentence of core 4.4 "OpenSSL accepts them" should say which behaviour it means, and the reason of the vector `signature-r-identity` likewise |
| C11 | Note | Classes of bad signature and key that the vectors did not have | **Fixed.** Twelve negative cases with their controls: six signatures and six identity logs whose control key signs its own genesis. `S = L` exactly is not among them, since no such signature satisfies the equation for a key of order L; ADR-0045 says why |
| C12 | Note | The indexer's keys are files in the clear | **Noted,** and corrected: the indexer's threat model said a keystore was M6's work. It now says what is so, and that the indexer does not use the keystore yet. **Queued** for M12's hardening: an indexer that reads its keys from a keystore |
| C13 | Note | An X25519 Multikey is accepted in writings that are not the key's own | **Queued:** Q36, for the next revision. A packet sealed to such a writing is lost without a word; no tool here writes one |
| C14 | Note | A `Hello` was accepted on any socket of a host for any challenge the host had open | **Fixed.** A socket takes the answer to its own challenge, and to no other |
| C15 | Note | Timing was not examined | **Noted** in the client's threat model, under what is left open. Measuring it is part of M12's performance and hardening pass |

## Still owed

- The option of C3, and the maintainer's word on the default.
- C12: the indexer reading its keys from a keystore.
- C15: a measurement.
- A review of these fixes by a fresh agent, with the fixes of the other four security reviews.

## The report, as it was written

**Reviewed:** 28 November 2026 · **Commit:** `9934c77` (worktree `/home/user/oip-m12-review`, detached) · **Specification revision:** 2026-11-17 · **Node.js** 24.22.1 with OpenSSL 3.5.9 · **Python** `cryptography` 50.0.1 with OpenSSL 4.0.2

### Verdict

There is one finding of High severity, and I would not release with it open. It is not in the arithmetic: I could not forge a signature, a record or an identity, get a key or a signature past core 4.4 by either verification path, make one record have two content IDs or two records one, open a sealed packet as the wrong recipient, or read a key out of the keystore. The signatures, the canonical form, the encodings, the proofs and the sealing held against everything I ran. What failed is what happens to keys around the cryptography. A client destroys the mind's only next control key because the one resolver that answered served the mind's own log as it was one event earlier (C1): two ordinary outages are enough, nobody need be hostile, and the mind's identity can then never change again. Below that, a keychain lock replaces the only copy of a key before the document sealed under the new one is stored, so the documented `oip keys restore --dir … --keychain` locks the original keystore out for good (C2), and every program the project ships opens the control keys with the everyday lock (C3). I would fix C1 and C2 before a release candidate, and put C3 to Eks as a decision. The rest are Low and Note.

Every claim below says whether I **ran** it or **read** it. The probes and their outputs are in `/tmp/claude-0/-home-user-open-intelligence-protocol/f7d7dc79-f099-5891-819b-d21a8d166ebe/scratchpad/review-m12-crypto/`. Each TypeScript probe runs as `PATH=/opt/node24/bin:$PATH node --conditions=@oip/source <probe>.ts` from that directory and imports the worktree's sources by path. Nothing was added to the worktree, and it is clean.

### Findings

| ID | Severity | Finding | Where |
|---|---|---|---|
| C1 | High | A client destroys the mind's next control key when the resolvers that answer serve the mind's own log one event short. The identity can then never change again. Ran. | `packages/client/src/mind.ts:1813-1829` (called at 1623); `mind.ts:1873`; `packages/client/src/lookup.ts:672-683` |
| C2 | Medium | A keychain lock overwrites the keychain's only copy of a role's key before the document sealed under the new key is stored. A backup restored to a second directory under the keychain locks the original keystore out of all four roles; a `changeLock` whose write fails locks the role out. Ran. | `packages/keystore/src/lock.ts:206-211`; `keystore.ts:189, 215, 239, 377-381`; `packages/cli/src/commands/keys.ts:156-161, 187` |
| C3 | Medium | In every program the project ships, the lock of the everyday keys is the lock of the control keys, in the same directory, and it stays in the process (and its environment) for the process's whole life. The separation of roles is of key bytes only. Read. | `packages/cli/src/commands/init.ts:70`; `packages/cli/src/commands/identity.ts:33-34`; `packages/local/src/mind.ts:78-86, 150`; `packages/local/src/bridged.ts:139` |
| C4 | Low | `ControlKeys.sign` binds a key to a copy of the event and then signs the caller's object, after a wait. An event that changed in between is signed, the key stays bound to the other, and signs that too: two events from one control key. `InvocationKeys.sign` has the same shape. Ran (control), read (invocation). | `packages/keystore/src/keys.ts:412-425`, `543-570` |
| C5 | Low | The keystore writes a role document it then refuses to read: the 4 MiB limit is applied on reading only. Four control keys bound to one event of 900 kB leave a control document of 4.8 MB, and after a restart the control keys are `damaged`, the next one included. Ran. | `packages/keystore/src/seal.ts:47, 89-103, 158`; `keys.ts:108-120, 420-421`; `content.ts:91-99` |
| C6 | Low | What a key remembers (the event a control key is bound to, the positions an invocation key signed for) is not counted by `backupDue`, and `restore` warns of control keys only. A backup that `backupDue` calls current restores a key that signs a second event for its position. Ran (control), read (invocation). | `packages/keystore/src/keys.ts:108-111, 422, 562`; `keystore.ts:176-180, 401-408` |
| C7 | Low | Sealing (Layer 1, 12.6) has no independent check. The vectors hold no `Sealed` record, the Python checker cannot open one, and its `network_ok` would refuse a valid one. ADR-0011 says a second implementation is owed. Ran (I wrote one: the two agree). | `spec/test-vectors/vectors.json`; `spec/test-vectors/oip_vectors.py:2492-2494`; `docs/adr/0011-hpke.md` |
| C8 | Low | The Python checker accepts a `proof` member on record types that core 5.1 says MUST NOT carry one (`Sealed`, `Bundle`), and no vector has such a case. Ran. | `spec/test-vectors/oip_vectors.py:1578-1582`; `vectors.json` |
| C9 | Note | How far a `Sealed` record may exceed 1 MiB is still not in core 1.6 (Q25). The implementation refuses a ciphertext of 1,398,124 characters and the Python checker accepts any. Ran. | `spec/core.md:19`; `packages/core/src/record.ts:43`; `oip_vectors.py:1536-1541` |
| C10 | Note | What OpenSSL accepts by itself differs by version, and the documents state one answer. Node's OpenSSL 3.5.9 refuses every small-order `R` and `A`; `cryptography`'s OpenSSL 4.0.2 accepts the vector's identity `R`. The start-up trials catch an engine that is looser, and with two honest samples cannot catch one that is stricter than core 4.4. Ran. | `spec/core.md:70`; vector `signature-r-identity` (`oip_vectors.py:4186`); `docs/adr/0016-native-ed25519.md:11`; `packages/core/src/ed25519.ts:161-211` |
| C11 | Note | Classes of bad signature and key the vectors do not have: a non-canonical encoding of `R` or of `A`, `x = 0` with the sign bit set, `S = L` exactly and `S` with a high bit set, a small-order `A` other than the identity, a small-order `R` other than the identity. The package's own tests have them all. Read (vectors), ran (the cases). | `spec/test-vectors/vectors.json` |
| C12 | Note | The indexer's keys are files in the clear, and `init` and `rekey` write the control key for the next identity event beside the key the indexer signs with. Its threat model defers this to "a keystore (M6)", which exists and is not used. Read. | `packages/indexer/src/init.ts:104-107`; `rekey.ts:286-297`; `main.ts:208-226`; `docs/threat-models/indexer.md:59, 90` |
| C13 | Note | An X25519 Multikey is accepted in spellings that are not the key's own (top bit set, or `u ≥ p`). A packet sealed to such a spelling of the recipient's real key is sealed without complaint and never opens. Ran. | `packages/core/src/multikey.ts:113-115`; `packages/net/src/sealed.ts:96-115` |
| C14 | Note | A `Hello` is accepted on any socket of a host for any challenge the host has open, not only on the socket that challenge was sent on. No attack found: `domain` and TLS stand. Read. | `packages/host/src/sockets.ts:170-171, 223-235`; `packages/net/src/hello.ts:134-146` |
| C15 | Note | Timing was not examined, and the arithmetic of secrets is JavaScript big integers: X25519 with the mind's static agreement key on every sealed record that arrives, Ed25519 signing of every `Ack` and `Hello`. A sender that is answered at once can time both. Read. | `packages/core/src/hpke.ts:154-174`; `packages/core/src/ed25519.ts:419-423` |

---

### C1 (High). A client destroys the next control key on the word of a stale log

**What it breaks.** Layer 1, 3.11 and 7.4 ask that a control key be destroyed *once the event it signed is published*. `destroyUseless` also destroys every control key "that no published event commits to", and decides that from the log as the resolvers that answered just served it. The client threat model trusts a resolver with "the times it first saw identity events and location records. Not the logs themselves" (`docs/threat-models/client.md:18`). A shorter log verifies: it is a prefix. Nothing in the keystore, the client's memory or the threat models covers a log that is short.

**The code** (read).

- `packages/client/src/mind.ts:1813-1829`: a key is removed if `revealed.has(publicKey) || !committed.includes(keyHash(publicKey))`, where `committed` is `state.controller.next` of the log just resolved.
- `mind.ts:1589`: `#extend` begins with a fresh `lookup.resolve`. `packages/client/src/lookup.ts:672-683`: a resolution succeeds if any one resolver serves a bundle; the others are skipped.
- `mind.ts:1873`: a publication succeeds if any one resolver took the log (`mind.test.ts:209` holds that as a test). So one resolver may hold event *n* and another only *n − 1*, by design.
- The client keeps no memory of its own log's head (`grep` of `mind.ts` for what `memory` holds: feed head, location `seq`, sessions, packets).

**Reproduction** (ran: `stale-resolver.ts`, output in `stale-resolver.out`). Real resolvers in process (the client's own test `World`), two resolvers A and B, one keystore that was never copied:

```
1. the mind is made. Events: 1 | control keys held: 1
2. an Update, published while B was away. Events: 2 | control keys held: 1 | the key held is the one the log now commits to: true
3. opened while A is away. Events as B serves them: 1
   the owner asks for an Update: OipError forbidden: the keystore does not hold the control keys the mind's log commits to: restore a backup that does
   control keys held afterwards: 0
4. A is back. Events: 2
   the owner asks for an Update: OipError forbidden: the keystore does not hold the control keys the mind's log commits to: restore a backup that does
   control keys held: 0 | backup due says: [ 'control', 'operational', 'invocation', 'agreement' ]
```

Step 3 is `Mind.open` and `mind.update({}, { control: lock })`, which is what `oip identity rotate` runs (`packages/cli/src/commands/identity.ts:48`). The key destroyed at step 3 is the one the real log commits to.

**Who can reach it, and what they gain.** Nobody need be hostile: resolver B is unreachable while the identity changes, and later A is unreachable when the owner asks for any identity change (`rotate`, `add-key`, `revoke-key`, `fork`, `retire`). Where a mind names one resolver, that resolver restored from an older copy does the same alone. Deliberately: whoever runs one of the mind's resolvers, and can keep the others from answering once, ends the mind's ability to change its identity. After that the mind cannot add or revoke an operational key, cannot declare one compromised, and cannot retire. Only a backup that holds that key mends it, and the refusal's advice ("restore a backup that does") arrives after the key is gone.

**A second consequence of the same assumption** (ran: `stale-restore.ts`). With a backup made after the genesis and restored after an Update that only A holds, and A away, the client finds the used control key "committed to" by B's log, signs a second event for position 1 with it, publishes it to B and reports success. A then serves `…j4fendyi` at position 1 and B `…nlgrtyly`. A verifier that asked both held A's event and did not call the mind duplicitous, so the time rules contain it; but the owner was told the change was made, and it stands only for whoever asks B alone. The keystore threat model's answer to an old backup ("the client checks the mind's published log before an identity event is signed") is only as good as the log the resolvers serve at that moment.

**Smallest change.**

1. In `destroyUseless`, destroy only what the log *reveals* (keys that have signed a published event). Drop `|| !committed.includes(keyHash(publicKey))`. The case that clause is for, a key made for an event that was never published, can be handled where it arises, from what the keystore itself knows: `mind.ts:1647-1650` already removes `made` when signing fails, and where `1591-1605` lets a pending event go, the keys that event's own `controller.next` commits to can go with it. A key that is bound to nothing and committed to by nothing the keystore knows of is then left alone: it costs nothing to keep, and `revealing` never picks it.
2. Remember the head of the mind's own log (`seq` and content ID) when an event is published, in the client's memory or, better, sealed with the control key it commits to. Refuse to extend, and destroy nothing, when the resolved log is shorter than what is remembered, and say which resolver is behind.
3. A test: the reproduction above, expecting the key to be held after step 3.

This is in the client and not in the cryptography. I followed the control key's life from the keystore into it, and another of the five reviews may have it too.

---

### C2 (Medium). A keychain lock destroys the only copy of a key before its replacement is in use

**What it breaks.** `docs/threat-models/keystore.md`, "The storage is deleted or damaged → A backup", and the promise of ADR-0017, decision 8, that a failed write leaves the keys as they were. `docs/adr/0019` and the README do not say that a keychain entry is shared by every keystore with the same identifier, or that a restore keeps the identifier.

**The code** (read).

- `packages/keystore/src/lock.ts:206-211`: `fresh` draws a key and calls `keychain.set(service, "<keystore>/<role>", key)`, which replaces what is there. It is called before the document sealed under the new key exists.
- `keystore.ts:377-381` (`changeLock`): `to.fresh(…)` and only then `storage.put(…)`.
- `keystore.ts:189, 215, 239` (`restore`): the restored keystore takes the backup's identifier, and `#write` calls `fresh` for each role under it. `mustBeEmpty` looks at the target storage only.
- `packages/cli/src/commands/keys.ts:156-161`: the command tells the user that "a backup is restored to a directory of its own (--dir)", and `--keychain` is offered (`keys.ts:127-130`). `packages/local/src/mind.ts:28` fixes the service to `oip` for every mind on the machine.

**Reproduction** (ran: `keystore.ts`, sections A and B, output in `keystore.out`), with a keychain that is a map, as the package's own tests use:

```
== A. A backup restored to a second place, under the same keychain ==
backup due before the restore: [ 'control' ]
the original opens before the restore: ok
same keystore id: true
keychain entries of the original that the restore overwrote: 4 of 4
the original's control keys after the restore: not-opened
the original's operational keys after the restore: not-opened
the original's invocation keys after the restore: not-opened
the original's agreement keys after the restore: not-opened
the restored copy holds the control key made after the backup: false

== B. A keychain lock changed for a new keychain key, and the write fails ==
opens before: ok
changeLock with a failing write: threw Error: ENOSPC: no space left on device
opens after: not-opened
```

**Who can reach it.** An owner who does what the documents ask: tries a backup out by restoring it to another directory on the same machine (`oip keys restore backup --dir ~/try --keychain`) while the mind's own directory is sealed with the keychain. Every key made since that backup is lost, among them the next control key if an identity event came after it, and with it the mind's ability to change (as in C1). Section B needs a full disk or a `changed` at one moment of `changeLock`; no shipped command calls `changeLock` yet, so only library users meet it. Nobody gains anything: it is loss, not disclosure, which is why it is Medium.

**Smallest change.**

1. `keychainLock.fresh` never replaces an entry. Keep each key under an account of its own, for example `<keystore>/<role>/<8 random bytes>`; the header already carries the account and is authenticated. `key()` then requires the prefix `<keystore>/<role>/` in place of equality (`lock.ts:214-218`). The entry before is deleted only after `put` has succeeded, by the caller.
2. `Keystore.restore` gives the restored keystore an identifier of its own (everything is sealed afresh anyway), or refuses when the lock already holds something for that identifier.
3. Tests for both sections above.

---

### C3 (Medium). The everyday lock opens the control keys, in every program shipped

**What it contradicts.** BUILD.md 3.4: "The keystore keeps each role apart. It stores the next control key separately." ADR-0017, decision 2: "A process that signs everyday records unlocks the operational keys and never holds a control key." `docs/threat-models/keystore.md`, what an owner should do: "Give the control keys one of their own, or a storage of their own." The keystore and the client can do all of that (`controlStorage`, `Locks` by role, `ControlOptions.control`). No shipped program does, and none offers the owner a way to.

**The reading it rests on.**

- `packages/cli/src/commands/init.ts:70`: `Keystore.create({ storage: fileStorage(home.keys), locks: lock })`: one lock, one directory. `packages/cli/src/commands/keys.ts:189` and `packages/local/src/bridged.ts:139` the same. There is no flag, variable or setting for a second lock or a second place (`grep` for `controlStorage` and `OIP_CONTROL` in `cli`, `local`, `mcp-server`, `bridge-a2a`, `bridge-mcp`: nothing).
- `packages/cli/src/commands/identity.ts:33-34` says so in the command's help: "signed with the control keys, which the same lock opens as the keys of everyday work."
- `packages/local/src/mind.ts:167`: `openMind` makes the lock from `OIP_PASSPHRASE` and gives it to `Mind`, which keeps it while it is open (`packages/client/src/mind.ts:128`), "and the control keys unless told otherwise" (`local/src/mind.ts:150`). A passphrase lock holds the passphrase for as long as it lives (`packages/keystore/src/lock.ts:135-136`).

**Who can reach it, and what they gain.** Whoever takes over a long-running program of a mind: the MCP server, which a model drives and which reads what strangers wrote; a gateway that answers strangers; `oip listen`. Its environment holds the passphrase, or its user's keychain the key, that opens the `control` document lying beside the `operational` one. So what should cost the owner an operational key, which the control keys can revoke, costs the identity: the intruder rotates the control keys and the mind is theirs for good. The control keys are indeed not *in memory* while everyday records are signed, which is what the threat model's row claims; what opens them is.

**Smallest change.** A decision for Eks first, since the one-lock design is deliberate and documented in the help. If it is to change: `oip init` takes a second lock for the control role (a passphrase typed only when an identity command runs, or `OIP_CONTROL_PASSPHRASE`, never read by `oip-mcp` or the gateways) and optionally `--control-dir`; `openMind` gives `Mind` the everyday lock only, and the identity commands ask for the control lock themselves (`Mind` already takes it for each call). If it is not to change, the threat models of the MCP server and the gateways should say that the process's passphrase is the identity's.

---

### C4 (Low). A control key signs an event other than the one it was bound to

**What it contradicts.** ADR-0017, decision 9: "The keystore signs the event itself … nothing would tie the bytes it is given to the event the key was bound to." Threat model: "A control key signs a second event for its position → It is bound, in storage, to the first event before it signs, and signs no other. Left: none while the stored document is the latest."

**The code** (read). `packages/keystore/src/keys.ts:412` computes `contentId(event)`; line 420 clones the event and binds the keys to the clone, with the comment "what is remembered must not change if the caller's object does"; line 422 awaits the write; line 425 signs `event`, the caller's object, as it is by then. `InvocationKeys.sign` (543-570) makes a shallow copy, records its content ID for the position, awaits the write and signs the copy, whose nested members are still the caller's.

**Reproduction** (ran: `keystore.ts`, section C). A storage whose `put` runs a callback once the control document is written; the callback changes one member of the draft:

```
the event the key is bound to, in storage: bciqg4dz…u7i
the event the key signed:                  bciqn6ea…4baq
the signature on the other event verifies: true
the same key then signs the bound event too: true bciqg4dz…u7i
two events, one control key: true true
```

**Who can reach it.** Code in the owner's process that changes a draft while `sign` is pending: a draft that is reused, or an object with accessors. It is the application's own mistake, and the keystore says in its own comment that it means to be proof against it. The gain to anyone else is nil; the cost to the owner is duplicity.

**Smallest change.** Sign what was bound: `signEvent(kept, …)` in `ControlKeys.sign`, with `kept` made before `contentId` is taken and used for both. In `InvocationKeys.sign`, `structuredClone` the event once at the start and use the clone for the position, the content ID and the signature. A test with a storage that changes the draft during the write.

---

### C5 (Low). A document the keystore writes and cannot read back

**The code** (read). `MAX_DOCUMENT_BYTES` (`seal.ts:47`) bounds `readSealed` (158), `decodeContent` (`content.ts:107`), `restore` (`keystore.ts:198`) and the CLI's backup file (`keys.ts:31, 148`). `sealDocument` (`seal.ts:89-103`) and `write` (`keys.ts:108-120`) bound nothing. A control key's `signing` holds the whole event, once for each key bound to it (`keys.ts:420-421`, `content.ts:96`); an invocation key holds up to 10,000 positions of about 130 bytes each.

**Reproduction** (ran: `keystore.ts`, section F). Four control keys, one `Genesis` that reveals them all and carries an `ext` block of 900,000 characters (a valid record, under 1 MiB):

```
signed, with proofs: 4
signing: ok
the control document is now 4803408 bytes; the most that is read is 4194304
the control keys after a restart: damaged
```

The process stopped between signing and publishing, which is the case `pending()` exists for; the keys that would publish the event, and the next control key, are then unreadable. By the same arithmetic (read, not run: about 130 bytes a position, and a third more in base64url) three invocation keys at 9,000 positions each pass 4 MiB before any of them reaches the 10,000 the README names, and a backup of such a keystore is made and cannot be restored.

**Who can reach it.** An owner with several control keys in one keystore and a large identity event, or a member that signs for collectives for a long time. The bytes are intact and the limit is the reader's own, so a patched reader recovers them; until then the identity cannot change.

**Smallest change.** Check the size where the document is made and refuse with `argument` before anything is written or bound (`signable` is the place for an event). Keep the event of `signing` once in a document, by content ID, and not once for each key.

---

### C6 (Low). What a key remembers is in no count, and an up-to-date backup forgets it

**The code** (read). `write(state, false)` (`keys.ts:422, 457, 562`) leaves `generation` as it was when a control key is bound or an invocation key records a position. `backupDue` compares generations only (`keystore.ts:401-408`). The asset list of the threat model has "What the keys remember … Lost, a key can be made to sign twice". `restore`'s documentation and the README warn of control keys that "signed and been destroyed since", and say nothing of invocation keys, whose signatures are in other minds' logs.

**Reproduction** (ran: `keystore.ts`, section D):

```
backup due after the backup: []
control generation after signing: 2
backup due after a control key was bound to an event and signed it: []
pending in the restored keystore: 0
the restored key signs another event for the position: true 1
```

**Who can reach it.** An owner who restores the backup that `backupDue` and `oip doctor` called current. For a control key the client's check against the published log covers it once the event is published (subject to C1); between signing and publishing nothing does. For an invocation key nothing does at all: the restored key signs a second event for a position of a collective's log, which names the member (Layer 1, 3.4 and Section 7).

**Smallest change.** Count changes to what keys remember, in the generation or in a second authenticated counter, and have `backupDue` report them. Say in `restore` and the README that an invocation key restored from a backup has forgotten the positions it signed for since.

---

### C7 (Low). Nothing independent checks sealing

**What it contradicts.** CLAUDE.md: the vectors are "golden values generated by an independent Python implementation". ADR-0011: "The Python checker does not seal or open. A second implementation of sealing, to test against, is owed to a later milestone." It is still owed at M12.

**What I found** (ran and read). `vectors.json` holds no record of type `Sealed` and no mention of HPKE (ran: a search of the parsed file). `oip_vectors.py` names `Sealed` only in the list of types and in the size rule; `network_ok` treats every type but `Session` as signed (`oip_vectors.py:2492-2494`) and would refuse a valid `Sealed` record for want of a `proof`. `packages/core/test/hpke.test.ts` reproduces RFC 9180, A.2.1, which shows the library is right, and nothing but the implementation's own tests shows that `info` and `aad` are those of 12.6.

**What I did about the doubt** (ran: `hpke_oracle.py`, `sealed.ts`, output in `sealed.out`). I wrote HPKE base mode for this suite from RFC 9180 in about sixty lines of Python on the primitives of `cryptography`, checked it against A.2.1, and held the implementation against it both ways with `info = "oip/1 sealed"` and `aad` the recipient's address:

```
oracle reproduces RFC 9180 A.2.1: True | opens it: True
plain        | opens: True | plaintext is the canonical form: True | packet id as TypeScript has it: True | proofs verify in Python: [True] | key is the first agreement key: True
beyond ASCII | opens: True | plaintext is the canonical form: True | packet id as TypeScript has it: True | proofs verify in Python: [True] | …
nested       | opens: True | plaintext is the canonical form: True | packet id as TypeScript has it: True | proofs verify in Python: [True] | …
plain | sealed by the Python oracle, received by TypeScript: yes   (and the other two)
```

So the implementation is right today, by a check that is not in the repository.

**Smallest change.** Put such an oracle into `oip_vectors.py` (the `cryptography` package has every primitive it needs), add `Sealed` vectors made by it (a positive case, and negatives: another `aad`, another `info`, a plaintext that is not canonical, a key of small order, a `proof` member), and correct `network_ok`.

---

### C8 (Low). The Python checker lets an unsigned record carry `proof`

**What it breaks.** core 5.1 and 11: "Records that this specification defines as unsigned … MUST NOT carry `proof`."

**Reproduction** (ran: `proofs.ts`, then `proofs_check.py`, which asks `record_ok`):

```
Sealed with proof | python: True | typescript: False    <<< the two differ
Bundle with proof | python: True | typescript: False    <<< the two differ
```

`record_ok` (`oip_vectors.py:1578-1582`) checks the form of `proof` wherever there is one and never the type. `network_ok` checks `Session` alone. No vector has an unsigned record with a `proof` (ran: the names and reasons of all 191 negative cases), so an implementation that tolerates one passes the vectors. The TypeScript implementation refuses it in the schema (`packages/schema/src/common.ts:39-49`) and in `verifyProofs`.

**Smallest change.** A check in `record_ok` against the eight unsigned types, and a negative vector with a control.

---

### C9 (Note). The allowance for a `Sealed` record has no number

core 1.6 says a `Sealed` record "MAY exceed the limit by its encoding overhead". The implementation reads that as a ciphertext of at most 1,398,123 characters; the Python checker judges no size for `Sealed` (`oip_vectors.py:1536-1541`). Ran (`proofs.ts`, `proofs_check.py`): at 1,398,124 characters TypeScript refuses with core 1.6 and Python accepts. An honest record never reaches it, so two implementations disagree only about what cannot open. M12 writes a new revision: this is Q25, and the number belongs in it.

### C10 (Note). "OpenSSL accepts it" depends on the OpenSSL

core 4.4 says OpenSSL "accepts small-order and mixed-order points"; the reason of the vector `signature-r-identity` says "OpenSSL accepts it"; ADR-0016 says the engine "does not check that `A` has order L". Ran (`ed-edge.ts`, `ed-openssl.ts`, `openssl_vector.py`, `openssl_vector.ts`):

- Node 24.22.1's OpenSSL 3.5.9, asked directly, refuses every signature whose `R` is a small-order point (all eight, with a mixed-order `A` chosen so that the plain equation holds), every small-order `A` in all fourteen spellings, and the vector's identity `R`. It accepts a mixed-order `A` (fourteen cases) and refused none of 2,000 honest signatures.
- `cryptography` 50's OpenSSL 4.0.2, asked directly, accepts the vector's identity `R`.

Both are wrapped, and wrapped they agree with each other and with the portable path (below). Two things follow. The statements should name what they were observed on. And ADR-0016's argument that an engine's `true` is "exactly what the four items allow" assumes the engine is the plain equation and nothing else; this one is stricter, which is harmless only because what it adds is inside what core 4.4 refuses anyway. The start-up trials (`ed25519.ts:161-211`) catch an engine that is looser. Against one that refuses something core 4.4 allows they have two honest signatures, and a service would then disagree with every client and say nothing. A cheap guard: a few dozen honest signatures in the trials, over several keys and message lengths.

### C11 (Note). Classes the vectors do not have

Read (the 191 negative cases), and ran (each class, by both paths, in `ed-edge.ts`). The vectors have `S + L`, an identity `R`, a mixed-order `R`, the identity as a control key and a mixed-order operational key. They do not have:

- a non-canonical encoding of `R` or of `A` (`y ≥ p`), or `x = 0` with the sign bit set: an implementation that decodes as ZIP 215 does and checks order afterwards is caught only if it also gets order wrong;
- `S = L` exactly, and `S` with bit 255 set;
- a small-order `A` other than the identity (orders 2, 4 and 8), and a small-order `R` other than the identity;
- a signature by a mixed-order `A` that the plain equation accepts (the vector with such a key is a log whose proof is by another key).

`packages/core/test/ed25519.test.ts` has all of them, three times over. An implementer in another language has the vectors.

### C12 (Note). The indexer's keys are files in the clear

Read. `oip-indexer init` writes `operational.key` and `next-control.key` as base64url with mode 600 into one directory (`init.ts:104-107`); `rekey` does the same (`rekey.ts:286-297`); `readKey` checks the mode and reads (`main.ts:208-226`). The threat model says so and defers it: "An operator who needs more keeps the key in a keystore (M6)", "The key is a file. A keystore is M6's work." M6 is built and the indexer has no way to use it. Whoever reads that directory holds the indexer's signing key and, unless the operator moved it as the usage text asks, the key that changes its identity.

### C13 (Note). An agreement key in a spelling that is not its own

Ran (`hpke.ts`). `decodeX25519Multikey` checks prefix and length, as core 4.2 asks, and X25519 ignores the top bit and reduces `u`. `hpkeSeal` to the recipient's real key written with the top bit set succeeds, and the recipient cannot open the result, because RFC 9180 puts the recipient's key as the sender wrote it into the KEM context and the recipient derives its own. Only a mind that lists its own key that way is hurt, and no tool here writes one. A rule in Layer 1, 3.5 that an agreement key is the canonical `u` (below `p`, top bit clear) would make it a malformed key and not a silent loss.

### C14 (Note). A challenge is the host's, not the socket's

Read. `Sockets.connect` issues a nonce into one memory for the host (`sockets.ts:170-171`) and judges a `Hello` against that memory (`223-235`); `verifyHello` asks only that the challenge is open (`hello.ts:134-146`). A `Hello` that answers the challenge of socket X is accepted on socket Y. I found no way to use it: a `Hello` is bound to the host's origin by `domain`, the client sets `domain` from the URL it dialled (`packages/client/src/socket.ts:296-298`, read), and a `Hello` in flight is inside TLS. Comparing `judged.value.challenge` with the socket's own nonce costs one line and removes the question.

### C15 (Note). Timing

Read only. `hpkeOpen` runs X25519 with the mind's static agreement key on an `enc` a stranger chose, in a copy of `@noble/curves` inside `@hpke/common` that works in big integers; Ed25519 signing does the same with the operational key. A mind that listens on a socket answers each packet with an `Ack` at once, so a sender can time both. The library rejects low-order `enc` before the ladder, to give no "free timing oracle", in its own words. I measured nothing. M1's review left the same question open for signing; it is still open, and now has a network-facing case.

---

### What I checked and found sound

**Ed25519 under core 4.4, by both paths** (ran: `ed-edge.ts`, 74 crafted cases, each judged by the portable path, by `verifyEd25519` with the OpenSSL engine, by OpenSSL alone, and by the library in strict and ZIP 215 modes; the cache of verified signatures emptied before each). Every case had the answer core 4.4 gives, by both paths: an honest signature; `S + kL` for every `k` that fits in 256 bits; `S = L`; `S = 0`; `S` with the top bit set; `R` the identity in four spellings with a valid plain equation; `R` with each of the seven non-trivial torsion points added; a mixed-order `A` with an `R` of order L and `k ≡ 0 (mod 8)`, and with `R = rB − kT`, for each torsion point (OpenSSL alone accepts all fourteen: this is the class the wrapper exists for); a small-order `A` in all fourteen spellings with a signature the plain equation accepts; each torsion spelling as `R` under an honest key; the sign bit of `R` and of `A` flipped. `isEd25519PublicKey` refuses all fourteen torsion spellings. A differential run of 300 changed signatures, keys and messages: no difference between the paths. All 130 signatures I could take from the vectors' positive cases and five negative ones: the portable path, the engine path and the Python checker agree on every one (`openssl_vector.ts`).

**The caches** (read). The memory of keys is keyed by the 32 bytes of the key, that of signatures by SHA-256 of signature ‖ key ‖ message with the two fixed lengths first; only a yes is kept; neither is reachable from the package's interface with another check (`index.ts` does not export `hasOrderL` or `verifiedOnce`, and `package.json` exports `.` only).

**Canonical form and the parser** (ran: `encodings.ts`, 27 texts, then `encodings_check.py`): the Python checker gives the same canonical form and content ID for every one. `__proto__` is an ordinary member, is in the content ID, survives the removal of `proof`, and pollutes nothing; a second `__proto__`, and a duplicate written with an escape, are refused; `-0`, `0e5`, `1E2`, `1.0`, `100e-2` and a 1 with four hundred zeros and `e-400` are the integers they are; `2^53` and `1e400` are refused; members sort by UTF-16 code units (U+1F600 before U+FF5E); U+2028 and DEL are written raw and `\u001f` in lower case. Read: `canonicalize` 5.1.0 sorts with the default comparator and serialises strings with `JSON.stringify`; the guard against a `toJSON` on the two prototypes; `withoutProof` copies own members.

**Content IDs, key hashes, Multikeys, base58, base64** (ran: `encodings.ts`). Upper case, padding, a wrong last character, a longer or shorter string, white space and another multibase prefix are no content ID. The lowest and highest 34-byte values with each prefix begin `z6Mk` and `z6LS` and have 48 characters. A Multikey with a zero byte in front, one character more or less, another case, white space, or a neighbouring prefix is refused with core 4.2; 123 of 174 sampled strings of the form `z6Mk{44}` decode to another prefix and are refused. base64url without padding refuses padding, a set tail bit, a length no encoding has, the other alphabet and white space; base64 with padding the same, and requires its padding. `@scure/base` 2.4.0 uses the platform's decoder for padded base64 where there is one (`lastChunkHandling: "strict"`, read) and Node 24 has none, so this run exercised the JavaScript path only.

**Timestamps** (ran: 27 strings): ten fraction digits, second 60, hour 24, 29 February of 2026 and 1900, a five-digit year, lower case, offsets, a space, a trailing newline, Arabic-Indic digits and signs are refused; 29 February of 0000, 2000 and 2024, and the first and last instants, are read and written back. Read: the Python checker uses `fullmatch` throughout, so a trailing newline is no match there either.

**Proofs** (ran: `proofs.ts`). A proof does not verify on a record with one member changed, or on the same content under another type. A member added (`id`, `previousProof`), `challenge` on an assertion, `authority` or `@context` added after signing, `created` with one more digit, another purpose, a `proofValue` with a zero byte in front or a character outside the alphabet, the key respelt in the verification method, position `00`, and another mind's address before the same key each fail, with the clause that applies. 256 proofs are judged and 257 are not; a proof three times in a set is one digest and equals `proofDigest`; a junk entry is rejected by itself. Read: the bytes signed are two digests of fixed length; a signed HTTP request's base is printable ASCII beginning `"@method": `, so neither can be taken for the other.

**Sealing** (ran: `hpke.ts`, `sealed.ts`). All fourteen spellings of the five low-order `u` values (each plus `p` where that fits, each with the top bit set; the package's tests have seven) are refused as a recipient key and as `enc`. A record does not open with `enc` respelt, another recipient's address as associated data, another `info`, another key, a changed or shortened ciphertext, or an `enc` of another length. Through `receiveSealed`: `key` renamed to the recipient's other agreement key, `to` renamed to another mind (with and without its key), delivery to another recipient, a set tail bit in the base64url of `enc`, padding, a `proof` member and another `suite` are each refused; a packet for bob alone that someone seals for cy is refused by cy under 12.4. A recipient named in `to` may be sent the packet again by another recipient, which is the design. The same randomness twice to one recipient reveals the XOR of the plaintexts, as documented, and to two recipients does not. Read: the client draws 32 fresh bytes for each recipient of each delivery (`packages/client/src/messages.ts:718-724`), and a retry seals again.

**The keystore's sealed documents** (ran: `keystore.ts`, section E). A document opens when re-serialised and does not open with another generation or nonce; another role, another member, and the control document in the operational place are `damaged` before any lock is asked; `n` of 2^13, 2^21 or 2^14 + 1, `r = 1` and `p = 2` are `unsupported` before anything is derived; seven characters do not seal. Read: the nonce is 24 fresh random bytes for each sealing; the header, with the lock's parameters, is the associated data; each public key is derived again from its private key; keys and the cipher's key are zeroed on `lock()`; the directory storage's link-and-remove; modes 700 and 600; no child process is given the passphrase (`packages/bridge-mcp/src/connect.ts:226-227`).

**Randomness** (ran: a search of every `src`). Every source is `crypto.getRandomValues`, `randomBytes` or `randomUUID` of `node:crypto`; `Math.random` appears only in the test kit's trap and in the lint guard. Nonces of packets, sessions and delegations are 16 random bytes, challenges 24, the request nonce 16.

**Also read and found as specified:** the Merkle tree hash (RFC 9162, with the two prefixes); the signature base and the reading of structured fields in `http-signature.ts` and `structured.ts` (a base determines its components and values; the nonce is forgotten at the instant the signature stops being accepted); `authenticate` builds the target URI from the service's configured origin.

### What I did not reach

- **Anything long.** No fuzzing campaign, no long differential run, no mutation testing, by the limits of the brief. The differential run was 300 cases.
- **Other OpenSSLs and other engines.** The engine path was run on OpenSSL 3.5.9 only. C10 is the reason that matters.
- **A browser.** The IndexedDB storage was read, not run; `@noble/hashes` scrypt and the platform base64 path that a browser takes were not exercised. The real keychains of the three platforms were not touched: C2 was shown with a keychain that is a map.
- **Side channels** (C15), and what is left in memory beyond what the code zeroes.
- **The A2A signatures** (`packages/bridge-a2a/src/signature.ts`): skimmed. It is JWS by `crypto.subtle` over third parties' cards, and four reviews of M9 read it.
- **The MCP SDK's request-state codec** behind `Confirmations`: not read.
- **Identity, delegation, Layer 2 and the time rules** beyond what C1 needed. I did not test whether `InvocationKeys.sign` can be made to sign twice by the route of C4; that part is read.
- **The vectors under the engine** (`OIP_ED25519=native pnpm test:vectors`) and the existing test suites: not run. I ran my own probes only.

### Smaller observations, none of them a finding

- `fileStorage` refuses a directory that others can read and does not ask whose it is (`packages/keystore/src/file.ts:57-61`); OpenSSH asks both. Read.
- `stretch.ts:65-70` takes scrypt from whatever `globalThis.process.getBuiltinModule("node:crypto")` gives when the module loads. On Node that is Node. In a page, a script that ran earlier chooses it, which ADR-0040, item 5 ("no caller chooses the function") does not quite cover; the threat model already gives up on a hostile script in the page. Read.
- A `Sealed` record is unsigned and takes members a reader ignores, so its content ID is whoever last forwarded it's to change (ran: a `Sealed` record with an added member is received). The client compares an `Ack`'s `sealed` only where the recipient's own endpoint answered it directly, so nothing keys on it across an intermediary today. Read.
- Eight spaces are a passphrase (ran). The keystore says it judges no further.
