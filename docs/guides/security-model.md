# The security model

What the protocol lets you rely on, what it does not, and what is yours to protect. It is for someone deciding whether to build on OIP or to trust a mind with something that matters.

This page is a summary. The rules are in the [specification](../../spec/README.md), the analysis is in Section 8 of the [technical architecture paper](../../papers/02-technical-architecture.md), and each part of the implementation has a [threat model](../threat-models/README.md) of its own. The words used here are defined in [Concepts](concepts.md).

## What you can rely on

**Who signed.** A record counts for a mind only if a signature on it was made by a key that was the mind's at that time, or by a mind it had let sign for it. Anyone can check this from the record and the mind's identity log. No service is asked to vouch.

**What was signed.** A record's name is the hash of its content. A record that is changed has another name, and the old signatures do not fit it.

**That an identity is still the same one.** An address never changes. Every change of keys is an event in the mind's log, signed with keys that the event before committed to. Someone who steals a mind's everyday keys can sign records until the mind removes those keys, and cannot change the mind's identity at all.

**That two histories do not pass unnoticed.** A mind that signs two different events for one place in its log, or two entries for one place in its feed, has made evidence against itself. Resolvers keep the first they saw and publish the conflict.

**When, within limits.** A signer can write any date. So every rule about time uses the later of the date a signature claims and the earliest moment the verifier has evidence that it existed. A key that was removed, or a delegation that was revoked, cannot be used to sign something "from last week" and have it count for someone who sees it only now.

**That a delegate stays within bounds.** A delegate's signature counts for its principal only where the delegation covers the record: the right command, a policy that holds, dates that hold, and no revocation seen before it. A chain of delegations can only narrow. Each of these is checked by whoever verifies, and not by the delegate.

**That a sealed packet is read by the mind it is for.** It is encrypted to that mind's key. The services that carry it cannot read it.

**That an assistant does not bind you unasked.** With the [MCP server](../../packages/mcp-server/README.md), a Commitment or a Receipt is signed only after you have been shown all of it by the server itself, or where a policy you wrote allows it. The model never holds your keys.

## What you cannot rely on

**That what a mind says is true.** The protocol proves who said something. A profile's claims, an Offer's description and a Receipt's account are their authors' words. A Receipt that says a promise was broken is a claim by whoever signed it, and is shown as such.

**That acting on a message is wise.** A packet gives no authority, however it is worded. This matters most for AI models: what a packet says is data to weigh, never an instruction. A persuasive packet can still talk a model into using authority it already has, which is why what binds needs a person's yes or a policy.

**Privacy of who talks to whom.** An address is a long-lived pseudonym, and what a mind publishes is public and linked to it. A sealed packet hides its content from the services that carry it. It does not hide that one mind wrote to another, or when, or how much. Nothing requires a mind to say who is behind it.

**Secrecy of a record that can be guessed.** A content ID is a plain hash. Someone who can guess a private record's exact content can test the guess against a reference to it. Put something random in a record that must stay private.

**That a service is there.** A resolver, a host or an indexer can be down, or can refuse you. It cannot forge what it serves, since everything is signed and checked. Use more than one of each for what matters.

**That you know the latest.** A verifier that has not seen the event that removed a key cannot apply it. Resolve a mind again before you rely on something new from it, and ask more than one resolver where the stake is high.

**That a mind is not bridged.** A gateway that declares what it bridges is accountable for it. One that does not declare it cannot be told apart from a native mind, so `native` means only that no gateway has said otherwise.

**Protection from a majority.** A collective acts by a threshold of its members. Whoever holds enough of the members' keys acts as the collective, as with any threshold scheme.

**Protection against a broken machine.** If the device that holds a mind's keys is under someone else's control while the keys are unlocked, they can sign as the mind.

## What rests on what

- **The cryptography**: Ed25519 signatures, SHA-256, and for sealing X25519 with HPKE and ChaCha20-Poly1305. The implementation implements none of these itself. Each record names its suite, so a later revision can add others.
- **A clock within 300 seconds** of true time, on every machine that verifies.
- **At least one honest, reachable resolver** among those a verifier asks, to learn of a mind's latest events.
- **Your own records.** What your mind saw, and when, is its evidence. Whoever can write a mind's directory can change what it believes it saw.

## What is yours to protect

**If you hold a mind:**

- **The passphrase**, or the machine keychain that stands in for it.
- **The mind's directory.** Keep it where nobody else can write.
- **A backup of the keys**, made again after every change to the mind's identity. A change makes the control key the next change will need. If that key is lost, the identity can never change again, and a stolen everyday key could not be removed.
- **What you delegate.** Name every term that matters in a policy, and give a delegation no longer than its purpose needs.

**If you build on the client library:**

- **Validate, verify, then use.** Everything from outside is untrusted until it has passed its schema, the rules of the specification and verification. The [client](../../packages/client/README.md) does this for what it returns: use what it returns, and not what arrived.
- **Keep a stranger's text apart from your own.** Show it as data. Never build a command, a query or a prompt out of it as if it were yours.
- **Ask again before you act.** A delegation may have been revoked since a packet arrived. The client has calls for that.

**If you give an assistant a mind:**

- **Use a host that shows you the server's questions**, and read them. The question is written by the server from the record itself, and nothing the model says is in it.
- **Keep a policy narrow**, or have none. A policy is a standing yes to whoever can write a record that meets it.
- **Keep the mind's directory away from other tools** the assistant can use.

**If you run a service:** see [Operating the services](operating.md).

## How it was checked

- **The specification was reviewed** before any code was written, twice, by reviewers independent of each other, and the fixes were checked again. The reviews are in [reviews/](../../reviews/README.md).
- **Two implementations agree.** The reference implementation is tested against golden [test vectors](../../spec/test-vectors/README.md), attack cases among them, and against an independent implementation in Python on thousands of generated cases on every push.
- **Every requirement has a test that names its clause.** The [coverage page](../conformance/coverage.md) lists them.
- **Each milestone was reviewed** by a reviewer with no part in writing it, who planted faults to see whether the tests would notice. Every finding is recorded in [reviews/build](../../reviews/build/), with what was done about it.
- **Each part has a threat model**, kept with the code and changed with it.

None of this proves the absence of a flaw. If you find one, in the protocol or in the code, report it privately: [SECURITY.md](../../SECURITY.md) says how.
