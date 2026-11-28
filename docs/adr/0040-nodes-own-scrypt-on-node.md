# ADR-0040: On Node, a passphrase is stretched with Node's own scrypt

**Status:** Accepted, 28 November 2026 (M9).

It adds to [ADR-0002](0002-cryptography-libraries.md) and [ADR-0017](0017-the-keystore.md), which name `@noble/hashes` for scrypt.

## Context

A passphrase lock of `@oip/keystore` stretches the passphrase with scrypt (RFC 7914) under a salt of its own for each thing it seals. The scrypt was that of `@noble/hashes`, which is JavaScript and runs wherever JavaScript does.

That costs little in a browser, where a person unlocks a mind once. It costs a great deal in a test run on Node with coverage, where the engine counts every block it runs. One derivation at the least work factor a lock accepts (N = 2^14) takes about 0.1 seconds as plain JavaScript, and about 0.8 seconds with coverage. The tests of the CLI and of the gateways open a mind's keys many times each. With the gateways of M9, the tests with coverage took between thirty-four minutes and an hour on the machine they are written on, where they had taken seventeen minutes, and the test job on GitHub was cancelled at its limit of thirty minutes. One file of the A2A gateway's tests took 469 seconds with coverage.

Node has scrypt of its own, from OpenSSL. It is the same function. It runs off the thread that runs JavaScript, and coverage does not slow it.

## Decision

1. **On Node, the keystore stretches a passphrase with the scrypt of `node:crypto`. Elsewhere it uses that of `@noble/hashes`.** One module, `stretch.ts`, chooses when it is loaded. Nothing else in the keystore knows which was chosen.

2. **They are one function, and that is tested.** Each gives the keys of RFC 7914, Section 12, and both give the same key for what a keystore asks. A document sealed with one is opened with the other: the header of a lock names the parameters of scrypt, and nothing about who computed it.

3. **Node's module is asked for with `process.getBuiltinModule`.** The file names no module of Node in an import. A bundler that builds the keystore for a browser finds nothing there to look for, and warns of nothing. Where `process.getBuiltinModule` is not there, or gives no scrypt, the choice is `@noble/hashes`.

4. **The key is handed on as a plain array of bytes.** Node gives a `Buffer`. The keystore copies it and wipes the buffer, so that what it holds is of the same kind whichever scrypt made it.

5. **No caller chooses the function.** There is no option for it. An option to pass a function that stretches is an option to pass one that does not.

## Consequences

- The same file of tests takes 42 seconds with coverage, where it took 469.
- Unlocking with a passphrase on Node takes about half the time at the default work factor (N = 2^17), and does not hold the thread while it works.
- The keystore implements no cryptography, as before. OpenSSL's scrypt joins the libraries it rests on, and is checked against the same published vectors (ADR-0002, item 2).
- A keystore written on Node opens in a browser, and one written in a browser opens on Node, as before.
- A runtime that is not Node and has `process.getBuiltinModule` with a `node:crypto` that has scrypt uses that runtime's scrypt. It is held to the same vectors by the same tests, where the tests are run there.

## Alternatives

- **Leave it, and give the test job more time.** The job would pass. Every run of the checks would still take an hour longer than it need, here and on GitHub.
- **A lighter work factor in tests.** The tests already use the least a lock accepts. A lock that accepted less for tests would accept less.
- **Choose by a condition in `package.json`** (`imports`, with `node` and `default`). It needs every tool that reads the sources to resolve the same condition: the compiler, the test runner, the bundler, the linter and the documentation. One function that asks the runtime needs none of them to.
- **Import `node:crypto` where it is used.** A bundler for a browser must then be told to leave it out, by everyone who builds with the keystore.
