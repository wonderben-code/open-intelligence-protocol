# M12 security review: servers and the network surface

26 December 2026 · commit `282ced08bb41c9e97105251addd31829a2c9dc7a` · spec revision 2026-11-17 · Node.js v24.24.0 · reviewed in the worktree `/home/user/oip-rev-servers`, with probes and planted faults; the worktree is left clean.

## Verdict

The outward guards hold where it matters most: the guarded fetcher refuses every private, loopback, link-local, metadata, mapped, NAT64, 6to4 and Teredo address in every spelling I tried, re-checks the socket's address after it connects, and bounds size, time and redirects; size, media type and JSON depth are all checked before a body is used; signed-request origin binding and the persistent nonce store are sound; the socket own-challenge fix (C14) holds; and no cross-mind read, write or acknowledgement got through. The findings are about denial of service and one integrity gap, not forged identity or stolen keys. Three Medium issues should be fixed before a release candidate: a host's WebSocket slots have no per-address limit (contradicting the threat model), the three core services set no HTTP server timeouts (unlike the bridge), and an unverified mailbox copy can shadow and discard a genuine verified packet.

## Findings

| ID | Severity | Finding | Where |
| --- | -------- | ------- | ----- |
| S1 | Medium | **Ran.** A host's WebSocket sockets have no per-address limit; one address holds all 1024 slots and locks the host's own served mind out of its live channel. The threat model and the code's own comment promise such a limit | `packages/host/src/upgrade.ts:33-34,151`; `docs/threat-models/host.md:78` |
| S2 | Medium | **Ran.** The host, resolver and indexer start `serve()` with no `requestTimeout`, `headersTimeout` or `maxConnections`, so Node's defaults (60 s / 300 s / unlimited) stand. A trickle of slow or idle connections holds resources. The A2A bridge sets all three | `packages/host/src/main.ts:355`, `packages/resolver/src/main.ts:230`, `packages/indexer/src/main.ts:386` (cf. `packages/bridge-a2a/src/listen.ts:118-120`) |
| S3 | Medium | **Ran.** A mailbox post is form-checked, not verified, yet shares the delivery dedup keyspace. A corrupted copy posted to a mailbox occupies the packet's content ID, so the genuine verified packet is never stored and the sender is told it was. Contrary to L1 12.4 | `packages/host/src/host.ts:252-253,324-328,368-371`; `packages/host/src/store.ts` (`INSERT OR IGNORE` on `UNIQUE(mind,id)`) |
| S4 | Low | **Ran.** The resolver's 256 stream slots have no per-address limit; one address holds all 256 and locks every other client out of the live stream | `packages/resolver/src/app.ts:181-183` |
| S5 | Low | **Ran.** `addressKey` collapses every IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to one bucket `0:0:0:0::/64`. On a dual-stack bind, or behind a proxy that writes mapped form, all IPv4 clients share one rate-limit bucket | `packages/server/src/rate.ts:124-132` |
| S6 | Low | **Read.** A brokered delivery chains up to 32 endpoint POSTs of 10 s each with no per-delivery budget; one packet's fan-out to sybil minds with slow Locations stalls all 16 delivery slots for minutes. The threat model's "each with a time limit" is per-POST only | `packages/indexer/src/broker.ts:253-283`; `packages/net/src/location.ts` |
| S7 | Low | **Ran.** An unexpected method on a host/resolver route returns Hono's own 404, not 405 with `Allow`, and Hono's not-found responses lack `x-content-type-options: nosniff` (set only on gated routes) | `packages/server/src/gate.ts:120-122` (gated only) |
| T1 | Low | **Ran.** A planted fault that removes the 256-proof union cap in `sound()` survives its test file; the cap the module calls load-bearing (stops proof piling) is untested | `packages/server/src/intake.ts:111` |
| T2 | Low | **Ran.** A planted fault that removes the 50-mind fan-out ceiling (`MOST`) survives; the threat model's "never more than fifty" is untested (tests use exactly 50 against a 2-mind match) | `packages/indexer/src/broker.ts:208` |

## S1 — a host's WebSocket slots have no per-address limit

**What it breaks.** `docs/threat-models/host.md:78` promises, against "Many sockets, or sockets that say nothing": "A bounded number, **a limit on how many an address opens**, ten seconds to say `Hello`, a ping that cuts what does not answer, and a bound on the size." There is a bounded total (1024) but no per-address limit. One address can hold every slot, and the host's own served mind can then not open its live socket.

**The code (read).** `packages/host/src/upgrade.ts:33-34` documents the field as "The limit on how many connections one address may open", but line 151 uses it as a *rate*: `options.limiter.take(addressKey(...))`. The host wires this to `limits.owner` (60 burst, 600 per minute — `packages/host/src/main.ts`). The only occupancy bound is the global `sockets.room` against `MAX_SOCKETS` (1024, `upgrade.ts:146`). A socket authenticated by a `Hello` has no idle timer; it is held until the peer drops it or fails a 30 s ping. A mind is minted for free, so a stranger authenticates each socket and holds it.

**Reproduction (ran, `p04-socket-slots.ts`).**
```
bob brings his bundle: 201
eve holds 1024 sockets from 127.0.0.1 (welcomed as herself); refused on the way: 1; probe took 2912 ms
bob's own socket from 127.0.0.2: refused with 503
eve's sockets still open after an hour of the host's clock: 1024
bob's own socket, an hour later: refused with 503
oip_host_sockets_open 1024
```
One address opened and authenticated 1024 sockets (at the 600/min rate), then the served mind Bob, from a different address, was refused 503, and still refused an hour later.

**Who can reach it, and what they gain.** Anyone who can reach the host and mint a mind (free). They gain denial of the live socket channel for the host's served minds: those minds stop receiving pushed packets until slots free up, which they do not while the attacker holds them. HTTP inbox/mailbox delivery still works, so this is availability of the live channel, not loss of packets.

**Suggested fix.** Count open sockets per address key and refuse past a per-address cap (for example 64), separate from the opening rate. A test: fill one address to its per-address cap, show a further upgrade from it gets 503 while a second address still opens one.

## S2 — no HTTP server timeouts on the host, resolver or indexer

**What it breaks.** BUILD.md 3.7 and the bridge's own `listen.ts` show the project's standard: bound how long a connection may take. The three core services do not, so Node's defaults apply: `headersTimeout` 60 s, `requestTimeout` 300 s, and no `maxConnections`. A client that dribbles bytes, or opens idle keep-alive connections, ties up server resources cheaply, and nothing caps the number of connections.

**The code (read).** `packages/host/src/main.ts:355`, `packages/resolver/src/main.ts:230` and `packages/indexer/src/main.ts:386` each call `serve({ fetch, hostname, port }, …)` and never touch the returned server's `requestTimeout`, `headersTimeout`, `keepAliveTimeout` or `maxConnections`. Contrast `packages/bridge-a2a/src/listen.ts:118-120`, which sets `headersTimeout` 10 s, `requestTimeout` 30 s and `maxConnections` 256.

**Reproduction (ran, `p05-slow-headers.ts`).**
```
bob brings his bundle: 201
still open after 15012 ms of dribbling (no headers timeout below 15s)
```
A single socket sending one header line every two seconds was still open after 15 s. The bridge would have closed it at 10 s.

**Who can reach it, and what they gain.** Any unauthenticated client. With no `maxConnections` and 300 s request / 60 s header windows, a modest number of slow or idle connections degrade or stop the service for others.

**Suggested fix.** Set `requestTimeout`, `headersTimeout` and `maxConnections` on the returned server in each `main.ts`, as `listen.ts` does; keep them as small as the endpoints allow. A proxy in front (operating.md) mitigates this in production, but the services bind `0.0.0.0` and are reachable directly in `compose.yaml`, and the guide does not require the proxy to enforce timeouts. A test: assert the three timeouts are set on the server the service starts.

## S3 — an unverified mailbox copy shadows a genuine verified packet

**What it breaks.** L1 12.4: "A receiver MUST record a content ID for duplicate detection only after the packet has verified, so that a corrupted copy cannot cause the genuine packet to be discarded." The inbox path verifies before it records. The mailbox path (13.5) records without verifying, by design — but it writes to the same per-mind queue, keyed by the same `(mind, id)`, with `INSERT OR IGNORE`. So a corrupted copy placed in the mailbox records the content ID, and the genuine packet is then discarded.

**The code (read).** `packages/host/src/host.ts:355-371` (`post`): the mailbox record's form is checked (`validateRecordOfType`), proofs are not, the id is the content ID of the record (or of the inner packet for a `Forwarded`), then `#put(mind, id, record, now)`. `#put` (`host.ts:252-253`) calls `#store.put`, which is `INSERT OR IGNORE` on `UNIQUE(mind, id)`; if a row exists it returns having stored nothing. The inbox path (`host.ts:324-328`) verifies (`received.ok`), then `#room`, then the same `#put`, then `#store.accept`, and returns `STORED` — even when `#put` stored nothing because the id was already taken. The content ID excludes the proof, so a copy with a broken or replaced proof has the same id as the genuine packet.

**Reproduction (ran, `p03-mailbox-shadow.ts`).** Eve holds a packet Ada sent to Bob and Eve; she spoils its proof and posts it to Bob's mailbox.
```
same content ID: true
spoilt copy at the inbox: 400 undefined
spoilt copy at the mailbox: 202
genuine packet at the inbox: 202 {"stored":true}
genuine packet at the mailbox: 202
bob's mailbox holds 1 item(s)
  id = the packet's | proof is the genuine one: false | proof is the spoilt one: true
log lines of warn or error: 0
```
The inbox refuses the spoilt copy (400). The mailbox takes it (202). The genuine packet, delivered to the inbox, returns `stored:true` — but Bob's queue holds only the spoilt copy, which he will reject when he drains it. The genuine packet is lost, silently, and Ada was told it was stored.

**Who can reach it, and what they gain.** Anyone who knows a packet's content ID and can post to the victim's mailbox (open to all, 13.5): a co-recipient, a relay, a broker, or an observer. They gain silent suppression of a genuine packet to a served mind, with a success reported to the sender. The strongest case is a packet that reaches the recipient by mailbox (the recipient is offline or paused), where the attacker need only post its copy first.

**Suggested fix.** Keep the content ID recorded for duplicate detection only for packets that verified (12.4): either store mailbox items under a key that cannot collide with a verified packet's id (for example a per-post sequence), or let a later verified inbox delivery replace an unverified mailbox row of the same id. A test: post a corrupted copy to a mailbox, deliver the genuine packet to the inbox, and assert the drained item is the genuine one.

## S4 — the resolver's stream slots have no per-address limit

**What it breaks.** The resolver bounds streams globally (256) but not per address. One address holds all 256 and others cannot open a live stream. `docs/threat-models/resolver.md:65` promises only "a bounded number of streams", so this is defence that is thinner than the host's and than a reader might expect, not a broken promise.

**The code (read).** `packages/resolver/src/app.ts:181-183`: `if (streams.size >= maxStreams) throw new Unavailable(...)`. `streams` is a single global set; the per-address control is only the read rate limiter on opening.

**Reproduction (ran, `p06-resolver-streams.ts`).**
```
stream 257 from 203.0.113.7: 503 ...
one address (203.0.113.7) holds 256 streams open
a second address asks for a stream: 503 ...
after one is freed, the second address: 200
```

**Who can reach it, and what they gain.** Any client that can open 256 streams (the read limiter slows but does not stop this). They deny the live stream to everyone else. Clients can still poll `GET /oip/v1/resolve/:id`, so the impact is the convenience channel.

**Suggested fix.** Cap streams per address alongside the global cap. A test: fill one address to a per-address cap and show a second address still opens a stream.

## S5 — IPv4-mapped addresses collapse to one rate-limit bucket

**What it breaks.** Per-address rate limiting treats every IPv4-mapped IPv6 address as the same client.

**The code (read).** `packages/server/src/rate.ts:124-132`: for an IPv6 address the key is the first 64 bits. `::ffff:a.b.c.d` has sixteen leading zero bytes before the mapped IPv4, so the key is always `0:0:0:0::/64`, whatever the embedded IPv4.

**Reproduction (ran, `p01-addresses.ts`).**
```
"::ffff:10.0.0.1"                not public  key: 0:0:0:0::/64
"::ffff:8.8.8.8"                 not public  key: 0:0:0:0::/64
"0:0:0:0:0:ffff:a00:1"           not public  key: 0:0:0:0::/64
```

**Who can reach it, and what they gain.** Only where the service sees mapped addresses: a dual-stack bind (`HOST=::`) or a proxy that writes mapped form into `X-Forwarded-For`. The default bind is `0.0.0.0` (IPv4 only), so the shipped configuration is not affected. Where it does occur, every IPv4 client shares one bucket, so one client can exhaust the bucket for all of them, and per-IPv4 limiting is effectively off.

**Suggested fix.** Normalise an IPv4-mapped address to its IPv4 form before keying (treat `::ffff:a.b.c.d` as `a.b.c.d`). A test: assert two distinct mapped addresses get distinct keys.

## S6 — a brokered delivery has no per-delivery time budget

**What it breaks.** `docs/threat-models/indexer.md:72` says slow inboxes are handled by "A few deliveries are under way at once, each with a time limit." The time limit is per-POST (the fetcher's 10 s). A single delivery tries every endpoint of a Location in turn — up to 32 (`spec/schemas/Location.json`) — so a delivery can run ~320 s. With 16 slots (`maxAtOnce`) and a packet that fans out to sybil minds whose Locations list slow endpoints, all brokered delivery stalls for minutes.

**The code (read).** `packages/indexer/src/broker.ts:253-283` (`#deliver`): `for (const url of inboxes) { … await post(url, body, …) … }`, each `post` bounded by the fetcher's default 10 s, with no budget across the loop. `endpointsToTry` (`packages/net/src/location.ts`) returns every known endpoint, capped only by the schema's 32. Reflection to arbitrary URLs is acknowledged (`indexer.md:22`), and the flood and fetch-safety defences hold (rate limits, `GuardedFetcher`, fan-out ceiling); the gap is only the per-delivery time.

**Who can reach it, and what they gain.** A sender who can publish Locations the indexer resolves and sign a fan-out. Modest setup; the gain is stalling the indexer's delivery pipeline, not forging or widening reach.

**Suggested fix.** Give each delivery a total time budget across its endpoints, not only per POST, and say so in the threat model. A test: a Location with several slow endpoints is abandoned at the budget, freeing the slot.

## S7 — wrong status for unexpected methods, and missing nosniff on not-found

**What it breaks.** Defence in depth and correct HTTP. An unexpected method returns 404 rather than 405 with `Allow`, and Hono's own not-found responses do not carry `x-content-type-options: nosniff`.

**The code (read).** `packages/server/src/gate.ts:120-122` sets `access-control-allow-origin: *` and `x-content-type-options: nosniff` on every *gated* response (so all real endpoints carry them, which is correct — the data is public and signed). Responses from routes that do not match any method, handled by Hono's not-found, never pass through `gate()`.

**Reproduction (ran, `p08-limits-cors.ts`).** `PATCH /oip/v1/minds/<id>/inbox` returned `404` with no `Allow` header. (The same probe confirmed the defences that hold — see What held.)

**Suggested fix.** Register a not-found/method handler that returns 405 with `Allow` where a path exists for other methods, and adds `nosniff`. Low priority.

## T1 — the proof union cap is untested

Planted fault F21 removed the `MOST_PROOFS` (256) cap in `sound()` (`intake.ts:111`) and the intake test file passed. The existing test "are at most as many as a record carries, however many are shown" splits 300 proofs into two sub-256 copies against a fresh holder, so it exercises the `canCount` filter (fault F20 killed that), never the cap on the union of already-held and incoming proofs. The module's own comment calls this cap load-bearing: without it a stranger can pile verified-but-not-counting proofs onto a mind's event, which the comment ties to losing the mind when two resolvers' answers are merged. I did not confirm end-to-end accumulation across republications, so I rate it Low, but the cap deserves a test that feeds held + incoming proofs exceeding 256 and asserts no more than 256 are kept.

## T2 — the 50-mind fan-out ceiling is untested

Planted fault F38 removed `Math.min(…, MOST)` (`broker.ts:208`, `MOST = 50`) and the broker test file passed. The tests use `maxFanout: 50` against a match of two minds, so `most` is 50 either way and the ceiling never bites; nothing feeds `maxFanout > 50`. The threat model's headline promise (`indexer.md:44,70`) is "never more than fifty". A test should sign a fan-out above 50 against a larger match and assert at most 50 wrappers.

## What held

Confirmed by probe (ran) unless noted:

- **The guarded fetcher's address rules (`p01`).** Every loopback, private, link-local, carrier, benchmarking, documentation, multicast and reserved IPv4 range is refused; the cloud metadata address `169.254.169.254` is refused; IPv6 is refused unless inside `2000::/3`, and `2001::/23` (Teredo), `2001:db8::/32`, `2002::/16` (6to4), `3fff::/20`, NAT64 `64:ff9b::/96`, unique-local, link-local and every IPv4-mapped form are refused. Decimal, octal, hex, short and mixed IPv4 spellings, trailing dots, and backslash/at-sign/fragment tricks all resolve to the right host and are refused. Non-HTTPS and credentials-in-URL are refused before any name is resolved. An operator's `allow` range only ever widens, and one disallowed address refuses the whole name.
- **The fetcher's connection (`p01` + read).** The name is resolved once and pinned (`pinnedTo`), the socket's remote address is re-checked after connect (`sameAddress`), redirects are same-origin only and re-vetted, and size and time are bounded.
- **Limits before parsing (`p08`).** A 9 MiB declared body is refused 413 before parsing; a 12 MiB chunked body with no length is capped mid-stream; a non-`application/oip+json` body is 415; a 2000-deep JSON array is refused 400 by the profile reader.
- **Authentication and authorisation (`p07`).** The own-challenge fix (C14) holds: a `Hello` answering one connection's challenge is closed 4401 on another, and welcomed on its own. An `Ack` from a non-owner socket is refused (1008). A stranger's signed GET of another mind's mailbox is 403, an unsigned one 401, and the mailbox DELETE route checks the signer before it touches an item.
- **HTTP headers (read `gate.ts`).** Every gated response carries `access-control-allow-origin: *` (the data is public and signed) and `x-content-type-options: nosniff`; a genuine 500 carries no detail.
- **SQL and search (fault F41).** Tag `LIKE` escapes `%`, `_` and `\`; removing it is caught.
- **The nonce store (faults F17-F18).** A replay is caught atomically by the unique insert, and the signed URI is built from the configured origin, not the client's.

## Planted faults

44 faults, one at a time, each restored with `git checkout --` before the next; `git status --short` is empty. "Killed?" means a test failed for the fault (not a snapshot or type). Where a fault first survived because I ran the wrong file, the row shows the file that ought to notice and its result.

| # | File:line | Fault | Killed? | Killing test |
| --- | --------- | ----- | ------- | ------------ |
| F1 | server/ip.ts:79 | drop 169.254/16 (metadata) from SPECIAL_4 | Yes | is not the machine, the network behind it, or the cloud's metadata service: IPv4 |
| F2 | server/ip.ts:124 | drop the 2000::/3 requirement for IPv6 | Yes | is not them by any IPv6 name either |
| F3 | server/ip.ts:123 | treat private IPv4 as public (drop negation) | Yes | is one on the public internet |
| F4 | server/rate.ts:128 | key IPv6 by 96 bits not 64 | Yes | is the first 64 bits of an IPv6 address, however it is written |
| F5 | server/rate.ts:99 | never refuse over the limit | Yes | lets a burst through at once, and then one request each interval |
| F6 | server/rate.ts:105 | drop the maxClients eviction | Yes | holds a bounded number of clients, and lets go of the one heard from longest ago |
| F7 | server/http.ts:148 | drop the content-length pre-check | Yes | is refused unread when it declares more than the limit |
| F8 | server/http.ts:157 | drop the streaming length cap | Yes | is read no further than the limit when it declares nothing, or less than it sends |
| F9 | server/http.ts:209 | accept any media type | Yes | is refused as no record of another media type, before anything is read |
| F10 | server/fetcher.ts:294 | drop the https-only check | Yes | is refused for what is not HTTPS, or carries credentials, before any name is resolved |
| F11 | server/fetcher.ts:295 | drop the URL-credentials refusal | Yes | is refused for what is not HTTPS, or carries credentials, before any name is resolved |
| F12 | server/fetcher.ts:319 | allow any resolved address | Yes | is not this machine or the network behind it, however the URL writes the address |
| F13 | server/fetcher.ts:372 | drop the remote-address re-check | Yes | is given up where the socket is not at an address that was checked |
| F14 | server/fetcher.ts:386 | drop the streaming byte cap | Yes | reads a response up to its limit of bytes, and one byte more is too many |
| F15 | server/fetcher.ts:198 | drop the same-origin redirect check | Yes | follows no redirect to another host, scheme or port, or to what is no URL |
| F16 | server/fetcher.ts:186 | drop the max-redirects bound | Yes | follows a redirect to the same origin, so many times and no more |
| F17 | server/auth.ts:67 | swallow a replay instead of throwing | Yes | is taken by one of two processes that look at the same moment, and not by both |
| F18 | server/auth.ts:116 | bind to the asked origin, not the configured one | Yes | is nobody where the signature is for another origin: the service's own is what counts |
| F19 | server/auth.ts:48 | `seen()` always returns false | **No** | — (backstopped by `remember()`'s atomic insert, F17; no security impact — a test gap only) |
| F20 | server/intake.ts:142 | a control proof counts unlisted | Yes | are those that can count: not one whose signature fails, and not a stranger's |
| F21 | server/intake.ts:111 | drop the 256-proof union cap | **No** | — (T1: cap untested) |
| F22 | server/intake.ts:163 | do not stop a copy at the first unsound event | Yes | is not taken where it is no record at all, with what comes before it taken |
| F23 | server/intake.ts:149 | a member proof counts without an invocation-key match | Yes | are those of its members by keys that are theirs, for a collective's event |
| F24 | host/sockets.ts:233 | accept a Hello answering any connection's challenge (undo C14) | Yes | is closed with 4401 if what it says first authenticates no mind |
| F25 | host/sockets.ts:322 | drop "only the mind itself acknowledges" | Yes | closes the connection if it is refused, with the code of its problem as the reason |
| F26 | host/sockets.ts:366 | drop the maxWaiting (64) close | Yes | may leave only so many messages waiting while a resolver is asked *(lookup.test.ts)* |
| F27 | host/host.ts:316 | store a packet whose verification failed | Yes | is refused for what a recipient may not accept, and nothing is kept of it |
| F28 | host/host.ts:246 | drop the mailbox-full (507) check | Yes | holds a bounded number of items and of bytes for one mind |
| F29 | host/upgrade.ts:135 | drop the mind-URL / hosts() check | Yes | is refused with 500, and nothing said of why, when the host fails |
| F30 | host/upgrade.ts:142 | drop the oip.v1 subprotocol requirement | Yes | refuses a connection before the handshake where it can *(main.test.ts)* |
| F31 | host/upgrade.ts:146 | drop the room / stopping refusal | Yes | is refused with 503 when as many are open as it serves, or when it is stopping |
| F32 | host/upgrade.ts:152 | drop the upgrade rate limit | Yes | refuses a connection before the handshake where it can *(main.test.ts)* |
| F33 | host/upgrade.ts:113 | accept binary messages (drop 1003) | Yes | closes a connection that authenticates nobody, sends no text, or sends too much *(main.test.ts)* |
| F34 | resolver/app.ts:178 | drop the since/Last-Event-ID format check | Yes | goes on from a cursor, given in the query or as the last event a client had |
| F35 | resolver/app.ts:181 | drop the maxStreams cap | Yes | is one of a bounded number, and ends when the resolver stops |
| F36 | resolver/app.ts:203 | accept a non-Bundle at PUT /resolve | **No** | — (test gap; `resolver.publish` reads `record.log`, so impact is limited) |
| F37 | indexer/app.ts:107 | drop the maxRecords (100) bound | Yes | are refused as a whole where the body is no submission, or holds too much |
| F38 | indexer/broker.ts:208 | drop the 50-mind fan-out ceiling | **No** | — (T2: ceiling untested) |
| F39 | indexer/broker.ts:162 | drop the maxWaiting (10000) refusal | Yes | is made a few at a time, and packets are refused for now when too many wait |
| F40 | indexer/broker.ts:200 | drop the perSender fan-out rate limit | Yes | is limited for each sender, whatever address it sends from |
| F41 | indexer/store.ts:86 | drop LIKE escaping of %/_/\\ in a tag | Yes | finds only what carries every tag it asks for, by the whole tag or by its prefix |
| F42 | bridge-a2a/server.ts:185 | accept any content-type (drop 415) | Yes | reads a request that says it is JSON, and no other: a page in a browser cannot post one unasked |
| F43 | bridge-a2a/server.ts:188 | drop the MAX_REQUEST_BYTES (413) bound | Yes | reads no request that is larger than a packet can be |
| F44 | bridge-a2a/server.ts:181 | accept non-POST at the RPC endpoint | Yes | is at its path alone, and is fetched with GET |

Four faults survived their tests: F19 and F36 are test gaps with little or no security impact (F19 is fully backstopped by the atomic nonce insert); F21 and F38 are the test gaps T1 and T2. The surviving faults are in `server`, `resolver` and `indexer`; the guards of `host` and the A2A gateway killed every fault planted in them.

## Not examined

- The **MCP bridge's** transports (`packages/bridge-mcp/src/relay.ts`, `connect.ts`, `gateway.ts`) and the fifth-round bridge diff `f495c70..6e79c6b` beyond reading `reviews/build/M9-bridge.md`: I read the review record and the A2A HTTP surface and planted faults in the A2A gateway, but did not run probes against the MCP bridge transport or the A2A relay/outbox paths.
- The **DID resolver** (`packages/did-resolver`) and the **Explorer** server/fetching (`apps/explorer`): read only in the earlier pass, no probes run this session.
- The **A2A served-side** task store growth, waiting/ordering and outbox (`front.ts`, `relay.ts`): read in part; the fifth round's fixes (H1–H14) were checked by reading the review record, not re-run.
- **`examples/`** that listen, and the live behaviour of the **Dockerfile/compose** images (I reviewed them by reading; building and running the images was out of scope for in-process probing).
- End-to-end confirmation of **T1's** proof accumulation across republications, and of **S6** against a live tarpit (reasoned from the code and schema caps, not run).
