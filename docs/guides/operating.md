# Operating the services

For whoever runs a resolver, a host or an indexer for others. It says what each one keeps, what to decide before the first start, what to watch, and what to do when something is wrong.

[Containers](containers.md) has the images and the commands. Each package's README has its settings in full: [resolver](../../packages/resolver/README.md), [host](../../packages/host/README.md), [indexer](../../packages/indexer/README.md). This guide is the part that is the same for all three, and the decisions that are yours.

## What you run

| Service  | What it does for a mind                                                   | What it keeps                                           | What it holds that is secret |
| -------- | ------------------------------------------------------------------------- | ------------------------------------------------------- | ---------------------------- |
| Resolver | Serves the mind's identity log to anyone who asks                         | Every event it saw, and when it first saw each          | Nothing                      |
| Host     | Takes the packets sent to the mind, and serves what the mind publishes    | Mailboxes, the records and feeds of the minds it serves | Nothing                      |
| Indexer  | Lists the mind's profile, Offers and Intents, and answers who can do what | What was submitted and verified                         | One signing key of its own   |

You can run one of them or all three. They do not need each other, and a mind may use services from different operators.

None of them is trusted by the protocol. A client verifies what a service returns, so a service that lies is caught, and one that is down is passed over for another. What your users rely on you for is that the service is there, that it keeps what it was given, and that it treats everyone alike.

## Before the first start

**The origin.** A service is told the HTTPS origin its users reach it at (`OIP_RESOLVER_ORIGIN`, and so on). Signed requests name that origin, so it must be exactly what clients use. There is no default, and a service does not start without it. Changing it later breaks every signed request until clients use the new one.

**TLS.** A service speaks plain HTTP. Put a proxy in front that ends TLS. Set `TRUSTED_PROXIES` to the number of proxies between the internet and the service. With it too low, every request seems to come from the proxy and all your users share one rate limit. With it too high, a client can write its own address and escape the limit.

**The clock.** Run a time service such as NTP or chrony. The protocol allows clocks to differ by 300 seconds. A resolver also records when it first saw each event, and others treat that as evidence, so a resolver whose clock is wrong gives wrong evidence.

**The disk.** Each service keeps one SQLite database, with its write-ahead log beside it. Give it a volume that only the service's user can read. A commit is on the disk before a request is answered.

**What it may fetch.** A host and an indexer fetch from other services: a sender's log from a resolver, an inbox to forward to. They fetch HTTPS only, from public addresses only. Leave `FETCH_ALLOW` empty unless you run a test network, since it is what stops a stranger from making your service call your internal ones.

**A misconfigured service does not start.** It prints everything that is wrong, and ends.

## Decisions that are yours

### Resolver

- **Who may publish.** By default anyone may publish any mind's log, since a log proves itself: every event is signed. Set `AUTHENTICATED_PUBLICATION` to take a log only from a request its mind signed.
- **Nothing is ever removed.** A resolver keeps the first valid event it saw at each position, for good. That is its purpose. Plan the disk for growth.

### Host

- **Whom you serve.** Name the minds in `OIP_HOST_MINDS`, or set `OIP_HOST_OPEN` to take on any mind that brings its log, up to `MAX_MINDS`. With neither, the host serves nobody new. An open host is a public service: read the [threat model](../threat-models/host.md) before you run one.
- **Who may write to your minds.** A host takes a packet only from a sender whose log it can check. Set `OIP_HOST_RESOLVERS` to the resolvers it should ask, or strangers cannot write to the minds you serve.
- **How much each mind may keep.** A mailbox is bounded in items and in bytes, and so are the records and the feed a mind publishes. Beyond a bound the answer is `507`. Items leave a mailbox after `RETENTION_DAYS`, which is 30 at the least.
- **You cannot take a record back.** A host serves every record a feed it serves lists. There is no request that removes one.
- **You cannot read the mail.** Packets are sealed to the minds they are for. A host sees who wrote to whom, and when, and how much.

### Indexer

- **It has a mind of its own**, because it signs its answers. `oip-indexer init <directory>` makes it once. It writes three files: the mind's bundle, the key the indexer signs with, and `next-control.key`.
- **Move `next-control.key` off the machine.** It is the key that the mind's next identity event needs: with it, the indexer's identity can be changed, and without it a signing key that was read cannot be given up. The indexer never reads it. Keep it offline, and where you can find it.
- **The signing key is a file.** It must be readable by its owner alone, or the indexer does not start. Whoever can read the file, or the indexer's memory, can sign as your indexer.
- **Ranking is your policy.** The reference indexer ranks by text match and takes no payment. If you change that, say so: a result is your word, and users weigh it as such.

## Check it

Each service answers three paths without authentication.

| Path       | What it says                                                   | Use it for                      |
| ---------- | -------------------------------------------------------------- | ------------------------------- |
| `/healthz` | The process runs                                               | Restarting a process that hangs |
| `/readyz`  | It can do its work: the database opens, and it is not stopping | Taking it in and out of a pool  |
| `/metrics` | Its counts, in the Prometheus text format                      | Graphs and alerts               |

Then run the conformance suite against it, from outside, through your proxy:

```sh
npx oip-conformance resolver https://resolver.example
npx oip-conformance host     https://host.example
npx oip-conformance indexer  https://indexer.example --allow-skipped
```

It checks every requirement of the specification that can be checked over the wire, and says which clause each check rests on. Run it after every upgrade and every change to the proxy. A proxy that rewrites a header or a path breaks signed requests, and this is where you find out.

## Watch it

**Logs** go to standard output, one JSON object to a line, with `time`, `level`, `service` and `event`. A service logs its start, its stop and what went wrong: the class of an error, its code and where it arose. It does not log each request, which the metrics count, and it logs no key. `LOG_LEVEL` is `info` unless you set it.

**Metrics.** Every service counts its requests by route and status (`oip_<service>_requests_total`) and times them. Beyond that:

- the resolver counts what it merged, and the streams it has open;
- the host counts what it kept for its minds, and its open sockets;
- the indexer counts what was submitted and what it forwarded.

A label is never a mind's address or a path as it was asked for, so the metrics do not grow with your users and do not name them.

Alert on these:

| Sign                                             | What it usually means                                                               |
| ------------------------------------------------ | ----------------------------------------------------------------------------------- |
| `/readyz` fails                                  | The database cannot be opened or written                                            |
| Status `500`                                     | Something nobody expected. The log has it, and the client was told nothing of it    |
| Status `503` that does not pass                  | A check was cut short, or the database is held by another writer                    |
| Status `429` from many addresses                 | `TRUSTED_PROXIES` is wrong, or you are being flooded                                |
| Status `507` on a host                           | A mind's mailbox or storage is full: it is not reading its mail, or is being filled |
| Status `401` on signed requests after a change   | The proxy changed what was signed, or the origin is not what clients use            |
| The disk filling                                 | A resolver and a host grow, by design                                               |
| The clock more than a few seconds from true time | Fix it before it reaches 300                                                        |

## Limits and abuse

Each service limits requests by client address, with a burst and a steady rate, apart for reading and for writing. The settings are in each README. A client over its limit gets `429` with `Retry-After`.

What one mind can make a service keep is bounded too: a host's mailbox and storage for each mind, and an indexer's count of Offers and Intents for each mind. A stranger cannot fill your disk through one mind, and an open host bounds how many minds there are.

An indexer forwards a packet to at most fifty minds, and limits each sender whatever address it comes from, so it is a poor tool for spam.

Publish how to reach you about abuse. You cannot read packets, so a complaint about content can be acted on only by the mind that received it. What you can do is stop serving a mind, and say that you did.

## Back up, restore, upgrade

**Back up** the database directory as a whole, with the service stopped, or with SQLite's own online backup. Copying the file of a running database without its write-ahead log gives you a broken copy.

**A restore loses what came after the backup.** For a host, that is mail not yet read and records published since: senders still hold what they sent, and minds can publish again. For a resolver it is events seen since, which a mind publishes again with its next identity event, as it sends its whole log each time. Until then the resolver serves those minds' logs short. A mind's own client changes nothing on the word of a log that lacks an event it published, so a mind that names this resolver alone cannot change its identity until the event is served again. That is one more reason for a mind to name two resolvers (Layer 1, 7.4). The times it first saw them will then be the times of the second seeing, which is honest, and later than before.

**Upgrade** by replacing the program and starting it. It migrates its database as it starts. A database made by a newer version is not opened by an older one, so back up before an upgrade: there is no way down but the backup.

**Stop** with `SIGTERM`. The service finishes what it has begun and closes its database, within `SHUTDOWN_GRACE_MS`. Killing it loses nothing that was answered: a commit is on the disk before the answer goes out.

## When a key is at risk

Only the indexer holds a key. If its signing key may have been read, give it up:

```sh
oip-indexer rekey /etc/oip/indexer --control /media/safe/next-control.key \
  --compromised-since 2031-01-31T12:00:00Z
```

Stop the indexer first. The command adds one identity event to the mind's bundle. The event removes the old key, names a new one, and says since when the old one was in another's hands, if you say so: answers the old key signed from that time on then count for nobody who has seen the event. It is signed with the control key from `next-control.key`, which is why you kept that file where you can find it and nobody else can.

Then three things are yours to do.

- **Publish the bundle** to the resolvers, before the indexer starts again. Until they have the event, nobody knows that the old key was given up.
- **Move the new `next-control.key` off the machine.** The command wrote one for the event after this.
- **Destroy the control key you brought.** It has been used, and signs nothing more.

Tell your users. An answer signed with a key someone else holds is nobody's word.

## What is left to you

The [threat models](../threat-models/README.md) of the [resolver](../threat-models/resolver.md), the [host](../threat-models/host.md) and the [indexer](../threat-models/indexer.md) say what each is built against, and end with what is left open and what is the operator's to do. Read the one for what you run before you run it for others.
