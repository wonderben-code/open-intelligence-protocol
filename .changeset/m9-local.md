---
"@oip/local": minor
---

What every gateway does, in one place (Layer 0, Section 1).

- `withBridged(where, dir, system, work)` makes the mind a gateway holds for a system outside the network, or goes on with one an earlier run made: its `Genesis` names the gateway, an entry of the gateway's feed names that `Genesis`, and the work is given the `oip.bridge` block for the mind's profile (1.2).
- `Arrivals` gives the packets that wait for a mind. A packet is written down as soon as it is read from the mailbox, and waits until the program says it is done with it.
- `Store` keeps small JSON values by key, in files named by a digest of the key, and `fileNameOf` gives such a name for any text.
- `hold(dir, name, what)` lets one process at a time do a piece of work in a directory. A hold is a file its holder touches every few seconds, and one that nobody has touched for 30 seconds is taken over.
- `guardedReach(guarded)` is how a gateway's minds ask: under a guard, but for a network on this machine, which is reached by its routes.
- `recordText` makes a stranger's text one that a record holds, and cuts it between characters. `asciiJson` quotes a stranger's words as a string of JSON in ASCII, for a sentence of the program's own. `jsonText` writes a value as JSON text that a record holds.
- `Store.put` has what it wrote on the disk when it returns. `Store.has` says whether a file is kept under a key, readable or not. A `.partial` file that a stop left behind is cleared.
- `Arrivals` writes a packet down before the client notes that it has it, and `Arrivals.has` says whether a packet waits though it could not be read just now.
- `withBridged` refuses a directory whose `Genesis` names another gateway, protocol or endpoint than it was asked for.

The A2A gateway had the first three, and the gateway for MCP servers needs them all.

Later in the milestone:

- `hold`: of two processes that find a hold left behind, one takes it over. The hold is looked at again once the take-over is one process's alone.
- `Machine.delivery` gives a mind the limits of a delivery, and `Arrivals.retry(spent)` tries the outbox with the time a pass has left. `Arrivals` no longer tries the outbox each time it reads the mailbox.
- `Store.count` and `Store.stamps` say how many files a store has and when each changed, without reading them, and `Store.read` reads one by its file name. A key with half a surrogate pair has a file name of its own.
- `Arrivals.retry` gives what became of each packet it tried, as `Mind.retry` does: a program that keeps what it sent until an endpoint took it reads there that one did.

After the third review: a hold is not lost by one touch that fails. It is lost when its file is gone or another's, or when it could not be touched for half a minute. Let go, it removes its own file.

`inOrderOfArrival` puts kept packets in the order they came: by the time of the reading that found each and the place the mailbox gave it (`nth`), and by nothing a sender wrote. `Arrivals.waiting` notes the place and gives the packets in that order: it ordered them by `created` within one reading, which the sender writes.

After the fourth review ([ADR-0043](../docs/adr/0043-what-the-fourth-gateway-review-changed.md)): `answeredIn` says how a gateway's mind answers in the session a request came in: to everyone in a session of at most eight other participants (`MAX_SESSION_OTHERS`), for an hour, and to whoever asked alone in any other case.

`Arrivals` takes the clock of the program that reads, and notes the moment of each reading with the packets it found (`read` of a kept packet): the line of what waits is ordered by that moment, and by no time a sender can move.
