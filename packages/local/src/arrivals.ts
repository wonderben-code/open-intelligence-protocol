// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The packets that reached a mind and wait to be dealt with, for a program
 * that answers them: a gateway, say.
 *
 * A mailbox gives a packet once. So a packet is written down as it is
 * read, before the client notes that it has it and before it is removed
 * from the mailbox, and stays written down until the caller says it is done
 * with it: a process that stops at any moment finds the packet again when
 * it next looks.
 */

import { join } from "node:path";

import { type Clock, type Retried, systemClock } from "@oip/client";
import type { JsonObject } from "@oip/core";

import type { Opened } from "./mind.ts";
import { inOrderOfArrival, keptFrom, keptOf, type KeptPacket } from "./packets.ts";
import { Store } from "./store.ts";

/** What waits for one mind. */
export class Arrivals {
  readonly #opened: Opened;
  readonly #pending: Store<JsonObject>;
  readonly #clock: Clock;

  /**
   * @param opened - The mind, open.
   * @param dir - The directory under which what waits is written down.
   * @param clock - This machine's clock: the moment of each reading is read on it.
   */
  constructor(opened: Opened, dir: string, clock: Clock = systemClock) {
    this.#opened = opened;
    this.#pending = new Store(join(dir, "pending"));
    this.#clock = clock;
  }

  /**
   * Reads the mind's mailbox, and gives every packet that waits: those it
   * found now, and those an earlier reading found that are not done with.
   * Oldest first: by the moment of the reading that found each, on this
   * machine's clock, and where in that reading the mailbox gave it. A
   * sender does not choose its place in the line: not by the time it
   * writes into its packet, and not by the time of its signature.
   */
  async waiting(): Promise<KeptPacket[]> {
    // The moment of this reading, one for all it finds, and the place of each packet among
    // them, in the order it is given.
    const read = this.#clock.now();
    let nth = 0;
    // Written down before the client notes that it has them, and before they are gone from the
    // mailbox: a process that stops at any moment finds each packet there, or here.
    await this.#opened.mind.receive({
      // What the mind could not send before is tried when the program has time for it: see
      // `retry`. A try waits for each endpoint a recipient names, and a reading is not to.
      retry: false,
      keep: (accepted) => {
        for (const received of accepted) {
          const kept = keptOf(received, nth, read);
          nth += 1;
          // A packet is dealt with once, however often it arrives or is given.
          if (this.#opened.inbox.get(kept.id) !== undefined) continue;
          this.#pending.put(kept.id, kept as unknown as JsonObject);
          this.#opened.inbox.put(kept.id, kept);
        }
      },
    });
    const waiting = this.#pending.all().flatMap(({ key, value }) => {
      const kept = keptFrom(value);
      // What is written there is no packet: nothing can be done with it, now or later.
      if (kept?.id !== key) this.#pending.delete(key);
      return kept?.id === key ? [kept] : [];
    });
    // In one order, whatever order the directory gives them in.
    return inOrderOfArrival(waiting);
  }

  /**
   * Whether a packet is written down as waiting, whether or not `waiting`
   * could read it just now. What a program keeps about a packet that
   * waits is not to be thrown away because a file could not be read once.
   */
  has(id: string): boolean {
    return this.#pending.has(id);
  }

  /** Is done with a packet: it waits no more. */
  done(id: string): void {
    this.#pending.delete(id);
  }

  /**
   * Tries again what the mind could not send before and is due, for as long
   * as the program has: see `Mind.retry`.
   *
   * @param spent - Asked before each packet: `true` leaves the rest for another time.
   * @returns What became of each packet that was tried: a program that keeps
   *   what it sent until an endpoint took it reads here that one did.
   */
  retry(spent?: () => boolean): Promise<Retried[]> {
    return this.#opened.mind.retry({
      only: "due",
      ...(spent === undefined ? {} : { spent }),
    });
  }
}
