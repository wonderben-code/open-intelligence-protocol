// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * A packet that was received, as a mind's directory keeps it. A mailbox
 * gives a packet once, so a program that reads one writes it down before it
 * does anything else with it.
 */

import type { Received } from "@oip/client";
import { contentId, formatTimestamp, type JsonObject, parseTimestamp } from "@oip/core";
import { type Packet, validateRecord } from "@oip/schema";

/** A packet that was received, as the mind's directory keeps it. */
export interface KeptPacket {
  /** The packet's content ID. */
  readonly id: string;
  /** The sender, whose signature on it counted when it was received. */
  readonly from: string;
  /** Whether it arrived sealed to this mind. */
  readonly sealed: boolean;
  /** The evaluation time of the sender's signature, as a timestamp. */
  readonly time: string;
  /**
   * Its place among the packets that one reading of the mailboxes found,
   * from 0: the order they were given in. With `time` it says which of two
   * packets came first, and no sender has a word in it: `created` is what
   * the sender wrote.
   */
  readonly nth?: number;
  /** The mind it was sent for, if a chain of delegations showed it. */
  readonly sentFor?: string;
  /** The broker that forwarded it, if it was addressed to a query. */
  readonly broker?: string;
  /** The packet. */
  readonly packet: Packet;
}

/**
 * A packet as it is kept, from one as the client returned it.
 *
 * @param nth - Its place among what the same reading found, from 0.
 */
export function keptOf(received: Received, nth?: number): KeptPacket {
  const { id, from, sealed, time, sentFor, broker, packet } = received;
  return {
    id,
    from,
    sealed,
    time: formatTimestamp(time),
    ...(nth === undefined ? {} : { nth }),
    ...(sentFor === undefined ? {} : { sentFor }),
    ...(broker === undefined ? {} : { broker }),
    packet,
  };
}

/**
 * Kept packets in the order they came: by the time of the reading that
 * found each, and within one reading by the place the mailbox gave it. No
 * sender has a word in either. `created` is what the sender wrote, and
 * plays no part: with it, a sender put its packets before another's. A
 * packet kept without a place comes after those of its reading that have
 * one, by its content ID.
 */
export function inOrderOfArrival(packets: readonly KeptPacket[]): KeptPacket[] {
  return packets
    .map((packet) => ({
      packet,
      time: parseTimestamp(packet.time) ?? 0n,
      nth: packet.nth ?? Number.MAX_SAFE_INTEGER,
    }))
    .sort((one, other) => {
      if (one.time !== other.time) return one.time < other.time ? -1 : 1;
      if (one.nth !== other.nth) return one.nth - other.nth;
      return one.packet.id < other.packet.id ? -1 : 1;
    })
    .map(({ packet }) => packet);
}

/** A packet that is kept, read back: `undefined` for a file that holds no such thing. */
export function keptFrom(value: JsonObject): KeptPacket | undefined {
  const { id, from, sealed, time, nth, sentFor, broker, packet } = value;
  const record = validateRecord(packet);
  if (!record.ok || record.value.type !== "Packet" || contentId(record.value) !== id) {
    return undefined;
  }
  if (typeof from !== "string" || typeof sealed !== "boolean" || typeof time !== "string") {
    return undefined;
  }
  return {
    id,
    from,
    sealed,
    time,
    ...(typeof nth === "number" && Number.isSafeInteger(nth) && nth >= 0 ? { nth } : {}),
    ...(typeof sentFor === "string" ? { sentFor } : {}),
    ...(typeof broker === "string" ? { broker } : {}),
    packet: record.value,
  };
}
