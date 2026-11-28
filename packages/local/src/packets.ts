// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * A packet that was received, as a mind's directory keeps it. A mailbox
 * gives a packet once, so a program that reads one writes it down before it
 * does anything else with it.
 */

import type { Received } from "@oip/client";
import {
  contentId,
  formatTimestamp,
  type Instant,
  type JsonObject,
  parseTimestamp,
} from "@oip/core";
import { type Packet, validateRecord } from "@oip/schema";

/** A packet that was received, as the mind's directory keeps it. */
export interface KeptPacket {
  /** The packet's content ID. */
  readonly id: string;
  /** The sender, whose signature on it counted when it was received. */
  readonly from: string;
  /** Whether it arrived sealed to this mind. */
  readonly sealed: boolean;
  /**
   * The evaluation time of the sender's signature, as a timestamp (core
   * 9.3): the later of the time the sender wrote into its proof and the
   * moment this mind first saw that proof. It is not when the packet came.
   * A sender whose clock is ahead moves it forward, and a proof that the
   * mind saw before, carried in another packet, dates it to that sight.
   */
  readonly time: string;
  /**
   * When the mailboxes were read by the reading that found it, by this
   * machine's clock, as a timestamp: one moment for all that one reading
   * found. No sender has a word in it. A packet kept before this was noted
   * has none.
   */
  readonly read?: string;
  /**
   * Its place among the packets that one reading of the mailboxes found,
   * from 0: the order they were given in. With `read` it says which of two
   * packets came first.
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
 * @param read - When that reading was made, by this machine's clock: the
 *   same for every packet of it.
 */
export function keptOf(received: Received, nth?: number, read?: Instant): KeptPacket {
  const { id, from, sealed, time, sentFor, broker, packet } = received;
  return {
    id,
    from,
    sealed,
    time: formatTimestamp(time),
    ...(read === undefined ? {} : { read: formatTimestamp(read) }),
    ...(nth === undefined ? {} : { nth }),
    ...(sentFor === undefined ? {} : { sentFor }),
    ...(broker === undefined ? {} : { broker }),
    packet,
  };
}

/**
 * Kept packets in the order they came: by the moment of the reading that
 * found each, and within one reading by the place the mailbox gave it. No
 * sender has a word in either: `created` is what the sender wrote, and the
 * time of its signature is the sender's to move too.
 *
 * A packet kept before the moment of its reading was noted is placed by
 * the time of its signature, and one kept without a place comes after
 * those of its reading that have one, by its content ID.
 */
export function inOrderOfArrival(packets: readonly KeptPacket[]): KeptPacket[] {
  return packets
    .map((packet) => ({
      packet,
      time: parseTimestamp(packet.read ?? packet.time) ?? 0n,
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
  const { id, from, sealed, time, read, nth, sentFor, broker, packet } = value;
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
    ...(typeof read === "string" && parseTimestamp(read) !== undefined ? { read } : {}),
    ...(typeof nth === "number" && Number.isSafeInteger(nth) && nth >= 0 ? { nth } : {}),
    ...(typeof sentFor === "string" ? { sentFor } : {}),
    ...(typeof broker === "string" ? { broker } : {}),
    packet: record.value,
  };
}
