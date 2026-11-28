// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * What the server keeps of its readings of the mailbox, in the mind's
 * directory: between calls, and between one run of the server and the next.
 *
 * A host may start the server anew for every conversation. What a reading
 * showed, and whose turn it is, is therefore the directory's to remember
 * and not the process's: a mailbox that forgets with each start never moves
 * on, and gives every conversation the same packets as new ones.
 */

import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { isContentId, isMindAddress, parseJsonBytes } from "@oip/core";

/** The file, in the mind's directory. */
export const READINGS_FILE = "inbox-readings.json";
/** The most packets one reading shows, and so the most that wait to be noted as shown. */
export const MAX_PENDING = 100;
/**
 * The most senders whose turn is remembered. The ones shown longest ago are
 * forgotten first: a sender that is forgotten counts as never shown, which
 * is next to what it was.
 */
export const MAX_TURNS = 1024;
/** The most bytes of the file that are read: what is written is far smaller. */
const MAX_BYTES = 262_144;

/** What is kept of the readings of a mailbox. */
export interface Readings {
  /** How many readings have shown a packet. */
  readonly count: number;
  /**
   * The packets the last reading showed, by ID: shown, and not yet noted as
   * shown. Nothing tells a server that a result arrived. The reading after
   * it notes them, and names them to whoever reads then.
   */
  readonly pending: readonly string[];
  /** By sender, the number of the reading that last showed a packet of that sender. */
  readonly turns: ReadonlyMap<string, number>;
}

/** What a directory that has never been read from keeps. */
const NOTHING: Readings = { count: 0, pending: [], turns: new Map() };

const isCount = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

/**
 * What a directory keeps of the readings before.
 *
 * A file that is not there, or holds anything but what this module writes,
 * says nothing: the packets of the last reading then wait as if they had
 * not been shown, and are shown again. A packet shown twice costs less than
 * one that was never seen.
 */
export function readingsIn(dir: string): Readings {
  let bytes: Uint8Array;
  try {
    bytes = readFileSync(join(dir, READINGS_FILE));
  } catch {
    return NOTHING;
  }
  const parsed = parseJsonBytes(bytes, { maxLength: MAX_BYTES });
  if (!parsed.ok) return NOTHING;
  const value = parsed.value;
  if (typeof value !== "object" || value === null || Array.isArray(value)) return NOTHING;
  const { count, pending, turns } = value as Readonly<Record<string, unknown>>;
  if (!isCount(count) || !Array.isArray(pending) || !Array.isArray(turns)) return NOTHING;
  const ids = pending as readonly unknown[];
  const pairs = turns as readonly unknown[];
  if (ids.length > MAX_PENDING || pairs.length > MAX_TURNS) return NOTHING;
  if (!ids.every((id) => isContentId(id))) return NOTHING;
  const last = new Map<string, number>();
  for (const pair of pairs) {
    if (!Array.isArray(pair) || pair.length !== 2) return NOTHING;
    const [sender, reading] = pair as readonly unknown[];
    if (!isMindAddress(sender) || !isCount(reading) || reading > count) return NOTHING;
    last.set(sender, reading);
  }
  return { count, pending: ids, turns: last };
}

/**
 * Keeps what is to be remembered of the readings. The file is the user's
 * alone, and is written whole or not at all.
 */
export function keepReadings(dir: string, readings: Readings): void {
  // The senders shown last are kept: the ones before them count as never shown.
  const turns = [...readings.turns.entries()]
    .sort(([, one], [, other]) => other - one)
    .slice(0, MAX_TURNS);
  const text = JSON.stringify({
    count: readings.count,
    pending: readings.pending.slice(0, MAX_PENDING),
    turns,
  });
  const file = join(dir, READINGS_FILE);
  // A name of this process's own: two servers of one mind that write at once each rename a
  // file of their own, and the later of the two stands.
  const partial = `${file}.${String(process.pid)}.partial`;
  writeFileSync(partial, text, { mode: 0o600 });
  renameSync(partial, file);
}
