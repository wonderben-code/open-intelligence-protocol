// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { clause } from "@oip/testkit";
import { afterAll, describe, expect, it } from "vitest";

import {
  keepReadings,
  MAX_PENDING,
  MAX_TURNS,
  READINGS_FILE,
  readingsIn,
} from "../src/readings.ts";

const dir = mkdtempSync(join(tmpdir(), "oip-readings-"));
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

const id = (at: number): string =>
  `bciq${"abcdefghijklmnop"[at % 16] ?? "a"}${"abcdefghijklmnop"[Math.floor(at / 16) % 16] ?? "a"}${"a".repeat(50)}`;
const mind = (at: number): string =>
  `did:oip:bciq${"abcdefghijklmnop"[at % 16] ?? "a"}${"abcdefghijklmnop"[Math.floor(at / 16) % 16] ?? "a"}${"abcdefghijklmnop"[Math.floor(at / 256) % 16] ?? "a"}${"a".repeat(48)}a`;

/** Writes the file as some other program might have, and reads it as the server does. */
function reads(text: string): ReturnType<typeof readingsIn> {
  writeFileSync(join(dir, READINGS_FILE), text);
  return readingsIn(dir);
}

const NOTHING = { count: 0, pending: [], turns: new Map() };

describe(`${clause("L0 2.2")} what a directory keeps of the readings of its mailbox`, () => {
  it("keeps what the last reading showed and whose turn it is, between one server and the next", () => {
    expect(readingsIn(join(dir, "no-such-directory"))).toStrictEqual(NOTHING);
    expect(readingsIn(dir)).toStrictEqual(NOTHING);
    const kept = {
      count: 7,
      pending: [id(1), id(2)],
      turns: new Map([
        [mind(1), 7],
        [mind(2), 3],
      ]),
    };
    keepReadings(dir, kept);
    expect(readingsIn(dir)).toStrictEqual(kept);
    // The file is the user's alone, and nothing is left beside it.
    expect(statSync(join(dir, READINGS_FILE)).mode & 0o777).toBe(0o600);
    expect(readdirSync(dir)).toStrictEqual([READINGS_FILE]);
    // What is kept next takes its place whole.
    keepReadings(dir, { count: 8, pending: [], turns: new Map([[mind(3), 8]]) });
    expect(readingsIn(dir)).toStrictEqual({
      count: 8,
      pending: [],
      turns: new Map([[mind(3), 8]]),
    });
  });

  it("remembers the turns of the senders shown last, and forgets the ones before them first: a sender that is forgotten counts as never shown", () => {
    const turns = new Map(
      Array.from({ length: MAX_TURNS + 10 }, (_, at): [string, number] => [mind(at), at + 1]),
    );
    keepReadings(dir, {
      count: MAX_TURNS + 10,
      pending: Array.from({ length: MAX_PENDING + 5 }, (_, at) => id(at)),
      turns,
    });
    const read = readingsIn(dir);
    expect(read.turns.size).toBe(MAX_TURNS);
    // The ten shown longest ago are the ten that are gone.
    for (let at = 0; at < 10; at += 1) expect(read.turns.has(mind(at))).toBe(false);
    expect(read.turns.get(mind(10))).toBe(11);
    expect(read.turns.get(mind(MAX_TURNS + 9))).toBe(MAX_TURNS + 10);
    // No reading shows more than so many packets.
    expect(read.pending).toHaveLength(MAX_PENDING);
    expect(readFileSync(join(dir, READINGS_FILE)).length).toBeLessThan(262_144);
  });

  it("takes a file that holds anything else to say nothing: the packets of the last reading are then shown again, and none is taken as shown that was not", () => {
    const good = { count: 2, pending: [id(1)], turns: [[mind(1), 2]] };
    expect(reads(JSON.stringify(good))).toStrictEqual({
      count: 2,
      pending: [id(1)],
      turns: new Map([[mind(1), 2]]),
    });
    for (const [why, text] of [
      ["no JSON", '{"count":1,"pending":['],
      [
        "a duplicate member, which the profile of core 1 refuses",
        '{"count":1,"count":2,"pending":[],"turns":[]}',
      ],
      ["no object", "[]"],
      ["nothing", "null"],
      ["a count that is no number", JSON.stringify({ ...good, count: "2" })],
      ["a count below nothing", JSON.stringify({ ...good, count: -1, turns: [] })],
      ["a count that is no whole number", '{"count":1.5,"pending":[],"turns":[]}'],
      ["packets that are no list", JSON.stringify({ ...good, pending: {} })],
      [
        "a packet that is no content ID",
        JSON.stringify({ ...good, pending: [id(1), "../../keys"] }),
      ],
      ["a packet that is no text", JSON.stringify({ ...good, pending: [7] })],
      [
        "more packets than a reading shows",
        JSON.stringify({
          ...good,
          pending: Array.from({ length: MAX_PENDING + 1 }, (_, at) => id(at)),
        }),
      ],
      ["turns that are no list", JSON.stringify({ ...good, turns: { [mind(1)]: 2 } })],
      [
        "more turns than are kept",
        JSON.stringify({
          count: 9999,
          pending: [],
          turns: Array.from({ length: MAX_TURNS + 1 }, (_, at) => [mind(at), 1]),
        }),
      ],
      ["a turn that is no pair", JSON.stringify({ ...good, turns: [[mind(1), 2, 3]] })],
      ["a turn that is no list", JSON.stringify({ ...good, turns: [mind(1)] })],
      ["a turn of what is no mind", JSON.stringify({ ...good, turns: [["__proto__", 2]] })],
      ["a turn at what is no reading", JSON.stringify({ ...good, turns: [[mind(1), "2"]] })],
      ["a turn at a reading that has not been", JSON.stringify({ ...good, turns: [[mind(1), 3]] })],
      [
        "a file larger than any this server writes",
        `{"count":1,"pending":[],"turns":[],"pad":"${"x".repeat(300_000)}"}`,
      ],
    ] as const) {
      expect(reads(text), why).toStrictEqual(NOTHING);
    }
  });
});
