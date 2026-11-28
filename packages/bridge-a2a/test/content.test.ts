// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** What is made of the parts an agent gave: content for a packet, and evidence for a Receipt. */

import { sha256Digest } from "@oip/core";
import { clause } from "@oip/testkit";
import { describe, expect, it } from "vitest";

import { gather, leftOut } from "../src/content.ts";

/** A part of bytes, with the name evidence of it is given under. */
const bytes = (n: number) => ({
  part: { raw: Buffer.from(`bytes ${String(n)}`).toString("base64") },
  ref: `artifact/a-1/part/${String(n)}`,
});

describe("the bytes an agent gives", () => {
  it(`${clause("L0 1.4")} are said to be attested where a Receipt has room for their digest, and no further: what a gateway says of a Receipt is what the Receipt holds`, async () => {
    // Six more parts than a Receipt has evidence items for.
    const parts = Array.from({ length: 70 }, (_, n) => bytes(n));
    const gathered = await gather(parts, () =>
      Promise.reject(new Error("nothing is fetched for bytes")),
    );
    // A packet has no place for bytes: none is carried.
    expect(gathered.content).toStrictEqual([]);
    expect(gathered.evidence).toHaveLength(64);
    expect(gathered.evidence[63]).toStrictEqual({
      kind: "hash",
      ref: "artifact/a-1/part/63",
      digest: sha256Digest(new TextEncoder().encode("bytes 63")),
      mediaType: "application/octet-stream",
    });
    expect(gathered).toMatchObject({ left: 70, leftAttested: 64 });
    expect(leftOut(gathered.left, "the agent's answer", gathered.leftAttested)).toStrictEqual([
      {
        mediaType: "text/plain",
        body:
          "The gateway left 70 parts of the agent's answer out of this packet: bytes, and what " +
          "is too large or too much for one packet, are not carried. " +
          "The Receipt has the digests of 64 of them.",
      },
    ]);
    // Where no Receipt is made, nothing is attested, and nothing is said to be.
    expect(await gather(parts)).toMatchObject({ evidence: [], left: 70, leftAttested: 0 });
  });
});
