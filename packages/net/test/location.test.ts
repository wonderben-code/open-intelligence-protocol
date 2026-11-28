// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { contentId } from "@oip/core";
import { type IdentityView, type JudgedRecord, judgeRecord } from "@oip/identity";
import type { Location } from "@oip/schema";
import { clause, type JsonObject, readVectors } from "@oip/testkit";
import { at, bookOf, Collective, KeyMind, type Mind, rawSign, T } from "@oip/testkit/minds";
import { describe, expect, it } from "vitest";

import {
  currentLocation,
  endpointsToTry,
  isStale,
  type KnownEndpoint,
  postUrl,
  webSocketUrl,
} from "../src/index.ts";

type Signed = JsonObject & { proof: JsonObject[] };

/** A location record of a mind, not yet signed. */
const draft = (author: Mind, seq: number, seconds: number, more: JsonObject = {}): JsonObject => ({
  oip: "1",
  type: "Location",
  author: author.address,
  seq,
  created: T(seconds),
  ttl: 900,
  status: "active",
  endpoints: [{ binding: "https", url: "https://ada.example/oip", priority: 10 }],
  ...more,
});

const judged = (record: object): JudgedRecord => {
  const result = judgeRecord(record);
  if (!result.ok) throw new Error(JSON.stringify(result.issues));
  return result.value;
};

/** The current location record of a mind for a verifier that holds these records and the minds' logs. */
function current(mind: Mind, records: readonly object[], minds: readonly Mind[] = [mind]) {
  const view: IdentityView = bookOf(minds, records);
  return currentLocation(
    records.map((record) => judged(record)),
    mind.address,
    view,
  );
}

describe(`${clause("L1 15.2")} the current location record`, () => {
  const ada = new KeyMind("ada");
  const bob = new KeyMind("bob");
  const [one, two, three] = [1, 2, 3].map(
    (seq) => ada.sign(draft(ada, seq, 10 * seq)) as Signed,
  ) as [Signed, Signed, Signed];

  it("is the one with the highest seq, in whatever order the records are held", () => {
    for (const records of [
      [one, two, three],
      [three, one, two],
      [two, three, one, three],
    ]) {
      const found = current(ada, records);
      expect(found?.id).toBe(contentId(three));
      expect(found?.record.seq).toBe(3);
      expect(found?.time).toBe(at(30));
    }
    expect(current(ada, [one])?.id).toBe(contentId(one));
    expect(current(ada, [])).toBeUndefined();
    // A seq may be any integer, and need not go up by one.
    const low = ada.sign(draft(ada, -5, 40)) as Signed;
    const high = ada.sign(draft(ada, 2 ** 40, 5)) as Signed;
    expect(current(ada, [low, one])?.id).toBe(contentId(one));
    expect(current(ada, [three, high, one])?.id).toBe(contentId(high));
  });

  it("is, of two with the highest seq, the one with the lower content ID", () => {
    const pair = ["https://a.example/oip", "https://b.example/oip"].map(
      (url) => ada.sign(draft(ada, 7, 50, { endpoints: [{ binding: "https", url }] })) as Signed,
    );
    const lower = pair.map((record) => contentId(record)).sort()[0];
    for (const records of [pair, pair.toReversed()]) {
      expect(current(ada, [one, ...records])?.id).toBe(lower);
    }
  });

  it("is a location record of that mind, signed by its own authority", () => {
    const bobs = bob.sign(draft(bob, 9, 10)) as Signed;
    // In Ada's name, by Bob.
    const forged = bob.sign(draft(ada, 9, 10)) as Signed;
    const profile = ada.sign({
      oip: "1",
      type: "Participant",
      author: ada.address,
      created: T(10),
      name: "Ada",
      kind: "agent",
    });
    expect(current(ada, [bobs, forged, profile, one], [ada, bob])?.id).toBe(contentId(one));
    expect(current(ada, [bobs, forged, profile], [ada, bob])).toBeUndefined();
    // Bob's record with Ada's signature on it is Bob's record still, and no location of hers.
    const cosigned = ada.sign(draft(bob, 9, 10)) as Signed;
    expect(current(ada, [cosigned, one], [ada, bob])?.id).toBe(contentId(one));
    expect(current(ada, [cosigned], [ada, bob])).toBeUndefined();
    // Not signed at all, as far as the verifier has evidence.
    expect(currentLocation([judged(three)], ada.address, bookOf([ada], []))).toBeUndefined();
  });

  it("is no longer a record signed with a key the mind has removed, however high its seq", () => {
    // A host that held Ada's first key publishes seq 1,000,000. Ada replaces the key and
    // publishes seq 4 with the new one.
    const eve = new KeyMind("eve");
    const hosts = eve.sign(draft(eve, 1_000_000, 20)) as Signed;
    const before = current(eve, [hosts]);
    expect(before?.id).toBe(contentId(hosts));
    eve.update(100, { keys: [{ key: eve.operational(1).publicKey }] });
    const own = eve.sign(draft(eve, 4, 110), { key: 1 }) as Signed;
    expect(current(eve, [hosts, own])?.id).toBe(contentId(own));
    expect(current(eve, [hosts])).toBeUndefined();
  });

  it(`${clause("L1 9.5")} is a collective's while its signers meet the threshold of its latest membership`, () => {
    const [ann, bo, cy] = [new KeyMind("ann"), new KeyMind("bo"), new KeyMind("cy")];
    const club = new Collective("club", [ann, bo, cy], 2, 5).update(6, [ann, bo], { keys: [] });
    const content = draft(club, 1, 10);
    const byTwo = bo.sign(ann.sign(content)) as Signed;
    const byOne = ann.sign(draft(club, 2, 20)) as Signed;
    const minds = [ann, bo, cy, club];
    expect(current(club, [byTwo, byOne], minds)?.id).toBe(contentId(byTwo));
    // Bo leaves. The record that Ann and Bo signed no longer meets the threshold.
    club.update(50, [ann, cy], {
      controller: { members: [ann.address, cy.address], threshold: 2 },
    });
    expect(current(club, [byTwo, byOne], minds)).toBeUndefined();
    const byNew = cy.sign(ann.sign(draft(club, 3, 60))) as Signed;
    expect(current(club, [byTwo, byOne, byNew], minds)?.id).toBe(contentId(byNew));
  });

  it(`${clause("core 3.1")} is judged with the proofs of every copy held of it`, () => {
    // Each of two members sent the copy that carries its own proof. It is one record, and
    // the two proofs together meet the threshold.
    const [ann, bo] = [new KeyMind("ann"), new KeyMind("bo")];
    const club = new Collective("club", [ann, bo], 2, 5);
    const content = draft(club, 1, 10);
    const [byAnn, byBo] = [ann.sign(content) as Signed, bo.sign(content) as Signed];
    const minds = [ann, bo, club];
    expect(current(club, [byAnn], minds)).toBeUndefined();
    expect(current(club, [byBo], minds)).toBeUndefined();
    expect(current(club, [byAnn, byBo], minds)?.id).toBe(contentId(content));
    expect(current(club, [byBo, byAnn, byAnn], minds)?.id).toBe(contentId(content));
  });

  it("stands for the location record of the test vectors", () => {
    const cases = (readVectors() as unknown as { cases: Record<string, JsonObject> }).cases;
    const record = judged(cases["location"]!).record as Location;
    expect(endpointsToTry(record).map((endpoint) => endpoint.binding)).toStrictEqual([
      "https",
      "wss",
      "mailbox",
    ]);
    expect(postUrl(endpointsToTry(record)[0]!)).toBe("https://lexis.example/oip/inbox");
    expect(webSocketUrl(endpointsToTry(record)[1]!)).toBe("wss://lexis.example/oip/ws");
  });
});

describe(`${clause("L1 15.2")} a stale location record`, () => {
  const ada = new KeyMind("ada");
  const record = judged(ada.sign(draft(ada, 1, 100, { ttl: 60 }))).record as Location;

  it("is one read later than its created plus its ttl, and not at that moment", () => {
    expect(isStale(record, at(100))).toBe(false);
    expect(isStale(record, at(160))).toBe(false);
    expect(isStale(record, at(160.000000001))).toBe(true);
    expect(isStale(record, at(100_000))).toBe(true);
    // Read before it was made, it is not stale.
    expect(isStale(record, at(0))).toBe(false);
    // The ttl is in seconds, up to a day.
    const day = judged(ada.sign(draft(ada, 2, 100, { ttl: 86_400 }))).record as Location;
    expect(isStale(day, at(86_500))).toBe(false);
    expect(isStale(day, at(86_501))).toBe(true);
  });

  it("is one whose created is no time at all", () => {
    expect(isStale({ ...record, created: "soon" }, at(0))).toBe(true);
  });
});

describe(`${clause("L1 15.1", "L1 15.3")} the endpoints a sender tries`, () => {
  const ada = new KeyMind("ada");
  const endpoint = (binding: string, name: string, priority?: number) => ({
    binding,
    url: `${binding === "wss" ? "wss" : "https"}://${name}.example/oip`,
    ...(priority === undefined ? {} : { priority }),
  });
  const tried = (endpoints: readonly object[], more: JsonObject = {}) =>
    endpointsToTry(
      judged(ada.sign(draft(ada, 1, 10, { endpoints: endpoints, ...more }))).record as Location,
    ).map((found) => found.url.split("//")[1]?.split(".")[0]);

  it("come in priority order, lower first, and as listed where that does not tell", () => {
    expect(
      tried([endpoint("https", "c", 30), endpoint("wss", "a", 10), endpoint("https", "b", 20)]),
    ).toStrictEqual(["a", "b", "c"]);
    expect(
      tried([endpoint("https", "x", 5), endpoint("https", "y", 5), endpoint("wss", "z", 5)]),
    ).toStrictEqual(["x", "y", "z"]);
    // One without a priority comes after those with one, and a priority may be negative.
    expect(
      tried([
        endpoint("https", "none"),
        endpoint("https", "late", 900),
        endpoint("https", "other"),
        endpoint("wss", "first", -1),
      ]),
    ).toStrictEqual(["first", "late", "none", "other"]);
    expect(tried([])).toStrictEqual([]);
  });

  it("leave out an endpoint whose binding has no meaning yet", () => {
    expect(
      tried([
        endpoint("libp2p", "p", 1),
        endpoint("https", "h", 2),
        endpoint("HTTPS", "upper", 1),
        endpoint("", "empty", 1),
      ]),
    ).toStrictEqual(["h"]);
  });

  it("end with the mailboxes, which are all there is to try while the mind is paused", () => {
    const endpoints = [
      endpoint("mailbox", "box", 1),
      endpoint("https", "h", 50),
      endpoint("mailbox", "spare", 0),
      endpoint("wss", "w", 40),
    ];
    expect(tried(endpoints)).toStrictEqual(["w", "h", "spare", "box"]);
    expect(tried(endpoints, { status: "migrating" })).toStrictEqual(["w", "h", "spare", "box"]);
    expect(tried(endpoints, { status: "paused" })).toStrictEqual(["spare", "box"]);
    expect(tried([endpoint("https", "h", 1)], { status: "paused" })).toStrictEqual([]);
  });
});

describe(`${clause("L1 15.1")} the endpoints of a location record`, () => {
  const ada = new KeyMind("ada");
  const endpoints = (count: number) =>
    Array.from({ length: count }, (_, n) => ({
      binding: "https",
      url: `https://host-${n}.example/oip`,
      priority: n,
    }));

  it(`${clause("L1 19")} are at most 32, and may be none`, () => {
    for (const count of [0, 1, 32]) {
      const record = ada.sign(draft(ada, 1, 10, { endpoints: endpoints(count) }));
      expect(current(ada, [record])?.record.endpoints, String(count)).toHaveLength(count);
    }
    // Nothing here signs a record with more, so it is signed as bytes.
    const over = rawSign(
      draft(ada, 1, 10, { endpoints: endpoints(33) }),
      [{ member: ada.address, versionId: ada.versionId(), invocation: ada.operational() }],
      { purpose: "assertionMethod" },
    );
    expect(judgeRecord(over)).toMatchObject({
      ok: false,
      issues: [{ clause: "L1 15.1", path: "/endpoints" }],
    });
  });
});

describe(`${clause("L1 15.1")} what an endpoint's URL means`, () => {
  const endpoint = (binding: KnownEndpoint["binding"], url: string): KnownEndpoint => ({
    binding,
    url,
  });

  it("is a base for the inbox and the WebSocket, for the https binding", () => {
    const base = endpoint("https", "https://ada.example/oip");
    expect(postUrl(base)).toBe("https://ada.example/oip/inbox");
    expect(webSocketUrl(base)).toBe("wss://ada.example/oip/ws");
    // With or without a slash at its end, or a path.
    expect(postUrl(endpoint("https", "https://ada.example/oip/"))).toBe(
      "https://ada.example/oip/inbox",
    );
    expect(postUrl(endpoint("https", "https://ada.example"))).toBe("https://ada.example/inbox");
    expect(webSocketUrl(endpoint("https", "https://ada.example:8443/"))).toBe(
      "wss://ada.example:8443/ws",
    );
  });

  it("is read in time that grows with its length: a Location record is a stranger's, and may hold a megabyte of slashes", () => {
    // Slashes with one letter after them. To look for the slashes at a URL's end from each of
    // them takes the square of their count, and every sender to that mind would stand still.
    const slashes = "/".repeat(400_000);
    const started = performance.now();
    expect(postUrl(endpoint("https", `https://ada.example${slashes}x`))).toBe(
      `https://ada.example${slashes}x/inbox`,
    );
    expect(webSocketUrl(endpoint("https", `https://ada.example/oip${slashes}`))).toBe(
      "wss://ada.example/oip/ws",
    );
    expect(performance.now() - started).toBeLessThan(1000);
    // A URL that is all slashes after its scheme names no host, and is no base.
    expect(postUrl(endpoint("https", `https://${slashes}`))).toBeUndefined();
  });

  it("is the WebSocket itself for wss, and the mailbox itself for mailbox", () => {
    const socket = endpoint("wss", "wss://ada.example/oip/ws");
    expect(webSocketUrl(socket)).toBe("wss://ada.example/oip/ws");
    expect(postUrl(socket)).toBeUndefined();
    const box = endpoint("mailbox", "https://mailbox.example/oip/mbox/abc");
    expect(postUrl(box)).toBe("https://mailbox.example/oip/mbox/abc");
    expect(webSocketUrl(box)).toBeUndefined();
  });

  it("is no base when it is not an https URL, or has a query or a fragment", () => {
    for (const url of [
      "http://ada.example/oip",
      "https://ada.example/oip?x=1",
      "https://ada.example/oip#top",
      "https://ada.example/o ip",
      "ada.example/oip",
      "https://",
      // No host: with a path added, a reader of URLs would take the path's first word for one.
      "https:///oip",
      "https:////",
      "",
    ]) {
      expect(postUrl(endpoint("https", url)), url).toBeUndefined();
      expect(webSocketUrl(endpoint("https", url)), url).toBeUndefined();
    }
  });
});
