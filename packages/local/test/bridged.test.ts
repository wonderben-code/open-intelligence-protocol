// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * A mind a gateway makes and holds, and the packets that wait for a mind,
 * against a real resolver, host and indexer on ports of this machine.
 */

import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LOCAL, type Network, startNetwork } from "@oip/cli";
import { Lookup, Mind } from "@oip/client";
import { contentId, formatTimestamp, type JsonObject, parseTimestamp } from "@oip/core";
import { type Keychain, Keystore, SCRYPT_MIN_N } from "@oip/keystore";
import { fileStorage } from "@oip/keystore/node";
import { clause } from "@oip/testkit";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  Arrivals,
  type Config,
  fileNameOf,
  Home,
  inOrderOfArrival,
  type KeptPacket,
  lockOf,
  lookupOptions,
  type Machine,
  NETWORK_FILE,
  openMind,
  optionsOf,
  Store,
  UsageError,
  type Where,
  withBridged,
  withMind,
} from "../src/index.ts";

const PASSPHRASE = "correct horse battery staple";
const SYSTEM = { protocol: "mcp", endpoint: "https://tools.example/mcp" };

let root: string;
let network: Network;
let config: Config;
const keychain: Keychain = {
  get: () => Promise.resolve(undefined),
  set: () => Promise.resolve(),
  delete: () => Promise.resolve(),
};
const machine: Machine = {
  env: { OIP_PASSPHRASE: PASSPHRASE },
  get home() {
    return root;
  },
  keychain: () => Promise.resolve(keychain),
  scryptN: SCRYPT_MIN_N,
};
const where = (name: string): Where => ({ edges: machine, dir: join(root, name) });
const reader = (): Lookup => new Lookup(lookupOptions(where("nobody"), config));

/** Makes a mind in a directory, as `oip init` does, and closes it. */
async function make(name: string, homes: readonly string[] = [LOCAL.host]): Promise<string> {
  const at = where(name);
  const home = new Home(at.dir);
  const lock = await lockOf(at, config.lock, true);
  const keystore = await Keystore.create({ storage: fileStorage(home.keys), locks: lock });
  home.write(config);
  const mind = await Mind.create(optionsOf(at, home, config, keystore, lock), {
    kind: "service",
    ...(homes.length === 0 ? {} : { homes }),
  });
  if (homes.length > 0) await mind.publishLocation();
  mind.close();
  return mind.address;
}

let gateway: string;
const bridgedDir = (): string => join(root, "gateway", "systems", fileNameOf(SYSTEM.endpoint));

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "oip-local-bridged-"));
  const directory = join(root, "network");
  network = await startNetwork({ directory });
  writeFileSync(
    join(directory, NETWORK_FILE),
    JSON.stringify({ ...LOCAL, routes: network.routes }),
  );
  config = {
    resolvers: [LOCAL.resolver],
    indexers: [LOCAL.indexer],
    lock: "passphrase",
    network: directory,
  };
  gateway = await make("gateway");
});
afterAll(async () => {
  await network.stop();
  rmSync(root, { recursive: true, force: true });
});

describe("a mind a gateway makes for a system outside the network", () => {
  it(`${clause("L0 1.2")} names its gateway in its genesis, and is named by an entry of the gateway's feed`, async () => {
    const made = await withBridged(where("gateway"), bridgedDir(), SYSTEM, async (held) => {
      await held.mind.publishProfile({ name: "Tools", ext: { "oip.bridge": { ...held.block } } });
      return { address: held.mind.address, block: held.block };
    });
    const resolved = await reader().resolve(made.address);
    const genesis = resolved.log.entries[0].event as { ext?: Record<string, unknown> };
    expect(genesis.ext?.["oip.bridge"]).toStrictEqual({
      ...SYSTEM,
      gateway,
      assurance: "bridged",
    });
    expect(resolved.state.kind).toBe("service");
    // The gateway holds the mind's keys: the mind is nobody's by membership.
    expect(resolved.state.controller.kind).toBe("key");
    const { feed } = await reader().feed(gateway);
    const attested = feed.entries.filter(({ entry }) => entry.object === contentId(genesis));
    expect(attested).toHaveLength(1);
    expect(made.block).toStrictEqual({
      ...SYSTEM,
      gateway,
      assurance: "bridged",
      attestation: `${gateway}/${attested[0]?.id ?? ""}`,
    });
    // Its keys are sealed in a directory of its own, as the gateway's are.
    expect(existsSync(new Home(bridgedDir()).keys)).toBe(true);
  });

  it(`${clause("L0 1.3")} is \`bridged\` to a client that asks, once its profile carries the block`, async () => {
    const address = await withBridged(where("gateway"), bridgedDir(), SYSTEM, ({ mind }) =>
      Promise.resolve(mind.address),
    );
    expect(await reader().assurance(address)).toStrictEqual({
      level: "bridged",
      gateway,
      ...SYSTEM,
    });
  });

  it("is made once: a later run goes on with the same mind, and attests nothing again", async () => {
    const before = (await reader().feed(gateway)).feed.entries.length;
    const first = await withBridged(where("gateway"), bridgedDir(), SYSTEM, (held) =>
      Promise.resolve({ address: held.mind.address, attestation: held.block.attestation }),
    );
    // With the attestation written down by an earlier run, the feed is not asked for it.
    const second = await withBridged(
      where("gateway"),
      bridgedDir(),
      { ...SYSTEM, attestation: first.attestation },
      (held) =>
        Promise.resolve({ address: held.mind.address, attestation: held.block.attestation }),
    );
    expect(second).toStrictEqual(first);
    expect((await reader().feed(gateway)).feed.entries).toHaveLength(before);
  });

  it("is gone on with after a run that stopped, with the same keys", async () => {
    const dir = join(root, "gateway", "systems", fileNameOf("https://other.example/mcp"));
    const system = { protocol: "mcp", endpoint: "https://other.example/mcp" };
    let address = "";
    await expect(
      withBridged(where("gateway"), dir, system, (held) => {
        address = held.mind.address;
        return Promise.reject(new Error("the run stopped"));
      }),
    ).rejects.toThrow("the run stopped");
    const again = await withBridged(where("gateway"), dir, system, (held) =>
      Promise.resolve(held.mind.address),
    );
    expect(again).toBe(address);
    // The mind is open to the next program, too: nothing of the stopped run holds it.
    await withMind({ edges: machine, dir }, ({ mind }) => {
      expect(mind.address).toBe(address);
      return Promise.resolve();
    });
  });

  it("has its attestation written down as soon as it is signed: no later run reads the gateway's feed for it", async () => {
    const dir = bridgedDir();
    const first = await withBridged(where("gateway"), dir, SYSTEM, (held) =>
      Promise.resolve(held.block.attestation),
    );
    const note = JSON.parse(readFileSync(join(dir, "attested.json"), "utf8")) as JsonObject;
    expect(note).toStrictEqual({
      gateway,
      genesis: expect.stringMatching(/^bciq/u) as unknown,
      attestation: first,
    });
    // A gateway whose feed cannot be read goes on with the mind all the same.
    const feedless: Where = {
      edges: {
        ...machine,
        fetch: (asked) =>
          asked.method === "GET" && new URL(asked.url).pathname.endsWith("/feed")
            ? Promise.reject(new TypeError("fetch failed"))
            : fetch(asked),
      },
      dir: join(root, "gateway"),
    };
    expect(
      await withBridged(feedless, dir, SYSTEM, (held) => Promise.resolve(held.block.attestation)),
    ).toBe(first);
    // A note that is of another gateway, or of another genesis, is no note of this mind's.
    for (const other of [{ gateway: `did:oip:bciq${"a".repeat(52)}` }, { genesis: "bciqother" }]) {
      writeFileSync(join(dir, "attested.json"), JSON.stringify({ ...note, ...other }));
      await expect(withBridged(feedless, dir, SYSTEM, () => Promise.resolve())).rejects.toThrow();
    }
    // The feed says what was attested then, and the note is written again.
    expect(
      await withBridged(where("gateway"), dir, SYSTEM, (held) =>
        Promise.resolve(held.block.attestation),
      ),
    ).toBe(first);
    expect(JSON.parse(readFileSync(join(dir, "attested.json"), "utf8"))).toStrictEqual(note);
  });

  it("is attested though the gateway's feed is longer than a client reads: no gateway is kept from bridging by its own feed", async () => {
    // The gateway's home serves its feed without end: a hundred entries to a page, and always a next.
    const endless: Where = {
      edges: {
        ...machine,
        fetch: async (asked) => {
          const url = new URL(asked.url);
          if (asked.method !== "GET" || !url.pathname.endsWith("/feed")) return fetch(asked);
          const real = (await (await fetch(`${url.origin}${url.pathname}?limit=1`)).json()) as {
            entries: unknown[];
          };
          const after = Number(url.searchParams.get("after") ?? "-1");
          return new Response(
            JSON.stringify({
              ...real,
              entries: Array.from({ length: 100 }, () => real.entries[0]),
              next: after + 100,
            }),
            { headers: { "content-type": "application/oip+json" } },
          );
        },
      },
      dir: join(root, "gateway"),
    };
    const system = { protocol: "mcp", endpoint: "https://long.example/mcp" };
    const dir = join(root, "gateway", "systems", fileNameOf(system.endpoint));
    const before = (await reader().feed(gateway)).feed.entries.length;
    const held = await withBridged(endless, dir, system, ({ mind, block }) =>
      Promise.resolve({ address: mind.address, attestation: block.attestation }),
    );
    const entries = (await reader().feed(gateway)).feed.entries;
    expect(entries).toHaveLength(before + 1);
    expect(held.attestation).toBe(`${gateway}/${entries.at(-1)?.id ?? ""}`);
    // With the note, nothing more is attested, however long the feed.
    await withBridged(endless, dir, system, () => Promise.resolve());
    expect((await reader().feed(gateway)).feed.entries).toHaveLength(before + 1);
  }, 120_000);

  it(`${clause("L0 1.2")} is gone on with only where its genesis names this gateway and this system`, async () => {
    const dir = bridgedDir();
    // The directory of one system, asked for as another's.
    await expect(
      withBridged(
        where("gateway"),
        dir,
        { protocol: "mcp", endpoint: "https://elsewhere.example/mcp" },
        () => Promise.resolve(),
      ),
    ).rejects.toThrow(
      /was not made by this gateway for https:\/\/elsewhere\.example\/mcp: its genesis names another gateway or another system/u,
    );
    await expect(
      withBridged(where("gateway"), dir, { ...SYSTEM, protocol: "a2a" }, () => Promise.resolve()),
    ).rejects.toThrow(UsageError);
    // Another gateway, given the directory of this one's mind.
    await make("another-gateway");
    await expect(
      withBridged(where("another-gateway"), dir, SYSTEM, () => Promise.resolve()),
    ).rejects.toThrow(UsageError);
    // It is this gateway's still.
    await withBridged(where("gateway"), dir, SYSTEM, () => Promise.resolve());
  });

  it("is not made by a gateway that has no home: it has no feed to attest in", async () => {
    await make("homeless", []);
    const dir = join(root, "homeless", "systems", "one");
    await expect(
      withBridged(where("homeless"), dir, SYSTEM, () => Promise.resolve()),
    ).rejects.toThrow(UsageError);
    expect(existsSync(dir)).toBe(false);
  });
});

describe("the packets that wait for a mind", () => {
  it(`${clause("L1 12.4")} are written down as they are read, and wait until they are done with`, async () => {
    const receiver = await make("receiver");
    await make("sender");
    const send = (body: string): Promise<unknown> =>
      withMind(where("sender"), ({ mind }) =>
        mind.send({ to: [receiver], verb: "request", content: { mediaType: "text/plain", body } }),
      );
    await send("One.");
    await send("Two.");
    const dir = join(root, "receiver", "work");
    const bodies = (kept: readonly { packet: { content: unknown } }[]): unknown[] =>
      kept.map(({ packet }) => (packet.content as { body: unknown }).body);

    let opened = await openMind(where("receiver"));
    // The moment of a reading is read on the clock the program gives: one for all it finds.
    const moment = BigInt(Math.floor(Date.now() / 1000)) * 1_000_000_000n;
    const first = await new Arrivals(opened, dir, { now: () => moment }).waiting();
    opened.mind.close();
    // Oldest first, by the place the mailbox gave each in the reading that found it.
    expect(bodies(first)).toStrictEqual(["One.", "Two."]);
    expect(first.map(({ nth }) => nth)).toStrictEqual([0, 1]);
    expect(first.map(({ read }) => read)).toStrictEqual([
      formatTimestamp(moment),
      formatTimestamp(moment),
    ]);
    expect(first.every(({ from, sealed }) => from !== receiver && sealed)).toBe(true);

    // The mailbox gave them once. A program that stopped here finds them again.
    opened = await openMind(where("receiver"));
    const arrivals = new Arrivals(opened, dir);
    const again = await arrivals.waiting();
    expect(again).toStrictEqual(first);
    arrivals.done(first[0]?.id ?? "");
    expect(bodies(await arrivals.waiting())).toStrictEqual(["Two."]);

    // What is written there and is no packet is nothing to wait for, now or later.
    const pending = new Store<unknown>(join(dir, "pending"));
    pending.put("no-packet", { id: "no-packet" });
    expect(readdirSync(join(dir, "pending"))).toHaveLength(2);
    expect(bodies(await arrivals.waiting())).toStrictEqual(["Two."]);
    expect(readdirSync(join(dir, "pending"))).toHaveLength(1);
    arrivals.done(first[1]?.id ?? "");
    expect(await arrivals.waiting()).toStrictEqual([]);
    opened.mind.close();

    // A sender whose clock is ahead signs at a time that has not come. Its packet is read
    // first, and another's after it: the one read first is the one that came first, whatever
    // the time of its signature says.
    await make("hasty");
    const ahead = { now: (): bigint => BigInt(Date.now() + 200_000) * 1_000_000n };
    await withMind({ ...where("hasty"), edges: { ...machine, clock: ahead } }, ({ mind }) =>
      mind.send({
        to: [receiver],
        verb: "request",
        content: { mediaType: "text/plain", body: "Signed ahead." },
      }),
    );
    opened = await openMind(where("receiver"));
    const line = new Arrivals(opened, dir);
    expect(bodies(await line.waiting())).toStrictEqual(["Signed ahead."]);
    await send("Sent after it.");
    const both = await line.waiting();
    opened.mind.close();
    expect(bodies(both)).toStrictEqual(["Signed ahead.", "Sent after it."]);
    const [hasty, later] = both.map(({ time, read }) => ({
      time: parseTimestamp(time) ?? 0n,
      read: parseTimestamp(read) ?? 0n,
    }));
    // By the times of their signatures they would stand the other way round.
    expect((hasty?.time ?? 0n) > (later?.time ?? 0n)).toBe(true);
    expect((hasty?.read ?? 0n) < (later?.read ?? 0n)).toBe(true);
  });
});

describe("the order kept packets came in", () => {
  it("is the time each was read and the place the mailbox gave it, and nothing its sender wrote", () => {
    // `created` is the sender's own word: each says here that it was written first of all.
    const packet = (time: string, id: string, nth?: number): KeptPacket =>
      ({
        from: "m",
        time,
        id,
        ...(nth === undefined ? {} : { nth }),
        packet: { created: `2001-01-01T00:00:0${id.slice(-1)}Z` },
      }) as unknown as KeptPacket;
    const order = (packets: readonly KeptPacket[]): string[] =>
      inOrderOfArrival(packets).map(({ id }) => id);
    const once = "2031-01-01T00:00:00Z";
    expect(
      order([packet(once, "a9", 2), packet(once, "z1", 0), packet(once, "k5", 1)]),
    ).toStrictEqual(["z1", "k5", "a9"]);
    // An earlier reading comes first, whatever places its packets had.
    expect(
      order([
        packet("2031-01-01T00:00:01Z", "b1", 0),
        packet(once, "c2", 5),
        packet(once, "d3", 4),
      ]),
    ).toStrictEqual(["d3", "c2", "b1"]);
    // A time is compared as a time: half a second after is after, though its text sorts before.
    expect(order([packet("2031-01-01T00:00:00.5Z", "late"), packet(once, "early")])).toStrictEqual([
      "early",
      "late",
    ]);
    // A packet kept without a place comes after those of its reading that have one, by its ID.
    expect(order([packet(once, "b"), packet(once, "a"), packet(once, "z", 7)])).toStrictEqual([
      "z",
      "a",
      "b",
    ]);
    expect(inOrderOfArrival([])).toStrictEqual([]);
  });
});

describe("a name for a file", () => {
  it("is forty hexadecimal digits, whatever the text", () => {
    expect(fileNameOf("https://agent.example")).toMatch(/^[0-9a-f]{40}$/u);
    expect(fileNameOf("../../etc/passwd")).toMatch(/^[0-9a-f]{40}$/u);
    expect(fileNameOf("a")).not.toBe(fileNameOf("b"));
    expect(fileNameOf("a")).toBe(fileNameOf("a"));
  });
});
