// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** `oip-bridge-a2a`, run as a program is, on a real resolver, host and indexer. */

import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { type AddressInfo, createServer as createTcpServer } from "node:net";
import { join } from "node:path";

import { canonicalBytes } from "@oip/core";
import { clause } from "@oip/testkit";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { type Host, main, type Reach, type Serving } from "../src/index.ts";
import { ALLOW_VARIABLE, guarded, HOLD_FILE, machineOf, passLines } from "../src/main.ts";
import { cardOf, PASSPHRASE, Place, served } from "./harness.ts";

const LEXIS = "https://lexis.example";
const SIGNED = "https://signed.example";
const ELSEWHERE = "https://keys.elsewhere.example";

let place: Place;
let amina: string;
/** What each URL of an agent's answers with, where it answers. */
const pages = new Map<string, { status: number; body: Uint8Array }>();
/** Whether the agents can be reached. */
let reachable = true;

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
const b64 = (bytes: Uint8Array | string): string => Buffer.from(bytes).toString("base64url");

/** An agent that completes what it is asked, with a text. */
const reach = (): Reach => ({
  machine: place.machine(),
  get: (url) => {
    const page = pages.get(url);
    return page === undefined || !reachable
      ? Promise.reject(new Error("unreachable"))
      : Promise.resolve(page);
  },
  ask: ({ body }) => {
    if (!reachable) return Promise.reject(new Error("the agent is away"));
    const asked = JSON.parse(new TextDecoder().decode(body)) as { id: string };
    const task = {
      id: "task-1",
      status: { state: "TASK_STATE_COMPLETED" },
      artifacts: [{ artifactId: "a-1", parts: [{ text: "The lease in English." }] }],
    };
    return Promise.resolve({
      status: 200,
      body: utf8(JSON.stringify({ jsonrpc: "2.0", id: asked.id, result: { task } })),
    });
  },
});

/** A process for the program to run in: what it wrote, and how it is asked to stop. */
function host() {
  const out: string[] = [];
  const err: string[] = [];
  const stops: (() => void)[] = [];
  const process: Host = {
    env: {},
    stdout: { write: (text) => out.push(text) },
    stderr: { write: (text) => err.push(text) },
    once: (_, heard) => stops.push(heard),
  };
  return {
    process,
    out: () => out.join(""),
    err: () => err.join(""),
    stop: () => {
      for (const heard of stops) heard();
    },
  };
}

/** Runs the program in the gateway's directory, to its end. */
async function run(...argv: string[]) {
  const ran = host();
  const code = await main(["--dir", join(place.root, "gateway"), ...argv], ran.process, reach());
  return { code, out: ran.out(), err: ran.err(), stop: ran.stop };
}

beforeAll(async () => {
  place = await new Place().start();
  await place.make("gateway", { kind: "service" });
  amina = await place.make("amina", { kind: "person" });
  pages.set(`${LEXIS}/.well-known/agent-card.json`, { status: 200, body: served(cardOf(LEXIS)) });
});
afterAll(async () => {
  await place.close();
});

describe("oip-bridge-a2a", () => {
  it("says what it takes, and which version it is", async () => {
    const help = await run("--help");
    expect(help).toMatchObject({ code: 0, err: "" });
    expect(help.out).toMatch(
      /^oip-bridge-a2a: a gateway between the Open Intelligence Protocol and A2A\.\n/u,
    );
    for (const word of [
      "bridge <origin>",
      "agents",
      "serve",
      "--base",
      "--keys",
      "OIP_PASSPHRASE",
    ]) {
      expect(help.out).toContain(word);
    }
    expect(await run("--version")).toMatchObject({ code: 0, out: "0.0.0\n", err: "" });
  });

  it.each([
    [[], "say what to do: bridge, agents or serve. `oip-bridge-a2a --help` shows each"],
    [["dance"], "dance is none of bridge, agents and serve, or takes no such argument"],
    [["agents", "all"], "agents is none of bridge, agents and serve, or takes no such argument"],
    [["serve", "now"], "serve is none of bridge, agents and serve, or takes no such argument"],
    [["bridge"], "bridge takes one origin: oip-bridge-a2a bridge https://agent.example"],
    [
      ["bridge", LEXIS, SIGNED],
      "bridge takes one origin: oip-bridge-a2a bridge https://agent.example",
    ],
    [
      ["bridge", "lexis.example"],
      "lexis.example is no HTTPS origin: an agent is named as https://agent.example",
    ],
    [["serve", "--port", "http"], "--port is a whole number from 0 to 65535"],
    [["serve", "--port", "70000"], "--port is a whole number from 0 to 65535"],
    [["serve", "--every", "0"], "--every is a whole number from 1 to 3600"],
    [["serve", "--every", "1.5"], "--every is a whole number from 1 to 3600"],
    [
      ["serve", "--base", "ftp://gateway.example/a2a"],
      "--base is the URL the interface is reached under: https://gateway.example/a2a",
    ],
    [
      ["serve", "--base", "gateway.example"],
      "--base is the URL the interface is reached under: https://gateway.example/a2a",
    ],
  ])("is told what is wrong with what it was given: %j", async (argv, why) => {
    expect(await run(...argv)).toStrictEqual({
      code: 2,
      out: "",
      err: `oip-bridge-a2a: ${why}\n`,
      stop: expect.any(Function) as () => void,
    });
  });

  it("takes no option it does not know, and no key set that is none", async () => {
    const unknown = await run("agents", "--loudly");
    expect(unknown.code).toBe(2);
    expect(unknown.err).toMatch(
      /^oip-bridge-a2a: Unknown option '--loudly'.*`oip-bridge-a2a --help` shows what it takes\n$/u,
    );
    const missing = await run("agents", "--keys", join(place.root, "no-such-file.json"));
    expect(missing.code).toBe(2);
    expect(missing.err).toMatch(
      /no-such-file\.json is no JSON Web Key Set that can be read: ENOENT/u,
    );
    const file = join(place.root, "not-keys.json");
    for (const text of ['{"keys":"none"}', "[]", "{ no json"]) {
      writeFileSync(file, text);
      const refused = await run("agents", "--keys", file);
      expect(refused.code).toBe(2);
      expect(refused.err).toMatch(/not-keys\.json is no JSON Web Key Set that can be read: /u);
    }
  });

  it(`${clause("L0 3.1", "L0 1.2")} bridges an A2A agent, and lists the agents it bridges`, async () => {
    expect(await run("agents")).toMatchObject({
      code: 0,
      out: "The gateway bridges no agent yet: `oip-bridge-a2a bridge <origin>`\n",
    });
    const bridged = await run("bridge", LEXIS);
    expect(bridged).toMatchObject({ code: 0, err: "" });
    const [, mind = ""] =
      /^https:\/\/lexis\.example is bridged as (did:oip:[a-z0-9]+)\n/u.exec(bridged.out) ?? [];
    expect(mind).toMatch(/^did:oip:/u);
    expect(bridged.out).toContain(
      "Its card is not signed: the gateway read it over HTTPS, and says no more of it.\n",
    );
    // What it made is a mind anyone can look up: bridged, and attested by the gateway.
    expect(await place.reader().assurance(mind)).toMatchObject({
      level: "bridged",
      protocol: "a2a",
    });
    expect((await run("agents")).out).toBe(`${LEXIS}  ${mind}\n`);
    // Done again, it is the same mind.
    expect((await run("bridge", LEXIS)).out).toContain(`is bridged as ${mind}\n`);
  });

  it("says why an agent is not bridged, and makes nothing of it", async () => {
    const refused = await run("bridge", "https://nowhere.example");
    expect(refused).toMatchObject({
      code: 1,
      out: "",
      err: "oip-bridge-a2a: the card of https://nowhere.example could not be fetched: unreachable\n",
    });
    expect((await run("agents")).out).not.toContain("nowhere.example");
  });
});

describe("oip-bridge-a2a, where nobody says otherwise", () => {
  it("runs on this machine as it is: its home, its keychain, and the guarded fetcher", async () => {
    // A directory with no mind in it bridges nothing: nothing is asked of anyone.
    const ran = host();
    const code = await main(["--dir", join(place.root, "nothing-here"), "agents"], ran.process);
    expect({ code, out: ran.out() }).toStrictEqual({
      code: 0,
      out: "The gateway bridges no agent yet: `oip-bridge-a2a bridge <origin>`\n",
    });
  });

  it("reaches an agent under the guard: not at an address of this machine, and not without HTTPS", async () => {
    const { get, ask } = guarded();
    await expect(get("https://127.0.0.1:9/.well-known/agent-card.json")).rejects.toMatchObject({
      name: "FetchRefused",
      reason: "address",
    });
    await expect(get("http://agent.example/")).rejects.toMatchObject({ reason: "not-https" });
    await expect(
      ask({
        url: "https://127.0.0.1:9/a2a",
        body: utf8("{}"),
        headers: { "content-type": "application/json", "a2a-version": "1.0" },
      }),
    ).rejects.toMatchObject({ name: "FetchRefused", reason: "address" });
    // A header that would frame the request is no header a caller gives.
    await expect(
      ask({ url: "https://agent.example/a2a", body: utf8("{}"), headers: { host: "elsewhere" } }),
    ).rejects.toThrow(TypeError);
  });

  it("says what is wrong where the gateway's mind is not there, or its keys do not open", async () => {
    const ran = host();
    const none = await main(
      ["--dir", join(place.root, "nothing-here"), "bridge", LEXIS],
      ran.process,
      reach(),
    );
    expect(none).toBe(2);
    expect(ran.err()).toMatch(/^oip-bridge-a2a: .*oip init/u);
    const locked = host();
    const code = await main(
      ["--dir", join(place.root, "gateway"), "bridge", LEXIS],
      locked.process,
      {
        ...reach(),
        machine: place.machine({ env: { OIP_PASSPHRASE: "not the passphrase of these minds" } }),
      },
    );
    expect(code).toBe(1);
    expect(locked.err()).toMatch(/^oip-bridge-a2a: \S.*\n$/u);
    expect(locked.err()).not.toContain("not the passphrase");
    expect(locked.out()).toBe("");
  });

  it("does not serve at an address that is none of this machine's", async () => {
    const refused = await run(
      "serve",
      "--base",
      "https://gateway.example/a2a",
      "--port",
      "0",
      "--host",
      "192.0.2.1",
    );
    expect(refused.code).toBe(2);
    expect(refused.err).toMatch(/^oip-bridge-a2a: the port 0 cannot be listened on: E[A-Z]+\n$/u);
  });

  it("leaves no hold behind where it cannot begin: a start whose keys do not open keeps no later start out", async () => {
    const serve = ["serve", "--base", "https://gateway.example/a2a", "--port", "0"];
    const locked = host();
    const code = await main(["--dir", join(place.root, "gateway"), ...serve], locked.process, {
      ...reach(),
      machine: place.machine({ env: { OIP_PASSPHRASE: "not the passphrase of these minds" } }),
    });
    expect(code).toBe(1);
    expect(locked.err()).toMatch(/^oip-bridge-a2a: \S.*\n$/u);
    expect(existsSync(join(place.root, "gateway", HOLD_FILE))).toBe(false);
    // Nor where the address is none of this machine's, or the URL is none.
    expect((await run(...serve, "--host", "192.0.2.1")).code).toBe(2);
    expect((await run("serve", "--base", "gateway.example/a2a")).code).toBe(2);
    expect(existsSync(join(place.root, "gateway", HOLD_FILE))).toBe(false);
  });
});

describe("the keys oip-bridge-a2a verifies a signed card with", () => {
  let jwk: Record<string, unknown>;
  /** A card of the signed agent's, signed, with what its signature's header says besides. */
  let signedCard: (header?: Record<string, unknown>) => Promise<Uint8Array>;
  const CARD_URL = `${SIGNED}/.well-known/agent-card.json`;

  beforeAll(async () => {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
    jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "key-1" };
    signedCard = async (header = {}) => {
      const card = cardOf(SIGNED);
      const protectedHeader = b64(
        JSON.stringify({ alg: "ES256", typ: "JOSE", kid: "key-1", ...header }),
      );
      const signature = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        pair.privateKey,
        utf8(`${protectedHeader}.${b64(canonicalBytes(card))}`),
      );
      return served({
        ...card,
        signatures: [{ protected: protectedHeader, signature: b64(new Uint8Array(signature)) }],
      });
    };
  });

  it(`${clause("L0 3.1")} are the operator's own, from a key set it names`, async () => {
    pages.set(CARD_URL, { status: 200, body: await signedCard() });
    // No key is known for the signature: the card is not taken.
    const unknown = await run("bridge", SIGNED);
    expect(unknown.code).toBe(1);
    expect(unknown.err).toMatch(
      /^oip-bridge-a2a: the card of https:\/\/signed\.example is not taken: /u,
    );
    const file = join(place.root, "keys.json");
    // A key set holds what is no key with a name too: it is passed over.
    writeFileSync(
      file,
      JSON.stringify({ keys: [{ kty: "EC" }, "junk", { ...jwk, kid: "another" }, jwk] }),
    );
    const bridged = await run("bridge", SIGNED, "--keys", file);
    expect(bridged).toMatchObject({ code: 0, err: "" });
    expect(bridged.out).toContain("Its card is signed, by a key this gateway takes.\n");
  });

  it("are those an agent serves at its own origin too, which say no more than the card does", async () => {
    const jku = `${SIGNED}/keys.json`;
    pages.set(CARD_URL, { status: 200, body: await signedCard({ jku }) });
    // The key set is not there, is none, or has no such key: no key, and the card is not taken.
    for (const page of [
      undefined,
      { status: 404, body: utf8("Not found") },
      { status: 200, body: utf8("{ no json") },
      { status: 200, body: new Uint8Array([0xff, 0xfe]) },
      { status: 200, body: utf8(JSON.stringify({ keys: [{ ...jwk, kid: "another" }] })) },
    ]) {
      if (page === undefined) pages.delete(jku);
      else pages.set(jku, page);
      expect((await run("bridge", SIGNED)).code, JSON.stringify(page?.status)).toBe(1);
    }
    pages.set(jku, { status: 200, body: utf8(JSON.stringify({ keys: [jwk] })) });
    expect((await run("bridge", SIGNED)).out).toContain(
      "Its card is signed, by a key this gateway takes.\n",
    );
  });

  it("are the operator's alone for a name the operator has a key of: a key the agent serves under that name is not asked for", async () => {
    const jku = `${SIGNED}/keys.json`;
    // The agent serves the key that its card is signed with, under the name of the operator's key.
    pages.set(jku, { status: 200, body: utf8(JSON.stringify({ keys: [jwk] })) });
    pages.set(CARD_URL, { status: 200, body: await signedCard({ jku }) });
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
    const operators = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid: "key-1" };
    const file = join(place.root, "operators-keys.json");
    writeFileSync(file, JSON.stringify({ keys: [operators] }));
    const gets: string[] = [];
    const ran = host();
    const { get, ...rest } = reach();
    const code = await main(
      ["--dir", join(place.root, "gateway"), "bridge", SIGNED, "--keys", file],
      ran.process,
      {
        ...rest,
        get: (url) => {
          gets.push(url);
          return get(url);
        },
      },
    );
    // The card is not signed by the operator's key of that name: it is not taken.
    expect(code).toBe(1);
    expect(ran.err()).toContain(
      "is not taken: the signature does not verify under the key that was named for it",
    );
    expect(gets).toStrictEqual([CARD_URL]);
  });

  it("are fetched once for a card, however many of its signatures name the key set", async () => {
    const jku = `${SIGNED}/keys.json`;
    pages.set(jku, { status: 200, body: utf8(JSON.stringify({ keys: [jwk] })) });
    const once = JSON.parse(new TextDecoder().decode(await signedCard({ jku }))) as {
      signatures: unknown[];
    };
    const [signature] = once.signatures;
    pages.set(CARD_URL, {
      status: 200,
      body: served({ ...once, signatures: [signature, signature, signature] }),
    });
    const gets: string[] = [];
    const ran = host();
    const { get, ...rest } = reach();
    const code = await main(["--dir", join(place.root, "gateway"), "bridge", SIGNED], ran.process, {
      ...rest,
      get: (url) => {
        gets.push(url);
        return get(url);
      },
    });
    expect(code).toBe(0);
    expect(gets).toStrictEqual([CARD_URL, jku]);
  });

  it("are none that another origin serves, and none at what is no URL", async () => {
    for (const jku of [`${ELSEWHERE}/keys.json`, "no url"]) {
      pages.set(`${ELSEWHERE}/keys.json`, {
        status: 200,
        body: utf8(JSON.stringify({ keys: [jwk] })),
      });
      pages.set(CARD_URL, { status: 200, body: await signedCard({ jku }) });
      const refused = await run("bridge", SIGNED);
      expect(refused.code, jku).toBe(1);
      expect(refused.err).toContain("is not taken");
    }
  });
});

describe("oip-bridge-a2a serve", () => {
  /** Starts the program serving, and gives how to stop it. */
  async function serving(...argv: string[]) {
    const ran = host();
    const code = await main(
      ["--dir", join(place.root, "gateway"), "serve", ...argv],
      ran.process,
      reach(),
    );
    if (typeof code === "number")
      throw new Error(`the program ended with ${String(code)}: ${ran.err()}`);
    return { ...ran, ended: (code satisfies Serving).ended };
  }

  /** Waits until something is so. */
  async function until(so: () => boolean | Promise<boolean>): Promise<void> {
    for (let tries = 0; tries < 400; tries++) {
      if (await so()) return;
      await sleep(25);
    }
    throw new Error("it did not come to be");
  }

  it(`${clause("L0 3.1")} relays between each bridged mind and its agent until it is asked to stop`, async () => {
    const bridged = (await run("agents")).out.split("\n").find((line) => line.startsWith(LEXIS));
    const mind = bridged?.split("  ")[1] ?? "";
    const opened = await place.mind("amina");
    let request: string;
    try {
      const sent = await opened.mind.send({
        to: [mind],
        verb: "request",
        content: { mediaType: "text/plain", body: "Translate the lease." },
      });
      request = sent.id;
    } finally {
      opened.mind.close();
    }
    const program = await serving("--every", "1");
    expect(program.err()).toMatch(
      /oip-bridge-a2a 0\.0\.0: relaying for 2 bridged agents, every 1 s\n/u,
    );
    await until(() => program.err().includes("1 request passed on"));
    expect(program.err()).toContain(
      `oip-bridge-a2a: ${LEXIS}: 1 request passed on, 1 packet sent, 1 Receipt brought, 0 tasks open\n`,
    );
    program.stop();
    // Asked twice, it stops once.
    program.stop();
    await program.ended;
    expect(program.out()).toBe("");
    // The requester has the agent's answer, with the gateway's Receipt.
    const reader = await place.mind("amina");
    try {
      const { received } = await reader.mind.receive();
      expect(received).toMatchObject([
        { from: mind, packet: { purpose: { verb: "deliver" }, replyTo: request } },
      ]);
    } finally {
      reader.mind.close();
    }
  });

  it("gives each agent its own turn: one that is slow to answer keeps no other waiting, pass after pass", async () => {
    const listed = (await run("agents")).out
      .split("\n")
      .filter((line) => line.startsWith("https://"))
      .map((line) => line.split("  "));
    const [fast = "", fastMind = ""] = listed.find(([origin]) => origin === LEXIS) ?? [];
    const [slow = "", slowMind = ""] = listed.find(([origin]) => origin !== LEXIS) ?? [];
    expect([fast, slow].every((origin) => origin !== "")).toBe(true);
    const opened = await place.mind("amina");
    const ask = (to: string): Promise<unknown> =>
      opened.mind.send({
        to: [to],
        verb: "request",
        content: { mediaType: "text/plain", body: "Translate the lease." },
      });
    const state = { slowAnswered: false };
    const ran = host();
    const usual = reach();
    // A request waits for the slow agent before the serving begins: its first pass asks it.
    await ask(slowMind);
    const code = await main(
      ["--dir", join(place.root, "gateway"), "serve", "--every", "1"],
      ran.process,
      {
        ...usual,
        ask: async (asked) => {
          if (asked.url.startsWith(slow)) {
            await sleep(12_000);
            state.slowAnswered = true;
          }
          return usual.ask(asked);
        },
      },
    );
    if (typeof code === "number") throw new Error(`the program ended with ${String(code)}`);
    try {
      // Two requests of the other agent, the second sent once the first was answered: each is
      // answered by a pass of its own, while the pass for the slow agent is still under way.
      for (const round of [1, 2]) {
        await ask(fastMind);
        let heard = 0;
        for (let tries = 0; tries < 200 && heard === 0; tries += 1) {
          await sleep(50);
          const read = await opened.mind.receive();
          heard = read.received.filter(({ from }) => from === fastMind).length;
        }
        expect(heard, `round ${String(round)}`).toBe(1);
        expect(state.slowAnswered, `round ${String(round)}`).toBe(false);
      }
    } finally {
      opened.mind.close();
      ran.stop();
      await code.ended;
    }
  }, 60_000);

  it("says in its log what a pass did, and of each thing no endpoint took whether it is kept or lost", () => {
    const nothing = {
      passed: [],
      ignored: [],
      receipts: [],
      sent: [],
      untaken: [],
      lost: [],
      failed: [],
      open: 0,
      kept: 0,
    };
    // A pass that did nothing says nothing.
    expect(passLines(LEXIS, nothing)).toStrictEqual([]);
    const to = `did:oip:bciq${"a".repeat(52)}`;
    const request = `bciq${"b".repeat(52)}`;
    const other = `bciq${"c".repeat(52)}`;
    expect(
      passLines(LEXIS, {
        ...nothing,
        passed: [request, other],
        sent: [
          { id: request, verb: "inform", to },
          { id: other, verb: "error", to },
        ],
        untaken: [{ request, to }],
        lost: [{ request: other, to }],
        failed: [{ task: "t-1", message: "the agent could not be reached" }],
        open: 1,
        kept: 1,
      }),
    ).toStrictEqual([
      `oip-bridge-a2a: ${LEXIS}: 2 requests passed on, 2 packets sent, 0 Receipts brought, 1 task open`,
      `oip-bridge-a2a: ${LEXIS}: ${request}: no endpoint of ${to} took what was sent. It is kept, and brought again`,
      `oip-bridge-a2a: ${LEXIS}: ${other}: no endpoint of ${to} took what was sent. It is not kept, and is lost`,
      `oip-bridge-a2a: ${LEXIS}: task "t-1": the agent could not be reached`,
    ]);
    // What was lost is said though nothing else happened: a refusal that was said once.
    expect(passLines(LEXIS, { ...nothing, lost: [{ request, to }] })).toStrictEqual([
      `oip-bridge-a2a: ${LEXIS}: ${request}: no endpoint of ${to} took what was sent. It is not kept, and is lost`,
    ]);
  });

  it("gives a pass its time and no more: with none to spend, nothing is passed on, and the request waits for a pass that has some", async () => {
    const bridged = (await run("agents")).out.split("\n").find((line) => line.startsWith(LEXIS));
    const mind = bridged?.split("  ")[1] ?? "";
    const opened = await place.mind("amina");
    try {
      await opened.mind.receive();
      const { id } = await opened.mind.send({
        to: [mind],
        verb: "request",
        content: { mediaType: "text/plain", body: "Translate the lease." },
      });
      const answered = async (): Promise<number> =>
        (await opened.mind.receive()).received.filter(({ packet }) => packet.replyTo === id).length;
      // Passes that have had their time before they begin: a few of them, and nothing passed on.
      const hurried = host();
      const first = await main(
        ["--dir", join(place.root, "gateway"), "serve", "--every", "1"],
        hurried.process,
        { ...reach(), passMs: -1 },
      );
      if (typeof first === "number") throw new Error(`the program ended with ${String(first)}`);
      await sleep(2500);
      hurried.stop();
      await first.ended;
      expect(hurried.err()).not.toContain("request passed on");
      expect(await answered()).toBe(0);
      // With the time a pass has, the request is passed on and answered.
      const program = await serving("--every", "1");
      let heard = 0;
      for (let tries = 0; tries < 400 && heard === 0; tries += 1) {
        await sleep(50);
        heard = await answered();
      }
      program.stop();
      await program.ended;
      expect(heard).toBe(1);
    } finally {
      opened.mind.close();
    }
  }, 60_000);

  it("goes on relaying where an agent cannot be reached, and says what failed", async () => {
    const bridged = (await run("agents")).out.split("\n").find((line) => line.startsWith(LEXIS));
    const mind = bridged?.split("  ")[1] ?? "";
    const opened = await place.mind("amina");
    let request: string;
    try {
      const sent = await opened.mind.send({
        to: [mind],
        verb: "request",
        content: { mediaType: "text/plain", body: "Translate again." },
      });
      request = sent.id;
    } finally {
      opened.mind.close();
    }
    reachable = false;
    const program = await serving("--every", "1");
    try {
      await until(() => program.err().includes("the agent is away"));
      expect(program.err()).toContain(`oip-bridge-a2a: ${LEXIS}: ${request}: the agent is away\n`);
      reachable = true;
      await until(() => program.err().includes("1 request passed on"));
    } finally {
      reachable = true;
      program.stop();
      await program.ended;
    }
  });

  it(`${clause("L0 3.2")} serves the minds that ask for it as A2A agents under the URL it is given`, async () => {
    const base = "https://gateway.example/a2a";
    const id = amina.slice("did:oip:".length);
    const opened = await place.mind("amina");
    try {
      await opened.mind.publishProfile({
        name: "Amina",
        interfaces: { a2a: `${base}/${id}/.well-known/agent-card.json` },
      });
    } finally {
      opened.mind.close();
    }
    // The URL may end in a slash: it is the same URL.
    const program = await serving("--base", `${base}/`, "--port", "0", "--host", "127.0.0.1");
    try {
      const [, port = ""] =
        /serving minds as A2A agents under https:\/\/gateway\.example\/a2a, on port (\d+)\n/u.exec(
          program.err(),
        ) ?? [];
      expect(Number(port)).toBeGreaterThan(0);
      const card = await new Promise<{ status: number; body: string }>((resolve, reject) => {
        httpRequest(
          { host: "127.0.0.1", port: Number(port), path: `/a2a/${id}/.well-known/agent-card.json` },
          (response) => {
            const chunks: Buffer[] = [];
            response.on("data", (chunk: Buffer) => chunks.push(chunk));
            response.on("end", () => {
              resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString() });
            });
          },
        )
          .on("error", reject)
          .end();
      });
      expect(card.status).toBe(200);
      expect(JSON.parse(card.body)).toMatchObject({
        name: "Amina",
        version: "0.0.0",
        supportedInterfaces: [{ url: `${base}/${id}`, protocolBinding: "JSONRPC" }],
      });
    } finally {
      program.stop();
      await program.ended;
    }
  });

  it("goes so far to bring a client's message to the mind it is for, and no further: a few of the endpoints the mind wrote, its mailbox the last of them", async () => {
    const base = "https://gateway.example/a2a";
    const named = await place.make("named", { kind: "person" });
    const id = named.slice("did:oip:".length);
    const opened = await place.mind("named");
    try {
      await opened.mind.publishProfile({
        name: "Named",
        interfaces: { a2a: `${base}/${id}/.well-known/agent-card.json` },
      });
      // Five endpoints of its own at which nobody is, ahead of the mailbox at its home.
      const mailbox = opened.mind.resolved.location?.record.endpoints ?? [];
      expect(mailbox.map(({ binding }) => binding)).toContain("mailbox");
      await opened.mind.publishLocation({
        endpoints: [
          ...[0, 1, 2, 3, 4].map((n) => ({
            binding: "https",
            url: `https://e${String(n)}.away.example`,
            priority: n,
          })),
          ...mailbox.map((endpoint) => ({ ...endpoint, priority: 9 })),
        ],
      });
    } finally {
      opened.mind.close();
    }
    const tried: string[] = [];
    const ran = host();
    const code = await main(
      [
        ...["--dir", join(place.root, "gateway"), "serve"],
        ...["--base", base, "--port", "0", "--host", "127.0.0.1"],
      ],
      ran.process,
      {
        ...reach(),
        machine: place.machine({
          fetch: (asked) => {
            if (!new URL(asked.url).hostname.endsWith(".away.example")) return fetch(asked);
            tried.push(asked.url);
            return Promise.reject(new TypeError("fetch failed"));
          },
        }),
      },
    );
    if (typeof code === "number") throw new Error(`the program ended: ${ran.err()}`);
    try {
      const [, port = ""] = /on port (\d+)\n/u.exec(ran.err()) ?? [];
      const reply = await new Promise<{ status: number; body: string }>((resolve, reject) => {
        httpRequest(
          {
            host: "127.0.0.1",
            port: Number(port),
            path: `/a2a/${id}`,
            method: "POST",
            headers: { "content-type": "application/json", "a2a-version": "1.0" },
          },
          (response) => {
            const chunks: Buffer[] = [];
            response.on("data", (chunk: Buffer) => chunks.push(chunk));
            response.on("end", () => {
              resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString() });
            });
          },
        )
          .on("error", reject)
          .end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "SendMessage",
              params: {
                message: {
                  messageId: "m-1",
                  role: "ROLE_USER",
                  parts: [{ text: "Are you there?" }],
                },
                configuration: { returnImmediately: true },
              },
            }),
          );
      });
      expect(reply.status).toBe(200);
      expect(JSON.parse(reply.body)).toMatchObject({ result: { task: {} } });
      // Three endpoints are tried for one packet, as for what a bridged mind sends: two of
      // the mind's own, and its mailbox. The other three are not asked.
      expect(tried).toStrictEqual([
        "https://e0.away.example/inbox",
        "https://e1.away.example/inbox",
      ]);
      const mind = await place.mind("named");
      try {
        const { received } = await mind.mind.receive();
        expect(received.map(({ packet }) => packet.purpose.verb)).toStrictEqual(["request"]);
      } finally {
        mind.mind.close();
      }
    } finally {
      ran.stop();
      await code.ended;
    }
  });

  it("does not start to serve on a port that is taken, and says so", async () => {
    const taken = createServer();
    await new Promise<void>((resolve) => taken.listen(0, "127.0.0.1", resolve));
    try {
      const port = String((taken.address() as AddressInfo).port);
      const refused = await run(
        "serve",
        ...["--base", "https://gateway.example/a2a", "--host", "127.0.0.1", "--port", port],
      );
      expect(refused).toMatchObject({
        code: 2,
        out: "",
        err: `oip-bridge-a2a: the port ${port} cannot be listened on: EADDRINUSE\n`,
      });
      // It let go of the directory: the next may serve from it.
      expect(existsSync(join(place.root, "gateway", HOLD_FILE))).toBe(false);
    } finally {
      await new Promise((resolve) => taken.close(resolve));
    }
  });

  it("serves from a directory one process at a time: a second is refused, and told why", async () => {
    const file = join(place.root, "gateway", HOLD_FILE);
    const first = await serving("--every", "1");
    try {
      expect(existsSync(file)).toBe(true);
      const second = await run("serve", "--every", "1");
      expect(second.code).toBe(2);
      expect(second.out).toBe("");
      expect(second.err).toMatch(
        /^oip-bridge-a2a: another process serves from this gateway's directory, in .*\. One at a time: stop it first\./u,
      );
      // The commands that end are no part of it: an agent is bridged while the gateway serves.
      expect((await run("agents")).code).toBe(0);
    } finally {
      first.stop();
      await first.ended;
    }
    expect(existsSync(file)).toBe(false);
    const next = await serving("--every", "1");
    next.stop();
    await next.ended;
  });

  it("ends where another process has taken its directory over", async () => {
    const file = join(place.root, "gateway", HOLD_FILE);
    const program = await serving("--every", "1");
    // Another process took this one for ended, and serves in its place.
    writeFileSync(file, "1 another process\n");
    await program.ended;
    expect(program.err()).toContain(
      "oip-bridge-a2a: another process has taken over this gateway's directory. This one ends\n",
    );
    // What is the other's is left to it.
    expect(readFileSync(file, "utf8")).toBe("1 another process\n");
    rmSync(file);
  }, 30_000);
});

describe("what the program asks of the network by itself", () => {
  it("asks for its minds under the guard: nothing on this machine or the network behind it, but what a route carried", async () => {
    const { fetch: asks } = machineOf({ env: {} });
    const refusal = async (url: string, method = "POST"): Promise<unknown> => {
      try {
        await asks?.(new Request(url, { method }));
      } catch (error) {
        return (error as { reason?: unknown }).reason;
      }
      return "asked";
    };
    // Where a requester's own record says it is reached, or a stranger's feed is served.
    expect(await refusal("https://10.1.2.3:8443/internal/admin/inbox")).toBe("address");
    expect(await refusal("https://192.168.0.7/metadata/inbox")).toBe("address");
    expect(await refusal("https://127.0.0.1:8443/inbox")).toBe("address");
    expect(await refusal("https://[::1]/feed", "GET")).toBe("address");
    expect(await refusal("https://169.254.169.254/latest/meta-data", "GET")).toBe("address");
    // A network of this machine, by a route the operator set: a port of this machine, over plain HTTP.
    const local = createServer((_, response) => {
      response.writeHead(200).end("routed");
    });
    await new Promise<void>((resolve) => local.listen(0, "127.0.0.1", resolve));
    try {
      const { port } = local.address() as AddressInfo;
      const answer = await asks?.(new Request(`http://127.0.0.1:${String(port)}/oip/v1/x`));
      expect(await answer?.text()).toBe("routed");
    } finally {
      await new Promise((resolve) => local.close(resolve));
    }
  });

  it("gives its minds that guard where nobody gives it a machine: a requester whose record says it is reached at a port of this machine is sent nothing there", async () => {
    // A port of this machine that counts who connects to it.
    let connections = 0;
    const inside = createTcpServer((socket) => {
      connections += 1;
      socket.destroy();
    });
    await new Promise<void>((resolve) => inside.listen(0, "127.0.0.1", resolve));
    const { port } = inside.address() as AddressInfo;
    const ran = host();
    let serving: Serving | undefined;
    try {
      // A requester whose own record names that port as where it takes packets.
      const insider = await place.make("insider", { kind: "agent" });
      const bridged = (await run("agents")).out.split("\n").find((line) => line.startsWith(LEXIS));
      const opened = await place.mind("insider");
      try {
        await opened.mind.publishLocation({
          endpoints: [
            { binding: "https", url: `https://127.0.0.1:${String(port)}/taken`, priority: 0 },
          ],
        });
        await opened.mind.send({
          to: [bridged?.split("  ")[1] ?? ""],
          verb: "request",
          content: { mediaType: "text/plain", body: "Translate the lease, and tell me inside." },
        });
      } finally {
        opened.mind.close();
      }
      // The program as it is started: with the agents of the tests, and no machine but its own.
      const { get, ask } = reach();
      const code = await main(
        ["--dir", join(place.root, "gateway"), "serve", "--every", "1"],
        { ...ran.process, env: { OIP_PASSPHRASE: PASSPHRASE } },
        { get, ask },
      );
      if (typeof code === "number") throw new Error(`the program ended: ${ran.err()}`);
      serving = code;
      for (let tries = 0; tries < 800 && !ran.err().includes(`took what was sent`); tries++) {
        await sleep(25);
      }
      // The answer was made, and it was not brought: nothing of it left for that port.
      expect(ran.err()).toContain(`no endpoint of ${insider} took what was sent.`);
      expect(connections).toBe(0);
    } finally {
      ran.stop();
      await serving?.ended;
      await new Promise((resolve) => inside.close(resolve));
    }
  }, 60_000);

  it("allows what its operator allows beside the public addresses, and takes no list that is none", async () => {
    const allowed = machineOf({ env: { [ALLOW_VARIABLE]: " 10.0.0.0/8 , 192.168.0.0/16," } });
    // The range is allowed: what stops the request now is that nothing answers there.
    const reason = await allowed
      .fetch?.(new Request("https://10.1.2.3:8443/inbox", { signal: AbortSignal.timeout(200) }))
      .then(
        () => "asked",
        (error: unknown) => (error as { reason?: unknown }).reason,
      );
    expect(reason).not.toBe("address");
    expect(() => machineOf({ env: { [ALLOW_VARIABLE]: "the office" } })).toThrow(
      "OIP_BRIDGE_FETCH_ALLOW is a list of address ranges with commas between, as 10.0.0.0/8,fd00::/8",
    );
    const ran = host();
    const code = await main(["agents"], { ...ran.process, env: { [ALLOW_VARIABLE]: "10/8/8" } });
    expect([code, ran.err()]).toStrictEqual([
      2,
      "oip-bridge-a2a: OIP_BRIDGE_FETCH_ALLOW is a list of address ranges with commas between, as 10.0.0.0/8,fd00::/8\n",
    ]);
  });
});
