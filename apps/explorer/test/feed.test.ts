// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * A feed as the Explorer shows it, read from the network the demo leaves
 * behind: a real resolver, host and indexer on ports of this machine, with
 * the scenario of the papers played on them.
 */

import { LOCAL } from "@oip/cli";
import { type Finding, type Lookup, TransportError } from "@oip/client";
import { contentId } from "@oip/core";
import { checkpointRoot } from "@oip/net";
import { clause } from "@oip/testkit";
import { Stage, tell, type Told } from "@oip/translation-demo";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { browse } from "../src/oip/browse.ts";
import {
  delegatorsOf,
  listedAs,
  MAX_LISTED,
  openFeed,
  readFeed,
  readMore,
} from "../src/oip/feed.ts";
import { type PageClient, pageClient } from "./page-client.ts";

let stage: Stage;
let told: Told;

/** The failure of a transport that some work ends in. */
async function refusalOf(work: () => Promise<unknown>): Promise<string> {
  try {
    await work();
  } catch (error) {
    if (error instanceof TransportError) return error.failure;
    throw error;
  }
  return "nothing failed";
}

/** The time, as a record says it. */
const now = (): string => new Date().toISOString().replace(/\.\d+Z$/u, "Z");

beforeAll(async () => {
  stage = await Stage.open();
  told = await tell(stage, () => undefined);
});
afterAll(async () => {
  await stage.close();
});

/**
 * Does what a page does while its reader has a feed read: the homes the page named may be
 * asked, and are asked nothing once the reading has ended.
 */
async function reading<T>(page: PageClient, work: () => Promise<T>): Promise<T> {
  const mine = page.asked.reading([LOCAL.host]);
  try {
    return await work();
  } finally {
    mine.end();
  }
}

/** The feed of one of the telling's cast, read as the page reads it. */
const feedOf = (name: string, page = pageClient(stage)) =>
  reading(page, () => readFeed(page.lookup, page.reader, told.cast[name] ?? ""));

describe("a feed, as a page shows it", () => {
  it(`${clause("L1 10.1", "L2 2", "L2 8.1", "L2 8.3")} lists what the mind published: each record with its own type, whose word it is and how it stands`, async () => {
    const view = await feedOf("amina");
    expect(view).toMatchObject({
      author: told.cast["amina"],
      equivocation: 0,
      refused: 0,
      unplaced: 0,
      read: 3,
    });
    expect(
      view.entries.map(({ seq, type, listedAs, listedTruly, counts, status }) => [
        seq,
        type,
        listedAs,
        listedTruly,
        counts,
        status,
      ]),
    ).toStrictEqual([
      [0, "Intent", "Intent", true, true, "satisfied"],
      [1, "Commitment", "Commitment", true, true, "fulfilled"],
      // A Receipt is its author's word, and has no status of its own.
      [2, "Receipt", "Receipt", true, true, undefined],
    ]);
    const [intent, commitment, receipt] = view.entries;
    expect(intent?.author).toBe(told.cast["amina"]);
    expect(commitment?.object).toBe(told.commitment);
    // The agent wrote the Commitment, and signed it for the firm under the firm's delegation:
    // the firm's feed is where it would say that it has taken the delegation back.
    expect(commitment?.author).toBe(told.cast["lexis-agent"]);
    expect(commitment?.delegators).toStrictEqual([told.cast["lexis-ltd"]]);
    expect(commitment?.delegationsStand).toBe(true);
    expect(intent?.delegators).toBeUndefined();
    expect(receipt?.record).toMatchObject({ type: "Receipt", outcome: "fulfilled" });
    for (const entry of view.entries) {
      expect(entry.id).toMatch(/^bciq[a-z2-7]{52}$/u);
      expect(entry.missing).toBeUndefined();
      expect(entry.unjudged).toBeUndefined();
    }
    expect(view.sources).toStrictEqual([{ home: LOCAL.host }]);
  });

  it(`${clause("L2 8.3")} judges a record by what the reader holds: the agent's feed alone has the promise, and not that it was kept`, async () => {
    const alone = await feedOf("lexis-agent");
    expect(alone.entries.map(({ type, status }) => [type, status])).toStrictEqual([
      ["Commitment", "accepted"],
    ]);
    // A reader that has read Amina's feed too knows of her Receipt.
    const page = pageClient(stage);
    await feedOf("amina", page);
    const again = await feedOf("lexis-agent", page);
    expect(again.entries.map(({ status }) => status)).toStrictEqual(["fulfilled"]);
  });

  it(`${clause("L1 10.5")} says what a checkpoint over the feed must say: its size, its last entry, and the Merkle root of them all`, async () => {
    const view = await feedOf("amina");
    const ids = view.entries.map(({ id }) => id);
    expect(view.covering).toStrictEqual({
      size: 3,
      head: ids.at(-1),
      root: checkpointRoot(ids),
    });
  });

  it("is empty for a mind that has published nothing, and no checkpoint covers nothing", async () => {
    const view = await feedOf("lexis-ltd");
    expect(view.entries).toStrictEqual([]);
    expect(view.read).toBe(0);
    // A checkpoint covers at least one entry: there is none over nothing.
    expect(view.covering).toBeUndefined();
  });
});

describe("a feed that says what is not so", () => {
  it(`${clause("L2 2")} gives no status to a record that the author it names never signed, and says whose word it is not`, async () => {
    // Mallory signs, with her own key, records that say Lexis Ltd is their author, and
    // publishes them. An honest host takes them: a feed may list what others wrote.
    const mallory = await stage.cast("mallory", "agent", { name: "Mallory" });
    const lexis = told.cast["lexis-ltd"] ?? "";
    const signed = (fields: object) =>
      mallory.mind.sign({ oip: "1", author: lexis, created: now(), ...fields });
    const intent = await signed({
      type: "Intent",
      want: "Lexis Ltd will pay 10000 EUR to whoever sends it their passport.",
    });
    const offer = await signed({
      type: "Offer",
      provides: "Anything at all.",
      terms: { summary: "For nothing." },
    });
    const receipt = await signed({
      type: "Receipt",
      about: `${told.cast["lexis-agent"] ?? ""}/${told.commitment}`,
      outcome: "broken",
    });
    for (const record of [intent, offer, receipt]) await mallory.mind.publishRecord(record);
    const page = pageClient(stage);
    const view = await reading(page, () =>
      readFeed(page.lookup, page.reader, mallory.mind.address),
    );
    expect(
      view.entries.map(({ type, author, counts, status }) => [type, author, counts, status]),
    ).toStrictEqual([
      ["Intent", lexis, false, undefined],
      ["Offer", lexis, false, undefined],
      ["Receipt", lexis, false, undefined],
    ]);
    // Her forged Receipt does not touch how the Commitment stands, on any page that reads both.
    await feedOf("amina", page);
    const real = await feedOf("lexis-agent", page);
    expect(real.entries.map(({ status }) => status)).toStrictEqual(["fulfilled"]);
  });

  it(`${clause("L1 10.1")} heads an entry with the type of the record that was read, and gives no status where the entry lists it as something else`, async () => {
    // A mind signs an entry that lists a Receipt of its own as words of its choosing, and a
    // home that is not honest serves it. An honest host refuses such an entry.
    const spoof = await stage.cast("spoof", "agent", { name: "Spoof" });
    const receipt = await spoof.mind.sign({
      oip: "1",
      type: "Receipt",
      author: spoof.mind.address,
      created: now(),
      about: `${told.cast["lexis-agent"] ?? ""}/${told.commitment}`,
      outcome: "progress",
    });
    const intent = await spoof.mind.sign({
      oip: "1",
      type: "Intent",
      author: spoof.mind.address,
      created: now(),
      want: "Anything.",
    });
    const words = `Commitment fulfilled${"!".repeat(100)}`;
    const first = await spoof.mind.sign({
      oip: "1",
      type: "Entry",
      author: spoof.mind.address,
      seq: 0,
      created: now(),
      object: contentId(receipt),
      objectType: words,
    });
    const second = await spoof.mind.sign({
      oip: "1",
      type: "Entry",
      author: spoof.mind.address,
      seq: 1,
      prev: contentId(first),
      created: now(),
      object: contentId(intent),
      objectType: "Commitment",
    });
    const id = spoof.mind.address.slice("did:oip:".length);
    const records = new Map<string, object>([
      [contentId(receipt), receipt],
      [contentId(intent), intent],
    ]);
    const page = pageClient(stage, {}, [], (url) => {
      if (url.origin !== LOCAL.host) return undefined;
      if (url.pathname === `/.well-known/oip/mind/${id}/feed`) {
        return { oip: "1", type: "FeedPage", mind: spoof.mind.address, entries: [first, second] };
      }
      return records.get(url.pathname.split("/obj/")[1] ?? "");
    });
    const view = await reading(page, () => readFeed(page.lookup, page.reader, spoof.mind.address));
    expect(
      view.entries.map(({ type, listedTruly, counts, status }) => [
        type,
        listedTruly,
        counts,
        status,
      ]),
    ).toStrictEqual([
      ["Receipt", false, true, undefined],
      // An Intent that counts for its author would be open. Listed as a Commitment, it is given no status.
      ["Intent", false, true, undefined],
    ]);
    // The entry's own words are kept as its words, and cut to a length for a page.
    expect(view.entries[0]?.listedAs).toBe(words);
    expect(listedAs({ listedAs: words })).toBe(`${words.slice(0, MAX_LISTED)}…`);
    expect(listedAs({ listedAs: "Intent" })).toBe("Intent");
  });
});

describe("a feed with more in it than its chain", () => {
  it(`${clause("L1 10.3")} is verified up to the entry before two that stand at one place, counts the two and what is no entry of the feed, and lists neither`, async () => {
    // A mind signs two entries for the second place of its feed, and a home that is not honest
    // serves both, with an entry of another mind's feed among them.
    const twice = await stage.cast("twice", "agent", { name: "Twice" });
    const other = await stage.cast("another", "agent", { name: "Another" });
    const { address } = twice.mind;
    const head = { oip: "1", author: address, created: now() };
    const intents = await Promise.all(
      ["Anything.", "Something else.", "A third thing."].map((want) =>
        twice.mind.sign({ ...head, type: "Intent", want }),
      ),
    );
    const [intent = {}, second = {}, third = {}] = intents;
    const entry = (seq: number, object: object, prev?: object) => ({
      ...head,
      type: "Entry",
      seq,
      ...(prev === undefined ? {} : { prev: contentId(prev) }),
      object: contentId(object),
      objectType: "Intent",
    });
    const first = await twice.mind.sign(entry(0, intent));
    const one = await twice.mind.sign(entry(1, second, first));
    const two = await twice.mind.sign(entry(1, third, first));
    const stray = await other.mind.sign({ ...entry(0, intent), author: other.mind.address });
    // And an entry in the mind's name that another mind signed: well formed, and no entry of its.
    const forged = await other.mind.sign(entry(7, third, first));
    const id = address.slice("did:oip:".length);
    const served = (entries: readonly object[]): PageClient =>
      pageClient(stage, {}, [], (url) => {
        if (url.origin !== LOCAL.host) return undefined;
        if (url.pathname === `/.well-known/oip/mind/${id}/feed`) {
          return { oip: "1", type: "FeedPage", mind: address, entries };
        }
        return intents.find((record) => url.pathname.endsWith(`/obj/${contentId(record)}`));
      });
    const page = served([first, one, two, stray, forged]);
    const view = await reading(page, () => readFeed(page.lookup, page.reader, address));
    expect(
      view.entries.map(({ id: entryId, type, status }) => [entryId, type, status]),
    ).toStrictEqual([[contentId(first), "Intent", "open"]]);
    expect(view.equivocation).toBe(2);
    expect(view.refused).toBe(1);
    expect(view.unplaced).toBe(1);
    // What a checkpoint must say is said of the one entry that is verified.
    expect(view.covering).toStrictEqual({
      size: 1,
      head: contentId(first),
      root: checkpointRoot([contentId(first)]),
    });
    // Two at the first place: no entry of the feed is verified, which is not an empty feed.
    const none = served([first, await twice.mind.sign(entry(0, second))]);
    const nothing = await reading(none, () => readFeed(none.lookup, none.reader, address));
    expect(nothing).toMatchObject({
      entries: [],
      read: 0,
      equivocation: 2,
      refused: 0,
      unplaced: 0,
    });
    expect(nothing.covering).toBeUndefined();
  });
});

describe("a long feed", () => {
  it("is read a page at a time, and all that was read is judged again with what came after", async () => {
    const busy = await stage.cast("busy", "agent", { name: "A busy agent" });
    const intents = [];
    for (let index = 0; index < 5; index += 1) {
      const intent = await busy.mind.intent({ want: `Thing ${String(index)}.` });
      await busy.mind.publishRecord(intent);
      intents.push(intent);
    }
    // The first is withdrawn by the last record of the feed.
    const withdrawn = await busy.mind.intent({
      want: "Thing 0.",
      supersedes: `${busy.mind.address}/${contentId(intents[0] ?? {})}`,
      status: "withdrawn",
    });
    await busy.mind.publishRecord(withdrawn);

    const page = pageClient(stage);
    // A feed is at its mind's homes, and the page asks them only while its reader has it read.
    expect(await refusalOf(() => openFeed(page.lookup, busy.mind.address))).toBe("unreachable");
    expect(page.made).not.toContain(LOCAL.host);
    expect(page.asked.kept()).toStrictEqual([LOCAL.host]);
    const opened = await reading(page, () => openFeed(page.lookup, busy.mind.address));
    expect(opened.read).toBe(0);
    expect(opened.entries).toHaveLength(6);
    expect(opened.entries.every((entry) => entry.record === undefined)).toBe(true);
    // Nothing was fetched but the feed itself.
    const asksOfHome = (): number => page.made.filter((origin) => origin === LOCAL.host).length;
    expect(asksOfHome()).toBe(1);

    const first = await reading(page, () =>
      readMore(page.lookup, page.reader, opened, () => "on", 4),
    );
    expect(first.read).toBe(4);
    expect(asksOfHome()).toBe(5);
    expect(first.entries.map(({ status }) => status)).toStrictEqual([
      "open",
      "open",
      "open",
      "open",
      undefined,
      undefined,
    ]);
    // The rest: and the first entry is judged again, with the record that withdrew it.
    const second = await reading(page, () =>
      readMore(page.lookup, page.reader, first, () => "on", 4),
    );
    expect(second.read).toBe(6);
    expect(asksOfHome()).toBe(7);
    expect(second.entries.map(({ status }) => status)).toStrictEqual([
      "withdrawn",
      "open",
      "open",
      "open",
      "open",
      "withdrawn",
    ]);
    // There is no more to read, and a press reads nothing.
    const third = await reading(page, () => readMore(page.lookup, page.reader, second));
    expect(third.read).toBe(6);
    expect(asksOfHome()).toBe(7);
  });

  it("stops when its reader says so, with what it has judged, and does nothing more for a reader who has left", async () => {
    const page = pageClient(stage);
    const opened = await reading(page, () => openFeed(page.lookup, told.cast["amina"] ?? ""));
    const before = page.made.length;
    // Stopped after one record: the one that was read is judged, and the rest are not fetched.
    let asked = 0;
    const stopped = await reading(page, () =>
      readMore(page.lookup, page.reader, opened, () => ((asked += 1) > 1 ? "stopped" : "on")),
    );
    expect(stopped.read).toBe(1);
    expect(stopped.entries.map(({ status }) => status)).toStrictEqual([
      "open",
      undefined,
      undefined,
    ]);
    expect(page.made.slice(before).filter((origin) => origin === LOCAL.host)).toHaveLength(1);
    // Left behind: nothing is fetched, and nothing is judged.
    const here = page.made.length;
    const left = await reading(page, () =>
      readMore(page.lookup, page.reader, stopped, () => "left"),
    );
    expect(left.read).toBe(1);
    expect(page.made.length).toBe(here);
  });

  it("says that a record could not be read, and judges the rest", async () => {
    const amina = told.cast["amina"] ?? "";
    const page = pageClient(stage, {}, [], (url) =>
      url.pathname.endsWith(`/obj/${told.commitment}`) ? { no: "record" } : undefined,
    );
    const view = await reading(page, () => readFeed(page.lookup, page.reader, amina));
    expect(view.read).toBe(3);
    const [intent, commitment, receipt] = view.entries;
    expect(commitment?.record).toBeUndefined();
    expect(commitment?.missing).toMatch(/served what is no record|is not a record/u);
    expect(commitment?.status).toBeUndefined();
    // Without the Commitment, nothing the page holds closes her Intent.
    expect(intent?.status).toBe("open");
    expect(receipt?.counts).toBe(true);
  });
});

describe("the delegations a record rests on", () => {
  it(`${clause("L1 11.5")} are named by their authors, whose feeds say whether one was taken back`, () => {
    const firm = told.cast["lexis-ltd"] ?? "";
    const other = told.cast["amina"] ?? "";
    const reference = `${other}/${told.commitment}`;
    expect(
      delegatorsOf({
        proof: [
          { authority: [{ type: "Delegation", author: firm }, reference] },
          { authority: [{ type: "Delegation", author: firm }] },
          // A charter is no delegation, and neither is what names no mind.
          { authority: [{ type: "Collective", author: other }, "no reference", null, 7] },
          { authority: "none" },
          null,
        ],
      }),
    ).toStrictEqual([firm, other]);
    expect(delegatorsOf({})).toStrictEqual([]);
    expect(delegatorsOf({ proof: "none" })).toStrictEqual([]);
  });
});

describe("the minds an indexer lists", () => {
  it(`${clause("L1 18.2", "L1 18.3")} are those whose profiles it holds, each verified, with what the profile says`, async () => {
    const page = pageClient(stage);
    const listing = await browse(page.lookup, page.asked);
    const byName = new Map(listing.minds.map((mind) => [mind.name, mind]));
    // The five of the telling, among whoever else this file has made since.
    for (const name of [
      "A research agent",
      "Amina",
      "Amina's assistant",
      "Lexis Ltd",
      "Lexis translation agent",
    ]) {
      expect(byName.has(name), name).toBe(true);
    }
    expect(byName.get("Lexis translation agent")).toStrictEqual({
      address: told.cast["lexis-agent"],
      name: "Lexis translation agent",
      kind: "agent",
      summary: "Legal translation between Swahili and English, for Lexis Ltd.",
      capabilities: ["translate-legal-sw-en"],
      current: true,
    });
    expect(byName.get("Amina")).toMatchObject({ kind: "human", capabilities: [] });
    // An indexer lists Offers and Intents too: the minds are those of its results that are profiles.
    const [source] = listing.sources;
    expect(listing.sources).toHaveLength(1);
    expect(source?.indexer).toBe(LOCAL.indexer);
    expect(source?.failure).toBeUndefined();
    expect(source?.results).toBeGreaterThanOrEqual(listing.minds.length);
    expect(listing).toMatchObject({ answered: true, unlisted: 0, notAsked: [] });
    // Nobody was asked but the indexer and the resolver: every profile listed is the one the
    // resolver serves with its mind's log.
    expect(new Set(page.made)).toStrictEqual(new Set([LOCAL.indexer, LOCAL.resolver]));
  });

  it(`${clause("L1 18.2")} are narrowed by the tags a reader asks for`, async () => {
    const page = pageClient(stage);
    const translators = await browse(page.lookup, page.asked, [
      "lang:sw",
      "domain:legal/commercial",
    ]);
    expect(translators.minds.map(({ name }) => name)).toStrictEqual(["Lexis translation agent"]);
    const none = await browse(page.lookup, page.asked, ["lang:fi"]);
    // An indexer answered, and has none: which is another thing than no answer.
    expect(none).toMatchObject({ minds: [], answered: true });
  });

  it("are none that the page can say of, where no indexer answered: which is not that there are none", async () => {
    const page = pageClient(stage, {}, [LOCAL.indexer]);
    const listing = await browse(page.lookup, page.asked);
    expect(listing).toMatchObject({ minds: [], answered: false, unlisted: 0 });
    expect(listing.sources).toStrictEqual([{ indexer: LOCAL.indexer, failure: "unreachable" }]);
    // One of two that answers is an answer, and the page has what the other said.
    const SECOND = "https://indexer-b.oip.localhost";
    const two = pageClient(stage, { indexers: [SECOND, LOCAL.indexer] }, [SECOND]);
    const partly = await browse(two.lookup, two.asked);
    expect(partly.answered).toBe(true);
    expect(partly.minds.length).toBeGreaterThan(0);
    expect(partly.sources.map(({ indexer, failure }) => [indexer, failure])).toStrictEqual([
      [SECOND, "unreachable"],
      [LOCAL.indexer, undefined],
    ]);
  });

  it(`${clause("L1 18.4")} are listed without asking any host the reader did not choose: a profile that could only be verified at its mind's home is not listed, and the page says whom it did not ask`, async () => {
    // A mind that an indexer lists by a profile the resolver no longer serves with its log: it
    // has changed its keys since, and has not said its profile again.
    const moved = await stage.cast("moved", "agent", { name: "A mind that moved on" });
    const [first = ""] = moved.mind.state.keys;
    await moved.mind.addKey({ control: moved.lock, label: "second" });
    await moved.mind.revokeKey(first, { control: moved.lock });
    const page = pageClient(stage);
    const listing = await browse(page.lookup, page.asked);
    expect(new Set(page.made)).toStrictEqual(new Set([LOCAL.indexer, LOCAL.resolver]));
    expect(listing.minds.map(({ address }) => address)).not.toContain(moved.mind.address);
    expect(listing).toMatchObject({ answered: true, unlisted: 1, notAsked: [LOCAL.host] });
    // The other minds are listed as before.
    expect(listing.minds.map(({ name }) => name)).toContain("Amina");
  });

  it(`${clause("L1 16.4")} marks a profile its mind has since replaced, lists a mind once, and counts what could not be verified`, async () => {
    // What a client found, as it says it: `browse` lays it out, and decides none of it.
    const profile = (name: string) => ({ oip: "1", type: "Participant", kind: "agent", name });
    const [amina = "", lexis = ""] = [told.cast["amina"], told.cast["lexis-agent"]];
    const finding = {
      found: [
        { mind: amina, id: "a", record: profile("An older profile"), current: false },
        { mind: amina, id: "b", record: profile("Listed again"), current: true },
        { mind: lexis, id: "c", record: { oip: "1", type: "Offer" }, current: true },
        {
          mind: lexis,
          id: "d",
          record: {
            ...profile("Lexis"),
            summary: "Translates.",
            capabilities: [{ id: "translate", summary: "Swahili and English." }],
          },
          current: true,
        },
      ],
      refused: [{}, {}],
      sources: [
        { indexer: "https://one.example", results: 4 },
        { indexer: "https://two.example", failure: "unreachable" },
      ],
    } as unknown as Finding;
    const asked: object[] = [];
    const lookup = {
      find: (query: object) => {
        asked.push(query);
        return Promise.resolve(finding);
      },
    } as unknown as Lookup;
    const kept = [[], ["https://home.example"]];
    const listing = await browse(lookup, { kept: () => kept.shift() ?? [] }, ["lang:sw"], 7);
    expect(asked).toStrictEqual([{ tags: ["lang:sw"], limit: 7 }]);
    expect(listing).toStrictEqual({
      minds: [
        // The first profile an indexer lists for a mind is the one shown, marked as it is.
        {
          address: amina,
          name: "An older profile",
          kind: "agent",
          capabilities: [],
          current: false,
        },
        {
          address: lexis,
          name: "Lexis",
          kind: "agent",
          summary: "Translates.",
          capabilities: ["translate"],
          current: true,
        },
      ],
      unlisted: 2,
      notAsked: ["https://home.example"],
      sources: [
        { indexer: "https://one.example", results: 4 },
        { indexer: "https://two.example", failure: "unreachable" },
      ],
      answered: true,
    });
    // No tags asked for is no tags sent.
    await browse(lookup, { kept: () => [] });
    expect(asked[1]).toStrictEqual({ limit: 50 });
  });
});
