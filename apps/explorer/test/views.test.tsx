// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * What a page shows, held against what it was given to show.
 *
 * The modules under `src/oip/` work out a view of a mind, a feed or a
 * listing from what the client verified, and have tests of their own. A
 * component lays a view out. These tests give each component a view whose
 * every member is unlike every other, and read the page it makes: a
 * component that shows one member where another belongs, leaves one out, or
 * shows a stranger's text as it came, is seen here.
 *
 * No browser is needed: a component is rendered to markup, as React renders
 * it on a server.
 */

import type { Lookup, Reader } from "@oip/client";
import type React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { Asked } from "../src/oip/asked.ts";
import type { Listing } from "../src/oip/browse.ts";
import type { EntryView, FeedView } from "../src/oip/feed.ts";
import type { MindView } from "../src/oip/mind.ts";
import { Entries, Feed, toldOf } from "../src/ui/Feed.tsx";
import { Minds } from "../src/ui/Home.tsx";
import { Keys, Log, Said, Sources, Summary } from "../src/ui/MindPage.tsx";

const ENTITIES: Readonly<Record<string, string>> = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#x27;": "'",
};

/** The markup a component makes. */
const markupOf = (element: React.JSX.Element): string => renderToStaticMarkup(element);

/** The text of markup, as a reader has it: what stands between the tags. */
const textIn = (markup: string): string =>
  markup
    .replace(/<[^>]*>/gu, "")
    .replace(/&(?:amp|lt|gt|quot|#x27);/gu, (entity) => ENTITIES[entity] ?? entity);

const textOf = (element: React.JSX.Element): string => textIn(markupOf(element));

/** The part of markup that one section, list item or other element of a kind is: from its opening to the next of its kind. */
const partsOf = (markup: string, opening: string): string[] => markup.split(opening).slice(1);

/** A made-up content ID or address, unlike any other made here. */
const id = (letter: string): string => `bciq${letter.repeat(52)}`;
const mind = (letter: string): string => `did:oip:${id(letter)}`;

/** A line that turns itself round, with a character nobody sees. */
const TURNED = "Amina\u202Etxt.exe\u200B";
const TURNED_SHOWN = "Amina\\u{202e}txt.exe\\u{200b}";

const AMINA = mind("a");

const view: MindView = {
  address: AMINA,
  kind: `person\u202E`,
  controller: "key",
  next: { keys: 3, threshold: 2 },
  retired: false,
  duplicitous: false,
  events: [
    {
      seq: 0,
      type: "Genesis",
      id: id("b"),
      created: "2026-01-01T00:00:00Z",
      evaluated: "2026-01-02T00:00:00Z",
      signed: { says: "Signed by each control key it names:", code: ["z6MkControlOne"] },
      changes: [{ says: "adds the operational key", code: ["z6MkOperationalOne"] }],
    },
    {
      seq: 1,
      type: "Update",
      id: id("c"),
      created: "2026-02-01T00:00:00Z",
      evaluated: "2026-02-02T00:00:00Z",
      signed: { says: "Signed by 2 of the keys the event before committed to:", code: [] },
      changes: [
        { says: "removes the operational key", code: ["z6MkOperationalOne"] },
        { says: "lists another name for itself:", code: [`https://${TURNED}.example`] },
        { says: "sets its homes:", code: ["https://home.example"], more: `, said ${TURNED}` },
      ],
    },
  ],
  keys: [
    {
      key: "z6MkOperationalOne",
      role: "operational",
      since: 0,
      sinceTime: "2026-01-02T00:00:00Z",
      ended: { time: "2026-02-02T00:00:00Z", why: "removed", event: 1 },
      compromisedSince: "2026-01-15T00:00:00Z",
      never: false,
    },
    {
      key: "z6MkOperationalTwo",
      role: "operational",
      since: 1,
      sinceTime: "2026-02-02T00:00:00Z",
      never: false,
    },
    {
      key: "z6LSAgreement",
      role: "agreement",
      since: 0,
      sinceTime: "2026-01-02T00:00:00Z",
      ended: { time: "2026-03-03T00:00:00Z", why: "branch" },
      never: false,
    },
  ],
  homes: ["https://home.example"],
  alsoKnownAs: [`https://${TURNED}.example`],
  didDocument: { id: AMINA, verificationMethod: ["the DID document's own"] },
  profile: {
    id: id("d"),
    record: {
      type: "Participant",
      name: TURNED,
      summary: `Translates. ${TURNED}`,
      capabilities: [{ id: `translate\u202E`, summary: `Swahili ${TURNED}` }],
    },
  },
  location: {
    id: id("e"),
    record: { type: "Location", endpoints: ["the location record's own"] },
    stale: false,
  },
  sources: [
    { resolver: "https://resolver.one.example" },
    { resolver: "https://resolver.two.example", failure: `it was down\u202E` },
  ],
};

describe("what was verified of a mind, as its page says it", () => {
  it("counts the events that were verified, and says how the mind is controlled and how it stands", () => {
    const text = textOf(<Summary view={view} />);
    expect(text).toContain("2 events of the identity log were verified here");
    expect(text).toContain(
      "its own control keys. 3 are committed to for the next event, of which 2 must sign it.",
    );
    expect(text).toContain("StandingActive.");
    expect(text).not.toContain("Retired");
    expect(text).not.toContain("Two valid events");
    expect(text).not.toContain("Why: its standing");
    // One event, and one key for the next, are each said as one.
    const one = textOf(
      <Summary
        view={{ ...view, events: view.events.slice(0, 1), next: { keys: 1, threshold: 1 } }}
      />,
    );
    expect(one).toContain("1 event of the identity log was verified here");
    expect(one).toContain("1 is committed to for the next event, of which 1 must sign it.");
  });

  it("says of a mind that retired that it signs nothing more, and of one with two events at a place that it has them", () => {
    const text = textOf(<Summary view={{ ...view, retired: true, duplicitous: true }} />);
    expect(text).toContain(
      "StandingRetired: it signs nothing more. Two valid events were seen at one place of its log.",
    );
    expect(text).not.toContain("Active.");
    expect(text).toContain("Why: its standing");
    expect(text).toContain("Why: the two events at one place");
    // A mind that commits to no key for a next event has a log nobody can extend.
    const { next: _, ...closed } = view;
    for (const none of [closed, { ...view, next: { keys: 0, threshold: 0 } }]) {
      expect(textOf(<Summary view={none} />)).toContain(
        "None is committed to for a next event: its log can never be extended.",
      );
    }
  });

  it("names a collective's members and how many of them must sign, in place of control keys", () => {
    const members = { minds: [mind("m"), mind("n"), mind("o")], threshold: 2 };
    const markup = markupOf(<Summary view={{ ...view, controller: "member", members }} />);
    const text = textIn(markup);
    expect(text).toContain(
      "its members, a collective: 2 of 3 members must sign an event of its log",
    );
    expect(text).not.toContain("its own control keys");
    expect(
      partsOf(markup, "<li><code>").map((part) => part.slice(0, part.indexOf("<"))),
    ).toStrictEqual(members.minds);
  });

  it("has the mind's kind as the mind's own word, and none of its other names, under what was verified", () => {
    const text = textOf(<Summary view={view} />);
    expect(text).toContain("Kind, by its own wordperson\\u{202e}");
    expect(text).not.toContain("\u202E");
    // A name the mind gives itself is no part of what this browser verified.
    expect(text).not.toContain(".example");
  });
});

describe("a mind's identity log, as its page lays it out", () => {
  const markup = markupOf(<Log view={view} />);
  const events = partsOf(markup, "<li><h3>").map(textIn);

  it("has each event with its place, its type, when it took effect, the date its author gives, who signed it and its content ID", () => {
    expect(events).toHaveLength(2);
    expect(events[0]).toBe(
      "0. GenesisTook effect 2026-01-02T00:00:00Z. Its author dates it 2026-01-01T00:00:00Z." +
        "Signed by each control key it names: z6MkControlOne" +
        "adds the operational key z6MkOperationalOne" +
        id("b"),
    );
    expect(
      events[1]?.startsWith(
        "1. UpdateTook effect 2026-02-02T00:00:00Z. Its author dates it 2026-02-01T00:00:00Z.",
      ),
    ).toBe(true);
    expect(events[1]).toContain("Signed by 2 of the keys the event before committed to:");
    expect(events[1]).toContain(id("c"));
    // The times are marked up as times, each with its own.
    expect(markup).toContain(
      'Took effect <time dateTime="2026-02-02T00:00:00Z">2026-02-02T00:00:00Z</time>. Its author dates it <time dateTime="2026-02-01T00:00:00Z">2026-02-01T00:00:00Z</time>.',
    );
  });

  it("shows what an event changed, with a stranger's text in it shown as text that turns nothing round", () => {
    expect(events[1]).toContain("removes the operational key z6MkOperationalOne");
    expect(events[1]).toContain(`lists another name for itself: https://${TURNED_SHOWN}.example`);
    expect(events[1]).toContain(`sets its homes: https://home.example, said ${TURNED_SHOWN}`);
    expect(markup).not.toContain("\u202E");
    expect(markup).not.toContain("\u200B");
  });

  it("gives the reason of a collective's log to a collective, and of a mind's own to any other", () => {
    const own = textOf(<Log view={view} />);
    const collective = textOf(<Log view={{ ...view, controller: "member" }} />);
    expect(own).not.toBe(collective);
    expect(own).toContain("L1 4.3");
    expect(own).not.toContain("L1 4.4");
    expect(collective).toContain("L1 4.4");
    expect(collective).not.toContain("L1 4.3");
  });
});

describe("a mind's keys, as its page lays them out", () => {
  const markup = markupOf(<Keys view={view} />);
  const keys = partsOf(markup, "<li><code>").map(textIn);

  it("has each key with what it is for, the event that added it and when, and how its stretch ended", () => {
    expect(keys).toHaveLength(3);
    expect(
      keys[0]?.startsWith(
        "z6MkOperationalOneForSigning the mind's recordsFromevent 0, 2026-01-02T00:00:00ZUntilevent 1, 2026-02-02T00:00:00Z: removed.",
      ),
    ).toBe(true);
    expect(keys[1]).toBe(
      "z6MkOperationalTwoForSigning the mind's recordsFromevent 1, 2026-02-02T00:00:00ZUntilStill the mind's.",
    );
    expect(
      keys[2]?.startsWith(
        "z6LSAgreementForOpening packets that are sealed to itFromevent 0, 2026-01-02T00:00:00ZUntil2026-03-03T00:00:00Z: an event of another branch of its log removed it, or retired the mind.",
      ),
    ).toBe(true);
  });

  it("says that a key was given up where the mind retired, and what a key of a collective's member is for", () => {
    const [first, , third] = view.keys;
    if (first === undefined || third === undefined) throw new Error("the view has three keys");
    const retired = textOf(
      <Keys
        view={{
          ...view,
          keys: [
            { ...first, ended: { time: "2026-04-04T00:00:00Z", why: "retired", event: 7 } },
            {
              ...third,
              role: "invocation",
              ended: { time: "2026-05-05T00:00:00Z", why: "removed" },
            },
          ],
        }}
      />,
    );
    expect(retired).toContain("Untilevent 7, 2026-04-04T00:00:00Z: the mind retired.");
    expect(retired).toContain(
      "ForSigning the identity events of a collective it is a member ofFromevent 0, 2026-01-02T00:00:00ZUntil2026-05-05T00:00:00Z: removed.",
    );
  });

  it("says from when the mind declares a key compromised, and where that is before the key was its own", () => {
    expect(keys[0]).toContain(
      "CompromisedThe mind declares it compromised since 2026-01-15T00:00:00Z: no signature by it on a record of the mind's counts from then on.",
    );
    expect(keys[0]).not.toContain("none counts at all");
    expect(keys[1]).not.toContain("Compromised");
    const [first] = view.keys;
    if (first === undefined) throw new Error("the view has keys");
    expect(textOf(<Keys view={{ ...view, keys: [{ ...first, never: true }] }} />)).toContain(
      "counts from then on. That is before it was the mind's: none counts at all.",
    );
  });

  it("says that a mind has no key of its own, and that a collective signs by its members", () => {
    const none = textOf(<Keys view={{ ...view, keys: [] }} />);
    expect(none).toContain("It has no key of its own for signing records or opening packets.");
    expect(none).not.toContain("A collective signs by its members.");
    expect(textOf(<Keys view={{ ...view, keys: [], controller: "member" }} />)).toContain(
      "It has no key of its own for signing records or opening packets. A collective signs by its members.",
    );
  });
});

/** What stands in each `pre` of a page, by the words that open it. */
const recordsIn = (markup: string): Record<string, string> =>
  Object.fromEntries(
    partsOf(markup, "<details><summary>").map((part) => [
      textIn(part.slice(0, part.indexOf("</summary>"))),
      textIn(part.slice(part.indexOf("<pre>"), part.indexOf("</pre>"))),
    ]),
  );

describe("what a mind says of itself, as its page lays it out", () => {
  const markup = markupOf(<Said view={view} published={undefined} />);
  const text = textIn(markup);
  const records = recordsIn(markup);

  it("shows its name, its summary and what it can do as text that turns nothing round", () => {
    expect(text).toContain(`Name${TURNED_SHOWN}Summary`);
    expect(text).toContain(`SummaryTranslates. ${TURNED_SHOWN}Capabilities`);
    expect(text).toContain(`translate\\u{202e}: Swahili ${TURNED_SHOWN}`);
    expect(markup).not.toContain("\u202E");
    expect(markup).not.toContain("\u200B");
    expect(text).toContain("These are the mind's own words, signed by it.");
  });

  it("shows three records, each its own: the profile, the location record and the DID document", () => {
    expect(Object.keys(records)).toStrictEqual([
      "The profile record",
      "The location record",
      "The DID document, worked out from the log",
    ]);
    expect(JSON.parse(records["The location record"] ?? "")).toStrictEqual(view.location?.record);
    expect(JSON.parse(records["The DID document, worked out from the log"] ?? "")).toStrictEqual(
      view.didDocument,
    );
    // The profile's strings are shown with what acts in them as escapes.
    expect(records["The profile record"]).toContain(`"name": "${TURNED_SHOWN}"`);
    expect(records["The profile record"]).toContain('"type": "Participant"');
  });

  it("marks the other names a log lists as the mind's own word, which nobody checked here", () => {
    expect(text).toContain(
      "Other names it lists for itselfIts log lists these. They are its own word, and nobody has checked here that any of them is the mind's:" +
        `https://${TURNED_SHOWN}.example`,
    );
    const none = textOf(<Said view={{ ...view, alsoKnownAs: [] }} published={undefined} />);
    expect(none).not.toContain("Other names");
  });

  it("says so where the mind has no profile, no location record, or one past its time to live", () => {
    const { profile: _, location: __, ...bare } = view;
    const without = markupOf(<Said view={bare} published={undefined} />);
    const none = textIn(without);
    expect(none).toContain("It has no profile that its location record names.");
    expect(none).toContain("It has no location record that counts now.");
    expect(Object.keys(recordsIn(without))).toStrictEqual([
      "The DID document, worked out from the log",
    ]);
    const stale = textOf(
      <Said
        view={{ ...view, location: { id: id("e"), record: {}, stale: true } }}
        published={undefined}
      />,
    );
    expect(stale).toContain("The location record, which is past its time to live");
    expect(text).not.toContain("past its time to live");
  });

  it("shows the latest profile the mind's feed publishes where its location record names none, and says which entry it is", () => {
    const { profile: _, ...unnamed } = view;
    const published = {
      seq: 4,
      record: { type: "Participant", name: "From the feed" },
      whole: true,
    };
    const whole = textOf(<Said view={unnamed} published={published} />);
    expect(whole).toContain("NameFrom the feed");
    expect(whole).toContain(
      "Its location record names no profile. This one is entry 4 of its feed: the latest it publishes.",
    );
    expect(textOf(<Said view={unnamed} published={{ ...published, whole: false }} />)).toContain(
      "This one is entry 4 of its feed: the latest it publishes, among the entries read here.",
    );
    // The profile the location record names is the one shown, where there is one.
    const named = textOf(<Said view={view} published={published} />);
    expect(named).not.toContain("From the feed");
    expect(named).not.toContain("names no profile");
    // A profile with no name to see says that it has none.
    expect(
      textOf(<Said view={unnamed} published={{ ...published, record: { name: " \u3000" } }} />),
    ).toContain("Name(no name)");
  });

  it("says what each resolver answered, and why one did not", () => {
    const sources = partsOf(markupOf(<Sources view={view} />), "<li>").map(textIn);
    expect(sources[0]?.startsWith("https://resolver.one.example: answered")).toBe(true);
    expect(sources[0]).not.toContain("did not answer");
    expect(
      sources[1]?.startsWith("https://resolver.two.example: did not answer (it was down\\u{202e})"),
    ).toBe(true);
  });
});

const AGENT = mind("g");
const FIRM = mind("f");

const entry = (seq: number, more: Partial<EntryView>): EntryView => ({
  seq,
  id: id(String.fromCodePoint(104 + seq)),
  listedAs: "Intent",
  object: id(String.fromCodePoint(112 + seq)),
  created: `2026-06-0${String(seq + 1)}T00:00:00Z`,
  ...more,
});

const feed: FeedView = {
  author: AMINA,
  entries: [
    entry(0, {
      record: { type: "Intent", summary: TURNED },
      type: "Intent",
      author: AMINA,
      listedTruly: true,
      counts: true,
      status: "satisfied",
    }),
    entry(1, {
      listedAs: "Commitment",
      record: { type: "Commitment" },
      type: "Commitment",
      author: FIRM,
      listedTruly: true,
      counts: true,
      delegators: [FIRM],
      delegationsStand: true,
      status: "broken",
    }),
    entry(2, {
      listedAs: `Receipt\u202E`,
      record: { type: "Offer" },
      type: "Offer",
      author: AGENT,
      listedTruly: false,
      counts: false,
    }),
    entry(3, { listedAs: `Note\u202E`, missing: `the home gave none\u202E` }),
    entry(4, { record: { type: "Intent" }, type: "Intent", author: AMINA }),
  ],
  read: 4,
  covering: { size: 5, head: id("y"), root: id("z") },
  equivocation: 0,
  refused: 0,
  unplaced: 0,
  sources: [
    { home: "https://home.one.example" },
    { home: "https://home.two.example", failure: `no feed\u202E` },
  ],
};

describe("a feed that was read, as its page lays it out", () => {
  const markup = markupOf(<Entries view={feed} fed={new Set()} />);
  const text = textIn(markup);
  const listed = partsOf(markup, "<li><h4>").map(textIn);

  it("counts the entries that were verified, and none besides", () => {
    expect(text).toContain(
      "5 entries, each signed by the mind and each in its place in the chain.Why: the feed",
    );
    expect(text).not.toContain("where one belongs");
    expect(text).not.toContain("no entry of this feed");
    const one = textOf(
      <Entries view={{ ...feed, entries: feed.entries.slice(0, 1), read: 1 }} fed={new Set()} />,
    );
    expect(one).toContain(
      "1 entry, signed by the mind and in its place in the chain.Why: the feed",
    );
    expect(one).not.toContain("not read yet");
  });

  it("says where two entries stand at one place that the feed is verified no further, and how many things served are no entries of it", () => {
    const troubled = textOf(
      <Entries view={{ ...feed, refused: 2, equivocation: 3 }} fed={new Set()} />,
    );
    expect(troubled).toContain(
      "5 entries, each signed by the mind and each in its place in the chain." +
        "3 entries that the mind signed stand at place 5 of its feed, where one belongs. Nothing in them tells which the mind stands by: the feed is verified up to the entry before them, and no further." +
        "2 things that a home served are no entries of this feed, and are not listed." +
        "Why: the feed",
    );
    expect(textOf(<Entries view={{ ...feed, refused: 1 }} fed={new Set()} />)).toContain(
      "in the chain.1 thing that a home served is no entry of this feed, and is not listed.Why: the feed",
    );
    // Two at the first place: nothing of the feed is verified, and the page does not call it empty.
    const { covering: _, ...first } = { ...feed, entries: [], read: 0, equivocation: 2 };
    const none = textOf(<Entries view={first} fed={new Set()} />);
    expect(none).toContain(
      "No entry of this feed is verified.2 entries that the mind signed stand at place 0 of its feed, where one belongs.",
    );
    expect(none).not.toContain("The feed is empty");
    expect(none).not.toContain("What it lists");
    expect(toldOf({ ...first, covering: { size: 0, head: "", root: "" } })).toBe(
      "2 entries stand at one place of the feed, and it is verified no further.",
    );
    expect(toldOf({ ...feed, equivocation: 2 })).toBe(
      "4 of 5 entries read. 2 entries stand at one place of the feed, and it is verified no further.",
    );
    expect(toldOf(feed)).toBe("4 of 5 entries read.");
    expect(toldOf({ ...feed, entries: feed.entries.slice(0, 1), read: 1 })).toBe(
      "1 of 1 entry read.",
    );
    expect(toldOf({ ...first, equivocation: 0 })).toBe("The feed is empty.");
  });

  it("says that entries a home served have no place in the feed as verified, and does not call such a feed empty", () => {
    expect(text).not.toContain("no place in the feed");
    const beside = textOf(<Entries view={{ ...feed, unplaced: 2 }} fed={new Set()} />);
    expect(beside).toContain(
      "in the chain." +
        "2 entries that a home served in this mind's name have no place in the feed as it is verified here, and are not listed. " +
        "A signature counts from when this browser first sees it, and a key the mind has since given up signs nothing that counts then.",
    );
    // A mind that changed its key before this browser first read its feed: nothing of the feed
    // verifies, and the page says that, and not that the mind has published nothing.
    const { covering: _, ...none } = { ...feed, entries: [], read: 0, unplaced: 1 };
    const said = textOf(<Entries view={none} fed={new Set()} />);
    expect(said).toContain(
      "No entry of this feed is verified." +
        "1 entry that a home served in this mind's name has no place in the feed as it is verified here, and is not listed.",
    );
    expect(said).not.toContain("The feed is empty");
    expect(toldOf(none)).toBe("No entry of the feed could be verified here.");
  });

  it("says what a checkpoint over the feed must say: how many entries, the last of them, and the Merkle root, each in its place", () => {
    expect(markup).toContain(
      `<dt>Entries covered</dt><dd>5</dd><dt>The last of them</dt><dd><code>${id("y")}</code></dd><dt>Merkle root</dt><dd><code>${id("z")}</code></dd>`,
    );
    const { covering: _, ...uncovered } = feed;
    expect(textOf(<Entries view={uncovered} fed={new Set()} />)).not.toContain(
      "What a checkpoint over this feed must say",
    );
  });

  it("says what each home answered, and why one gave no feed", () => {
    expect(text).toContain(
      "Which homes were askedhttps://home.one.example: answeredhttps://home.two.example: gave no feed that was taken (no feed\\u{202e})",
    );
  });

  it("lists the entries whose records were read, and says how many were not", () => {
    expect(listed).toHaveLength(4);
    expect(text).toContain("1 of this feed's entries are not read yet.");
    expect(text).toContain("from the records this page has read and from nothing else");
    expect(text).not.toContain(feed.entries[4]?.object);
  });

  it("heads an entry with the type of its record and how it stands, and says whose word the record is", () => {
    expect(
      listed[0]?.startsWith(
        `0. Intent satisfied${feed.entries[0]?.object ?? ""}, listed 2026-06-01T00:00:00Z` +
          `It counts for its author, ${AMINA}, whose feed this is.`,
      ),
    ).toBe(true);
    expect(
      listed[1]?.startsWith(
        `1. Commitment broken${feed.entries[1]?.object ?? ""}, listed 2026-06-02T00:00:00Z` +
          `It counts for its author, ${FIRM}.A delegate signed it`,
      ),
    ).toBe(true);
    // A thing done is marked as one, and a thing gone wrong as the other.
    expect(markup).toContain('<span class="status good"> satisfied</span>');
    expect(markup).toContain('<span class="status bad"> broken</span>');
    // The reason beside a status is that of its record's type.
    expect(listed[0]).toContain("Why: the status of entry 0");
    expect(listed[0]).toContain("L2 8.1");
    expect(listed[1]).toContain("L2 8.3");
    // A record is laid out as text only once its reader opens it.
    expect(markup).not.toContain("<pre>");
  });

  it("says of a record its author did not sign that it is nobody's word, and gives it no status", () => {
    expect(
      listed[2]?.startsWith(
        `2. Offer${feed.entries[2]?.object ?? ""}, listed 2026-06-03T00:00:00Z` +
          "The entry lists it as “Receipt\\u{202e}”, which it is not. It is given no status." +
          `Not signed by the author it names, ${AGENT}. It is shown as what was published. It is nobody's word, and has no status.`,
      ),
    ).toBe(true);
    expect(listed[2]).not.toContain("Why: the status");
    const { author: _, ...nameless } = feed.entries[2] ?? entry(2, {});
    expect(
      textOf(<Entries view={{ ...feed, entries: [nameless], read: 1 }} fed={new Set()} />),
    ).toContain("It names no author. It is shown as what was published.");
  });

  it("says that a record could not be read, or could not be judged, in the words of what went wrong", () => {
    expect(listed[3]).toBe(
      `3. listed as “Note\\u{202e}”${feed.entries[3]?.object ?? ""}, listed 2026-06-04T00:00:00Z` +
        "The record could not be read: the home gave none\\u{202e}",
    );
    const unjudged = { ...(feed.entries[0] ?? entry(0, {})), unjudged: `its log\u202E` };
    expect(
      textOf(<Entries view={{ ...feed, entries: [unjudged], read: 1 }} fed={new Set()} />),
    ).toContain("It could not be judged: its log\\u{202e}");
    expect(markup).not.toContain("\u202E");
  });

  it("names the mind whose delegation a record rests on, as a way to its page, and says whether its feed was read", () => {
    expect(markup).toContain(`<a href="#/mind/${FIRM}"><code>${FIRM}</code></a>`);
    expect(listed[1]).toContain(
      "Had that mind taken the delegation back, its feed would say so, and its feed was not read here whole",
    );
    expect(listed[1]).not.toContain("takes the delegation back, or the delegation has run out");
    const fallen = feed.entries.map((one) =>
      one.seq === 1 ? { ...one, delegationsStand: false } : one,
    );
    const read = textOf(<Entries view={{ ...feed, entries: fallen }} fed={new Set([FIRM])} />);
    expect(read).toContain(
      `A delegate signed it, under a delegation of ${FIRM}. That mind's feed was read here, whole. A Revocation that was read takes the delegation back, or the delegation has run out.`,
    );
    expect(read).not.toContain("was not read here whole");
  });

  it("says that an empty feed is empty", () => {
    const { covering: _, ...empty } = { ...feed, entries: [], read: 0 };
    const none = textOf(<Entries view={empty} fed={new Set()} />);
    expect(none).toContain("The feed is empty: this mind has published nothing.");
    expect(none).not.toContain("What it lists");
  });
});

describe("a feed before it is read", () => {
  const nothing = {
    asked: new Asked([], () => Promise.reject(new Error("nothing is asked here"))),
    lookup: {} as Lookup,
    reader: {} as Reader,
    mind: AMINA,
    fed: new Set<string>(),
  };

  it("names the homes that reading it will ask, and waits to be told to", () => {
    const markup = markupOf(
      <Feed {...nothing} homes={["https://home.one.example", `https://two\u202E.example`]} />,
    );
    const text = textIn(markup);
    expect(text).toContain(
      "which its verified log names: https://home.one.example https://two\\u{202e}.example . Reading the feed asks them, and so tells them that somebody looked. A press reads 20 records at most.",
    );
    expect(
      Array.from(
        markup.matchAll(/<button[^>]*>(?<says>.*?)<\/button>/gu),
        (found) => found.groups?.["says"],
      ),
    ).toStrictEqual(["Read the feed"]);
    expect(markup).toContain('aria-disabled="false"');
    expect(markup).not.toContain("<ol");
  });

  it("says that a mind with no home has no feed to read, and offers nothing to press", () => {
    const markup = markupOf(<Feed {...nothing} homes={[]} />);
    expect(textIn(markup)).toContain("This mind names no home, so it has no feed to read.");
    expect(markup).not.toContain("<button");
  });
});

const listing: Listing = {
  minds: [
    {
      address: AMINA,
      name: TURNED,
      kind: `person\u202E`,
      summary: `Translates. ${TURNED}`,
      capabilities: [`translate\u202E`, "review"],
      current: true,
    },
    { address: AGENT, name: " \u3000", kind: "agent", capabilities: [], current: false },
  ],
  unlisted: 0,
  notAsked: [],
  sources: [
    { indexer: "https://indexer.one.example", results: 1 },
    { indexer: "https://indexer.two.example", results: 2 },
    { indexer: "https://indexer.three.example", failure: `it was down\u202E` },
  ],
  answered: true,
};

describe("the minds a listing found, as the page lays them out", () => {
  const markup = markupOf(<Minds listing={listing} />);
  const minds = partsOf(markup, "<li><a").map((part) => textIn(`<a${part}`));

  it("has each mind by the name it gives itself, shown as text that turns nothing round, with a way to its page", () => {
    expect(
      minds[0]?.startsWith(
        `${TURNED_SHOWN}, person\\u{202e}: Translates. ${TURNED_SHOWN} (can: translate\\u{202e}, review)${AMINA}`,
      ),
    ).toBe(true);
    expect(markup).toContain(`<a href="#/mind/${AMINA}">${TURNED_SHOWN}</a>`);
    expect(markup).not.toContain("\u202E");
    expect(markup).not.toContain("\u200B");
    expect(minds[0]).not.toContain("since replaced");
  });

  it("says of a name with nothing to see that it is none, and marks a profile its mind has replaced", () => {
    expect(
      minds[1]?.startsWith(`(no name), agent (by a profile it has since replaced)${AGENT}`),
    ).toBe(true);
    expect(markup).toContain(`<a href="#/mind/${AGENT}">(no name)</a>`);
  });

  it("says what each indexer answered, and why one gave no answer", () => {
    expect(textIn(markup)).toContain(
      "Who was asked" +
        "https://indexer.one.example: answered, with 1 result" +
        "https://indexer.two.example: answered, with 2 results" +
        "https://indexer.three.example: gave no answer that was taken (it was down\\u{202e})",
    );
    expect(textIn(markup)).not.toContain("more that an indexer named");
  });

  it("says how many it did not list because they could not be verified, and which hosts it did not ask", () => {
    const one = textOf(<Minds listing={{ ...listing, minds: [], unlisted: 1 }} />);
    expect(one).toContain(
      "1 more that an indexer named is not listed: what it named could not be verified as its author's own.Who was asked",
    );
    const more = textOf(
      <Minds
        listing={{
          ...listing,
          unlisted: 2,
          notAsked: ["https://home.one.example", `https://two\u202E.example`],
        }}
      />,
    );
    expect(more).toContain(
      "2 more that an indexer named are not listed: what it named could not be verified as its author's own. To verify it, a host you did not choose would have had to be asked, and none was: https://home.one.example https://two\\u{202e}.example ",
    );
  });
});
