// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * What a mind has said publicly, as the Explorer shows it: its feed, the
 * records the feed lists, and how each of them stands.
 *
 * A feed is at the mind's homes, which its verified log names. Reading it
 * asks those homes, and so tells them that somebody looked. The page asks
 * only when its reader says to.
 */

import type { Lookup, Reader, Verdict } from "@oip/client";
import { isMindAddress, OipError, parseRecordRef } from "@oip/core";
import { checkpointRoot } from "@oip/net";

/** How many records one press of the button reads. */
export const PAGE = 20;
/** The most of an entry's own word for a type that a page shows. */
export const MAX_LISTED = 64;

/** One entry of a feed, with the record it lists once that was read. */
export interface EntryView {
  /** Its place in the feed, from 0. */
  readonly seq: number;
  /** The entry's own content ID. */
  readonly id: string;
  /**
   * What the entry says the type of its record is. It is the entry's
   * author's word, and any text: cut to a length here, and shown as a
   * stranger's text is.
   */
  readonly listedAs: string;
  /** The content ID of the record it lists. */
  readonly object: string;
  /** When its author says the entry was made. */
  readonly created: string;
  /** The record, verified to be the one the entry names. */
  readonly record?: object;
  /** Why there is no record, where a home did not serve one that could be judged. */
  readonly missing?: string;
  /** The type of the record that was read. */
  readonly type?: string;
  /** The author the record names. */
  readonly author?: string;
  /** Whether the entry lists the record as the type it has (Layer 1, 10.1). */
  readonly listedTruly?: boolean;
  /**
   * Whether the record counts for the author it names (Layer 2, Section 2).
   * A record that does not is nobody's word: it is shown as what was
   * published, and has no status.
   */
  readonly counts?: boolean;
  /**
   * The authors of the delegations its proofs rest on. Whether one of
   * them has taken its delegation back is on that author's feed (Layer 1,
   * 11.5).
   */
  readonly delegators?: readonly string[];
  /** Whether those delegations stand, by the Revocations that were read. */
  readonly delegationsStand?: boolean;
  /** How the record stands (Layer 2, Section 8), for one that counts for its author and has a status. */
  readonly status?: string;
  /** Why the record could not be judged, where it could not. */
  readonly unjudged?: string;
}

/** A feed, as a page shows it. */
export interface FeedView {
  readonly author: string;
  /** Every entry of the feed, in its order. The first `read` of them have had their records read. */
  readonly entries: readonly EntryView[];
  /** How many of the entries have had their records read, from the first. */
  readonly read: number;
  /**
   * What a checkpoint over the feed as it was read must say (Layer 1, 10.5):
   * how many entries it covers, the last of them, and the Merkle root of
   * them all. A checkpoint the mind signed and published or anchored
   * elsewhere can be held against it. None for a feed with no entry.
   */
  readonly covering?: { readonly size: number; readonly head: string; readonly root: string };
  /**
   * How many valid entries stand at the place after the last of `entries`,
   * where there is more than one (Layer 1, 10.3). Nothing in them tells
   * which the mind stands by: the feed is verified up to the entry before
   * them, and none of them is among `entries`.
   */
  readonly equivocation: number;
  /** How many of the values the homes served are no entry of this feed. */
  readonly refused: number;
  /**
   * How many well-formed entries the homes served in the mind's name that
   * have no place in the feed as verified, and are none of the two at one
   * place. No signature of the mind's counts for such an entry as this
   * browser first sees it, or it follows one of which that is so: a
   * signature counts from when it is first seen, and a key the mind has
   * since given up signs nothing that counts then (core 9.3). They are not
   * listed, and nothing is taken on their word.
   */
  readonly unplaced: number;
  /** What each home answered. */
  readonly sources: readonly { readonly home: string; readonly failure?: string }[];
}

/** Whether a reading goes on, was stopped by its reader, or was left behind with its page. */
export type Going = "on" | "stopped" | "left";

const said = (error: unknown): string => (error instanceof Error ? error.message : String(error));

const cut = (text: string, most: number): string => {
  const characters = Array.from(text);
  return characters.length > most ? `${characters.slice(0, most).join("")}…` : text;
};

/**
 * Reads a mind's feed: its entries, each verified as the mind's own and in
 * its place in the chain, and none of the records they list.
 *
 * @throws Whatever the lookup throws if no home of the mind could be asked.
 */
export async function openFeed(lookup: Lookup, mind: string): Promise<FeedView> {
  const { feed, sources } = await lookup.feed(mind);
  const root = checkpointRoot(feed.entries.map(({ id }) => id));
  const head = feed.entries.at(-1)?.id;
  return {
    author: feed.author,
    entries: feed.entries.map(({ id, entry }) => ({
      seq: entry.seq,
      id,
      listedAs: entry.objectType,
      object: entry.object,
      created: entry.created,
    })),
    read: 0,
    ...(root === undefined || head === undefined
      ? {}
      : { covering: { size: feed.entries.length, head, root } }),
    equivocation: feed.equivocation.length,
    refused: feed.refused.length,
    unplaced: feed.unplaced.length,
    sources: sources.map(({ home, failure }) => ({
      home,
      ...(failure === undefined ? {} : { failure }),
    })),
  };
}

/**
 * The authors of the delegations a record's proofs rest on: each
 * delegation is carried whole, or named by a reference that begins with its
 * author's address. A charter is no delegation.
 */
export function delegatorsOf(record: object): string[] {
  const authors = new Set<string>();
  const proofs: unknown = (record as { proof?: unknown }).proof;
  for (const proof of Array.isArray(proofs) ? (proofs as unknown[]) : []) {
    const authority: unknown = (proof as { authority?: unknown } | null)?.authority;
    for (const item of Array.isArray(authority) ? (authority as unknown[]) : []) {
      if (typeof item === "string") {
        const named = parseRecordRef(item);
        if (named !== undefined) authors.add(named.mind);
        continue;
      }
      const { type, author } = (item ?? {}) as { type?: unknown; author?: unknown };
      if (type === "Delegation" && isMindAddress(author)) authors.add(author);
    }
  }
  return [...authors];
}

/** A verdict for each record, or why it could not be judged. */
async function judged(
  reader: Reader,
  records: readonly object[],
): Promise<(Verdict | { readonly unjudged: string })[]> {
  if (records.length === 0) return [];
  try {
    return await reader.judge(records);
  } catch (error) {
    // More logs than a client asks for at one look: fewer records at once, down to one.
    if (!(error instanceof OipError) || error.code !== "too-large") throw error;
    if (records.length === 1) return [{ unjudged: error.detail }];
    const half = Math.ceil(records.length / 2);
    return [
      ...(await judged(reader, records.slice(0, half))),
      ...(await judged(reader, records.slice(half))),
    ];
  }
}

/**
 * Reads the records the next entries list, and judges every record read so
 * far, at one look.
 *
 * Everything read is judged again each time. A record read now can change
 * how one read before stands: a Receipt fulfils a Commitment, and a
 * Revocation takes back the delegation another was signed under.
 *
 * @param reader - Holds the records, and judges them.
 * @param going - Asked before each record is fetched. A reading that was
 *   stopped fetches no more, and judges what it has. One that was left
 *   behind does nothing more at all.
 * @param count - How many more entries to read.
 */
export async function readMore(
  lookup: Lookup,
  reader: Reader,
  view: FeedView,
  going: () => Going = () => "on",
  count = PAGE,
): Promise<FeedView> {
  const entries = [...view.entries];
  let read = view.read;
  const until = Math.min(entries.length, read + count);
  for (; read < until && going() === "on"; read += 1) {
    const entry = entries[read];
    if (entry === undefined) break;
    const { seq, id, listedAs, object, created } = entry;
    try {
      const { record } = await lookup.record(view.author, object);
      entries[read] = { seq, id, listedAs, object, created, record };
    } catch (error) {
      entries[read] = { seq, id, listedAs, object, created, missing: said(error) };
    }
  }
  if (going() === "left") return { ...view, entries, read };
  const held = entries
    .slice(0, read)
    .flatMap((entry, index) =>
      entry.record === undefined ? [] : [{ index, record: entry.record }],
    );
  const verdicts = await judged(
    reader,
    held.map(({ record }) => record),
  );
  for (const [place, { index, record }] of held.entries()) {
    const entry = entries[index];
    const verdict = verdicts[place];
    if (entry === undefined || verdict === undefined) continue;
    const { seq, id, listedAs, object, created } = entry;
    const { type, author } = record as { type?: unknown; author?: unknown };
    const delegators = delegatorsOf(record);
    const counts = "counts" in verdict && verdict.counts;
    const listedTruly = listedAs === type;
    entries[index] = {
      seq,
      id,
      listedAs,
      object,
      created,
      record,
      ...(typeof type === "string" ? { type } : {}),
      ...(typeof author === "string" ? { author } : {}),
      listedTruly,
      counts,
      ...(delegators.length === 0
        ? {}
        : { delegators, delegationsStand: await reader.delegationsStand(record) }),
      // A status is the page's verdict on what the entry lists: it is given where the entry
      // lists the record as what it is, and the record is its author's word.
      ...("status" in verdict && listedTruly ? { status: verdict.status } : {}),
      ...("unjudged" in verdict ? { unjudged: verdict.unjudged } : {}),
    };
  }
  return { ...view, entries, read };
}

/** An entry's word for the type of its record, as a page shows it: cut to a length. */
export function listedAs(entry: Pick<EntryView, "listedAs">): string {
  return cut(entry.listedAs, MAX_LISTED);
}

/**
 * Reads a mind's feed from its first entry: the entries, and the records
 * of the first of them.
 */
export async function readFeed(
  lookup: Lookup,
  reader: Reader,
  mind: string,
  going: () => Going = () => "on",
  count = PAGE,
): Promise<FeedView> {
  return readMore(lookup, reader, await openFeed(lookup, mind), going, count);
}
