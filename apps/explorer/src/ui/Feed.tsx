// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import type { Lookup, Reader } from "@oip/client";
import { useEffect, useRef, useState } from "react";

import type { Asked, Reading } from "../oip/asked.ts";
import {
  type EntryView,
  type FeedView,
  type Going,
  listedAs,
  PAGE,
  readFeed,
  readMore,
} from "../oip/feed.ts";
import { shown, shownJson } from "../oip/text.ts";
import { type Reason, WHY } from "../oip/why.ts";
import { hashOf } from "../route.ts";
import { type Failure, failureOf } from "./said.ts";
import { Why } from "./Why.tsx";

type Read =
  | { readonly state: "unread" }
  | { readonly state: "reading"; readonly view?: FeedView }
  | { readonly state: "failed"; readonly failure: Failure; readonly view?: FeedView }
  | { readonly state: "read"; readonly view: FeedView };

/** The most characters of one record that a page shows. */
export const MAX_SHOWN = 20_000;

/** The reason for a record's status, by the type of the record that was read. */
export const statusReason = (type: string | undefined): Reason | undefined =>
  type === "Intent" || type === "Offer" || type === "Commitment" || type === "Collective"
    ? WHY[type]
    : undefined;

/** How a status reads at a glance: a thing done or standing, a thing gone wrong, or neither. */
export function toneOf(status: string): "good" | "bad" | "plain" {
  if (["open", "satisfied", "accepted", "fulfilled", "active"].includes(status)) return "good";
  return ["broken", "disputed", "overdue"].includes(status) ? "bad" : "plain";
}

/** What a reading came to, in one line. */
export function toldOf(view: FeedView): string {
  const total = view.entries.length;
  const twice =
    view.equivocation > 0
      ? `${String(view.equivocation)} entries stand at one place of the feed, and it is verified no further.`
      : "";
  if (total === 0 && twice === "" && view.unplaced > 0) {
    return "No entry of the feed could be verified here.";
  }
  if (total === 0) return twice === "" ? "The feed is empty." : twice;
  return `${String(view.read)} of ${String(total)} ${total === 1 ? "entry" : "entries"} read.${twice === "" ? "" : ` ${twice}`}`;
}

/**
 * A mind's feed. It is read only when the reader says so: a feed is at the
 * mind's homes, and asking them tells them that somebody looked. A press
 * reads a page of it, and the reader can stop.
 */
export function Feed({
  asked,
  lookup,
  reader,
  mind,
  homes,
  fed,
  onRead,
}: {
  asked: Asked;
  lookup: Lookup;
  reader: Reader;
  mind: string;
  homes: readonly string[];
  /** The minds whose whole feed was read since the services were chosen. */
  fed: Set<string>;
  /** Told of the feed each time more of it was read. */
  onRead?: (view: FeedView) => void;
}): React.JSX.Element {
  const [read, setRead] = useState<Read>({ state: "unread" });
  const reading = useRef<Reading>(undefined);
  const going = useRef<Going>("on");
  useEffect(
    () => () => {
      // The reader has left the page: nothing more is fetched, and its homes are asked nothing more.
      going.current = "left";
      reading.current?.end();
    },
    [],
  );
  const view = read.state === "unread" ? undefined : read.view;
  const busy = read.state === "reading";
  const run = (from: FeedView | undefined): void => {
    // The button stays where the focus is while the feed is read, and does nothing then.
    if (busy) return;
    // The homes the page named above, and no others, for as long as the reading goes on.
    const mine = asked.reading(homes);
    reading.current = mine;
    going.current = "on";
    setRead({ state: "reading", ...(from === undefined ? {} : { view: from }) });
    const still = (): Going => going.current;
    (from === undefined
      ? readFeed(lookup, reader, mind, still)
      : readMore(lookup, reader, from, still)
    )
      .then(
        (found) => {
          if (going.current === "left") return;
          if (found.read === found.entries.length) fed.add(mind);
          setRead({ state: "read", view: found });
          onRead?.(found);
        },
        (error: unknown) => {
          if (going.current === "left") return;
          setRead({
            state: "failed",
            failure: failureOf(error),
            ...(from === undefined ? {} : { view: from }),
          });
        },
      )
      .finally(() => {
        mine.end();
      });
  };
  const left = view === undefined ? 0 : view.entries.length - view.read;
  return (
    <section aria-labelledby="feed-title">
      <h2 id="feed-title">Feed</h2>
      {homes.length === 0 ? (
        <p>This mind names no home, so it has no feed to read.</p>
      ) : (
        <>
          <p>
            What a mind has said publicly is kept at its homes, which its verified log names:{" "}
            {homes.map((home) => (
              <code key={home}>{shown(home)} </code>
            ))}
            . Reading the feed asks them, and so tells them that somebody looked. A press reads{" "}
            {String(PAGE)} records at most.
          </p>
          <p className="buttons">
            <button
              type="button"
              aria-disabled={busy}
              onClick={() => {
                run(undefined);
              }}
            >
              {view === undefined ? "Read the feed" : "Read the feed again"}
            </button>
            {view !== undefined && left > 0 && (
              <button
                type="button"
                aria-disabled={busy}
                onClick={() => {
                  run(view);
                }}
              >
                Read {String(Math.min(PAGE, left))} more
              </button>
            )}
            {busy && (
              <button
                type="button"
                onClick={() => {
                  going.current = "stopped";
                }}
              >
                Stop
              </button>
            )}
          </p>
        </>
      )}
      {/* One short line for a reader who does not see the page. What was read stands after it. */}
      <p role="status" className={read.state === "failed" ? "failed" : undefined}>
        {read.state === "reading" && "Reading the feed, and verifying each entry."}
        {read.state === "failed" && shown(read.failure.message)}
        {read.state === "read" && toldOf(read.view)}
      </p>
      {view !== undefined && <Entries view={view} fed={fed} />}
    </section>
  );
}

/** A feed that was read: what was verified of it, who was asked, and each record with how it stands. */
export function Entries({
  view,
  fed,
}: {
  view: FeedView;
  fed: ReadonlySet<string>;
}): React.JSX.Element {
  const total = view.entries.length;
  return (
    <>
      {total === 0 && view.equivocation === 0 && view.refused === 0 && view.unplaced === 0 ? (
        <p>The feed is empty: this mind has published nothing.</p>
      ) : (
        <>
          {total === 0 ? (
            <p>No entry of this feed is verified.</p>
          ) : (
            <p className="verified">
              {total === 1
                ? "1 entry, signed by the mind and in its place in the chain."
                : `${String(total)} entries, each signed by the mind and each in its place in the chain.`}
            </p>
          )}
          {view.equivocation > 0 && (
            <p className="failed">
              {String(view.equivocation)} entries that the mind signed stand at place{" "}
              {String(total)} of its feed, where one belongs. Nothing in them tells which the mind
              stands by: the feed is verified up to the entry before them, and no further.
            </p>
          )}
          {view.unplaced > 0 && (
            <p className="failed">
              {view.unplaced === 1
                ? "1 entry that a home served in this mind's name has no place in the feed as it is verified here, and is not listed."
                : `${String(view.unplaced)} entries that a home served in this mind's name have no place in the feed as it is verified here, and are not listed.`}{" "}
              A signature counts from when this browser first sees it, and a key the mind has since
              given up signs nothing that counts then. What follows such an entry has no place
              either. A mind that has changed its key leaves its feed so to a reader that comes
              after, until it signs its entries anew.
            </p>
          )}
          {view.refused > 0 && (
            <p>
              {view.refused === 1
                ? "1 thing that a home served is no entry of this feed, and is not listed."
                : `${String(view.refused)} things that a home served are no entries of this feed, and are not listed.`}
            </p>
          )}
          <Why reason={WHY.feed} about="the feed" />
        </>
      )}
      <h3>Which homes were asked</h3>
      <ul>
        {view.sources.map((source) => (
          <li key={source.home}>
            <code>{shown(source.home)}</code>:{" "}
            {source.failure === undefined
              ? "answered"
              : `gave no feed that was taken (${shown(source.failure)})`}
          </li>
        ))}
      </ul>
      {view.covering !== undefined && (
        <>
          <h3>What a checkpoint over this feed must say</h3>
          <dl>
            <dt>Entries covered</dt>
            <dd>{String(view.covering.size)}</dd>
            <dt>The last of them</dt>
            <dd>
              <code>{view.covering.head}</code>
            </dd>
            <dt>Merkle root</dt>
            <dd>
              <code>{view.covering.root}</code>
            </dd>
          </dl>
          <Why reason={WHY.checkpoint} about="the checkpoint" />
        </>
      )}
      {total > 0 && (
        <>
          <h3>What it lists</h3>
          <p>
            Each status below is worked out here, from the records this page has read and from
            nothing else. A Receipt, a withdrawal or a Revocation on a feed that was not read here
            is not counted.
            {view.read < total &&
              ` ${String(total - view.read)} of this feed's entries are not read yet.`}
          </p>
          <Why reason={WHY.judged} about="what a status is judged by" />
          <ol className="entries">
            {view.entries.slice(0, view.read).map((entry) => (
              <Listed key={entry.id} entry={entry} feedOf={view.author} fed={fed} />
            ))}
          </ol>
        </>
      )}
    </>
  );
}

/** One entry, with the record it lists and what the page makes of it. */
function Listed({
  entry,
  feedOf,
  fed,
}: {
  entry: EntryView;
  feedOf: string;
  fed: ReadonlySet<string>;
}): React.JSX.Element {
  // A record is laid out as text only once its reader opens it: a feed may list many, and long ones.
  const [open, setOpen] = useState(false);
  const reason = statusReason(entry.type);
  const text = open && entry.record !== undefined ? shownJson(entry.record) : "";
  return (
    <li>
      <h4>
        {String(entry.seq)}.{" "}
        {entry.type === undefined ? (
          <>listed as &ldquo;{shown(listedAs(entry))}&rdquo;</>
        ) : (
          shown(entry.type)
        )}
        {entry.status !== undefined && (
          <span className={`status ${toneOf(entry.status)}`}> {entry.status}</span>
        )}
      </h4>
      <p>
        <code>{entry.object}</code>, listed {entry.created}
      </p>
      {entry.missing !== undefined && (
        <p className="failed">The record could not be read: {shown(entry.missing)}</p>
      )}
      {entry.record !== undefined && (
        <>
          {entry.listedTruly === false && (
            <p className="failed">
              The entry lists it as &ldquo;{shown(listedAs(entry))}&rdquo;, which it is not. It is
              given no status.
            </p>
          )}
          {entry.counts === true ? (
            <p>
              It counts for its author, <code>{shown(entry.author ?? "")}</code>
              {entry.author === feedOf ? ", whose feed this is." : "."}
            </p>
          ) : (
            <p className="failed">
              {entry.author === undefined ? (
                "It names no author."
              ) : (
                <>
                  Not signed by the author it names, <code>{shown(entry.author)}</code>.
                </>
              )}{" "}
              It is shown as what was published. It is nobody&apos;s word, and has no status.
            </p>
          )}
          {entry.unjudged !== undefined && (
            <p className="failed">It could not be judged: {shown(entry.unjudged)}</p>
          )}
          {(entry.delegators ?? []).map((delegator) => (
            <p key={delegator}>
              A delegate signed it, under a delegation of{" "}
              <a href={hashOf({ page: "mind", address: delegator })}>
                <code>{delegator}</code>
              </a>
              .{" "}
              {fed.has(delegator)
                ? "That mind's feed was read here, whole."
                : "Had that mind taken the delegation back, its feed would say so, and its feed was not read here whole: read it on that mind's page, and then read this feed again."}
              {entry.delegationsStand === false &&
                " A Revocation that was read takes the delegation back, or the delegation has run out."}
            </p>
          ))}
          <Why
            reason={WHY.countsFor}
            about={`whose word the record of entry ${String(entry.seq)} is`}
          />
          <details
            onToggle={(event) => {
              setOpen(event.currentTarget.open);
            }}
          >
            <summary>
              The record <span className="hidden">of entry {String(entry.seq)}</span>
            </summary>
            {open && (
              <pre>
                {text.length > MAX_SHOWN
                  ? `${text.slice(0, MAX_SHOWN)}\n… the record is ${String(text.length)} characters long, and its first ${String(MAX_SHOWN)} are shown.`
                  : text}
              </pre>
            )}
            <Why reason={WHY.record} about={`the record of entry ${String(entry.seq)}`} />
          </details>
          {reason !== undefined && entry.status !== undefined && (
            <Why reason={reason} about={`the status of entry ${String(entry.seq)}`} />
          )}
        </>
      )}
    </li>
  );
}
