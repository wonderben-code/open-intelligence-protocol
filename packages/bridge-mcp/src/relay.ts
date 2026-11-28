// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Between a bridged mind and its MCP server (Layer 0, 2.1).
 *
 * A packet with verb `request` whose content is
 * `{ "mediaType": "application/json", "body": { "tool", "arguments" } }`
 * is a call of a tool. The gateway makes the call if its operator's
 * policy covers the requester, and answers with the result in a packet
 * with verb `deliver`, or `error` where the tool or the call failed, or
 * `decline` where the policy does not cover the requester.
 *
 * A tool may do something in the world, so a call is made **at most
 * once**. The gateway writes down that it is about to call before it
 * calls, and what came of the call before it answers. A pass that stops
 * in between is not made good by calling again: the requester is told
 * that the gateway does not know whether the tool ran. One pass at a time
 * relays for a bridged mind: the gateway holds the mind's directory while
 * it does (`Gateway.relay`).
 *
 * A requester's authority is judged when the gateway acts. Where a tool is
 * open to the mind a packet was sent for, and not to its sender, the
 * gateway reads what the authors of the delegations have revoked before it
 * calls (Layer 1, 11.5), and calls only if the delegations stand now.
 *
 * Everything the bridged mind signs here is the gateway's word about the
 * server (Layer 0, 1.4). A Receipt says what the gateway saw the server
 * return, with outcome `progress`: whether a result keeps a promise is not
 * the gateway's to say. It is signed only about a Commitment that the mind
 * has entered into and that the request names.
 *
 * Nothing of the operator's credentials is said to anyone. A server may
 * say them back, in an error or in a result: what it said is searched for
 * them before any of it goes into a packet.
 */

import { join } from "node:path";

import { carried, type Clock, type Message, type Mind } from "@oip/client";
import {
  CLOCK_SKEW,
  contentId,
  formatRecordRef,
  type JsonObject,
  type JsonValue,
  MEDIA_TYPE,
  OipError,
  parseRecordRef,
  parseTimestamp,
} from "@oip/core";
import {
  answeredIn,
  Arrivals,
  asciiJson,
  keepRecords,
  type KeptPacket,
  type Opened,
  recordText,
  Store,
} from "@oip/local";

import { type Connect, Refused, type Server } from "./connect.ts";
import { readCredentials, repeatsSecret, secretsOf, withoutSecrets } from "./credentials.ts";
import type { Bridged } from "./gateway.ts";
import { carriedJson, digestOf, MAX_NUMBER_TEXT, readJsonText, sizeOf, Unsayable } from "./json.ts";
import { allows, type Policy, readPolicy } from "./policy.ts";

/** What a relay reaches outside itself with. */
export interface RelayEdges {
  /** Connects to the server. It is connected to once in a pass, and only if a tool is to be called. */
  readonly connect: Connect;
  /** The clock a waiting request's age is read on. */
  readonly clock: Clock;
  /**
   * Whether the pass has had the time it may take. Asked before each
   * packet, and once more before a tool is called: once it says so, what
   * is left waits for the next pass. Default: a pass has all the time it
   * needs.
   */
  readonly spent?: () => boolean;
  /**
   * Whether the pass has lost its hold of the mind's directory to another
   * process. Asked when a call returns: a process that stood still while
   * the call was out may have lost it, and the pass that took it over has
   * answered the request by then. A pass that has lost its hold writes
   * nothing more of the request, and sends nothing. Default: it has not.
   */
  readonly lost?: () => boolean;
}

/** What one pass of the relay did. */
export interface Relayed {
  /** Requests for which a tool was called, by the content ID of their packet. */
  readonly called: readonly string[];
  /** Requests the operator's policy does not cover. No tool was called for them. */
  readonly declined: readonly string[];
  /** Packets that were read and are no request: any verb but `request`. */
  readonly ignored: readonly string[];
  /** Receipts signed, by content ID, each with the Commitment it is about. */
  readonly receipts: readonly { readonly id: string; readonly about: string }[];
  /** Packets the bridged mind sent back, by content ID, with their verb. */
  readonly sent: readonly { readonly id: string; readonly verb: string; readonly to: string }[];
  /**
   * Answers that no endpoint of their requester took, and that are not, or
   * are no more, kept to be tried again: the requester is not reached, and
   * will not be. One that was sent in this pass is in `sent` too. One that
   * the outbox kept from an earlier pass, and has now given up, is here
   * alone. With why, as the client says it.
   */
  readonly lost: readonly { readonly id: string; readonly to: string; readonly why: string }[];
  /**
   * What could not be dealt with in this pass, with why: a packet, by its
   * content ID, which is tried again by the next pass, or the outbox, where
   * no packet is named.
   */
  readonly failed: readonly { readonly packet?: string; readonly message: string }[];
}

/** One part of what the bridged mind sends. */
interface Part {
  readonly mediaType: string;
  readonly body: JsonValue;
}

/** What the gateway has written down of a request. */
type Call =
  | {
      /**
       * The request could not be dealt with by the passes that tried: a feed
       * the gateway reads before it acts, or the server, could not be had.
       * It waits, behind what has been tried less often.
       */
      readonly state: "waiting";
      readonly tries: number;
    }
  | {
      /** The tool is about to be called, or was being called when a pass stopped. */
      readonly state: "calling";
    }
  | {
      /**
       * The tool returned, and what it returned is written down. The answer
       * is made of this, by the pass that wrote it or by the next. A pass
       * that stops once the Receipt is signed leaves no pass to say that the
       * gateway does not know whether the tool ran.
       */
      readonly state: "returned";
      readonly tool: string;
      /** The result, as a packet carries it. */
      readonly body: Part["body"];
      /** Whether the server marked the result as an error. */
      readonly failed: boolean;
      /** The Commitment the call was made under, if it was made under one. */
      readonly commitment?: string;
    }
  | {
      /** The request has its answer. It is sent, and sent again by a pass that finds it here. */
      readonly state: "answered";
      readonly verb: "deliver" | "error" | "decline";
      readonly content: readonly Part[];
      /** The Receipt that was signed about the call, if one was. */
      readonly receipt?: JsonObject;
      /** Whether the Receipt is on the mind's feed: it is put there once. */
      readonly published?: boolean;
    };

/**
 * The largest result a packet of the gateway carries, in bytes of the
 * packet's canonical form: with a Receipt beside it, the packet stays one
 * that every implementation accepts (core 1.6: 256 KiB at least).
 */
export const MAX_RESULT_BYTES = 196_608;
/** The longest of a stranger's words quoted to a requester. */
const MAX_QUOTED = 1024;
/** How many of a request's references are looked at for a Commitment it is made under: the first so many of `context.refs`. */
export const MAX_REFS = 8;
/**
 * The most Revocations a bridged mind keeps a note of having passed over.
 * A note saves one fetch at a later reading, and nothing rests on it:
 * beyond so many, the oldest go.
 */
export const MAX_PASSED_OVER = 4096;
/**
 * How long a request that names no time of its own waits, in seconds: a
 * day. A request waits where the server cannot be reached, or a feed the
 * gateway reads before it acts. After that no tool is called for it, and
 * its requester is told so.
 */
export const MAX_WAITING_SECONDS = 86_400;
const SECOND = 1_000_000_000n;

const isObject = (value: unknown): value is Readonly<Record<string, unknown>> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const text = (body: string): Part => ({ mediaType: "text/plain", body });

/**
 * Whether a reading failed because what was to be read is more than a
 * client reads: a feed of more entries, a log that rests on more logs. It
 * will be so at every later reading. A feed that lists more Revocations
 * than one reading fetches is another matter: the next reading goes on
 * where this one stopped.
 */
const beyondReading = (error: unknown): boolean =>
  error instanceof OipError &&
  error.code === "too-large" &&
  error.clause === "implementation limit";

/**
 * Why the gateway cannot tell whether the delegation a request rests on
 * stands, where it will not be able to at any later pass either. `undefined`
 * for any other failure of a reading: the request waits for the next pass.
 *
 * One such reading is of what is more than a client reads. Another is of a
 * Revocation that the delegation's author signed with a key it has since
 * given up, which the gateway first saw after that (`Mind.holdRevocations`):
 * it may be the author's own, made while the key was, and a reader that
 * comes after cannot tell.
 */
function cannotTell(error: unknown): string | undefined {
  if (beyondReading(error)) {
    return "The gateway cannot tell whether the delegation you ask under stands: the feed of the mind that delegated, or a record it would have to read, is larger than this gateway reads. The tool was not called.";
  }
  if (error instanceof OipError && error.code === "invalid-proof" && error.clause === "L1 11.5") {
    return "The gateway cannot tell whether the delegation you ask under stands: the mind that delegated has published a Revocation of it, signed with a key that mind has since given up, and this gateway first read it after that. A delegation that the mind signs anew is another delegation. The tool was not called.";
  }
  return undefined;
}

/**
 * A stranger's words, quoted so that nothing in them reads as the
 * gateway's: as a string of JSON in ASCII, which no text ends early, turns
 * round or dresses up, and which any record holds.
 */
const quoted = (words: string): string => asciiJson(recordText(words, MAX_QUOTED));

/**
 * Reads a request as a call of a tool.
 *
 * @returns The tool and its arguments, or why the content is no call.
 */
export function readCall(
  content: unknown,
):
  | { readonly tool: string; readonly args: Readonly<Record<string, unknown>> }
  | { readonly why: string } {
  const form =
    'A call of a tool is content with media type application/json whose body is { "tool": <name>, "arguments": { … } }, or the JSON text of that.';
  // A packet may carry records beside the call: the `Session` record of a session's first packet
  // (Layer 1, 14.1), or a Commitment the request is made under. They are no part of the call.
  const parts =
    isObject(content) && Array.isArray(content["parts"])
      ? (content["parts"] as readonly unknown[]).filter(
          (part) => !isObject(part) || part["mediaType"] !== MEDIA_TYPE,
        )
      : [content];
  const [one, ...more] = parts;
  if (
    more.length > 0 ||
    !isObject(one) ||
    one["mediaType"] !== "application/json" ||
    !("body" in one)
  ) {
    return { why: `This is no call of a tool. ${form}` };
  }
  let body = one["body"];
  if (typeof body === "string") {
    // Layer 0, 2.1: arguments a record cannot hold come as their JSON text.
    const read = readJsonText(body);
    if (read === undefined) {
      // Text that two readers would read as two calls is no call (`readJsonText`).
      return {
        why: `The body is text that is no JSON the gateway acts on: it does not parse, nests too deep, names a member twice in one object, or holds a number that is not read as it is written. Such a number is one that is not finite, one that a program holds as another number (a whole number past 2 to the 53rd, or more digits than a double keeps), or one of more than ${String(MAX_NUMBER_TEXT)} characters. ${form}`,
      };
    }
    body = read.value;
  }
  if (!isObject(body)) return { why: `This is no call of a tool. ${form}` };
  const tool = body["tool"];
  const args = body["arguments"] ?? {};
  if (typeof tool !== "string" || tool === "") {
    return { why: `The call names no tool. ${form}` };
  }
  if (!isObject(args)) return { why: `The arguments of a call are an object. ${form}` };
  return { tool, args };
}

/** One pass of relaying for one bridged mind. */
export class Relay {
  readonly #opened: Opened;
  readonly #mind: Mind;
  readonly #dir: string;
  readonly #bridged: Bridged;
  readonly #edges: RelayEdges;
  readonly #arrivals: Arrivals;
  readonly #calls: Store<Call>;
  /**
   * The Revocations that a pass fetched and had no use for, by content ID,
   * each with the content ID of the delegation it takes back: what a reading
   * of a principal's feed need not fetch again.
   */
  readonly #passedOver: Store<string>;
  #server: Server | undefined;
  /** Whether the server could not be connected to in this pass: it is not tried again in it. */
  #down = false;
  /** Every text of the operator's credentials, once they were read: none of them is said. */
  #secrets: readonly string[] = [];
  /** The records the mind holds, by content ID: made once in a pass, when a request names one. */
  #held: Map<string, JsonObject> | undefined;
  readonly #did = {
    called: [] as string[],
    declined: [] as string[],
    ignored: [] as string[],
    receipts: [] as { id: string; about: string }[],
    sent: [] as { id: string; verb: string; to: string }[],
    lost: [] as { id: string; to: string; why: string }[],
    failed: [] as { packet?: string; message: string }[],
  };

  /**
   * @param opened - The bridged mind, open. The caller closes it.
   * @param bridged - What the gateway's directory records of the server.
   */
  constructor(opened: Opened, bridged: Bridged, edges: RelayEdges) {
    this.#opened = opened;
    this.#mind = opened.mind;
    this.#dir = opened.home.dir;
    this.#bridged = bridged;
    this.#edges = edges;
    this.#arrivals = new Arrivals(opened, this.#dir, edges.clock);
    this.#calls = new Store(join(this.#dir, "calls"));
    this.#passedOver = new Store(join(this.#dir, "revocations"));
  }

  /**
   * Reads the mailbox and answers what is asked of the server.
   *
   * @throws UsageError if the operator's policy cannot be read: the
   *   packets wait, and no tool is called on a guess.
   */
  async pass(): Promise<Relayed> {
    this.#sweep();
    const waiting = await this.#arrivals.waiting();
    // What is written down of a request that waits no more is of no use to anyone. A request
    // whose file is there and could not be read just now waits still: what is written of it
    // says that its tool was called, and is kept.
    const still = new Set(waiting.map(({ id }) => id));
    for (const { key } of this.#calls.all()) {
      if (!still.has(key) && !this.#arrivals.has(key)) this.#calls.delete(key);
    }
    const policy = readPolicy(this.#dir);
    // What earlier passes could not deal with stands behind what has been tried less often, and
    // within that the oldest is first: a request that cannot be judged keeps nobody else waiting.
    const tries = (id: string): number => {
      const noted = this.#calls.get(id);
      return noted?.state === "waiting" ? noted.tries : 0;
    };
    const inTurn = waiting
      .map((kept, place) => ({ kept, place, tried: tries(kept.id) }))
      .sort((a, b) => a.tried - b.tried || a.place - b.place);
    try {
      for (const { kept, tried } of inTurn) {
        if (this.#edges.spent?.() === true) break;
        try {
          await this.#handle(kept, policy);
        } catch (error) {
          // What stops one packet is noted, and the pass goes on: the next tries it again.
          // What went wrong may hold what a server said: nothing of the credentials is noted.
          const said = error instanceof Error ? error.message : String(error);
          this.#did.failed.push({ packet: kept.id, message: withoutSecrets(said, this.#secrets) });
          // How often it was tried, unless something else is written of it by now: that its
          // tool is being called, or its answer.
          if (!this.#calls.has(kept.id) || this.#calls.get(kept.id)?.state === "waiting") {
            this.#calls.put(kept.id, { state: "waiting", tries: tried + 1 });
          }
        }
      }
      // Last, and with what time is left: what no endpoint of a requester took before is tried
      // again. It is the requester's own endpoints that are waited for, and no server's work.
      if (this.#edges.spent?.() !== true) await this.#retry();
    } finally {
      await this.#server?.close().catch(() => undefined);
    }
    return this.#did;
  }

  /**
   * Has the outbox try again what no endpoint of a requester took, and
   * says what it gave up. An answer the outbox holds no more for a requester
   * that did not take it will not arrive: it expired, or the requester's
   * endpoint now refuses it for what it is. The tool ran, and where the call
   * was made under a Commitment its Receipt is on the bridged mind's feed.
   * The answer is said to be lost, and is not counted as if it had arrived.
   */
  async #retry(): Promise<void> {
    try {
      const owed = (packets: Awaited<ReturnType<Mind["outbox"]>>): Map<string, string[]> =>
        new Map(packets.map(({ id, to }) => [id, to.map(({ mind }) => mind)]));
      const before = owed(await this.#mind.outbox());
      const tried = await this.#arrivals.retry(this.#edges.spent);
      const after = owed(await this.#mind.outbox());
      for (const { id, deliveries, expired } of tried) {
        const still = new Set(after.get(id) ?? []);
        for (const to of before.get(id) ?? []) {
          if (still.has(to)) continue;
          const { stored, failure } = deliveries.find((delivery) => delivery.to === to) ?? {};
          if (stored === true) continue;
          this.#did.lost.push({
            id,
            to,
            why: expired
              ? "no endpoint took it before it expired"
              : (failure ?? "no endpoint took it"),
          });
        }
      }
    } catch (error) {
      // The outbox could not be read or tried. What it holds is there for the next pass.
      const said = error instanceof Error ? error.message : String(error);
      this.#did.failed.push({ message: withoutSecrets(said, this.#secrets) });
    }
  }

  /** The server, connected to when the first call of the pass needs it. */
  async #connected(): Promise<Server> {
    if (this.#server !== undefined) return this.#server;
    const credentials = readCredentials(this.#dir);
    this.#secrets = secretsOf(credentials);
    try {
      this.#server = await this.#edges.connect(this.#bridged.target, credentials);
    } catch (error) {
      // A server that is away is away for every request of this pass: each would wait as long.
      this.#down = true;
      throw error;
    }
    return this.#server;
  }

  /**
   * Whether the delegations a packet was sent under stand now.
   *
   * @param sentFor - The mind the packet was sent for, as its chain said when it came.
   * @throws What `Mind.holdRevocations` throws, where the feed of a
   *   delegation's author cannot be read, or the pass's time is spent:
   *   nothing was shown either way, and the request waits.
   */
  async #stands(kept: KeptPacket, sentFor: string): Promise<boolean> {
    const { packet } = kept;
    // Layer 1, 11.5: an author publishes its revocations in its feed. Read before the gateway
    // acts on the delegate's word, and not only when somebody sends them. The reading keeps to
    // the pass's time.
    await this.#mind.holdRevocations(packet, {
      ...(this.#edges.spent === undefined ? {} : { spent: this.#edges.spent }),
      // The mind is opened anew for each pass. What a pass fetched and had no use for is
      // written down, so that the next goes on where it stopped: of a feed that lists more
      // Revocations than one reading fetches, the passes read all in turn.
      passedOver: {
        get: (revocation) => this.#passedOver.get(revocation),
        set: (revocation, delegation) => {
          this.#passedOver.put(revocation, delegation);
        },
      },
    });
    return (
      (await this.#mind.delegationsStand(packet)) && (await this.#mind.sentFor(packet)) === sentFor
    );
  }

  /** Lets go of the oldest notes of what readings passed over, beyond what is kept of them. */
  #sweep(): void {
    const stamps = this.#passedOver.stamps();
    if (stamps.length <= MAX_PASSED_OVER) return;
    const oldest = stamps
      .map(({ file, stamp }) => ({ file, written: Number(stamp.split(" ")[0]) }))
      .sort((one, other) => one.written - other.written)
      .slice(0, stamps.length - MAX_PASSED_OVER);
    for (const { file } of oldest) {
      const noted = this.#passedOver.read(file);
      if (noted !== undefined) this.#passedOver.delete(noted.key);
    }
  }

  /**
   * The minds a request has the authority of, as the gateway judges it at
   * the moment it acts: the sender, and the mind the packet was sent for,
   * where the delegations that say so stand now.
   *
   * @throws What `Mind.holdRevocations` throws, where the feed of a
   *   delegation's author cannot be read, or a Revocation on it cannot be
   *   judged: nothing was shown either way, and the request waits or is
   *   declined (`cannotTell`).
   */
  async #authority(kept: KeptPacket, policy: Policy, tool: string): Promise<string[]> {
    const { from, sentFor, packet } = kept;
    if (sentFor === undefined) return [from];
    // Asked before anything is read. The mind a packet was sent for changes the answer in two
    // cases alone: the tool is open to that mind and not to the sender, or the request names
    // a Commitment in which that mind is owed and the sender is not. In every other case
    // nothing is read for it. A tool open to anyone is open to the sender: a stranger with
    // two minds of its own, one sending for the other, has the gateway read no feed, whatever
    // the policy.
    const owed = this.#owing(packet.context?.refs).some(
      ({ creditors }) => creditors.includes(sentFor) && !creditors.includes(from),
    );
    const matters = allows(policy, tool, [from]) ? owed : allows(policy, tool, [sentFor]);
    if (!matters) return [from];
    return (await this.#stands(kept, sentFor)) ? [from, sentFor] : [from];
  }

  /** Deals with one packet that reached the bridged mind. */
  async #handle(kept: KeptPacket, policy: Policy): Promise<void> {
    const { packet, id } = kept;
    // Layer 0, 2.1: a `request` is a call. Nothing else is, and nothing else is answered.
    if (packet.purpose.verb !== "request") {
      this.#did.ignored.push(id);
      this.#arrivals.done(id);
      return;
    }
    const before = this.#calls.get(id);
    if (before?.state === "answered") {
      await this.#finish(kept, before, false);
      return;
    }
    if (before?.state === "returned") {
      // A pass stopped once the tool had returned. The tool is not called again: the answer
      // is made of what was written down, with the Receipt that pass signed if it signed one.
      await this.#answer(kept, await this.#settle(kept, before));
      return;
    }
    // Something is written of the request that cannot be read: it may be that its tool was
    // being called. "Not read" is not taken for "not there", and the tool is not called.
    if (before?.state === "calling" || (before === undefined && this.#calls.has(id))) {
      // A pass stopped while the tool was being called. It is not called again.
      await this.#answer(kept, {
        state: "answered",
        verb: "error",
        content: [
          text(
            "The gateway stopped while it was calling the tool. It does not know whether the tool ran, and does not call it a second time. Ask again if a second call does no harm.",
          ),
        ],
      });
      return;
    }
    const asked = readCall(packet.content);
    if ("why" in asked) {
      await this.#answer(kept, { state: "answered", verb: "error", content: [text(asked.why)] });
      return;
    }
    if (this.#expired(kept)) {
      // Asked for by a time that has passed, or a day ago: a tool is not called for what its
      // requester has stopped waiting for. Asked first, so that nothing is waited for without end.
      await this.#answer(kept, {
        state: "answered",
        verb: "error",
        content: [
          text(
            "The request waited until it was too old to act on: the MCP server, or a feed the gateway reads before it acts, could not be reached in time. The tool was not called.",
          ),
        ],
      });
      return;
    }
    // The requester's authority: its own, and that of the mind it was sent for, where a chain
    // of delegations that covers sending says so (Layer 1, 11.2) and stands now.
    let minds: string[];
    try {
      minds = await this.#authority(kept, policy, asked.tool);
    } catch (error) {
      const why = cannotTell(error);
      if (why === undefined) throw error;
      // What the gateway cannot tell now it cannot tell at the next pass, or at any pass after
      // it. The request is not left to wait until it is too old: it is told now, and why.
      this.#did.declined.push(id);
      await this.#answer(kept, { state: "answered", verb: "decline", content: [text(why)] });
      return;
    }
    if (!allows(policy, asked.tool, minds)) {
      this.#did.declined.push(id);
      await this.#answer(kept, {
        state: "answered",
        verb: "decline",
        content: [
          text(
            `The operator of this gateway has not opened the tool ${quoted(asked.tool)} to you.`,
          ),
        ],
      });
      return;
    }
    // The server did not answer a moment ago: this request waits for the next pass.
    if (this.#down) return;
    // Looked for before the call: the Commitment is judged as it stood when the request was taken up.
    const commitment = await this.#commitment(packet.context?.refs, minds);
    const server = await this.#connected();
    // Asked once more, now that the server is there: a pass that lost its hold on the mind's
    // directory while it waited, or that is to end, calls nothing.
    if (this.#edges.spent?.() === true) return;
    // Written down, and on the disk, before the call: from here on, the tool is not called for
    // this packet again, whatever stops the pass.
    this.#calls.put(id, { state: "calling" });
    this.#did.called.push(id);
    let result: unknown;
    try {
      result = await server.call(asked.tool, asked.args);
    } catch (error) {
      if (this.#lostDuring(id)) return;
      await this.#answer(kept, {
        state: "answered",
        verb: "error",
        content: [
          text(
            error instanceof Refused
              ? // The server's words are its own, and may repeat what it was sent.
                `The MCP server answered the call with an error, and gave no result. It said: ${quoted(withoutSecrets(error.message, this.#secrets))} The gateway does not know whether the tool ran, and does not call it a second time.`
              : // What a transport says of a failure may be the server's whole answer. None of it is passed on.
                "The call did not end as a call does: the server could not be heard to the end. The gateway does not know whether the tool ran, and does not call it a second time.",
          ),
        ],
      });
      return;
    }
    if (this.#lostDuring(id)) return;
    // The tool ran. Whatever goes wrong from here, the requester is told so, and no pass
    // finds `calling` and says that the gateway stopped.
    let returned: Extract<Call, { state: "answered" | "returned" }>;
    try {
      returned = this.#returned(asked.tool, result, commitment);
    } catch (error) {
      returned = {
        state: "answered",
        verb: "error",
        content: [
          text(
            error instanceof Unsayable
              ? "The tool ran, and returned a result that JSON cannot carry: a number that is not finite, say. The result is not here."
              : "The tool ran, and the gateway could not make a packet of its result. The result is not here.",
          ),
        ],
      };
    }
    if (returned.state === "answered") {
      await this.#answer(kept, returned);
      return;
    }
    // Written down before anything is signed of it: what stops the pass from here on is found
    // by the next as "the tool returned this", and not as "the tool was being called".
    this.#calls.put(id, returned);
    await this.#answer(kept, await this.#settle(kept, returned));
  }

  /** Whether a request that waits has waited as long as it may. */
  #expired({ packet, time }: KeptPacket): boolean {
    const now = this.#edges.clock.now();
    const expires = packet.expires === undefined ? undefined : parseTimestamp(packet.expires);
    // The time its sender gave it, with the allowance a receiver makes for two clocks (12.4).
    if (expires !== undefined) return now > expires + CLOCK_SKEW;
    const since = parseTimestamp(time);
    return since !== undefined && now - since > BigInt(MAX_WAITING_SECONDS) * SECOND;
  }

  /**
   * Whether the pass lost its hold of the mind's directory while a call
   * was out, and says so if it did. The request is then the new holder's:
   * that pass found `calling`, and has told the requester what it found. A
   * second answer, written by a process that had stood still, would
   * contradict the first.
   */
  #lostDuring(id: string): boolean {
    if (this.#edges.lost?.() !== true) return false;
    this.#did.failed.push({
      packet: id,
      message:
        "the pass lost its hold of the mind's directory while the tool was called: " +
        "it writes and sends nothing more, and what the pass that took over said stands",
    });
    return true;
  }

  /**
   * What is written down of a result its tool returned: the result as a
   * packet carries it, or the answer where no packet carries it.
   *
   * @throws Unsayable for a result JSON cannot say.
   */
  #returned(
    tool: string,
    result: unknown,
    commitment: string | undefined,
  ): Extract<Call, { state: "answered" | "returned" }> {
    const body = carriedJson(result);
    if (repeatsSecret(result, this.#secrets)) {
      return {
        state: "answered",
        verb: "error",
        content: [
          text(
            "The tool ran. Its result repeats a credential of the gateway's operator, and is not passed on.",
          ),
        ],
      };
    }
    const size = sizeOf(body);
    if (size > MAX_RESULT_BYTES) {
      return {
        state: "answered",
        verb: "error",
        content: [
          text(
            `The tool ran, and returned a result of ${String(size)} bytes. A packet of this gateway carries ${String(MAX_RESULT_BYTES)} at most, so the result is not here.`,
          ),
        ],
      };
    }
    // Layer 0, 2.1: a result the server marks as an error is returned as one, and says so.
    const failed = isObject(result) && result["isError"] === true;
    return {
      state: "returned",
      tool,
      body,
      failed,
      ...(commitment === undefined ? {} : { commitment }),
    };
  }

  /**
   * The answer to a request whose tool returned, with a Receipt where the
   * call was made under a Commitment. One Receipt is signed for a call: a
   * pass that finds the Receipt of an earlier pass among the mind's records
   * brings that one.
   */
  async #settle(
    kept: KeptPacket,
    { tool, body, failed, commitment }: Extract<Call, { state: "returned" }>,
  ): Promise<Extract<Call, { state: "answered" }>> {
    // The request the result answers: what the Receipt's evidence names.
    const request = formatRecordRef(kept.from, kept.id);
    let receipt: JsonObject | undefined;
    if (!failed && commitment !== undefined) {
      receipt = (this.#mind.records() as unknown as JsonObject[]).find(
        (record) =>
          record["type"] === "Receipt" &&
          record["author"] === this.#mind.address &&
          record["about"] === commitment &&
          Array.isArray(record["evidence"]) &&
          record["evidence"].some((item) => isObject(item) && item["ref"] === request),
      );
    }
    if (!failed && commitment !== undefined && receipt === undefined) {
      // Layer 0, 1.4: what the gateway observed, and no more. It saw a result. Whether the
      // result keeps the promise is not the gateway's to say, so the outcome is `progress`,
      // which changes how no Commitment stands (Layer 2, 8.3). The tool's name is the
      // requester's text: it is quoted.
      receipt = (await this.#mind.receipt({
        about: commitment,
        outcome: "progress",
        statement:
          `The gateway observed the MCP server at ${this.#bridged.endpoint} return a result ` +
          `for the tool ${quoted(tool)}, called for the request ${kept.id}.`,
        evidence: [
          {
            kind: "hash",
            // The request the result answers. The digest is of the result's body.
            ref: request,
            digest: digestOf(body),
            mediaType: "application/json",
            note: "The digest is of the body returned for the request that `ref` names.",
          },
        ],
      })) as unknown as JsonObject;
      // What the mind signed, it signed: written down now, and not at the end of the pass.
      keepRecords(this.#opened);
    }
    return {
      state: "answered",
      verb: failed ? "error" : "deliver",
      content: [{ mediaType: "application/json", body }],
      ...(receipt === undefined ? {} : { receipt }),
    };
  }

  /**
   * The Commitment a request is made under, if the mind has entered into
   * one that the request names: one it holds, in which it owes and the
   * requester is owed, and which stands open. Of several that qualify, the
   * first the request names.
   *
   * @returns The reference a Receipt gives as what it is about.
   */
  async #commitment(refs: unknown, minds: readonly string[]): Promise<string | undefined> {
    for (const { id, author, record, creditors } of this.#owing(refs)) {
      if (!creditors.some((mind) => minds.includes(mind))) continue;
      // Accepted by every party that must sign, and not yet settled (Layer 2, 8.3).
      const status = await this.#mind.statusOf(record);
      if (status !== "accepted" && status !== "overdue") continue;
      return formatRecordRef(author, id);
    }
    return undefined;
  }

  /**
   * The Commitments a request names that the mind holds and owes under,
   * each with the minds it is owed to, in the order the request names
   * them. Nothing is fetched and nothing is judged: it reads what is held.
   */
  #owing(refs: unknown): { id: string; author: string; record: JsonObject; creditors: string[] }[] {
    if (!Array.isArray(refs)) return [];
    // A request names what it likes, and as much of it as a packet holds. The first few of its
    // references are looked at, and each is looked up, not looked for.
    const named = (refs as readonly unknown[]).slice(0, MAX_REFS).flatMap((ref) => {
      const parsed = parseRecordRef(ref);
      return parsed === undefined ? [] : [parsed];
    });
    if (named.length === 0) return [];
    this.#held ??= new Map(
      this.#mind.records().map((record) => [contentId(record), record as unknown as JsonObject]),
    );
    return named.flatMap(({ contentId: id }) => {
      const record = this.#held?.get(id) as
        (JsonObject & { parties?: readonly { mind?: unknown; role?: unknown }[] }) | undefined;
      const author = record?.["author"];
      if (record?.["type"] !== "Commitment" || typeof author !== "string") return [];
      const parties = record.parties ?? [];
      if (!parties.some((p) => p.mind === this.#mind.address && p.role === "debtor")) return [];
      const creditors = parties.flatMap((p) =>
        p.role === "creditor" && typeof p.mind === "string" ? [p.mind] : [],
      );
      return [{ id, author, record, creditors }];
    });
  }

  /** Writes down what a request is answered with, and answers it. */
  async #answer(kept: KeptPacket, answered: Extract<Call, { state: "answered" }>): Promise<void> {
    // Written down before it leaves: a request has one answer, whatever stops the pass.
    this.#calls.put(kept.id, answered);
    await this.#finish(kept, answered, true);
  }

  /**
   * Whether a Receipt of the mind's is on its feed already.
   *
   * A feed that is longer than a client reads does not say, and will not at
   * the next pass either. The Receipt is published then. Where it was on
   * the feed already it has a second entry, which a record may have (Layer
   * 1, 10.2); the other way its request would never be answered.
   */
  async #onFeed(id: string): Promise<boolean> {
    try {
      const { feed } = await this.#mind.lookup.feed(this.#mind.address);
      return feed.entries.some(({ entry }) => entry.object === id);
    } catch (error) {
      if (beyondReading(error)) return false;
      throw error;
    }
  }

  /** Publishes the Receipt of a call, if it has one, brings the answer to the requester, and is done with the request. */
  async #finish(
    kept: KeptPacket,
    answered: Extract<Call, { state: "answered" }>,
    fresh: boolean,
  ): Promise<void> {
    const { receipt } = answered;
    if (receipt !== undefined) {
      const id = contentId(receipt);
      if (answered.published !== true) {
        // After a stop the mind holds its Receipt again, and the feed says whether it reached
        // it: a record has one entry there.
        if (!fresh) this.#mind.hold(receipt);
        // Layer 2, 10.2: a mind publishes the Receipts it authors. This one is about a
        // Commitment, which its requester named.
        if (fresh || !(await this.#onFeed(id))) await this.#mind.publishRecord(receipt);
        this.#calls.put(kept.id, { ...answered, published: true });
      }
      const { about } = receipt;
      this.#did.receipts.push({ id, about: typeof about === "string" ? about : "" });
    }
    const parts = [...answered.content, ...(receipt === undefined ? [] : [carried(receipt)])];
    const [first = text(""), ...more] = parts;
    const { session } = kept.packet;
    let message: Message = {
      to: [kept.from],
      verb: answered.verb,
      content: more.length === 0 ? first : { parts: [first, ...more] },
      replyTo: kept.id,
    };
    // What is said of a request of a session is said in it, to everyone in it (Layer 1, 14.3),
    // if the mind holds the session still and it is one of few minds. In any other case
    // whoever asked is answered, and nobody else.
    const within = await answeredIn(this.#mind, session);
    if (within !== undefined) message = { ...message, ...within };
    const sent = await this.#mind.send(message);
    this.#did.sent.push({ id: sent.id, verb: answered.verb, to: kept.from });
    for (const { to, stored, queued, failure } of sent.deliveries) {
      // What no endpoint took and the outbox does not keep will not arrive: sending it again
      // would end the same way. It is said, and not counted as if it had arrived.
      if (!stored && queued !== true) {
        this.#did.lost.push({ id: sent.id, to, why: failure ?? "no endpoint took it" });
      }
    }
    // The request waits no more. Only then is what was written down of it let go.
    this.#arrivals.done(kept.id);
    this.#calls.delete(kept.id);
  }
}
