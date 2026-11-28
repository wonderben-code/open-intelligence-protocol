// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Relaying between a bridged mind and its agent (Layer 0, 3.1).
 *
 * A packet with verb `request` that reaches the bridged mind is sent to
 * the agent as an A2A message. What the agent answers comes back in OIP,
 * as the table of 3.1 says: a message as a packet, a task that is done as
 * a Receipt, one that is refused as a packet with verb `decline`, and one
 * that needs more as a packet with verb `request` to the requester.
 *
 * Everything the bridged mind signs here is a statement by the gateway
 * about the agent (Layer 0, 1.4). A Receipt says what the gateway saw the
 * agent report, and no more. The one thing in its statement that is the
 * agent's own, the name of the task, is quoted as a string of JSON in
 * ASCII, so that nothing in it can be read as the gateway's.
 *
 * A Receipt is brought to the requester, in the packet that carries what
 * the agent delivered, and is not published: the request came to the
 * bridged mind alone, and a feed would tell everybody who asked, the
 * agent's name for the task, and where its files are (ADR-0034).
 *
 * What a pass does, it does once:
 *
 * - a packet is written down before the client notes that it arrived, and
 *   is not sent to the agent again once the agent has answered it. If a
 *   pass stops before that, the next sends the message again under the
 *   same ID, which is the packet's own, so that the agent can tell;
 * - what the agent answered is written down before the packet is done
 *   with, and what a task ended with before a Receipt is signed for it: a
 *   pass that stops after that is finished by the next from what was
 *   written, with the same Receipt. No second one is signed for a task,
 *   and an agent's files are fetched once.
 *
 * And nothing is tried for ever. A request that could not be passed on
 * before it expired is answered with an `error`. An agent that cannot be
 * reached is asked once in a pass, and not again in it. Whatever an agent
 * sends, the requester is told something: text that no record holds is
 * mended before it is carried (`recordText`), and where a packet still
 * cannot be made, the gateway says so in words of its own.
 */

import { join } from "node:path";

import { carried, type Clock, type Message, type Mind, type Retried } from "@oip/client";
import {
  CLOCK_SKEW,
  contentId,
  formatRecordRef,
  formatTimestamp,
  type JsonObject,
  OipError,
  parseTimestamp,
} from "@oip/core";
import {
  answeredIn,
  Arrivals,
  asciiJson,
  type KeptPacket,
  type Opened,
  recordText,
  Store,
} from "@oip/local";

import {
  A2aError,
  type A2aMessage,
  type Agent,
  type Answered,
  type Ask,
  type Get,
  getTask,
  sendMessage,
  type Task,
} from "./a2a.ts";
import { type Content, gather, leftOut, partsOf } from "./content.ts";
import type { Bridged } from "./gateway.ts";
import { OIP_EXTENSION, OIP_MEDIA_TYPE, saidOf } from "./mapping.ts";

/** What a relay reaches outside itself with, and its clock. */
export interface RelayEdges {
  /** Makes a request of the agent. */
  readonly ask: Ask;
  /** Gets a file an agent names by its URL, to say which bytes were there. */
  readonly get: Get;
  readonly clock: Clock;
  /**
   * Whether the pass has had the time it may take. Asked before each piece
   * of work: once it says so, what is left waits for the next pass. Default:
   * a pass has all the time it needs.
   */
  readonly spent?: () => boolean;
  /**
   * Whether the pass has lost its hold of the mind's directory to another
   * process. Asked each time the pass comes back from waiting on the agent,
   * on a file or on a requester's endpoint: a process that stood still
   * while it waited may have lost it, and the pass that took over has dealt
   * with the request or the task by then. A pass that has lost its hold
   * writes, signs and sends nothing more. Default: it never has.
   */
  readonly lost?: () => boolean;
}

/**
 * What a requester is to be told of its request, until it has it: what the
 * agent answered at once, what the agent declined with, or what the gateway
 * says in its own words.
 */
interface Answer {
  readonly requester: string;
  readonly request: string;
  readonly session?: string;
  /** When the agent answered, or the gateway had this to say. */
  readonly since: string;
  /** The verb it goes under. `inform`, for one that was kept before a verb was. */
  readonly verb?: string;
  readonly content: readonly Content[];
  /** How it was last sent, where no endpoint of the requester took it. */
  readonly sent?: Untaken;
}

/** A packet the bridged mind sent, and what became of it for the requester. */
interface Posted {
  readonly id: string;
  /** Whether an endpoint of the requester took it. */
  readonly taken: boolean;
  /** Whether the outbox holds it for the requester, and tries it again. */
  readonly queued: boolean;
}

/** What is kept of an answer or a task that waits for nothing to be taken. */
function withoutSent<Kept extends { readonly sent?: Untaken }>(kept: Kept): Omit<Kept, "sent"> {
  const { sent: _sent, ...rest } = kept;
  return rest;
}

/** Whether the agent has ended a task: what is left of it is to bring its end to its requester. */
const hasEnded = (task: Followed): boolean =>
  task.ended !== undefined || task.settled !== undefined;

/** How a thing was sent, once the outbox holds its packet no more. */
function withoutPacket(sent: Untaken): Untaken {
  const { packet: _packet, ...rest } = sent;
  return rest;
}

/** What was sent, and no endpoint of its requester took. */
interface Untaken {
  /**
   * The packet it was last sent in, by its content ID, while the outbox
   * holds that packet and tries it again. None once the outbox has given it
   * up: what it carried is then sent anew, when its time comes.
   */
  readonly packet?: string;
  /** When it was last sent. */
  readonly at: string;
  /** How many times it was sent and not taken. One, where it is not said. */
  readonly times?: number;
}

/** What a task ended with, as the gateway first saw it: gathered once, with the agent's files fetched once. */
interface Ended {
  readonly outcome: "fulfilled" | "broken" | "cancelled";
  /** The state the agent reported, in A2A's word. */
  readonly reported: string;
  /** What the agent said and delivered, as the packet carries it. */
  readonly content: readonly Content[];
  /** Evidence of what the gateway was shown (Layer 2, Section 9). */
  readonly evidence: readonly JsonObject[];
}

/** What was signed for the end of a task, until the requester has it. */
interface Settled {
  readonly receipt: JsonObject;
  readonly outcome: string;
  readonly verb: "deliver" | "inform";
  /** What the agent said and delivered, as the packet carries it. */
  readonly content: readonly Content[];
}

/** A task the gateway follows for a requester. */
interface Followed {
  /** The mind that asked. */
  readonly requester: string;
  /** The content ID of the packet that asked. */
  readonly request: string;
  /** When the gateway began to follow it. */
  readonly since: string;
  /** The session the request is a packet of, if it is one of a session. */
  readonly session?: string;
  /** The state the gateway last acted on, so that it acts on each once. */
  readonly acted?: string;
  /** The packet with which the requester was last asked for more, by its content ID. */
  readonly question?: string;
  /**
   * The packets the same question was sent in before, where no endpoint took
   * one and it was asked again. A requester may hold such a copy all the
   * same: an endpoint took it, and the answer to the post was lost. Its
   * answer to any of them goes on with the task.
   */
  readonly earlier?: readonly string[];
  /** What the task ended with, from when the gateway saw that it had ended. */
  readonly ended?: Ended;
  readonly settled?: Settled;
  /**
   * How its question, or its end once it has ended, was last sent, where no
   * endpoint of the requester took it. It is of the question while the task
   * is open and of the end from when the task has ended: the note of a
   * question is let go when the task ends.
   */
  readonly sent?: Untaken;
}

/** A question the gateway passed on to a requester: the requester's reply to it goes on with the task. */
interface Question {
  readonly taskId: string;
  readonly requester: string;
  readonly contextId?: string;
}

/** What one pass did, for a caller to log or to show. */
export interface Relayed {
  /** Requests passed on to the agent, by the content ID of their packet. */
  readonly passed: readonly string[];
  /** Packets that were read and are nothing the agent is asked: any verb but `request`, unless it answers a question. */
  readonly ignored: readonly string[];
  /** Receipts brought to the requesters of tasks that ended, by content ID, with their outcome. */
  readonly receipts: readonly {
    readonly id: string;
    readonly outcome: string;
    readonly about: string;
  }[];
  /** Packets the bridged mind sent back, by content ID, with their verb. */
  readonly sent: readonly { readonly id: string; readonly verb: string; readonly to: string }[];
  /**
   * What could not be done in this pass, with why: a packet (by content
   * ID) or a task (by the agent's name for it, which is any text). A task
   * is tried again by the next pass, and so is a packet the agent has not
   * answered, until it expires.
   */
  readonly failed: readonly {
    readonly packet?: string;
    readonly task?: string;
    readonly message: string;
  }[];
  /**
   * What was sent in this pass and no endpoint of its requester took, and
   * is kept: an answer, a question, a refusal, a word of the gateway's own,
   * or the end of a task with its Receipt, by the request it is about. It
   * is sent again until an endpoint takes it, less and less often, until
   * thirty days after the agent answered or the task was first followed.
   */
  readonly untaken: readonly { readonly request: string; readonly to: string }[];
  /**
   * What no endpoint of its requester took and is kept no more. It was
   * sent in this pass and is not kept: the gateway keeps so much for one
   * requester and for one agent, and what is said once is tried once. Or it
   * was kept for thirty days, and is let go. The requester is not told
   * again.
   */
  readonly lost: readonly { readonly request: string; readonly to: string }[];
  /** Tasks the gateway follows after the pass: those the agent has not ended. */
  readonly open: number;
  /**
   * What waits after the pass to be brought to its requester: the answers,
   * and the ends of tasks, that are written down and that no endpoint has
   * taken yet.
   */
  readonly kept: number;
}

/** The media types of answers the gateway can pass on. */
const ACCEPTED = ["text/plain", "application/json", OIP_MEDIA_TYPE];
/** The most tasks of one agent the gateway follows at a time. */
export const MAX_OPEN_TASKS = 256;
/** How long the gateway follows a task that does not end, or keeps what it could not bring: thirty days. */
export const MAX_FOLLOWED_SECONDS = 2_592_000;
/**
 * How long the gateway waits before it sends again what no endpoint of a
 * requester took and the outbox does not hold: an hour. While the outbox
 * holds the packet, the outbox tries it, and nothing is sent beside it.
 */
export const RESEND_SECONDS = 3600;
/**
 * The longest the gateway waits between two sendings of one thing: a day.
 * The wait doubles with each sending that no endpoint took. A requester
 * whose endpoints say nothing costs a pass the time of a delivery for each
 * sending, and is given that time less and less often.
 */
export const MAX_RESEND_SECONDS = 86_400;
/** The most that is kept for one requester until an endpoint of its own takes it. */
export const MAX_KEPT_FOR_ONE = 8;
/** The most that is kept for all the requesters of one agent. */
export const MAX_KEPT = 64;
/**
 * The most tasks of one requester that the agent has not ended. An agent
 * that asks for more in each task leaves each open, and one requester with
 * all the tasks an agent may have open closed the agent to everyone.
 */
export const MAX_OPEN_FOR_ONE = 16;
/** The most copies of one question whose answer goes on with its task: the last that were sent. */
export const MAX_QUESTION_COPIES = 8;
/**
 * How long a request that names no time of its own waits to be passed on:
 * a day. A packet of a session carries no `expires` (Layer 1, 12.1).
 */
export const MAX_WAITING_SECONDS = 86_400;
/** What an agent's parts are of, in a word to a requester about those that are left out. */
const ANSWER = "the agent's answer";
/** A2A, Section 5.4: the agent has no such task. */
const TASK_NOT_FOUND = -32001;

const SECOND = 1_000_000_000n;

/** A place in the agent's own naming, for an evidence item's `ref`: ASCII, whatever the agent wrote. */
const named = (id: string): string => encodeURIComponent(recordText(id));

/** Whether what a mind was to sign could not be made a record: nothing that trying again mends. */
const unsignable = (error: unknown): boolean =>
  error instanceof OipError && error.code === "invalid-record";

/** One pass of relaying for one bridged mind. */
export class Relay {
  readonly #mind: Mind;
  readonly #bridged: Bridged;
  readonly #edges: RelayEdges;
  readonly #agent: Agent;
  readonly #arrivals: Arrivals;
  readonly #tasks: Store<Followed>;
  readonly #questions: Store<Question>;
  readonly #contexts: Store<string>;
  readonly #answers: Store<Answer>;
  /** The tasks this pass was told of by the agent: they are not asked about again in it. */
  readonly #told = new Set<string>();
  /** The requests whose answer this pass has tried to bring: each is tried once in a pass. */
  readonly #tried = new Set<string>();
  /** Whether the agent could not be reached in this pass: it is not asked again in it. */
  #silent = false;
  readonly #did = {
    passed: [] as string[],
    ignored: [] as string[],
    receipts: [] as { id: string; outcome: string; about: string }[],
    sent: [] as { id: string; verb: string; to: string }[],
    failed: [] as { packet?: string; task?: string; message: string }[],
    untaken: [] as { request: string; to: string }[],
    lost: [] as { request: string; to: string }[],
  };
  /**
   * The packets the outbox holds, by content ID, each with the minds it has
   * not reached: read when first asked for, and again after the outbox has
   * tried them.
   */
  #queued: Map<string, Set<string>> | undefined;

  /**
   * @param opened - The bridged mind, open. The caller closes it.
   * @param bridged - What the gateway's directory records of the agent.
   */
  constructor(opened: Opened, bridged: Bridged, edges: RelayEdges) {
    this.#mind = opened.mind;
    this.#bridged = bridged;
    this.#edges = edges;
    this.#agent = {
      ask: edges.ask,
      interface: bridged.interface,
      ...(bridged.extension ? { extensions: [OIP_EXTENSION] } : {}),
    };
    const dir = opened.home.dir;
    this.#arrivals = new Arrivals(opened, dir, edges.clock);
    this.#tasks = new Store(join(dir, "tasks"));
    this.#questions = new Store(join(dir, "questions"));
    this.#contexts = new Store(join(dir, "contexts"));
    this.#answers = new Store(join(dir, "answers"));
  }

  /**
   * Reads the mailbox, passes on what is asked of the agent, follows the
   * tasks that are open, and last brings what an earlier pass could not.
   *
   * What no endpoint of a requester took comes last, in the time that is
   * left. Waiting on a requester's endpoints is no agent's work, and a
   * requester whose endpoints say nothing would else have a pass's time
   * before anyone who asks.
   */
  async pass(): Promise<Relayed> {
    const spent = (): boolean => this.#edges.spent?.() === true;
    const waiting = await this.#arrivals.waiting();
    // Oldest first, but for a requester that has not taken what it was sent: each thing sent
    // to endpoints that say nothing costs a pass the time of a delivery, and whoever named
    // those endpoints is the one that waits for it. What such a requester asks stands behind
    // what the others ask, from the moment something of its own is kept.
    const behind: KeptPacket[] = [];
    for (const kept of waiting) {
      if (spent()) break;
      if (this.#kept().includes(kept.from)) {
        behind.push(kept);
        continue;
      }
      await this.#attempt({ packet: kept.id }, () => this.#handle(kept));
    }
    for (const kept of behind) {
      if (spent()) break;
      await this.#attempt({ packet: kept.id }, () => this.#handle(kept));
    }
    // The tasks the agent may have more to say of, and what was not sent yet.
    for (const { key, value } of this.#tasks.all()) {
      if (spent()) break;
      if (this.#told.has(key) || value.sent !== undefined) continue;
      await this.#attempt({ task: key }, () => this.#follow(key, value));
    }
    for (const { key, value } of this.#answers.all()) {
      if (spent()) break;
      if (value.sent !== undefined || this.#tried.has(key)) continue;
      await this.#attempt({ packet: key }, () => this.#bring(key, value));
    }
    // What the outbox holds is tried by the outbox, which says what became of each packet.
    if (!spent()) {
      await this.#attempt({}, async () => {
        const tried = await this.#arrivals.retry(spent);
        // What it holds now is read afresh.
        this.#queued = undefined;
        for (const one of tried) await this.#retried(one);
      });
    }
    // And what no endpoint took before is sent anew where its time has come: the one that was
    // sent longest ago first.
    const again = [
      ...this.#answers.all().map(({ key, value }) => ({ answer: key, value })),
      ...this.#tasks.all().map(({ key, value }) => ({ task: key, value })),
    ]
      .filter(({ value }) => value.sent !== undefined)
      // By the moment, and not by its text: a time on a round second is written shorter.
      .map((kept) => ({ kept, at: parseTimestamp(kept.value.sent?.at) ?? 0n }))
      .sort((a, b) => (a.at === b.at ? 0 : a.at < b.at ? -1 : 1))
      .map(({ kept }) => kept);
    for (const kept of again) {
      if (spent()) break;
      if ("answer" in kept) {
        const { answer, value } = kept;
        if (this.#tried.has(answer)) continue;
        await this.#attempt({ packet: answer }, () => this.#bring(answer, value));
      } else if (!this.#told.has(kept.task)) {
        const { task, value } = kept;
        await this.#attempt({ task }, () => this.#follow(task, value));
      }
    }
    const tasks = this.#tasks.all();
    const over = tasks.filter(({ value }) => hasEnded(value)).length;
    return {
      ...this.#did,
      open: tasks.length - over,
      kept: over + this.#answers.all().length,
    };
  }

  /**
   * Notes what became of a packet the outbox tried again. Where the
   * requester took it, what it carried is brought: the answer or the task
   * it was sent for is done with, and a question is asked. Where the outbox
   * holds it no more for a requester that did not take it, because it has
   * expired or the requester's endpoint now refuses it for what it is, what
   * it carried is sent anew when its time comes.
   */
  async #retried(tried: Retried): Promise<void> {
    const took = (requester: string): boolean =>
      tried.deliveries.some(({ to, stored }) => to === requester && stored);
    for (const { key, value } of this.#answers.all()) {
      const { sent, requester } = value;
      if (sent?.packet !== tried.id) continue;
      if (took(requester)) this.#answers.delete(key);
      else if (!(await this.#holds(tried.id, requester))) {
        this.#answers.put(key, { ...value, sent: withoutPacket(sent) });
      }
    }
    for (const { key, value } of this.#tasks.all()) {
      const { sent, requester, settled } = value;
      if (sent?.packet !== tried.id) continue;
      if (took(requester)) {
        // The question the agent asked, while the task is open, or its end with its Receipt:
        // the note of a question is let go when the task ends, so one that is here with a
        // Receipt is of the end.
        if (settled === undefined) this.#tasks.put(key, withoutSent(value));
        else this.#done(key, value, settled);
      } else if (!(await this.#holds(tried.id, requester))) {
        this.#tasks.put(key, { ...value, sent: withoutPacket(sent) });
      }
    }
  }

  /** Whether the outbox holds a packet for a mind it has not reached. */
  async #holds(packet: string, requester: string): Promise<boolean> {
    this.#queued ??= new Map(
      (await this.#mind.outbox()).map(({ id, to }) => [id, new Set(to.map(({ mind }) => mind))]),
    );
    return this.#queued.get(packet)?.has(requester) === true;
  }

  /**
   * Whether what was sent before, and not taken, is left alone for now: the
   * outbox holds the packet for the requester and tries it, or it was sent
   * too short a time ago. The time is an hour after the first sending that
   * was not taken, and twice as long after each one more, up to a day.
   */
  async #waits(sent: Untaken | undefined, requester: string): Promise<boolean> {
    if (sent === undefined) return false;
    if (sent.packet !== undefined && (await this.#holds(sent.packet, requester))) return true;
    const doubled = RESEND_SECONDS * 2 ** Math.min((sent.times ?? 1) - 1, 16);
    return this.#since(sent.at) < BigInt(Math.min(doubled, MAX_RESEND_SECONDS)) * SECOND;
  }

  /** What waits for an endpoint of its requester to take it: each by the mind it is for. */
  #kept(): string[] {
    return [...this.#answers.all(), ...this.#tasks.all()]
      .filter(({ value }) => value.sent !== undefined)
      .map(({ value }) => value.requester);
  }

  /**
   * Whether one thing more may be kept for a requester: the gateway keeps
   * so much for one requester, and so much for one agent. Each thing kept
   * costs a pass the time of a delivery when it is sent again, and it is
   * the requester that named endpoints which take nothing.
   */
  #room(requester: string): boolean {
    const kept = this.#kept();
    return (
      kept.length < MAX_KEPT && kept.filter((mind) => mind === requester).length < MAX_KEPT_FOR_ONE
    );
  }

  /** How a thing was sent that no endpoint took: counted with the times before it. */
  #missed(before: Untaken | undefined, posted: Posted): Untaken {
    return {
      ...(posted.queued ? { packet: posted.id } : {}),
      at: formatTimestamp(this.#edges.clock.now()),
      times: (before?.times ?? (before === undefined ? 0 : 1)) + 1,
    };
  }

  /**
   * Whether the pass lost its hold of the mind's directory while it
   * waited, and says so if it did. What it waited for is then the new
   * holder's to deal with: a second Receipt, or a second answer, written by
   * a process that had stood still would stand beside the first.
   */
  #lostDuring(about: { packet?: string; task?: string }): boolean {
    if (this.#edges.lost?.() !== true) return false;
    this.#did.failed.push({
      ...about,
      message:
        "the pass lost its hold of the mind's directory while it waited: " +
        "it writes, signs and sends nothing more, and what the pass that took over does stands",
    });
    return true;
  }

  /** Does one piece of a pass. What stops it is noted, and the pass goes on: the next tries it again. */
  async #attempt(about: { packet?: string; task?: string }, piece: () => Promise<void>) {
    try {
      await piece();
    } catch (error) {
      this.#did.failed.push({
        ...about,
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }

  /** How long ago a moment was, as the relay's clock has it. What is no moment was never. */
  #since(moment: string): bigint {
    const then = parseTimestamp(moment);
    return then === undefined ? 0n : this.#edges.clock.now() - then;
  }

  /** Sends a packet from the bridged mind about a request, and notes it. */
  async #send(
    about: Pick<Followed, "requester" | "request" | "session">,
    verb: string,
    content: readonly Content[],
    queue = true,
  ): Promise<Posted> {
    const { requester, request, session } = about;
    const [first = { mediaType: "text/plain", body: "" }, ...more] = content;
    let message: Message = {
      to: [requester],
      verb,
      content: more.length === 0 ? first : { parts: [first, ...more] },
      replyTo: request,
    };
    // Layer 0, 3.1: a context is a session. What is said of a request of a session is said in it,
    // to everyone in it (Layer 1, 14.3), if the mind holds the session still and it is one of
    // few minds. In any other case the requester is answered, and nobody else.
    const within = await answeredIn(this.#mind, session);
    if (within !== undefined) message = { ...message, ...within };
    // What is said once is tried once: the outbox keeps nothing of it to try again.
    const sent = await this.#mind.send(queue ? message : { ...message, queue: false });
    this.#did.sent.push({ id: sent.id, verb, to: requester });
    // `Mind.send` does not throw where no endpoint took the packet: it says so of each
    // recipient, and whether its outbox holds the packet for that recipient. What another
    // participant of a session took, the requester has not.
    const mine = sent.deliveries.filter(({ to }) => to === requester);
    return {
      id: sent.id,
      taken: mine.some(({ stored }) => stored),
      queued: mine.some(({ queued }) => queued === true),
    };
  }

  /**
   * Tells a requester, in the gateway's own words, what the agent cannot be
   * asked or will not say. What is told is kept until an endpoint of the
   * requester takes it, as an answer is.
   *
   * @param keep - `false` for what is said to a requester because too much
   *   is kept for it already: that is said once.
   */
  async #tell(
    about: Pick<Followed, "requester" | "request" | "session">,
    words: string,
    keep = true,
  ): Promise<void> {
    const { requester, request, session } = about;
    const content: Content[] = [{ mediaType: "text/plain", body: words }];
    if (!keep) {
      const { taken } = await this.#send(about, "error", content, false);
      if (!taken) this.#did.lost.push({ request, to: requester });
      return;
    }
    await this.#say({
      requester,
      request,
      ...(session === undefined ? {} : { session }),
      since: formatTimestamp(this.#edges.clock.now()),
      verb: "error",
      content,
    });
  }

  /**
   * Says to a requester what it is to be told of its request. It is written
   * down before it is sent, and stays until an endpoint of the requester
   * has taken it.
   */
  async #say(answer: Answer): Promise<void> {
    this.#answers.put(answer.request, answer);
    await this.#bring(answer.request, answer);
  }

  /**
   * Sends what is the agent's. Where no packet can be made of it, the
   * requester is told so in the gateway's own words, with whatever of the
   * gateway's own was to go with it: trying again would not mend it.
   *
   * @param own - What of the content is the gateway's own: a Receipt, say.
   */
  async #carry(
    about: Pick<Followed, "requester" | "request" | "session">,
    verb: string,
    content: readonly Content[],
    own: readonly Content[] = [],
  ): Promise<Posted> {
    try {
      return await this.#send(about, verb, [...content, ...own]);
    } catch (error) {
      if (!unsignable(error)) throw error;
      const words =
        `The agent at ${this.#bridged.origin} answered, and the gateway cannot carry its answer: ` +
        "it is nothing a packet holds.";
      return this.#send(about, own.length === 0 ? "error" : verb, [
        { mediaType: "text/plain", body: words },
        ...own,
      ]);
    }
  }

  /** Whether a request that waits has waited as long as it may. */
  #expired({ packet, time }: KeptPacket): boolean {
    const expires = packet.expires === undefined ? undefined : parseTimestamp(packet.expires);
    // The time its sender gave it, with the allowance a receiver makes for two clocks (12.4).
    if (expires !== undefined) return this.#edges.clock.now() > expires + CLOCK_SKEW;
    return this.#since(time) > BigInt(MAX_WAITING_SECONDS) * SECOND;
  }

  /** Brings a requester what it is to be told of its request, and is done with it once an endpoint took it. */
  async #bring(request: string, answer: Answer): Promise<void> {
    // The agent has answered: the packet is not sent to it again, whatever stopped an earlier pass.
    this.#arrivals.done(request);
    this.#tried.add(request);
    if (this.#since(answer.since) > BigInt(MAX_FOLLOWED_SECONDS) * SECOND) {
      // What could not be brought in thirty days is brought no more, and is said to be lost:
      // it is not let go with nothing said of it.
      this.#answers.delete(request);
      this.#did.lost.push({ request, to: answer.requester });
      return;
    }
    if (await this.#waits(answer.sent, answer.requester)) return;
    const posted = await this.#carry(answer, answer.verb ?? "inform", answer.content);
    if (this.#lostDuring({ packet: request })) return;
    if (posted.taken) {
      this.#answers.delete(request);
      return;
    }
    // No endpoint of the requester took it. It is kept, and brought again: by the outbox while
    // the outbox holds the packet, and by a later pass after that. So much is kept, and no more.
    const about = { request, to: answer.requester };
    if (answer.sent !== undefined || this.#room(answer.requester)) {
      this.#answers.put(request, { ...answer, sent: this.#missed(answer.sent, posted) });
      this.#did.untaken.push(about);
    } else {
      this.#answers.delete(request);
      this.#did.lost.push(about);
    }
  }

  /** Deals with one packet that reached the bridged mind. */
  async #handle(kept: KeptPacket): Promise<void> {
    const { packet, id, from } = kept;
    const { session } = packet;
    const about = { requester: from, request: id, ...(session === undefined ? {} : { session }) };
    const asked = packet.replyTo === undefined ? undefined : this.#questions.get(packet.replyTo);
    // An answer goes on with a task only if it is from the mind that the task is for.
    const question = asked?.requester === from ? asked : undefined;
    // Layer 0, 3.1: a `request` is a message to the agent. So is the answer to what the agent asked.
    if (packet.purpose.verb !== "request" && question === undefined) {
      this.#did.ignored.push(id);
      this.#arrivals.done(id);
      return;
    }
    if (this.#expired(kept)) {
      // Its sender has stopped waiting, and the agent is not asked for what nobody waits for.
      await this.#tell(
        about,
        `The gateway could not pass this request on to the agent at ${this.#bridged.origin} ` +
          "before it expired. The agent was not asked.",
      );
      this.#arrivals.done(id);
      return;
    }
    if (
      question === undefined &&
      this.#kept().filter((mind) => mind === from).length >= MAX_KEPT_FOR_ONE
    ) {
      // What this requester was sent before waits for an endpoint of its own to take it. The
      // agent is not asked for more that could not be brought, and this is said once.
      await this.#tell(
        about,
        "The gateway holds what it could not bring you before: no endpoint of yours has taken " +
          `it. The agent at ${this.#bridged.origin} was not asked. Ask again once your endpoints take what they are sent.`,
        false,
      );
      this.#arrivals.done(id);
      return;
    }
    // The tasks the agent has not ended. One whose end waits to be brought is the requester's
    // to take, and keeps nobody else from asking.
    const unended = this.#tasks.all().filter(({ value }) => !hasEnded(value));
    if (
      question === undefined &&
      unended.filter(({ value }) => value.requester === from).length >= MAX_OPEN_FOR_ONE
    ) {
      // One requester has so many tasks open with an agent, and no more: an agent that asks
      // for more in each leaves each open, and they are the requester's to answer or to let
      // end. This is said once.
      await this.#tell(
        about,
        `The agent at ${this.#bridged.origin} has as many tasks open for you as this gateway follows for one requester. It was not asked. Answer what it asked in those, or ask again when one has ended.`,
        false,
      );
      this.#arrivals.done(id);
      return;
    }
    const open = unended.length;
    if (question === undefined && open >= MAX_OPEN_TASKS) {
      await this.#tell(
        about,
        "The gateway follows as many tasks of this agent as it can. Ask again later.",
      );
      this.#arrivals.done(id);
      return;
    }
    // The agent did not answer a moment ago: this packet waits for the next pass.
    if (this.#silent) return;
    // A context is one requester's: two minds that name one session do not share what the agent keeps.
    const context = session === undefined ? undefined : JSON.stringify([from, session]);
    const contextId =
      question?.contextId ?? (context === undefined ? undefined : this.#contexts.get(context));
    const message: A2aMessage = {
      // The packet's own ID: an agent that is sent it twice can tell.
      messageId: id,
      role: "ROLE_USER",
      parts: [
        ...partsOf(packet.content),
        // Layer 0, 3.3: the whole packet, signed, for an agent that declares the extension.
        ...(this.#bridged.extension
          ? [{ data: packet as unknown, mediaType: OIP_MEDIA_TYPE }]
          : []),
      ],
      ...(contextId === undefined ? {} : { contextId }),
      ...(question === undefined ? {} : { taskId: question.taskId }),
    };
    let answered: Answered;
    try {
      answered = await sendMessage(this.#agent, message, ACCEPTED);
    } catch (error) {
      if (this.#lostDuring({ packet: id })) return;
      if (!(error instanceof A2aError)) {
        // The agent could not be reached. It is not asked again in this pass, for this packet
        // or for any other: each would wait as long for nothing.
        this.#silent = true;
        throw error;
      }
      // The requester is told that the agent did not take it, in the gateway's own words.
      await this.#tell(about, `The gateway could not pass this on: ${error.message}.`);
      this.#arrivals.done(id);
      return;
    }
    // A process that stood still while the agent was asked may have lost the mind's directory
    // to another, which has asked the agent itself by now: nothing is written of this answer.
    if (this.#lostDuring({ packet: id })) return;
    const answer = "task" in answered ? answered.task : answered.message;
    if (context !== undefined && answer.contextId !== undefined) {
      // What the agent calls this session's context is kept for the next packet of it.
      this.#contexts.put(context, answer.contextId);
    }
    if ("message" in answered) {
      const { content, left } = await gather(
        answered.message.parts.map((part) => ({ part, ref: "" })),
      );
      const said: Answer = {
        ...about,
        since: formatTimestamp(this.#edges.clock.now()),
        verb: "inform",
        content: [...content, ...leftOut(left, ANSWER)],
      };
      // The agent has answered. What it said is written down before the packet is done with:
      // from here on the packet is not sent to the agent again, and its answer is not lost.
      this.#answers.put(id, said);
      this.#arrivals.done(id);
      this.#finishQuestion(packet.replyTo, question);
      this.#did.passed.push(id);
      await this.#bring(id, said);
      return;
    }
    const { task } = answered;
    const before = this.#tasks.get(task.id);
    if (before !== undefined && question === undefined && before.request !== id) {
      // The agent answered with a task that the gateway follows for another request. What
      // becomes of that task is said to whoever asked for it, and nothing here would ever be
      // said of this request: its sender is told now.
      await this.#tell(
        about,
        `The agent at ${this.#bridged.origin} answered this request with a task it took on for ` +
          "another. The gateway does not follow it for this one.",
      );
      this.#arrivals.done(id);
      this.#did.passed.push(id);
      return;
    }
    if (before !== undefined && (before.ended !== undefined || before.settled !== undefined)) {
      // The task had ended when the agent gave it for this message: a requester may answer a
      // question of a task whose end is written down and not yet brought. The task is not
      // followed anew. What it ended with would be gathered a second time, and a second
      // Receipt signed for one task. What was written down is brought as it stands.
      this.#arrivals.done(id);
      this.#finishQuestion(packet.replyTo, question);
      this.#did.passed.push(id);
      return;
    }
    const followed: Followed =
      before === undefined
        ? { ...about, since: formatTimestamp(this.#edges.clock.now()) }
        : // The agent was told more: what it says now is new, the state it had before too.
          {
            requester: before.requester,
            request: before.request,
            since: before.since,
            ...(before.session === undefined ? {} : { session: before.session }),
          };
    // The task is followed, and the packet done with, before anything is said of it: what is
    // said is said again by the next pass if this one stops, and the agent is not asked twice.
    this.#tasks.put(task.id, followed);
    this.#told.add(task.id);
    this.#arrivals.done(id);
    this.#finishQuestion(packet.replyTo, question, before);
    this.#did.passed.push(id);
    await this.#attempt({ task: task.id }, () => this.#settle(task, followed));
  }

  /**
   * A question that was answered is no question any more, in whichever of
   * its copies it was answered.
   *
   * @param task - The task as it was kept when the answer came.
   */
  #finishQuestion(
    replyTo: string | undefined,
    question: Question | undefined,
    task: Followed | undefined = question === undefined
      ? undefined
      : this.#tasks.get(question.taskId),
  ): void {
    if (question === undefined || replyTo === undefined) return;
    for (const copy of [replyTo, task?.question, ...(task?.earlier ?? [])]) {
      if (copy !== undefined) this.#questions.delete(copy);
    }
  }

  /** Asks the agent where a task stands, and says what became of it. */
  async #follow(taskId: string, followed: Followed): Promise<void> {
    const old = this.#since(followed.since) > BigInt(MAX_FOLLOWED_SECONDS) * SECOND;
    if (followed.settled !== undefined) {
      // A Receipt was signed and the pass stopped: it is finished with that Receipt. One that
      // could not be brought in thirty days is brought no more.
      if (old) {
        this.#drop(taskId, followed);
        // Its Receipt is among the mind's records. That it was never brought is said.
        this.#did.lost.push({ request: followed.request, to: followed.requester });
      } else await this.#finish(taskId, followed, followed.settled);
      return;
    }
    if (followed.ended !== undefined) {
      // The task had ended and the pass stopped before a Receipt was signed: it is signed now,
      // for what the gateway saw then. The agent is not asked again, and its files not fetched again.
      await this.#sign(taskId, followed, followed.ended);
      return;
    }
    // The agent's name for the task, as a string of JSON in ASCII: whatever is in it, it is
    // text a record holds and nothing that reads as the gateway's words.
    const name = asciiJson(taskId);
    if (old) {
      await this.#tell(
        followed,
        `The gateway no longer follows task ${name} of the agent at ${this.#bridged.origin}: ` +
          "the agent reported no end of it in thirty days. The gateway does not know what became of it.",
      );
      this.#drop(taskId, followed);
      return;
    }
    // The agent did not answer a moment ago: the task waits for the next pass.
    if (this.#silent) return;
    let task: Task;
    try {
      task = await getTask(this.#agent, taskId);
    } catch (error) {
      if (this.#lostDuring({ task: taskId })) return;
      if (error instanceof A2aError && error.code === TASK_NOT_FOUND) {
        await this.#tell(
          followed,
          `The agent at ${this.#bridged.origin} no longer knows task ${name}. ` +
            "The gateway does not know what became of it.",
        );
        this.#drop(taskId, followed);
        return;
      }
      if (!(error instanceof A2aError)) this.#silent = true;
      throw error;
    }
    if (this.#lostDuring({ task: taskId })) return;
    await this.#settle(task, followed);
  }

  /** Says in OIP what a task's state maps to, once for each state, and follows the task while it is open. */
  async #settle(task: Task, followed: Followed): Promise<void> {
    const said = saidOf(task.state);
    const state = task.state ?? "";
    // Nothing is said of a task that is at work, or in a state the gateway does not know, and
    // nothing twice of one that waits for its requester. It is followed on.
    if (said.as === "nothing") return;
    if (followed.acted === state) {
      // A question that no endpoint of the requester took is another matter: it is asked
      // again, when its time has come, until one takes it.
      const unasked =
        said.as === "packet" && said.verb === "request" && followed.sent !== undefined;
      if (!unasked || (await this.#waits(followed.sent, followed.requester))) return;
    }
    // What the agent says with the state: its words, and whatever else it gives. A sign-in is a URL.
    const words = (task.said?.parts ?? []).map((part, index) => ({
      part,
      ref: `a2a:task/${named(task.id)}/status/part/${String(index)}`,
    }));
    if (said.as === "packet") {
      const { content, left } = await gather(words);
      const body =
        said.verb === "decline"
          ? "The agent declined the request."
          : "The agent needs more before it can go on.";
      const saying: readonly Content[] =
        content.length === 0
          ? [{ mediaType: "text/plain", body }]
          : [...content, ...leftOut(left, ANSWER)];
      const { requester, request, session } = followed;
      if (said.verb !== "request") {
        // The agent declined. The task is followed no more, and what the agent said is kept
        // for the requester until an endpoint of its own takes it.
        this.#answers.put(request, {
          requester,
          request,
          ...(session === undefined ? {} : { session }),
          since: formatTimestamp(this.#edges.clock.now()),
          verb: said.verb,
          content: saying,
        });
        this.#drop(task.id, followed);
        const kept = this.#answers.get(request);
        if (kept !== undefined) await this.#bring(request, kept);
        return;
      }
      const posted = await this.#carry(followed, said.verb, saying);
      if (this.#lostDuring({ task: task.id })) return;
      // The requester's reply to this packet goes on with the task. Where the same question is
      // asked again, because no endpoint took it, so does a reply to a packet it was sent in
      // before: an endpoint may have taken that one, and the answer to the post been lost. The
      // last few copies are kept so. Where the agent asks something new, what it asked before
      // is asked no more.
      const before = [
        ...(followed.earlier ?? []),
        ...(followed.question === undefined ? [] : [followed.question]),
      ];
      const earlier = followed.acted === state ? before.slice(-(MAX_QUESTION_COPIES - 1)) : [];
      for (const copy of before) {
        if (!earlier.includes(copy)) this.#questions.delete(copy);
      }
      this.#questions.put(posted.id, {
        taskId: task.id,
        requester,
        ...(task.contextId === undefined ? {} : { contextId: task.contextId }),
      });
      const asked = {
        ...withoutSent(followed),
        acted: state,
        question: posted.id,
        ...(earlier.length === 0 ? {} : { earlier }),
      };
      if (posted.taken) {
        this.#tasks.put(task.id, asked);
        return;
      }
      // No endpoint of the requester took the question. The task is followed on, and the
      // question is asked again, while so much is kept for the requester and no more.
      const about = { request, to: requester };
      if (followed.sent !== undefined || this.#room(requester)) {
        this.#tasks.put(task.id, { ...asked, sent: this.#missed(followed.sent, posted) });
        this.#did.untaken.push(about);
      } else {
        this.#tasks.put(task.id, asked);
        this.#did.lost.push(about);
      }
      return;
    }
    // The task has ended. What the agent said and delivered is gathered once, with its files
    // fetched once, and written down before anything is signed.
    const { content, evidence, left, leftAttested } = await gather(
      [
        ...words,
        ...task.artifacts.flatMap((artifact) =>
          artifact.parts.map((part, index) => ({
            part,
            ref: `a2a:task/${named(task.id)}/artifact/${named(artifact.artifactId)}/part/${String(index)}`,
          })),
        ),
      ],
      this.#edges.get,
    );
    // The agent's files were waited for: a process that stood still meanwhile signs nothing.
    if (this.#lostDuring({ task: task.id })) return;
    const ended: Ended = {
      outcome: said.outcome,
      reported: { fulfilled: "completed", broken: "failed", cancelled: "canceled" }[said.outcome],
      content: [...content, ...leftOut(left, ANSWER, leftAttested)],
      evidence,
    };
    // The note of a question that no endpoint took is let go: what is sent from here on is the
    // end. Kept, the end waited for as long as the outbox held the question, and the
    // requester's taking of the question was then taken for its taking of the end.
    const known = { ...withoutSent(followed), ended };
    this.#tasks.put(task.id, known);
    await this.#sign(task.id, known, ended);
  }

  /** Signs the Receipt of a task that ended: what the gateway observed, and no more (Layer 0, 1.4). */
  async #sign(taskId: string, followed: Followed, ended: Ended): Promise<void> {
    // The name of the task is the agent's. It is quoted as a string of JSON in ASCII, which no
    // text can end early or dress up, so that it does not read as words of the gateway. The
    // agent's own words are not in the statement at all: they are in the packet.
    const statement =
      `The gateway observed the A2A agent at ${this.#bridged.origin} report task ` +
      `${asciiJson(taskId)} as ${ended.reported}.`;
    let receipt: JsonObject;
    try {
      receipt = (await this.#mind.receipt({
        about: formatRecordRef(followed.requester, followed.request),
        outcome: ended.outcome,
        statement,
        ...(ended.evidence.length === 0 ? {} : { evidence: ended.evidence }),
      } as Parameters<Mind["receipt"]>[0])) as unknown as JsonObject;
    } catch (error) {
      if (!unsignable(error)) throw error;
      // Nothing of an agent's should be able to keep a Receipt from being made. If something
      // does, the requester is told, and the task is not asked about for ever.
      await this.#tell(
        followed,
        `The agent at ${this.#bridged.origin} reported task ${asciiJson(taskId)} as ${ended.reported}, ` +
          "and the gateway could not make a Receipt of what it was shown.",
      );
      this.#drop(taskId, followed);
      return;
    }
    const settled: Settled = {
      receipt,
      outcome: ended.outcome,
      verb: ended.outcome === "fulfilled" ? "deliver" : "inform",
      content: ended.content,
    };
    // Written down before it leaves: a task has one Receipt, whatever stops the pass.
    this.#tasks.put(taskId, { ...followed, settled });
    await this.#finish(taskId, followed, settled);
  }

  /** Brings the Receipt of a task that ended to the requester, with what was delivered, and is done with the task. */
  async #finish(taskId: string, followed: Followed, settled: Settled): Promise<void> {
    const { receipt } = settled;
    // After a stop the mind holds its Receipt again, to judge by.
    this.#mind.hold(receipt);
    if (await this.#waits(followed.sent, followed.requester)) return;
    const posted = await this.#carry(followed, settled.verb, settled.content, [carried(receipt)]);
    if (this.#lostDuring({ task: taskId })) return;
    if (posted.taken) {
      this.#done(taskId, followed, settled);
      return;
    }
    // No endpoint of the requester took it: the task is kept with its Receipt, and its end is
    // brought again. The Receipt is the one that was signed, each time. So much is kept for a
    // requester and for an agent, and no more: beyond that the Receipt stays among the mind's
    // records, and the requester is not brought it again.
    const about = { request: followed.request, to: followed.requester };
    if (followed.sent !== undefined || this.#room(followed.requester)) {
      const sent = this.#missed(followed.sent, posted);
      this.#tasks.put(taskId, { ...followed, settled, sent });
      this.#did.untaken.push(about);
    } else {
      this.#drop(taskId, followed);
      this.#did.lost.push(about);
    }
  }

  /** A task whose end reached its requester: its Receipt is counted as brought, and it is followed no more. */
  #done(taskId: string, followed: Followed, settled: Settled): void {
    this.#did.receipts.push({
      id: contentId(settled.receipt),
      outcome: settled.outcome,
      about: followed.request,
    });
    this.#drop(taskId, followed);
  }

  /** Is done with a task: it is followed no more, and what it asked is no question any more. */
  #drop(taskId: string, followed: Followed): void {
    for (const copy of [followed.question, ...(followed.earlier ?? [])]) {
      if (copy !== undefined) this.#questions.delete(copy);
    }
    this.#tasks.delete(taskId);
  }
}
