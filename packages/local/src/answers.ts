// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Whom a gateway's mind answers, where a request came in a session.
 *
 * What is said of a request of a session is said in it, to everyone in it
 * (Layer 1, 14.3). A session is whatever whoever opened it wrote: a
 * `Session` record is unsigned (14.1), and names up to sixty-four other
 * minds, with or without their leave. A gateway that answered in every
 * session it was asked in would send a packet of the bridged mind's to
 * sixty-four minds of a stranger's choosing for each request, and wait on
 * the endpoints of each.
 */

import { DEFAULT_EXPIRES_IN, type Mind } from "@oip/client";

/** The most other participants of a session in which a gateway answers. */
export const MAX_SESSION_OTHERS = 8;

/** What a gateway's answer in a session has besides what any answer has. */
export interface InSession {
  /** Everyone in the session but the mind that answers. */
  readonly to: readonly string[];
  /** The session. */
  readonly session: string;
  /**
   * For how many seconds the answer may be delivered: as long as one
   * outside a session. A packet of a session states no time by itself,
   * and one that does not arrive is then kept for days.
   */
  readonly expiresIn: number;
}

/**
 * How a gateway's mind answers in the session a request came in, or
 * `undefined` where it answers whoever asked, and nobody else: the request
 * came in no session, the mind holds the session no longer, or the session
 * has more than `MAX_SESSION_OTHERS` other participants.
 *
 * @param mind - The mind that answers.
 * @param session - The session the request names, if it names one.
 */
export async function answeredIn(
  mind: Mind,
  session: string | undefined,
): Promise<InSession | undefined> {
  if (session === undefined) return undefined;
  const held = (await mind.sessions()).find((view) => view.id === session);
  if (held === undefined) return undefined;
  const others = held.session.participants.filter((other) => other !== mind.address);
  if (others.length > MAX_SESSION_OTHERS) return undefined;
  return { to: others, session, expiresIn: DEFAULT_EXPIRES_IN };
}
