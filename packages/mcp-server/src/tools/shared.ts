// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** What the tools share: how a record is named, shown and sent on. */

import { carried, type Delivery, type Mind, TransportError } from "@oip/client";
import { contentId, type JsonObject, type JsonValue, OipError } from "@oip/core";
import { type Opened, UsageError } from "@oip/local";
import { validateRecordOfType } from "@oip/schema";

import { MAX_LABEL } from "../question.ts";
import { type Room, shown, untrusted } from "../untrusted.ts";

/**
 * A record this mind holds, by its content ID.
 *
 * A tool never reads a record from a file: an assistant that could name a
 * file could be talked into sending one.
 *
 * @param what - What the record is to the tool, for the message: "the offer".
 * @throws UsageError if the mind holds no such record.
 */
export function held(opened: Opened, id: string, what: string): JsonObject {
  const record = opened.mind.records().find((one) => contentId(one) === id);
  if (record === undefined) {
    throw new UsageError(
      `the mind holds no record ${id} for ${what}. It holds what it signed, what oip_inbox received and what oip_find found`,
    );
  }
  return record as unknown as JsonObject;
}

/** A record without its proofs and its version: what it says, and no signature to read past. */
export function saying(record: object): JsonObject {
  const said: Record<string, JsonValue> = {};
  for (const [name, value] of Object.entries(record)) {
    if (name === "proof" || name === "oip") continue;
    // Defined, and not assigned: a member named `__proto__` stays a member.
    Object.defineProperty(said, name, {
      value: value as JsonValue,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return said;
}

/** The roles the protocol defines (Layer 2, 5.1). Any other is the text of whoever wrote the record. */
const ROLES = new Set(["debtor", "creditor", "witness"]);

/**
 * Whom a Commitment binds now: each party, and whether a signature on it
 * counts for that party.
 *
 * A role the protocol defines is given as it is. Any other is the words of
 * whoever wrote the record, and is under `untrusted`, beside what the
 * server found out: who is bound.
 *
 * The logs of the minds the record names are fetched once for all the
 * parties, and not once for each.
 *
 * @param within - The room of the result this is part of: the roles share it
 *   with whatever else of other minds' words the result has.
 */
export async function binding(mind: Mind, record: JsonObject, within: Room): Promise<JsonObject[]> {
  const commitment = validateRecordOfType("Commitment", record);
  if (!commitment.ok) return [];
  const { parties } = commitment.value;
  const bound = await mind.countsForEach(
    record,
    parties.map((party) => party.mind),
  );
  return parties.map((party, at) => ({
    mind: party.mind,
    ...(ROLES.has(party.role)
      ? { role: party.role }
      : {
          role: "one its writer made up, under `untrusted`",
          // As long as the question shows one, and no longer: a role is a label.
          ...untrusted({ role: shown(party.role, MAX_LABEL) }, within),
        }),
    bound: bound[at] === true,
  }));
}

/** What became of a packet for one recipient, as a result says it. */
export function delivered(delivery: Delivery): JsonObject {
  const { to, stored, sealed, queued, failure } = delivery;
  return {
    to,
    delivered: stored,
    sealed,
    ...(queued === true ? { waiting: "kept, and tried again later, when oip_inbox reads" } : {}),
    ...(failure === undefined ? {} : { failure }),
  };
}

/**
 * Why something failed that came after a signature, as a result says it.
 * What is signed is signed: the tool says so, and says what did not follow.
 */
export function failureOf(error: unknown): string {
  if (error instanceof OipError) return error.code;
  if (error instanceof TransportError) return error.failure;
  throw error;
}

/**
 * Does with a signed record what the call asked: puts it on the mind's
 * feed, and sends it to the minds named.
 *
 * It does not throw for a service that could not be reached: the record
 * is signed by then, and the assistant must be told its ID whatever else
 * failed.
 *
 * @param verb - The verb of the packet that carries it.
 */
export async function share(
  mind: Mind,
  record: object,
  to: { readonly publish: boolean; readonly sendTo: readonly string[]; readonly verb: string },
): Promise<JsonObject> {
  const said: Record<string, JsonValue> = {};
  if (to.publish) {
    try {
      const entry = await mind.publishRecord(record);
      said["published"] = true;
      said["feedPosition"] = entry.seq;
      const missed = mind.publications.filter(({ taken }) => !taken);
      if (missed.length > 0) {
        said["servicesThatDidNotTakeIt"] = missed.map(({ service, origin, failure }) => ({
          service,
          origin,
          ...(failure === undefined ? {} : { failure }),
        }));
      }
    } catch (error) {
      said["published"] = false;
      said["publishFailure"] = failureOf(error);
    }
  }
  if (to.sendTo.length > 0) {
    try {
      const sent = await mind.send({ to: to.sendTo, verb: to.verb, content: carried(record) });
      said["packet"] = sent.id;
      said["deliveries"] = sent.deliveries.map((delivery) => delivered(delivery));
    } catch (error) {
      said["sendFailure"] = failureOf(error);
    }
  }
  return said;
}
