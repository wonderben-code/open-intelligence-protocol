// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The records a verifier holds, as far as Layer 2 asks for them: what
 * supersedes a record, which Commitments resolve it, and which Receipts are
 * about it.
 */

import { contentId } from "@oip/core";
import { type DelegationContext, RecordSet, type RecordView } from "@oip/delegation";
import type { JudgedRecord, JudgeOptions } from "@oip/identity";
import { judging, type Validation } from "@oip/schema";

/** The records a verifier holds, as far as status (Layer 2, Section 8) asks for them. */
export interface WebRecords extends RecordView {
  /**
   * The records held whose `supersedes` names this content ID. Whether one
   * is by the same author, of the same type and signed is for the caller.
   */
  supersedersOf(id: string): readonly JudgedRecord[];
  /** The Commitments held that list this content ID in `resolves`. */
  resolversOf(id: string): readonly JudgedRecord[];
  /** The Receipts held whose `about` names this content ID. */
  receiptsAbout(id: string): readonly JudgedRecord[];
}

/** What a question of Layer 2 is asked with: the logs, the evidence and the records held. */
export interface WebContext extends DelegationContext {
  /** The records held: those delegation asks for, and those status asks for. */
  readonly records: WebRecords;
}

/**
 * The content ID a record-ref names (core 6.3). The mind before the slash is
 * a hint where to look, and takes no part in telling which record is meant.
 */
export function referenced(ref: unknown): string | undefined {
  return typeof ref === "string" ? ref.slice(ref.lastIndexOf("/") + 1) : undefined;
}

/**
 * Layer 2, Section 2: one record with the proofs of two copies of it. The
 * same record with other proofs is the same record (core 3.1), and each
 * proof stands on its own.
 */
export function withCopy(judged: JudgedRecord, copy: JudgedRecord): JudgedRecord {
  const known = new Set(judged.proofs.map((proof) => proof.digest));
  const more = copy.proofs.filter((proof) => !known.has(proof.digest));
  return more.length === 0 ? judged : { ...judged, proofs: [...judged.proofs, ...more] };
}

/**
 * Layer 2, Section 2: a record with the proofs of every copy the verifier
 * holds of it, the copy given among them.
 */
export function withHeld(judged: JudgedRecord, records: RecordView): JudgedRecord {
  return withHeldAs(judged, contentId(judged.record), records);
}

/**
 * As `withHeld`, for a caller that has worked out the record's content ID
 * already: working it out is most of what a status costs.
 */
export function withHeldAs(judged: JudgedRecord, id: string, records: RecordView): JudgedRecord {
  const held = records.record(id);
  return held === undefined ? judged : withCopy(judged, held);
}

function index(found: Map<string, Set<string>>, by: string | undefined, id: string): void {
  if (by === undefined) return;
  const ids = found.get(by) ?? new Set<string>();
  ids.add(id);
  found.set(by, ids);
}

/**
 * Records held in memory, each judged once when it is given, and found by
 * what they refer to. It keeps what it is shown, as a `RecordSet` does: the
 * same record given again adds the proofs not seen before, and takes none
 * away.
 *
 * It does no I/O and reads no clock.
 */
export class WebRecordSet implements WebRecords {
  readonly #records: RecordSet;
  readonly #superseders = new Map<string, Set<string>>();
  readonly #resolvers = new Map<string, Set<string>>();
  readonly #receipts = new Map<string, Set<string>>();

  /** @param options - What records are judged with: see `judgeRecord`. */
  constructor(options?: JudgeOptions) {
    this.#records = new RecordSet(options);
  }

  /**
   * Holds a record.
   *
   * @returns The record's content ID, or why the record is not held.
   */
  add(record: unknown): Validation<string> {
    // What a record names is listed each time it is taken in, so that a listing that was
    // cut short is made good by taking the record in again (ADR-0010).
    return judging(() => this.#add(record));
  }

  #add(record: unknown): Validation<string> {
    const added = this.#records.add(record);
    if (!added.ok) return added;
    const id = added.value;
    const held = this.#records.record(id)?.record as
      | {
          readonly type: string;
          readonly supersedes?: unknown;
          readonly resolves?: unknown;
          readonly about?: unknown;
        }
      | undefined;
    index(this.#superseders, referenced(held?.supersedes), id);
    if (held?.type === "Commitment" && Array.isArray(held.resolves)) {
      for (const ref of held.resolves as readonly unknown[]) {
        index(this.#resolvers, referenced(ref), id);
      }
    }
    if (held?.type === "Receipt") index(this.#receipts, referenced(held.about), id);
    return added;
  }

  /** The record with this content ID, with every proof on it that verified, if one is held. */
  record(id: string): JudgedRecord | undefined {
    return this.#records.record(id);
  }

  /** Layer 1, 11.5: the `Revocation` records held whose `revokes` names this content ID. */
  revocationsOf(id: string): readonly JudgedRecord[] {
    return this.#records.revocationsOf(id);
  }

  /** Layer 2, 6.2: the `Collective` records held whose `author` is this mind. */
  chartersOf(mind: string): readonly JudgedRecord[] {
    return this.#records.chartersOf(mind);
  }

  /** The records held whose `supersedes` names this content ID. */
  supersedersOf(id: string): readonly JudgedRecord[] {
    return this.#listed(this.#superseders.get(id));
  }

  /** The Commitments held that list this content ID in `resolves`. */
  resolversOf(id: string): readonly JudgedRecord[] {
    return this.#listed(this.#resolvers.get(id));
  }

  /** The Receipts held whose `about` names this content ID. */
  receiptsAbout(id: string): readonly JudgedRecord[] {
    return this.#listed(this.#receipts.get(id));
  }

  #listed(ids: ReadonlySet<string> | undefined): JudgedRecord[] {
    // What is indexed is held: nothing is ever taken out.
    return [...(ids ?? [])]
      .map((id) => this.#records.record(id))
      .filter((judged) => judged !== undefined);
  }
}
