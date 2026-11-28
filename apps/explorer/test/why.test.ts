// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { repoRoot } from "@oip/testkit";
import { describe, expect, it } from "vitest";

import { anchorOf, clauseOf, WHY } from "../src/oip/why.ts";
import { statusReason, toneOf } from "../src/ui/Feed.tsx";

describe("why the Explorer says what it says", () => {
  it("gives each thing a page shows a reason, with clauses the specifications have", () => {
    const reasons = Object.entries(WHY);
    expect(reasons.length).toBeGreaterThan(12);
    for (const [name, { says, clauses }] of reasons) {
      expect(says.length, name).toBeGreaterThan(40);
      expect(clauses.length, name).toBeGreaterThan(0);
      for (const clause of clauses) {
        expect(clause.id, name).toMatch(/^(?:core|L[012]) \d+(?:\.\d+)?$/u);
        expect(clause.summary.length, clause.id).toBeGreaterThan(10);
      }
    }
    // A name the specifications do not have is no clause.
    expect(clauseOf("L1 99.9")).toBeUndefined();
    expect(clauseOf("implementation limit")).toBeUndefined();
  });

  it("points at the section of the specification that each clause is in", () => {
    for (const { clauses } of Object.values(WHY)) {
      for (const { id, href, section } of clauses) {
        const [, file = "", fragment = ""] =
          /\/spec\/([a-z0-9-]+\.md)(#[a-z0-9-]+)$/u.exec(href) ?? [];
        const text = readFileSync(join(repoRoot, "spec", file), "utf8");
        const [, place = ""] = id.split(" ");
        const [number = ""] = place.split(".");
        // The heading is there, and its fragment is the one a page that shows the file gives it.
        expect(text, id).toContain(`\n## ${number}. ${section}\n`);
        expect(fragment, id).toBe(anchorOf(number, section));
      }
    }
    expect(anchorOf("2", "Mind addresses: the `did:oip` method")).toBe(
      "#2-mind-addresses-the-didoip-method",
    );
    expect(clauseOf("core 9.3")?.href).toBe(
      "https://github.com/wonderben-code/open-intelligence-protocol/blob/main/spec/core.md#9-time",
    );
  });

  it("names, for each thing, the clauses that ask for it: a reason beside the wrong thing would cite other clauses", () => {
    // Read against the specifications, clause by clause. A reason that is moved, or whose
    // clauses are another's, fails here.
    const asked: Record<keyof typeof WHY, readonly string[]> = {
      address: ["L1 2.2", "core 3.1"],
      // A key-controlled mind's events are signed as 4.3 asks, a collective's as 4.4 and 6.4 ask.
      log: ["L1 4.1", "L1 4.2", "L1 4.3", "core 5.2", "core 4.4"],
      collectiveLog: ["L1 4.1", "L1 4.2", "L1 4.4", "L1 6.4", "core 4.4"],
      standing: ["L1 3.10", "L1 6.1"],
      time: ["core 9.5", "core 9.4"],
      keys: ["L1 6.1", "L1 6.2", "L1 3.10", "L1 7.3", "core 9.3"],
      duplicity: ["L1 7.1", "L1 7.3"],
      // The document is 5.2. The state it is worked out from is 5.1.
      didDocument: ["L1 5.2", "L1 5.1"],
      location: ["L1 15.1", "L1 15.2"],
      profile: ["L1 16.1", "L1 16.4"],
      aliases: ["L1 5.3", "L0 4.2"],
      resolver: ["L1 17.1", "L1 17.2", "core 9.4"],
      feed: ["L1 10.1", "L1 10.3", "L1 13.1"],
      checkpoint: ["L1 10.5", "L1 10.6"],
      record: ["core 3.1", "L1 10.2"],
      countsFor: ["L2 2", "L2 7.1", "L2 7.2"],
      judged: ["L2 8.3", "core 9.7"],
      Intent: ["L2 8.1"],
      Offer: ["L2 8.2"],
      Commitment: ["L2 7.3", "L2 8.3"],
      Collective: ["L2 8.4", "L2 6.2"],
      // What a client checks of a listing is 18.4. What a result is, 18.3.
      listing: ["L1 18.4", "L1 18.3"],
    };
    expect(Object.keys(WHY).sort()).toStrictEqual(Object.keys(asked).sort());
    for (const [name, ids] of Object.entries(asked)) {
      expect(
        WHY[name as keyof typeof WHY].clauses.map(({ id }) => id),
        name,
      ).toStrictEqual(ids);
    }
    // No two things are explained in the same words.
    const said = Object.values(WHY).map(({ says }) => says);
    expect(new Set(said).size).toBe(said.length);
  });

  it("explains a status by the type of the record that has it, and by no other's", () => {
    for (const type of ["Intent", "Offer", "Commitment", "Collective"] as const) {
      expect(statusReason(type), type).toBe(WHY[type]);
    }
    // A record of a type that has no status has no reason for one, and neither has no type.
    for (const none of ["Receipt", "Participant", "Entry", "intent", "", undefined]) {
      expect(statusReason(none), String(none)).toBeUndefined();
    }
    // How a status reads at a glance: what went wrong is not the colour of what went well.
    expect(["open", "satisfied", "accepted", "fulfilled", "active"].map(toneOf)).toStrictEqual(
      Array.from({ length: 5 }, () => "good"),
    );
    expect(["broken", "disputed", "overdue"].map(toneOf)).toStrictEqual(["bad", "bad", "bad"]);
    expect(
      ["proposed", "expired", "withdrawn", "cancelled", "dissolved", "claimed-fulfilled", ""].map(
        toneOf,
      ),
    ).toStrictEqual(Array.from({ length: 7 }, () => "plain"));
  });
});
