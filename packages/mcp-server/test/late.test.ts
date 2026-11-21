// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * An answer that comes late. The test moves the clock forward and never
 * back, so it has a network of its own: the services of a place count
 * their requests by the clock.
 */

import type { JsonObject } from "@oip/core";
import { clause } from "@oip/testkit";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { ANSWER_SECONDS } from "../src/confirm.ts";
import type { Work } from "../src/index.ts";
import { Place } from "./harness.ts";
import { connect } from "./host.ts";

let place: Place;
let bob: string;
let adas: Work;

beforeAll(async () => {
  place = await new Place().start();
  await place.make("ada", { name: "Ada" }, "person");
  bob = await place.make("bob", { name: "Bob" });
  adas = place.work("ada");
});
afterAll(async () => {
  vi.useRealTimers();
  await place.close();
});

/** A call that came back asking for the person. */
interface Asking {
  readonly inputRequests: Record<string, unknown>;
  readonly requestState: string;
}

describe("a question that was put to the person", () => {
  it(`${clause("L0 2.2")} stands for ten minutes: a yes that comes later signs nothing`, async () => {
    const given: JsonObject = {
      debtors: [bob],
      creditors: ["me"],
      promise: "A chapter proofread",
      price: { amount: "25", currency: "USD" },
    };
    const host = await connect("modern", adas, {
      answer: () => ({ action: "decline" }),
      manual: true,
    });
    const round = async (more: object = {}): Promise<Asking | { structuredContent: JsonObject }> =>
      (await host.client.callTool(
        { name: "oip_commit", arguments: given, ...more },
        { allowInputRequired: true },
      )) as unknown as Asking | { structuredContent: JsonObject };
    const yes = { confirm: { action: "accept", content: { sign: true } } };
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const asked = await round();
      if (!("requestState" in asked)) throw new Error("the person was not asked");
      // Just within the time, the state is the server's own still: the call reaches the tool.
      vi.setSystemTime(Date.now() + (ANSWER_SECONDS - 20) * 1000);
      const other = await round({
        inputResponses: yes,
        requestState: asked.requestState,
        arguments: { ...given, promise: "Another promise" },
      });
      // (A yes to other terms: the tool asks about those.)
      expect("requestState" in other).toBe(true);
      // After it, the state is refused before any tool sees the call.
      vi.setSystemTime(Date.now() + 40 * 1000);
      const late = await round({ inputResponses: yes, requestState: asked.requestState }).then(
        (result) => ("structuredContent" in result ? result.structuredContent : "asked again"),
        () => "refused",
      );
      expect(late).toBe("refused");
    } finally {
      await host.close();
    }
  });
});
