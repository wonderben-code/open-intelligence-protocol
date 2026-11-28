// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { contentId, formatRecordRef, MEDIA_TYPE, proofDigest } from "@oip/core";
import type { Delegation } from "@oip/schema";
import { clause } from "@oip/testkit";
import { at, T } from "@oip/testkit/minds";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { carried, Lookup, Mind, Reader } from "../src/index.ts";
import { freshKeystore, refusal } from "./helpers.ts";
import { World } from "./world.ts";

const A = "https://resolver-a.example";
const HOME = "https://host.example";

let world: World;
beforeEach(() => {
  world = new World(1000);
  world.resolver(A);
  world.host(HOME);
});
afterEach(() => {
  world.close();
});

/** A mind of a kind, at the home, which has said where it takes packets. */
async function mindOf(kind: string) {
  const made = await freshKeystore(world, [A]);
  const mind = await Mind.create(made.options, { kind, homes: [HOME] });
  await mind.publishLocation();
  return { ...made, mind };
}

/** The four of the papers' scenario: Amina and her assistant, Lexis Ltd and its agent. */
async function cast() {
  const amina = (await mindOf("human")).mind;
  const assistant = (await mindOf("agent")).mind;
  const firm = await mindOf("institution");
  const agent = (await mindOf("agent")).mind;
  // Time passes between a mind's making and what it signs. A resolver first sees each thing
  // at a moment of its own, and a proof first seen at the moment its signer was made, to
  // the nanosecond, would be older than its signer.
  world.clock.at = at(1010);
  return { amina, assistant, lexis: firm.mind, agent };
}

const ref = (mind: Mind, record: object): string =>
  formatRecordRef(mind.address, contentId(record));

/** Brings records from one mind to another in a sealed packet. The other reads its mailbox, and holds them. */
async function pass(from: Mind, to: Mind, ...records: object[]): Promise<void> {
  const [first, ...rest] = records.map((record) => carried(record));
  const sent = await from.send({
    to: [to.address],
    verb: "inform",
    content:
      first !== undefined && rest.length === 0 ? first : { parts: [first, ...rest] as never },
  });
  expect(sent.deliveries.map((delivery) => delivery.stored)).toStrictEqual([true]);
  const inbox = await to.receive();
  expect(inbox.refused).toStrictEqual([]);
  expect(inbox.received.map((received) => received.id)).toStrictEqual([sent.id]);
}

const FAR = T(5_000_000);

/** What Lexis Ltd lets its agent commit it to: paid in US dollars, at most 500, and the agent no party. */
const mandateOf = (lexis: Mind, agent: Mind): Promise<Delegation> =>
  lexis.delegate({
    delegate: agent.address,
    command: "/oip/sign/Commitment",
    policy: [
      ["==", ".terms.price.currency", "USD"],
      ["<=", ".terms.price.amount", "500"],
      ["==", ".terms.price.payee", lexis.address],
      ["all", ".parties", ["!=", ".mind", agent.address]],
    ],
    expires: FAR,
  });

/** A translation, promised by Lexis Ltd to Amina, for a price she pays. */
const deal = (lexis: Mind, amina: Mind, amount: string, more: object = {}) => ({
  parties: [
    { mind: lexis.address, role: "debtor", required: true },
    { mind: amina.address, role: "creditor", required: true },
  ],
  promise: `Lexis Ltd will deliver an English translation of the lease; Amina will pay ${amount} USD on delivery.`,
  terms: {
    deadline: T(200_000),
    price: { amount, currency: "USD", payer: amina.address, payee: lexis.address },
  },
  ...more,
});

describe("the scenario of the papers, through the client", () => {
  it(`${clause("L2 7.1", "L2 7.3", "L2 8.1", "L2 8.3", "L1 11.4")} an Intent, an Offer and a Commitment an agent signs for its firm, accepted, fulfilled`, async () => {
    const { amina, lexis, agent } = await cast();
    // Lexis Ltd lets its agent make Offers and Commitments for it, within limits.
    const mandate = await mandateOf(lexis, agent);
    const offering = await lexis.delegate({
      delegate: agent.address,
      command: "/oip/sign/Offer",
      expires: FAR,
    });
    expect(mandate).toMatchObject({
      type: "Delegation",
      author: lexis.address,
      subject: lexis.address,
      delegate: agent.address,
    });
    await pass(lexis, agent, mandate, offering);

    // Amina says what she wants.
    const intent = await amina.intent({
      want: "A Swahili commercial lease translated into English.",
      constraints: { budget: { max: "150", currency: "USD" } },
    });
    await amina.publishRecord(intent);
    expect(await amina.statusOf(intent)).toBe("open");
    await pass(amina, agent, intent);

    // The agent offers, for Lexis Ltd.
    const offer = await agent.offer(
      {
        author: lexis.address,
        provides: "An English translation of a Swahili commercial lease.",
        terms: { summary: "By tomorrow evening.", price: { amount: "120", currency: "USD" } },
        answers: ref(amina, intent),
      },
      { chain: [offering] },
    );
    expect(await agent.countsFor(offer, lexis.address)).toBe(true);
    expect(await agent.statusOf(offer)).toBe("open");

    // The agent writes the Commitment and signs it for Lexis Ltd. It is no party itself.
    const proposed = await agent.commitment(
      deal(lexis, amina, "120", {
        resolves: [ref(amina, intent), ref(lexis, offer)],
        closesIntent: true,
      }),
      { chain: [mandate] },
    );
    expect(proposed.author).toBe(agent.address);
    expect(await agent.statusOf(proposed)).toBe("proposed");
    await pass(agent, amina, offer, proposed);

    // Amina reads it. It counts for Lexis Ltd, by the delegation the agent's proof carries.
    world.clock.at = at(1120);
    expect(await amina.countsFor(proposed, lexis.address)).toBe(true);
    expect(await amina.countsFor(proposed)).toBe(false);
    // Asked of several minds at once, it says of each what it says of one, and fetches the logs
    // of the minds the record names once for all of them, not once for each.
    const one = world.asked.length;
    await amina.countsFor(proposed, lexis.address);
    const forOne = world.asked.length - one;
    const several = [lexis.address, amina.address, agent.address, lexis.address];
    // The firm by its agent's proof, not Amina, and the agent that signed it.
    expect(await amina.countsForEach(proposed, several)).toStrictEqual([true, false, true, true]);
    expect(world.asked.length - one - forOne).toBe(forOne);
    for (const mind of several) {
      expect(await amina.countsFor(proposed, mind)).toBe(mind !== amina.address);
    }
    expect(await amina.countsForEach(proposed, [])).toStrictEqual([]);
    // Whose proof makes it count (Layer 2, 5.2): the agent's acts for the firm, by the
    // delegation it carries. It acts for nobody who gave it none, and the firm, which has
    // not signed, acts for nobody.
    expect(await amina.actsFor(proposed, agent.address, lexis.address)).toBe(true);
    expect(await amina.actsFor(proposed, agent.address, amina.address)).toBe(false);
    expect(await amina.actsFor(proposed, lexis.address, lexis.address)).toBe(false);
    const accepted = await amina.cosign(proposed);
    // A party's own signature counts for that party, and is no acting for anyone: it does
    // not make the record its writer's party's.
    expect(await amina.countsFor(accepted, amina.address)).toBe(true);
    expect(await amina.actsFor(accepted, amina.address, amina.address)).toBe(false);
    expect(await amina.actsFor(accepted, amina.address, lexis.address)).toBe(false);
    expect(await amina.actsFor(accepted, agent.address, lexis.address)).toBe(true);
    expect(contentId(accepted)).toBe(contentId(proposed));
    expect(accepted.proof).toHaveLength(2);
    expect(await amina.statusOf(accepted)).toBe("accepted");
    // Her Intent is satisfied: the Commitment is accepted, counts for her, and closes it.
    expect(await amina.statusOf(intent)).toBe("satisfied");
    await pass(amina, agent, accepted);
    await pass(amina, lexis, accepted);
    // The agent holds the same Commitment, now with both proofs.
    expect(await agent.statusOf(proposed)).toBe("accepted");
    expect(await agent.statusOf(intent)).toBe("satisfied");

    // Lexis Ltd delivers, and says so. Its word alone is a claim.
    const delivered = await lexis.receipt({
      about: ref(agent, accepted),
      outcome: "fulfilled",
      statement: "The translation was delivered.",
    });
    await pass(lexis, amina, delivered);
    expect(await amina.statusOf(accepted)).toBe("claimed-fulfilled");
    // Amina, who is owed it, confirms.
    const confirmed = await amina.receipt({
      about: ref(agent, accepted),
      outcome: "fulfilled",
      rating: { score: "1" },
    });
    expect(await amina.statusOf(accepted)).toBe("fulfilled");
    await pass(amina, lexis, confirmed);
    expect(await lexis.statusOf(accepted)).toBe("fulfilled");
    // What each holds is its own to keep.
    expect(
      amina
        .records()
        .map((record) => record.type)
        .sort(),
    ).toStrictEqual(["Commitment", "Intent", "Offer", "Receipt", "Receipt"].sort());
  });

  it(`${clause("L2 7.1", "L2 8.3")} a reader that holds no key works out what the parties do, from what they published`, async () => {
    const { amina, assistant, lexis, agent } = await cast();
    const mandate = await mandateOf(lexis, agent);
    const proposed = await agent.commitment(deal(lexis, amina, "120"), { chain: [mandate] });
    world.clock.at = at(1120);
    const accepted = await amina.cosign(proposed);
    await amina.publishRecord(accepted);
    const confirmed = await amina.receipt({ about: ref(agent, accepted), outcome: "fulfilled" });
    await amina.publishRecord(confirmed);
    world.clock.at = at(1200);

    // A stranger: a way to ask for logs and for what a mind published, and nothing else.
    const lookup = new Lookup({ resolvers: [A], fetch: world.fetch, clock: world.clock });
    const reader = new Reader({ lookup });
    expect(reader.held()).toStrictEqual([]);
    const { feed } = await lookup.feed(amina.address);
    for (const { entry } of feed.entries) {
      reader.hold((await lookup.record(amina.address, entry.object)).record);
    }
    expect(
      reader
        .held()
        .map((record) => record.type)
        .sort(),
    ).toStrictEqual(["Commitment", "Receipt"]);
    const [held] = reader.held().filter((record) => record.type === "Commitment");
    expect(contentId(held as object)).toBe(contentId(accepted));
    // It reaches the verdicts the parties reach, by the records and the logs alone.
    expect(await reader.countsFor(held, lexis.address)).toBe(true);
    expect(await reader.countsFor(held, amina.address)).toBe(true);
    // The agent signed it, for the firm and so for itself too. A mind that signed nothing is bound by nothing.
    expect(await reader.countsFor(held, agent.address)).toBe(true);
    expect(await reader.countsFor(held, assistant.address)).toBe(false);
    expect(await reader.status(held)).toBe("fulfilled");
    // Without the Receipt it would know of a promise, and not that it was kept.
    const other = new Reader({ lookup });
    other.hold(held);
    expect(await other.status(held)).toBe("accepted");
    // What is no record is held by nobody.
    expect(await refusal(() => Promise.resolve(reader.hold({ type: "Commitment" })))).toBe(
      "oip: invalid-record",
    );
  });

  it(`${clause("L1 11.3", "L2 5.4")} the agent binds its firm to nothing its mandate does not allow`, async () => {
    const { amina, lexis, agent } = await cast();
    const mandate = await mandateOf(lexis, agent);
    const outside = [
      // More than 500; another currency; the firm the one that pays; the agent itself a party.
      deal(lexis, amina, "600"),
      deal(lexis, amina, "120", {
        terms: {
          price: { amount: "120", currency: "EUR", payer: amina.address, payee: lexis.address },
        },
      }),
      deal(lexis, amina, "120", {
        terms: {
          price: { amount: "120", currency: "USD", payer: lexis.address, payee: amina.address },
        },
      }),
      deal(lexis, amina, "120", {
        parties: [
          { mind: lexis.address, role: "debtor", required: true },
          { mind: amina.address, role: "creditor", required: true },
          { mind: agent.address, role: "witness" },
        ],
      }),
      // No price at all: a policy that constrains a member requires it.
      deal(lexis, amina, "120", { terms: { deadline: T(200_000) } }),
    ];
    for (const fields of outside) {
      const proposed = await agent.commitment(fields, { chain: [mandate] });
      await pass(agent, amina, proposed);
      expect(await amina.countsFor(proposed, lexis.address), fields.promise).toBe(false);
      const signed = await amina.cosign(proposed);
      // Amina's signature is hers. The firm is not bound, and the Commitment is not accepted.
      expect(await amina.countsFor(signed)).toBe(true);
      expect(await amina.statusOf(signed)).toBe("proposed");
    }
    // Within it, the same agent binds the firm.
    const within = await agent.commitment(deal(lexis, amina, "500"), { chain: [mandate] });
    expect(await amina.statusOf(await amina.cosign(within))).toBe("accepted");
  });

  it(`${clause("L1 11.6", "L2 7.1")} two agents strike a deal, each for its principal, each with its own delegation`, async () => {
    const { amina, assistant, lexis, agent } = await cast();
    const mandate = await mandateOf(lexis, agent);
    // Amina's assistant may commit her only to pay Lexis Ltd, at most 150 US dollars.
    const allowance = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Commitment",
      policy: [
        ["==", ".terms.price.currency", "USD"],
        ["<=", ".terms.price.amount", "150"],
        ["==", ".terms.price.payer", amina.address],
        ["==", ".terms.price.payee", lexis.address],
      ],
      expires: FAR,
    });
    // The assistant is given it, and so is the firm's agent, which will want to check it.
    await pass(amina, assistant, allowance);
    await pass(amina, agent, allowance);
    const rush = await agent.commitment(deal(lexis, amina, "30"), { chain: [mandate] });
    await pass(agent, assistant, rush);
    // Named, and not carried: the proof counts for a verifier that already holds the delegation.
    world.clock.at = at(1100);
    const both = await assistant.cosign(rush, { chain: [allowance], as: "references" });
    expect(both.proof).toHaveLength(2);
    expect(await assistant.statusOf(both)).toBe("accepted");
    expect(await assistant.countsFor(both, amina.address)).toBe(true);
    expect(await assistant.countsFor(both, lexis.address)).toBe(true);
    await pass(assistant, agent, both);
    expect(await agent.statusOf(both)).toBe("accepted");
    // The firm itself was never shown the delegation: for it, Amina is not bound.
    await pass(assistant, lexis, both);
    expect(await lexis.countsFor(both, amina.address)).toBe(false);
    expect(await lexis.statusOf(both)).toBe("proposed");
    // Shown it only later, the firm has no evidence that it existed when the assistant signed
    // (11.4, item 1): a proof that carries its delegations has them seen with it.
    world.clock.at = at(1200);
    await pass(assistant, lexis, allowance);
    expect(await lexis.statusOf(both)).toBe("proposed");
    const carried_ = await assistant.cosign(rush, { chain: [allowance] });
    await pass(assistant, lexis, carried_);
    expect(await lexis.statusOf(both)).toBe("accepted");
    // More than the assistant may promise for her.
    const dear = await agent.commitment(deal(lexis, amina, "151"), { chain: [mandate] });
    const signed = await assistant.cosign(dear, { chain: [allowance] });
    expect(await assistant.countsFor(signed, amina.address)).toBe(false);
    expect(await assistant.statusOf(signed)).toBe("proposed");
  });
});

describe(`${clause("L1 11.5")} a delegation that is taken back`, () => {
  it("lets the delegate bind its principal no more, from when a verifier sees the revocation, and what came before stands", async () => {
    const { amina, lexis, agent } = await cast();
    const mandate = await mandateOf(lexis, agent);
    const before = await amina.cosign(
      await agent.commitment(deal(lexis, amina, "120"), { chain: [mandate] }),
    );
    expect(await amina.statusOf(before)).toBe("accepted");
    world.clock.at = at(2000);
    const revocation = await lexis.revoke(mandate);
    expect(revocation).toMatchObject({
      type: "Revocation",
      author: lexis.address,
      revokes: ref(lexis, mandate),
    });
    // It is on the firm's feed, for whoever checks before relying on the agent.
    const { feed } = await amina.lookup.feed(lexis.address);
    expect(feed.entries.map(({ entry }) => entry.objectType)).toStrictEqual(["Revocation"]);
    const fetched = await amina.lookup.record(lexis.address, feed.entries[0]?.entry.object ?? "");
    amina.hold(fetched.record);
    world.clock.at = at(2100);
    const after = await amina.cosign(
      await agent.commitment(deal(lexis, amina, "130"), { chain: [mandate] }),
    );
    expect(await amina.countsFor(after, lexis.address)).toBe(false);
    expect(await amina.statusOf(after)).toBe("proposed");
    // What the agent signed before the revocation was seen still binds the firm.
    expect(await amina.statusOf(before)).toBe("accepted");
    // Only the mind that made a delegation takes it back.
    expect(await refusal(() => agent.revoke(mandate))).toBe("oip: forbidden");
  });
});

describe(`${clause("core 9.4")} the client's own record of when it first obtained a proof`, () => {
  /** Amina's client, started again: the same mind, opened from what its keystore holds. */
  const again = async (amina: Awaited<ReturnType<typeof mindOf>>): Promise<Mind> => {
    amina.mind.close();
    return Mind.open(amina.options);
  };

  it(`${clause("core 9.3")} is evidence a program keeps between runs: what was signed under a delegation that has since expired still counts`, async () => {
    const amina = await mindOf("human");
    const lexis = (await mindOf("institution")).mind;
    const agent = (await mindOf("agent")).mind;
    world.clock.at = at(1010);
    const mandate = await lexis.delegate({
      delegate: agent.address,
      command: "/oip/sign/Commitment",
      expires: T(3000),
    });
    const accepted = await amina.mind.cosign(
      await agent.commitment(deal(lexis, amina.mind, "120"), { chain: [mandate] }),
    );
    expect(await amina.mind.statusOf(accepted)).toBe("accepted");
    // What the program keeps: the record, and when each of its proofs was first obtained.
    const id = contentId(accepted);
    const kept = amina.mind.sightings(id);
    expect(Object.keys(kept).sort()).toStrictEqual(
      [...accepted.proof.map((proof) => proofDigest(proof)), proofDigest(mandate.proof[0])].sort(),
    );
    for (const time of Object.values(kept)) expect(time).toBe(at(1010));
    // Long after the delegation has expired, the program runs again.
    world.clock.at = at(10_000);
    const later = await again(amina);
    expect(later.records()).toStrictEqual([]);
    expect(later.hold(accepted, kept)).toBe(id);
    expect(await later.countsFor(accepted, lexis.address)).toBe(true);
    expect(await later.statusOf(accepted)).toBe("accepted");
    expect(later.sightings(id)).toStrictEqual(kept);
    // Held with no such record, the agent's proof is first seen now: after the delegation
    // expired (core 9.6, Layer 1, 11.4), so the firm is not shown to be bound.
    const forgetful = await again({ ...amina, mind: later });
    forgetful.hold(accepted);
    expect(await forgetful.countsFor(accepted, lexis.address)).toBe(false);
    expect(await forgetful.statusOf(accepted)).toBe("proposed");
    expect(Object.values(forgetful.sightings(id))).toStrictEqual(
      Object.values(kept).map(() => at(10_000)),
    );
  });

  it(`${clause("L1 11.5")} keeps what came before a revocation before it, and what came after it after`, async () => {
    const amina = await mindOf("human");
    const lexis = (await mindOf("institution")).mind;
    const agent = (await mindOf("agent")).mind;
    world.clock.at = at(1010);
    const mandate = await mandateOf(lexis, agent);
    const before = await amina.mind.cosign(
      await agent.commitment(deal(lexis, amina.mind, "120"), { chain: [mandate] }),
    );
    world.clock.at = at(2000);
    const revocation = await lexis.revoke(mandate);
    amina.mind.hold(revocation);
    world.clock.at = at(2100);
    const after = await amina.mind.cosign(
      await agent.commitment(deal(lexis, amina.mind, "130"), { chain: [mandate] }),
    );
    expect(await amina.mind.countsFor(before, lexis.address)).toBe(true);
    expect(await amina.mind.countsFor(after, lexis.address)).toBe(false);
    const kept = [before, revocation, after].map((record) => ({
      record,
      seen: amina.mind.sightings(contentId(record)),
    }));
    // Run again, with the records held in an order that says nothing of when they came.
    world.clock.at = at(5000);
    const later = await again(amina);
    for (const { record, seen } of [...kept].reverse()) later.hold(record, seen);
    expect(await later.countsFor(before, lexis.address)).toBe(true);
    expect(await later.countsFor(after, lexis.address)).toBe(false);
  });

  it("is not believed where it says a proof was obtained later than now, or is of another proof", async () => {
    const amina = await mindOf("human");
    world.clock.at = at(1010);
    const intent = await amina.mind.intent({ want: "A hall for the spring meeting." });
    const id = contentId(intent);
    const [digest = ""] = Object.keys(amina.mind.sightings(id));
    expect(digest).toBe(proofDigest(intent.proof[0]));
    world.clock.at = at(2000);
    const later = await again(amina);
    later.hold(intent, {
      [digest]: at(9000),
      "sha256:another": at(5),
      constructor: at(5),
    });
    expect(later.sightings(id)).toStrictEqual({ [digest]: at(2000) });
    // What is no time says nothing, and the proof is first seen now.
    const careless = await again({ ...amina, mind: later });
    careless.hold(intent, { [digest]: "1010" } as never);
    expect(careless.sightings(id)).toStrictEqual({ [digest]: at(2000) });
    // A record that says nothing of a proof says nothing: the proof is first seen now.
    const silent = await again({ ...amina, mind: careless });
    silent.hold(intent, {});
    expect(silent.sightings(id)).toStrictEqual({ [digest]: at(2000) });
    // A record the mind does not hold has no such record.
    expect(silent.sightings("bciqnothing")).toStrictEqual({});
  });
});

describe(`${clause("L1 11.4")} a delegation passed on`, () => {
  it("gives the next mind no more than the chain gives, and its proof names the whole chain", async () => {
    const { amina, assistant, lexis, agent } = await cast();
    const mandate = await mandateOf(lexis, agent);
    // The firm's agent lets a junior agent commit the firm to less.
    const junior = assistant;
    const passed = await agent.subDelegate([mandate], {
      delegate: junior.address,
      command: "/oip/sign/Commitment",
      policy: [["<=", ".terms.price.amount", "50"]],
      notBefore: T(1000),
      expires: T(100_000),
    });
    expect(passed.notBefore).toBe(T(1000));
    expect(passed).toMatchObject({ author: agent.address, subject: lexis.address });
    expect(passed.policy).toHaveLength(5);
    const small = await junior.commitment(deal(lexis, amina, "50"), { chain: [mandate, passed] });
    expect(await amina.statusOf(await amina.cosign(small))).toBe("accepted");
    const large = await junior.commitment(deal(lexis, amina, "51"), { chain: [mandate, passed] });
    expect(await amina.countsFor(large, lexis.address)).toBe(false);
    // A link of the chain left out, or the chain in another order, is no chain.
    for (const chain of [[passed], [passed, mandate]]) {
      const broken = await junior.commitment(deal(lexis, amina, "40"), { chain });
      expect(await amina.countsFor(broken, lexis.address)).toBe(false);
    }
    // It cannot pass on what it was not given.
    const asking = (grant: object) =>
      refusal(() =>
        agent.subDelegate([mandate], {
          delegate: junior.address,
          command: "/oip/sign/Commitment",
          expires: T(100_000),
          ...grant,
        }),
      );
    expect(await asking({ command: "/oip/sign/Offer" })).toBe("oip: forbidden");
    expect(await asking({ expires: T(6_000_000) })).toBe("oip: forbidden");
    expect(
      await refusal(() =>
        junior.subDelegate([mandate], {
          delegate: amina.address,
          command: "/oip/sign/Commitment",
          expires: T(100_000),
        }),
      ),
    ).toBe("oip: forbidden");
    expect(
      await refusal(() =>
        junior.subDelegate([], {
          delegate: amina.address,
          command: "/oip/sign/Commitment",
          expires: T(100_000),
        }),
      ),
    ).toBe("oip: forbidden");
  });
});

describe(`${clause("L1 11.2")} a packet sent for another mind`, () => {
  it("is taken as sent for it only where the sender's proof carries a delegation to send", async () => {
    const { amina, assistant, agent } = await cast();
    const sending = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/send",
      expires: FAR,
    });
    const signing = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    const ask = (chain: readonly Delegation[]) =>
      assistant.send({
        to: [agent.address],
        verb: "request",
        content: { mediaType: "text/plain", body: "Could it be twelve hours sooner?" },
        onBehalfOf: { mind: amina.address, chain },
      });
    const sent = await ask([sending]);
    expect(sent.packet.provenance).toStrictEqual({ onBehalfOf: amina.address });
    // One whose delegation is for something else says it is sent for her, and is not.
    const claimed = await ask([signing]);
    const { received } = await agent.receive();
    expect(received.map((arrived) => [arrived.id, arrived.from, arrived.sentFor])).toStrictEqual([
      [sent.id, assistant.address, amina.address],
      [claimed.id, assistant.address, undefined],
    ]);
  });

  it(`${clause("L1 11.4")} a record read from a home counts for the mind its signer acts for, on a clock that moves`, async () => {
    const { amina, lexis, agent } = await cast();
    const mandate = await mandateOf(lexis, agent);
    const proposed = await agent.commitment(deal(lexis, amina, "120"), { chain: [mandate] });
    await agent.publishRecord(proposed);
    // Every reading of the clock is later than the one before, as on a real one. The record
    // is fetched, and then held: two readings. The delegation its proof carries is first
    // seen at the first, with the proof, or it would be signed after the proof that uses it.
    const { clock } = world;
    clock.now = () => {
      clock.at += 1_000_000n;
      return clock.at;
    };
    try {
      const fetched = await amina.lookup.record(agent.address, contentId(proposed));
      amina.hold(fetched.record);
      expect(await amina.countsFor(fetched.record, lexis.address)).toBe(true);
    } finally {
      // As the world made it: a clock that stands where a test puts it.
      clock.now = () => clock.at;
    }
  });

  it.each([
    ["the delegation first", true],
    ["the record first", false],
  ])(
    `${clause("L1 11.4", "L1 11.6")} a record whose proof names its delegation counts by a delegation the same packet carries, on a clock that moves: %s`,
    async (_, delegationFirst) => {
      const { amina, lexis, agent } = await cast();
      const mandate = await mandateOf(lexis, agent);
      // The proof names the delegation by its reference, and does not carry it.
      const proposed = await agent.commitment(deal(lexis, amina, "120"), {
        chain: [mandate],
        as: "references",
      });
      const records = delegationFirst ? [mandate, proposed] : [proposed, mandate];
      const sent = await agent.send({
        to: [amina.address],
        verb: "inform",
        content: { parts: records.map((record) => carried(record)) },
      });
      expect(sent.deliveries.map((delivery) => delivery.stored)).toStrictEqual([true]);
      // A real clock: every reading is later than the one before. What one packet carries
      // came together, and is first seen together.
      const { clock } = world;
      clock.now = () => {
        clock.at += 1_000_000n;
        return clock.at;
      };
      try {
        expect((await amina.receive()).received).toHaveLength(1);
        expect(await amina.countsFor(proposed, lexis.address)).toBe(true);
      } finally {
        clock.now = () => clock.at;
      }
    },
  );

  it(`${clause("L1 11.4")} is taken as sent for it on a clock that moves: the delegation it carries is first seen when the packet is`, async () => {
    const { amina, assistant, agent } = await cast();
    const sending = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/send",
      expires: FAR,
    });
    const sent = await assistant.send({
      to: [agent.address],
      verb: "request",
      content: { mediaType: "text/plain", body: "Could it be twelve hours sooner?" },
      onBehalfOf: { mind: amina.address, chain: [sending] },
    });
    // A real clock: every reading is later than the one before. A delegation that was first
    // seen at a later reading than the proof that carries it would be signed after that
    // proof, as far as the receiver could tell (item 1), and the packet sent for nobody.
    const { clock } = world;
    clock.now = () => {
      clock.at += 1_000_000n;
      return clock.at;
    };
    try {
      const { received } = await agent.receive();
      expect(received.map((arrived) => [arrived.id, arrived.sentFor])).toStrictEqual([
        [sent.id, amina.address],
      ]);
    } finally {
      // As the world made it: a clock that stands where a test puts it.
      clock.now = () => clock.at;
    }
  });
});

describe(`${clause("L1 11.5")} a verifier that looks before it acts`, () => {
  it("finds on its author's feed that a delegation was taken back, and acts for the delegate no more", async () => {
    const { amina, assistant, agent } = await cast();
    const sending = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/send",
      expires: FAR,
    });
    const ask = (words: string) =>
      assistant.send({
        to: [agent.address],
        verb: "request",
        content: { mediaType: "text/plain", body: words },
        onBehalfOf: { mind: amina.address, chain: [sending] },
      });
    await ask("Could it be twelve hours sooner?");
    const [early] = (await agent.receive()).received;
    expect(early?.sentFor).toBe(amina.address);
    expect(await agent.delegationsStand(early?.packet)).toBe(true);
    // Amina takes the delegation back, and publishes that: which is all 11.5 asks of her.
    world.clock.at = at(2000);
    await amina.revoke(sending);
    world.clock.at = at(2100);
    await ask("And cheaper?");
    const [late] = (await agent.receive()).received;
    // Nobody sent the agent the Revocation. By what it holds, the packet is sent for Amina.
    expect(late?.sentFor).toBe(amina.address);
    expect(await agent.delegationsStand(late?.packet)).toBe(true);
    // It looks at the feed of the delegation's author before it acts.
    world.clock.at = at(2200);
    expect(await agent.holdRevocations(late?.packet)).toBe(1);
    expect(await agent.delegationsStand(late?.packet)).toBe(false);
    expect(await agent.delegationsStand(early?.packet)).toBe(false);
    // A proof is judged as of when it was made, by the evidence of time (core 9): both packets
    // were seen before the Revocation was, and both were sent for her. What to do for them now
    // is the other question.
    expect(await agent.sentFor(late?.packet)).toBe(amina.address);
    // Looked at again, the feed has nothing new.
    expect(await agent.holdRevocations(late?.packet)).toBe(0);
    // A packet that comes once the Revocation is held was sent for nobody.
    await ask("Tomorrow, then?");
    const [after] = (await agent.receive()).received;
    expect(after?.sentFor).toBeUndefined();
    expect(await agent.sentFor(after?.packet)).toBeUndefined();
  });

  it("is not kept from its author's Revocation by a copy that nobody signed", async () => {
    const { amina, assistant, agent } = await cast();
    const sending = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/send",
      expires: FAR,
    });
    const sent = await assistant.send({
      to: [agent.address],
      verb: "request",
      content: { mediaType: "text/plain", body: "Could it be twelve hours sooner?" },
      onBehalfOf: { mind: amina.address, chain: [sending] },
    });
    const [arrived] = (await agent.receive()).received;
    expect([arrived?.id, arrived?.sentFor]).toStrictEqual([sent.id, amina.address]);
    world.clock.at = at(2000);
    const revocation = await amina.revoke(sending);
    // The delegate reads the Revocation on her feed, and gives the verifier a copy first: the
    // same record by its content ID, under a signature that is nobody's.
    const [proof] = revocation.proof;
    const forged = {
      ...revocation,
      proof: [{ ...proof, proofValue: "A".repeat(86) }],
    };
    expect(contentId(forged)).toBe(contentId(revocation));
    world.clock.at = at(2100);
    await pass(assistant, agent, forged);
    expect(agent.records().map((record) => record.type)).toContain("Revocation");
    // It says nothing of Amina, and the delegation stands by it.
    expect(await agent.countsFor(forged, amina.address)).toBe(false);
    expect(await agent.delegationsStand(arrived?.packet)).toBe(true);
    // The feed is read all the same: a copy that does not count for its author is no copy of
    // her word, and hers is fetched.
    world.clock.at = at(2200);
    expect(await agent.holdRevocations(arrived?.packet)).toBe(1);
    expect(await agent.delegationsStand(arrived?.packet)).toBe(false);
    // With hers held, there is nothing more to fetch.
    expect(await agent.holdRevocations(arrived?.packet)).toBe(0);
  });

  it(`${clause("L1 11.5")} takes a delegation as taken back by its author alone: a Revocation that another mind signed ends nothing, whoever it says wrote it`, async () => {
    const { amina, assistant, agent } = await cast();
    const other = (await mindOf("agent")).mind;
    world.clock.at = at(1020);
    const sending = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/send",
      expires: FAR,
    });
    await assistant.send({
      to: [agent.address],
      verb: "request",
      content: { mediaType: "text/plain", body: "For Amina, as before." },
      onBehalfOf: { mind: amina.address, chain: [sending] },
    });
    const [got] = (await agent.receive()).received;
    expect(await agent.delegationsStand(got?.packet)).toBe(true);
    world.clock.at = at(2000);
    const revocation = (author: Mind) => ({
      oip: "1",
      type: "Revocation",
      author: author.address,
      created: T(2000),
      revokes: ref(amina, sending),
    });
    // Another mind's own Revocation of her delegation, and one that names her and is signed by
    // the other: anyone can write either, and send it to whoever acts for her delegate.
    agent.hold(await other.sign(revocation(other)));
    agent.hold(await other.sign(revocation(amina)));
    // The agent knows the other mind, and its signature verifies: that is not what is missing.
    await agent.lookup.resolve(other.address);
    world.clock.at = at(2100);
    expect(await agent.delegationsStand(got?.packet)).toBe(true);
    expect(await agent.sentFor(got?.packet)).toBe(amina.address);
    // Her own ends it.
    agent.hold(await amina.revoke(sending));
    expect(await agent.delegationsStand(got?.packet)).toBe(false);
  });

  it("judges a delegation that a proof names by the copy it holds, and acts for none it was not shown", async () => {
    const { amina, assistant, agent } = await cast();
    const grant = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    world.clock.at = at(1100);
    const wanted = await assistant.intent(
      { author: amina.address, want: "A lease translated." },
      { chain: [grant], as: "references" },
    );
    expect(wanted.proof[0]?.["authority"]).toStrictEqual([ref(amina, grant)]);
    // Named, and not held: nothing shows that it stands. Her feed has no Revocation.
    expect(await agent.delegationsStand(wanted)).toBe(false);
    expect(await agent.holdRevocations(wanted)).toBe(0);
    agent.hold(grant);
    expect(await agent.delegationsStand(wanted)).toBe(true);
    world.clock.at = at(2000);
    await amina.revoke(grant);
    world.clock.at = at(2100);
    // The reference says whose the delegation is, and so whose feed is read.
    expect(await agent.holdRevocations(wanted)).toBe(1);
    expect(await agent.delegationsStand(wanted)).toBe(false);
  });

  it(`${clause("core 6.3", "L1 11.5")} reads the feed of the delegation's author, whichever mind a reference to the delegation begins with`, async () => {
    const { amina, assistant, agent } = await cast();
    const grant = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    agent.hold(grant);
    world.clock.at = at(2000);
    await amina.revoke(grant);
    // The delegate names the delegation by a reference of its own writing: its own address,
    // and the delegation's content ID. The mind a reference begins with is a hint of where to
    // look, and the record is the one the content ID names.
    world.clock.at = at(2100);
    const own = `${assistant.address}/${contentId(grant)}`;
    const wanted = await assistant.sign(
      {
        oip: "1",
        type: "Intent",
        author: amina.address,
        created: T(2100),
        want: "A lease translated.",
      },
      [own],
    );
    world.clock.at = at(2200);
    // By what the verifier holds, the Intent is hers: nobody sent it the Revocation.
    expect(await agent.countsFor(wanted, amina.address)).toBe(true);
    const before = world.asked.length;
    expect(await agent.holdRevocations(wanted)).toBe(1);
    // It is Amina's feed that was read. The delegate's own has nothing to say of it.
    const feeds = world.asked.slice(before).filter((asked) => asked.includes("/feed"));
    expect(feeds.some((asked) => asked.includes(amina.address.slice("did:oip:".length)))).toBe(
      true,
    );
    expect(feeds.some((asked) => asked.includes(assistant.address.slice("did:oip:".length)))).toBe(
      false,
    );
    expect(await agent.delegationsStand(wanted)).toBe(false);
  });

  it(`${clause("L1 11.5")} takes a Revocation as its author's, whatever the author later declares of the key that signed it`, async () => {
    const { amina, assistant, agent } = await cast();
    const made = await freshKeystore(world, [A]);
    const principal = await Mind.create(made.options, { kind: "human", homes: [HOME] });
    world.clock.at = at(1100);
    const grant = await principal.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    world.clock.at = at(1200);
    const wanted = await assistant.intent(
      { author: principal.address, want: "A room." },
      { chain: [grant] },
    );
    world.clock.at = at(2000);
    const [first = ""] = principal.state.keys;
    await principal.revoke(grant);
    world.clock.at = at(2050);
    expect(await agent.holdRevocations(wanted)).toBe(1);
    expect(await agent.delegationsStand(wanted)).toBe(false);
    // She then gives the key up, and declares it compromised from before the Revocation.
    world.clock.at = at(2100);
    await principal.addKey({ control: made.lock, label: "second" });
    await principal.revokeKey(first, { control: made.lock, compromisedSince: T(1500) });
    world.clock.at = at(2200);
    // The Revocation's own signature counts for her no more. A revocation takes authority away
    // and grants none: it stands (11.5), and the delegate is acted for no more than before.
    expect(await agent.countsFor(agent.records().find(({ type }) => type === "Revocation"))).toBe(
      false,
    );
    expect(await agent.delegationsStand(wanted)).toBe(false);
    // It is held as hers: what her feed still lists is not fetched again for it.
    expect(await agent.holdRevocations(wanted)).toBe(0);
    amina.close();
  });

  it.each([
    ["with nothing said of the key", undefined],
    ["declared compromised from before the Revocation", T(1500)],
  ])(
    `${clause("L1 11.5", "core 9.3")} does not take for nothing a Revocation that a key since given up signed, %s, where it first reads the feed after: nothing is shown either way`,
    async (_, compromisedSince) => {
      const { amina, assistant, agent } = await cast();
      const made = await freshKeystore(world, [A]);
      const principal = await Mind.create(made.options, { kind: "human", homes: [HOME] });
      world.clock.at = at(1100);
      const grant = await principal.delegate({
        delegate: assistant.address,
        command: "/oip/sign/Intent",
        expires: FAR,
      });
      world.clock.at = at(1200);
      const wanted = await assistant.intent(
        { author: principal.address, want: "A room." },
        { chain: [grant] },
      );
      world.clock.at = at(2000);
      const [first = ""] = principal.state.keys;
      await principal.revoke(grant);
      // She gives the key up before the agent has read her feed.
      world.clock.at = at(2100);
      await principal.addKey({ control: made.lock, label: "second" });
      await principal.revokeKey(first, {
        control: made.lock,
        ...(compromisedSince === undefined ? {} : { compromisedSince }),
      });
      world.clock.at = at(2200);
      // Her feed has no entry that a reader who comes now can verify: its one entry is there,
      // and has no place.
      const { feed } = await agent.lookup.feed(principal.address);
      expect([feed.entries.length, feed.unplaced.length]).toStrictEqual([0, 1]);
      expect(feed.unplaced[0]?.entry.objectType).toBe("Revocation");
      // The Revocation is read all the same. It may be hers, signed while the key was: the
      // agent is not shown that the delegation stands, and says so.
      expect(await refusal(() => agent.holdRevocations(wanted))).toBe("oip: invalid-proof");
      expect(await refusal(() => agent.holdRevocations(wanted))).toBe("oip: invalid-proof");
      amina.close();
    },
  );

  it(`${clause("L1 11.5", "L1 10.3")} reads a Revocation that is listed at a place of the feed where its author signed two entries`, async () => {
    const { amina, assistant, agent } = await cast();
    const made = await freshKeystore(world, [A]);
    const principal = await Mind.create(made.options, { kind: "human", homes: [HOME] });
    world.clock.at = at(1100);
    const grant = await principal.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    world.clock.at = at(1200);
    const wanted = await assistant.intent(
      { author: principal.address, want: "A room." },
      { chain: [grant] },
    );
    world.clock.at = at(2000);
    await principal.revoke(grant);
    // Her feed as her home serves it, read by another, and a second entry that she signs for
    // the place of the Revocation's: it lists something else.
    const honest = (await amina.lookup.feed(principal.address)).feed.entries.map(
      ({ entry }) => entry,
    );
    const listed = honest.at(-1);
    expect(listed?.objectType).toBe("Revocation");
    const { proof: _, ...unsigned } = listed as typeof listed & { proof: unknown };
    const twin = await principal.sign({
      ...unsigned,
      object: contentId(grant),
      objectType: "Delegation",
    });
    const real = world.at(HOME);
    world.put(HOME, (request) => {
      const { pathname } = new URL(request.url);
      const hers = pathname.includes(principal.address.slice("did:oip:".length));
      return request.method === "GET" && hers && pathname.endsWith("/feed")
        ? new Response(
            JSON.stringify({
              oip: "1",
              type: "FeedPage",
              mind: principal.address,
              entries: [...honest, twin],
            }),
            { status: 200, headers: { "content-type": MEDIA_TYPE } },
          )
        : real(request);
    });
    world.clock.at = at(2100);
    // The agent's reading verifies the feed up to the entry before, and has the two apart.
    const { feed } = await agent.lookup.feed(principal.address);
    expect(feed.entries.map(({ entry }) => entry.objectType)).not.toContain("Revocation");
    expect(feed.equivocation.map(({ entry }) => entry.objectType).sort()).toStrictEqual([
      "Delegation",
      "Revocation",
    ]);
    // A Revocation is its author's by its own signature, wherever it is listed: it is read,
    // and the assistant is acted for no more.
    expect(await agent.holdRevocations(wanted)).toBe(1);
    expect(await agent.delegationsStand(wanted)).toBe(false);
    amina.close();
  });

  it(`${clause("L1 11.5")} finds a Revocation that its author's present key signed, though the feed before it is one a key since given up signed`, async () => {
    const { amina, assistant, agent } = await cast();
    const made = await freshKeystore(world, [A]);
    const principal = await Mind.create(made.options, { kind: "human", homes: [HOME] });
    // One entry, and then she changes her key: before the agent has heard of her.
    world.clock.at = at(1100);
    await principal.publishRecord(await principal.intent({ want: "A room with a view." }));
    const [first = ""] = principal.state.keys;
    world.clock.at = at(1200);
    await principal.addKey({ control: made.lock, label: "second" });
    await principal.revokeKey(first, { control: made.lock });
    world.clock.at = at(1300);
    const grant = await principal.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    const other = await principal.delegate({
      delegate: amina.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    world.clock.at = at(1400);
    const wanted = await assistant.intent(
      { author: principal.address, want: "A room." },
      { chain: [grant] },
    );
    // Nothing of what her feed lists has a place for the agent, and none of it is a Revocation
    // of the delegation: the delegation stands, and the assistant is acted for.
    await principal.revoke(other);
    world.clock.at = at(1500);
    const before = await agent.lookup.feed(principal.address);
    expect([before.feed.entries.length, before.feed.unplaced.length]).toStrictEqual([0, 2]);
    expect(await agent.holdRevocations(wanted)).toBe(0);
    expect(await agent.delegationsStand(wanted)).toBe(true);
    // She takes it back, with the key that is hers now. The entry that lists the Revocation
    // follows entries the agent cannot verify, and the Revocation is hers by its own signature.
    world.clock.at = at(2000);
    await principal.revoke(grant);
    world.clock.at = at(2100);
    const after = await agent.lookup.feed(principal.address);
    expect([after.feed.entries.length, after.feed.unplaced.length]).toStrictEqual([0, 3]);
    expect(await agent.holdRevocations(wanted)).toBe(1);
    expect(await agent.delegationsStand(wanted)).toBe(false);
    expect(await agent.holdRevocations(wanted)).toBe(0);
    amina.close();
  });

  it(`${clause("L1 11.4")} acts for no delegate of a mind that has retired: what it delegated ends with it`, async () => {
    const { assistant, agent } = await cast();
    const made = await freshKeystore(world, [A]);
    const principal = await Mind.create(made.options, { kind: "human", homes: [HOME] });
    await principal.publishLocation();
    world.clock.at = at(1100);
    const sending = await principal.delegate({
      delegate: assistant.address,
      command: "/oip/send",
      expires: FAR,
    });
    await assistant.send({
      to: [agent.address],
      verb: "request",
      content: { mediaType: "text/plain", body: "Could it be sooner?" },
      onBehalfOf: { mind: principal.address, chain: [sending] },
    });
    world.clock.at = at(1200);
    const [arrived] = (await agent.receive()).received;
    expect(arrived?.sentFor).toBe(principal.address);
    expect(await agent.delegationsStand(arrived?.packet)).toBe(true);
    world.clock.at = at(2000);
    await principal.retire({ control: made.lock });
    world.clock.at = at(2100);
    // Nothing is on her feed. Her log says it, and the log is asked for afresh.
    expect(await agent.holdRevocations(arrived?.packet)).toBe(0);
    expect(await agent.delegationsStand(arrived?.packet)).toBe(false);
    // The packet was sent for her when it was sent, and that stands.
    expect(await agent.sentFor(arrived?.packet)).toBe(principal.address);
  });

  it(`${clause("L1 11.5")} keeps of a feed only the Revocations that bear on what was asked, and reads so many of it and no more`, async () => {
    const { amina, assistant, agent } = await cast();
    const grant = (command: string) =>
      amina.delegate({ delegate: assistant.address, command, expires: FAR });
    const asked = await grant("/oip/sign/Intent");
    // Five more delegations, each taken back: none of them is what the record rests on.
    for (let index = 0; index < 5; index += 1) {
      world.clock.at = at(1100 + index);
      await amina.revoke(await grant(`/oip/sign/Offer`));
    }
    world.clock.at = at(1200);
    const wanted = await assistant.intent(
      { author: amina.address, want: "A lease translated." },
      { chain: [asked] },
    );
    world.clock.at = at(1300);
    const fetches = (): number => world.asked.filter((line) => line.includes("/obj/")).length;
    // A reading that fetches three of a feed at most says that there is more, and holds nothing.
    const before = fetches();
    expect(await refusal(() => agent.holdRevocations(wanted, { most: 3 }))).toBe("oip: too-large");
    expect(fetches() - before).toBe(3);
    expect(agent.records().map(({ type }) => type)).not.toContain("Revocation");
    // Read again, it goes on where it was: what it fetched before is not fetched again.
    expect(await agent.holdRevocations(wanted, { most: 3 })).toBe(0);
    expect(fetches() - before).toBe(5);
    // None of the five bears on the delegation asked about, and none is held.
    expect(agent.records().map(({ type }) => type)).not.toContain("Revocation");
    expect(await agent.delegationsStand(wanted)).toBe(true);
    expect(await agent.holdRevocations(wanted)).toBe(0);
    expect(fetches() - before).toBe(5);
    // One that does bear on it is held.
    world.clock.at = at(1400);
    await amina.revoke(asked);
    world.clock.at = at(1500);
    expect(await agent.holdRevocations(wanted)).toBe(1);
    expect(agent.records().filter(({ type }) => type === "Revocation")).toHaveLength(1);
    expect(await agent.delegationsStand(wanted)).toBe(false);
    // A record that rests on one of the five finds its Revocation, though it was passed over before.
    const [offering] = amina
      .records()
      .filter((record): record is Delegation => record.type === "Delegation")
      .filter(({ command }) => command === "/oip/sign/Offer");
    if (offering === undefined) throw new Error("no such delegation");
    agent.hold(offering);
    const offered = await assistant.sign(
      {
        oip: "1",
        type: "Offer",
        author: amina.address,
        created: T(1500),
        provides: "A room.",
        terms: { summary: "For a week." },
      },
      [offering],
    );
    expect(await agent.holdRevocations(offered)).toBe(1);
    expect(await agent.delegationsStand(offered)).toBe(false);
  });

  it("gives a reading up where its caller's time is spent, before the next page of a feed is asked for and before the next record is fetched", async () => {
    const { amina, assistant, agent } = await cast();
    const sending = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    world.clock.at = at(1100);
    await amina.revoke(sending);
    world.clock.at = at(1200);
    const wanted = await assistant.intent(
      { author: amina.address, want: "A lease translated." },
      { chain: [sending] },
    );
    const asked = (what: string): number =>
      world.asked.filter((line) => line.includes(what)).length;
    const before = [asked("/feed"), asked("/obj/")];
    expect(await refusal(() => agent.holdRevocations(wanted, { spent: () => true }))).toBe(
      "transport: timeout",
    );
    // The time is the reading's whole: a home chooses how many pages its feed is.
    expect([asked("/feed"), asked("/obj/")]).toStrictEqual(before);
    // Spent once the feed is read: the Revocation it lists is not fetched.
    let pages = 0;
    const afterTheFeed = (): boolean => {
      pages += 1;
      return pages > 1;
    };
    expect(await refusal(() => agent.holdRevocations(wanted, { spent: afterTheFeed }))).toBe(
      "transport: timeout",
    );
    expect([asked("/feed"), asked("/obj/")]).toStrictEqual([(before[0] ?? 0) + 1, before[1]]);
    expect(await agent.holdRevocations(wanted, { spent: () => false })).toBe(1);
  });

  it("asks of a record, and has nothing to read for what is none", async () => {
    const { amina, agent } = await cast();
    const resting = (...authority: unknown[]) => ({ proof: [{ authority }] });
    const whole = { type: "Delegation", author: amina.address, expires: FAR };
    // Whether delegations stand is asked of a record, as whether it counts is.
    for (const none of [resting(whole), { no: "record" }, null]) {
      expect(await refusal(() => agent.delegationsStand(none))).toBe("oip: invalid-record");
    }
    // Only a delegation that is carried or held says whose feed to read.
    expect(
      await agent.holdRevocations(
        resting({ ...whole, author: "nobody" }, { type: "Collective", author: amina.address }),
      ),
    ).toBe(0);
    expect(await agent.holdRevocations(resting("no reference", null, 7))).toBe(0);
    expect(
      await agent.holdRevocations(resting(`${amina.address}/${contentId({ not: "held" })}`)),
    ).toBe(0);
    expect(await agent.holdRevocations({ proof: [null, { authority: "none" }] })).toBe(0);
    expect(world.asked.filter((asked) => asked.includes("/feed"))).toStrictEqual([]);
  });

  it("reads no feed of a mind that has no home, and stops where a feed cannot be read", async () => {
    const { amina, assistant, agent } = await cast();
    const made = await freshKeystore(world, [A]);
    const homeless = await Mind.create(made.options, { kind: "human" });
    world.clock.at = at(1100);
    const lent = await homeless.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    world.clock.at = at(1200);
    const hers = await assistant.intent(
      { author: homeless.address, want: "A room." },
      { chain: [lent] },
    );
    // It has published nothing anywhere: what it revokes, it gives out itself (11.5).
    expect(await agent.holdRevocations(hers)).toBe(0);
    expect(await agent.delegationsStand(hers)).toBe(true);
    const revocation = await homeless.revoke(lent);
    agent.hold(revocation);
    expect(await agent.delegationsStand(hers)).toBe(false);
    // A feed that cannot be read shows nothing either way, and the caller is told.
    const grant = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    const wanted = await assistant.intent(
      { author: amina.address, want: "A lease translated." },
      { chain: [grant] },
    );
    world.before = (request) => {
      if (request.url.includes("/feed")) throw new TypeError("fetch failed");
    };
    expect(await refusal(() => agent.holdRevocations(wanted))).toMatch(/^transport: /u);
    world.before = undefined;
    expect(await agent.holdRevocations(wanted)).toBe(0);
  });

  it("has nothing to look for where a record rests on no delegation, and acts for no delegation that has run out", async () => {
    const { amina, assistant, agent } = await cast();
    const own = await amina.intent({ want: "A translation." });
    expect(await agent.holdRevocations(own)).toBe(0);
    expect(await agent.delegationsStand(own)).toBe(true);
    expect(await agent.holdRevocations({ no: "record" })).toBe(0);
    // A delegation that has expired stands no more, though what was signed under it counts.
    const brief = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/send",
      expires: T(1500),
    });
    const sent = await assistant.send({
      to: [agent.address],
      verb: "request",
      content: { mediaType: "text/plain", body: "Quickly." },
      onBehalfOf: { mind: amina.address, chain: [brief] },
    });
    const [arrived] = (await agent.receive()).received;
    expect([arrived?.id, arrived?.sentFor]).toStrictEqual([sent.id, amina.address]);
    expect(await agent.delegationsStand(arrived?.packet)).toBe(true);
    // Whether it stands is asked by the agent's own clock, with nothing allowed for a second
    // one: at the moment it runs out it stands, and a second later it does not.
    world.clock.at = at(1500);
    expect(await agent.delegationsStand(arrived?.packet)).toBe(true);
    world.clock.at = at(1501);
    expect(await agent.delegationsStand(arrived?.packet)).toBe(false);
    // The packet was sent for her when it was sent, and that stands.
    expect(await agent.sentFor(arrived?.packet)).toBe(amina.address);
    // The same of a delegation whose time has not come. A proof made within 300 seconds of
    // it counts, by the allowance a verifier makes for the clock of whoever made the proof
    // (Layer 1, 11.4, item 5). The agent does not act on it before its time.
    const early = await amina.delegate({
      delegate: assistant.address,
      command: "/oip/sign/Intent",
      notBefore: T(1700),
      expires: FAR,
    });
    const wanted = await assistant.intent(
      { author: amina.address, want: "A room." },
      { chain: [early] },
    );
    expect(await agent.countsFor(wanted, amina.address)).toBe(true);
    expect(await agent.delegationsStand(wanted)).toBe(false);
    world.clock.at = at(1699);
    expect(await agent.delegationsStand(wanted)).toBe(false);
    world.clock.at = at(1700);
    expect(await agent.delegationsStand(wanted)).toBe(true);
  });
});

describe("the edges of dealing", () => {
  it(`${clause("L1 11.1", "L1 11.2")} what makes no delegation is refused`, async () => {
    const { lexis, agent } = await cast();
    const grant = { delegate: agent.address, command: "/oip/sign/Offer", expires: FAR };
    for (const wrong of [
      { delegate: lexis.address },
      { command: "/oip/sign" },
      { command: "/oip/sign/Delegation" },
      { command: "sign" },
      { expires: "tomorrow" },
      { policy: [["like", ".want", "x"]] },
    ]) {
      expect(await refusal(() => lexis.delegate({ ...grant, ...wrong } as never))).toBe(
        "oip: invalid-record",
      );
    }
    expect((await lexis.delegate({ ...grant, notBefore: T(2000) })).notBefore).toBe(T(2000));
    expect(lexis.records()).toHaveLength(1);
  });

  it(`${clause("L2 4.3", "L2 8.1", "L2 8.2")} an Intent or an Offer is withdrawn by a record that supersedes it`, async () => {
    const { amina, lexis } = await cast();
    const intent = await amina.intent({ want: "A lease translated." });
    const withdrawn = await amina.intent({
      want: "A lease translated.",
      supersedes: ref(amina, intent),
      status: "withdrawn",
    });
    expect(await amina.statusOf(intent)).toBe("withdrawn");
    expect(await amina.statusOf(withdrawn)).toBe("withdrawn");
    const offer = await lexis.offer({
      provides: "Translations.",
      terms: { summary: "Per page.", quantity: 1 },
      expires: T(3000),
    });
    expect(await lexis.statusOf(offer)).toBe("open");
    world.clock.at = at(3001);
    expect(await lexis.statusOf(offer)).toBe("expired");
  });

  it("what is no record is not held, a record with no status has none, and a mind nobody can resolve signs nothing that counts", async () => {
    const { amina, lexis } = await cast();
    expect(await refusal(() => Promise.resolve(amina.hold("a record")))).toBe(
      "oip: invalid-record",
    );
    expect(await refusal(() => Promise.resolve(amina.hold({ oip: "1", type: "Intent" })))).toBe(
      "oip: invalid-record",
    );
    const receipt = await amina.receipt({
      about: `${lexis.address}/${contentId({ a: 1 })}`,
      outcome: "progress",
    });
    expect(await refusal(() => amina.statusOf(receipt))).toBe("oip: invalid-record");
    expect(await refusal(() => amina.intent({ want: 5 } as never))).toBe("oip: invalid-record");
    // An Intent of a mind whose log cannot be asked for counts for nobody, until it can.
    const intent = await lexis.intent({ want: "Readers." });
    // Time passes: the log Amina holds of the firm is from before she first sees the Intent.
    world.clock.at = at(1020);
    world.before = (request) => {
      if (request.url.endsWith(lexis.address.slice("did:oip:".length))) {
        throw new TypeError("fetch failed");
      }
    };
    expect(await amina.countsFor(intent, lexis.address)).toBe(false);
    world.before = undefined;
    expect(await amina.countsFor(intent, lexis.address)).toBe(true);
  });

  it(`${clause("L1 11.5")} a mind with no home signs its revocation, and gives it out itself`, async () => {
    const made = await freshKeystore(world, [A]);
    const homeless = await Mind.create(made.options, { kind: "human" });
    const { agent } = await cast();
    const grant = await homeless.delegate({
      delegate: agent.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    const before = world.asked.length;
    const revocation = await homeless.revoke(grant);
    expect(revocation.revokes).toBe(ref(homeless, grant));
    expect(world.asked.slice(before).filter((asked) => !asked.startsWith("GET "))).toStrictEqual(
      [],
    );
    expect(homeless.records().map((record) => record.type)).toStrictEqual([
      "Delegation",
      "Revocation",
    ]);
  });

  it(`${clause("L1 12.5", "core 8.3")} what a packet carries that the client may not rely on is not held`, async () => {
    const { amina, lexis } = await cast();
    // A record that depends on an extension this client does not implement, and one it can read.
    const beyond = await amina.sign({
      oip: "1",
      type: "Intent",
      author: amina.address,
      created: T(1010),
      want: "Something new.",
      ext: { "ext.example": { rule: "new" } },
      critical: ["ext.example"],
    });
    const plain = await amina.sign({
      oip: "1",
      type: "Intent",
      author: amina.address,
      created: T(1010),
      want: "Something old.",
    });
    await amina.send({
      to: [lexis.address],
      verb: "inform",
      content: {
        parts: [carried(beyond), carried(plain), { mediaType: "text/plain", body: "Two Intents." }],
      },
    });
    expect((await lexis.receive()).received).toHaveLength(1);
    expect(lexis.records().map((record) => contentId(record))).toStrictEqual([contentId(plain)]);
  });

  it("a failure that is nobody's answer reaches the caller as it is", async () => {
    const { amina, lexis, agent } = await cast();
    const intent = await lexis.intent({ want: "Readers." });
    const spare = await mindOf("agent");
    spare.mind.close();
    // Randomness that fails, when the next delegation of a chain is made.
    const dry = await Mind.open({
      ...spare.options,
      randomness: {
        bytes: () => {
          throw new RangeError("no entropy");
        },
      },
    });
    const own = await amina.delegate({
      delegate: dry.address,
      command: "/oip/sign/Intent",
      expires: FAR,
    });
    await expect(
      dry.subDelegate([own], {
        delegate: agent.address,
        command: "/oip/sign/Intent",
        expires: T(100_000),
      }),
    ).rejects.toThrow(RangeError);
    dry.close();
    // What stands in for `fetch` is broken for one mind's log, when a record it signed is judged.
    const broken: typeof world.fetch = (request) =>
      request.url.endsWith(lexis.address.slice("did:oip:".length))
        ? Promise.resolve({
            status: 200,
            body: null,
            headers: {
              get: () => {
                throw new RangeError("not a response");
              },
            },
          } as unknown as Response)
        : world.fetch(request);
    const judging = await Mind.open({ ...spare.options, fetch: broken });
    await expect(judging.countsFor(intent, lexis.address)).rejects.toThrow(RangeError);
  });
});
