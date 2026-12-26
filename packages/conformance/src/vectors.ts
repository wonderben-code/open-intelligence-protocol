// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** The golden test vectors (`spec/test-vectors/vectors.json`), typed. */

/** A JSON object whose members are not yet known. */
export type JsonObject = Readonly<Record<string, unknown>>;

/** An identity log: its events in order, the genesis first. */
export type Log = readonly JsonObject[];

/**
 * A copy of a log as a verifier may come to hold it (Layer 1, 7.1): the
 * values a source served, which need not all be events.
 */
export type LogCopy = readonly unknown[];

/** Evidence of time (core 9.4): a proof digest or an event's content ID, to the earliest time shown. */
export type Seen = Readonly<Record<string, string>>;

/** What every must-accept case, negative case and control has in common. */
export interface CaseBase {
  /** The case's name. No two cases of one list share one. */
  readonly name: string;
  /** Why the case must be accepted or rejected. Controls have none: they are their negative case, corrected. */
  readonly reason?: string;
  /** Logs that replace the baseline logs of the same minds. */
  readonly extraLogs?: readonly Log[];
  /** Further copies of a mind's log, conflicting or not. */
  readonly branches?: readonly LogCopy[];
  /** Records the verifier holds besides the baseline records. */
  readonly extraRecords?: readonly JsonObject[];
  /**
   * The verifier's evidence. Without it, the verifier is taken to have
   * obtained each proof and each identity event at its own `created` time.
   */
  readonly seen?: Seen;
}

/** The identity log in `log` verifies (must-accept, control) or does not (negative). */
export interface LogCase extends CaseBase {
  /** Marks the case as one of the kind `log`. */
  readonly kind: "log";
  /** The identity log that is judged. */
  readonly log: Log;
}

/** `record` counts for `mind` (must-accept, control) or does not (negative). */
export interface CountsForCase extends CaseBase {
  /** Marks the case as one of the kind `countsFor`. */
  readonly kind: "countsFor";
  /** The record that is judged. */
  readonly record: JsonObject;
  /** The address of the mind the record counts for, or does not. */
  readonly mind: string;
}

/** The packet in `record` does not count as sent on `mind`'s behalf (negative). */
export interface SentForCase extends CaseBase {
  /** Marks the case as one of the kind `sentFor`. */
  readonly kind: "sentFor";
  /** The packet that is judged. */
  readonly record: JsonObject;
  /** The address of the mind the packet does not count as sent for. */
  readonly mind: string;
}

/** The status of `of`, given `records` at time `at`, is `expect`. */
export interface StatusCase extends CaseBase {
  /** Marks the case as one of the kind `status`. */
  readonly kind: "status";
  /** The record whose status is asked. */
  readonly of: JsonObject;
  /** The records the status is computed from. */
  readonly records: readonly JsonObject[];
  /** The time of computation: a timestamp. */
  readonly at: string;
  /** The status that must be computed (Layer 2, Section 8). */
  readonly expect: string;
}

/** The assurance level (Layer 0, 1.3) of the profile in `record` is `expect`. */
export interface AssuranceCase extends CaseBase {
  /** Marks the case as one of the kind `assurance`. */
  readonly kind: "assurance";
  /** The profile whose assurance level is asked. */
  readonly record: JsonObject;
  /** The level that must be found: `native`, `bridged` or `claimed`. */
  readonly expect: string;
}

/** `record` is malformed (negative). */
export interface RecordCase extends CaseBase {
  /** Marks the case as one of the kind `record`. */
  readonly kind: "record";
  /** The value that is judged. It need not be an object. */
  readonly record: unknown;
}

/**
 * The text in `text` is JSON within the profile of core Section 1
 * (must-accept) or is not (negative). The text is given as a string because
 * what it tests is lost on parsing: how a number is written, an escape, a
 * depth of nesting.
 */
export interface JsonCase extends CaseBase {
  /** Marks the case as one of the kind `json`. */
  readonly kind: "json";
  /** The text that is judged. */
  readonly text: string;
}

/**
 * The values in `entries`, taken together, are the feed of `author` (Layer 1,
 * Section 10): each is an entry of it, and they verify from `seq` 0 with no
 * equivocation and nothing left over.
 */
export interface FeedCase extends CaseBase {
  /** Marks the case as one of the kind `feed`. */
  readonly kind: "feed";
  /** The address of the mind whose feed it is. */
  readonly author: string;
  /** The values the verifier holds as entries of the feed. They need not all be entries. */
  readonly entries: readonly unknown[];
}

/** `checkpoint` is valid for the feed that `entries` verify as (Layer 1, 10.5). */
export interface CheckpointCase extends CaseBase {
  /** Marks the case as one of the kind `checkpoint`. */
  readonly kind: "checkpoint";
  /** The `Checkpoint` that is judged. */
  readonly checkpoint: JsonObject;
  /** The values the verifier holds as entries of the feed. */
  readonly entries: readonly unknown[];
}

/**
 * The mind `receiver` accepts what arrived, a `Packet` or a `Forwarded`
 * record, at the time `at` on its clock (Layer 1, 12.4). Whether it accepted
 * the packet before is not part of the case.
 */
export interface ReceiveCase extends CaseBase {
  /** Marks the case as one of the kind `receive`. */
  readonly kind: "receive";
  /** What arrived: a `Packet` or a `Forwarded` record. */
  readonly arrived: JsonObject;
  /** The address of the mind that receives it. */
  readonly receiver: string;
  /** The time on the receiver's clock: a timestamp. */
  readonly at: string;
  /** The receiver's duplicate-detection window, in seconds. An hour if absent. */
  readonly window?: number;
  /** Whether the receiver still holds the state of the packet's sending chain (14.3). */
  readonly holdsChain?: boolean;
}

/**
 * The sender seals the signed `packet` to the mind `to`, with `randomness`
 * for the encapsulation (Layer 1, 12.6). With `expect`, the record it makes
 * is that one, byte for byte.
 */
export interface SealCase extends CaseBase {
  /** Marks the case as one of the kind `seal`. */
  readonly kind: "seal";
  /** The packet that is sealed. */
  readonly packet: JsonObject;
  /** The address of the recipient the record is for. */
  readonly to: string;
  /**
   * The 32 bytes of randomness the sender uses for this record, in
   * hexadecimal: the input from which HPKE derives the ephemeral key (RFC
   * 9180, 7.1.3). A sender draws them afresh for every record; a case gives
   * them so that the record can be reproduced.
   */
  readonly randomness: string;
  /** The `Sealed` record the sender makes. */
  readonly expect?: JsonObject;
}

/**
 * The mind `receiver` opens the `Sealed` record that arrived with one of its
 * agreement keys, and accepts the packet inside at the time `at` on its
 * clock (Layer 1, 12.6 and 12.4).
 */
export interface SealedCase extends CaseBase {
  /** Marks the case as one of the kind `sealed`. */
  readonly kind: "sealed";
  /** What arrived: a `Sealed` record. */
  readonly sealed: JsonObject;
  /** The address of the mind that receives it. */
  readonly receiver: string;
  /** The time on the receiver's clock: a timestamp. */
  readonly at: string;
  /**
   * The private agreement keys the receiver holds, in hexadecimal, each by
   * its public key as a Multikey. They are test keys and public.
   */
  readonly agreementKeys: Readonly<Record<string, string>>;
}

/**
 * Every packet in `packets` is a link of its sending chain in the session,
 * in order from `seq` 0, and no chain is equivocated (Layer 1, 14.3). The
 * receiver holds the `Session` record, and the packets arrive in the order
 * given.
 */
export interface ChainCase extends CaseBase {
  /** Marks the case as one of the kind `chain`. */
  readonly kind: "chain";
  /** The session's `Session` record. */
  readonly session: JsonObject;
  /** The packets, in the order they arrive. */
  readonly packets: readonly JsonObject[];
  /** The address of the participant that receives them. */
  readonly receiver: string;
}

/**
 * The server at `origin` accepts the `Hello` at the time `at` on its clock,
 * having issued the challenges of `issued`, each at the time given, and
 * seen none of them used (Layer 1, 13.3).
 */
export interface HelloCase extends CaseBase {
  /** Marks the case as one of the kind `hello`. */
  readonly kind: "hello";
  /** The `Hello` that is judged. */
  readonly hello: JsonObject;
  /** The server's own origin. */
  readonly origin: string;
  /** The challenges the server has issued and not seen used, each with the time it issued it. */
  readonly issued: Readonly<Record<string, string>>;
  /** The time on the server's clock: a timestamp. */
  readonly at: string;
}

/** The `Ack` is signed by its author and acknowledges `packet` for one of its recipients (Layer 1, 13.2). */
export interface AckCase extends CaseBase {
  /** Marks the case as one of the kind `ack`. */
  readonly kind: "ack";
  /** The `Ack` that is judged. */
  readonly ack: JsonObject;
  /** The packet it acknowledges, or does not. */
  readonly packet: JsonObject;
}

/** `record` is the current location record of its author, among itself and `records` (Layer 1, 15.2). */
export interface LocationCase extends CaseBase {
  /** Marks the case as one of the kind `location`. */
  readonly kind: "location";
  /** The location record that is current, or is not. */
  readonly record: JsonObject;
  /** The other location records the verifier holds. */
  readonly records?: readonly JsonObject[];
}

/**
 * `record` is the current profile of its author (Layer 1, 16.4), given the
 * other profiles in `records`, the location records in `locations` and the
 * feed entries in `entries`.
 */
export interface ParticipantCase extends CaseBase {
  /** Marks the case as one of the kind `participant`. */
  readonly kind: "participant";
  /** The profile that is current, or is not. */
  readonly record: JsonObject;
  /** The other profiles the verifier holds. */
  readonly records?: readonly JsonObject[];
  /** The location records the verifier holds. */
  readonly locations?: readonly JsonObject[];
  /** The feed entries the verifier holds. */
  readonly entries?: readonly unknown[];
}

/** A case of Layer 1, Sections 10 and 12 to 16. */
export type NetworkCase =
  | FeedCase
  | CheckpointCase
  | ReceiveCase
  | SealCase
  | SealedCase
  | ChainCase
  | HelloCase
  | AckCase
  | LocationCase
  | ParticipantCase;

/** A case of the vectors, of whichever kind. */
export type VectorCase =
  | LogCase
  | CountsForCase
  | SentForCase
  | StatusCase
  | AssuranceCase
  | RecordCase
  | JsonCase
  | NetworkCase;

/** The kinds of case, in the order the vectors' README lists them. */
export const CASE_KINDS = [
  "log",
  "countsFor",
  "sentFor",
  "status",
  "assurance",
  "record",
  "json",
  "feed",
  "checkpoint",
  "receive",
  "seal",
  "sealed",
  "chain",
  "hello",
  "ack",
  "location",
  "participant",
] as const;
/** A kind of case. */
export type CaseKind = (typeof CASE_KINDS)[number];

/** The three lists of cases. */
export const SECTIONS = ["valid", "negative", "controls"] as const;
/** One of the three lists of cases. */
export type Section = (typeof SECTIONS)[number];

/** A status the positive part of the vectors expects, by the names of records in `cases`. */
export interface ExpectedStatus {
  /** The name, in `cases`, of the record whose status is expected. */
  readonly of: string;
  /** The names, in `cases`, of the records the status is computed from. */
  readonly records: readonly string[];
  /** The time of computation: a timestamp. */
  readonly at: string;
  /** The status expected (Layer 2, Section 8). */
  readonly expect: string;
}

/** A test key. Every key in the vectors derives from a public seed and must never be used for anything real. */
export interface TestKey {
  /**
   * The seed the key is made from, in hexadecimal: 32 bytes, which are the
   * private key. It is public.
   */
  readonly seed_hex: string;
  /** The public key, as a Multikey string. */
  readonly multikey: string;
  /** `X25519` for an agreement key. An Ed25519 key has no `type`. */
  readonly type?: string;
}

/** `vectors.json`. */
export interface Vectors {
  /** The revision of the specification the vectors are of: its date. */
  readonly spec_revision: string;
  /** The status the vectors give themselves, such as `draft`. */
  readonly status: string;
  /**
   * The verifier's view that every case starts from: the names, in `cases`,
   * of the identity logs and the records it holds.
   */
  readonly baseline: { readonly logs: readonly string[]; readonly records: readonly string[] };
  /** The test keys, each by its label. */
  readonly keys: Readonly<Record<string, TestKey>>;
  /** The positive part: records, logs, addresses, DID documents and expected values, by name. */
  readonly cases: Readonly<Record<string, unknown>>;
  /** Cases that look suspicious and must be accepted. */
  readonly valid: readonly VectorCase[];
  /** Cases every implementation must reject, each with its reason. */
  readonly negative: readonly VectorCase[];
  /** Negative cases changed only in the respect their reason names, which must be accepted. */
  readonly controls: readonly VectorCase[];
}

function fail(message: string): never {
  throw new Error(`vectors.json: ${message}`);
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The members each kind of case must have. */
const REQUIRED_MEMBERS: Readonly<Record<CaseKind, readonly string[]>> = {
  log: ["log"],
  countsFor: ["record", "mind"],
  sentFor: ["record", "mind"],
  status: ["of", "records", "at", "expect"],
  assurance: ["record", "expect"],
  record: ["record"],
  json: ["text"],
  feed: ["author", "entries"],
  checkpoint: ["checkpoint", "entries"],
  receive: ["arrived", "receiver", "at"],
  seal: ["packet", "to", "randomness"],
  sealed: ["sealed", "receiver", "at", "agreementKeys"],
  chain: ["session", "packets", "receiver"],
  hello: ["hello", "origin", "issued", "at"],
  ack: ["ack", "packet"],
  location: ["record"],
  participant: ["record"],
};

/** The members a kind of case may have besides. */
const OPTIONAL_MEMBERS: Readonly<Partial<Record<CaseKind, readonly string[]>>> = {
  receive: ["window", "holdsChain"],
  seal: ["expect"],
  location: ["records"],
  participant: ["records", "locations", "entries"],
};

/** The members any case may have. */
const COMMON_MEMBERS = [
  "name",
  "kind",
  "reason",
  "extraLogs",
  "branches",
  "extraRecords",
  "seen",
] as const;

const TOP_LEVEL_MEMBERS = [
  "spec_revision",
  "status",
  "note",
  "assumption",
  "baseline",
  "keys",
  "cases",
  ...SECTIONS,
] as const;

const isHex = (value: unknown, bytes: number) =>
  typeof value === "string" && value.length === 2 * bytes && /^[0-9a-f]*$/.test(value);
const isLog = (value: unknown) => Array.isArray(value) && value.every(isObject);
const isLogs = (value: unknown) => Array.isArray(value) && value.every(isLog);
const isCopies = (value: unknown) =>
  Array.isArray(value) && value.every((copy) => Array.isArray(copy));

function checkCase(section: Section, value: unknown, index: number): void {
  const where = `${section}[${index}]`;
  if (!isObject(value)) fail(`${where} is not an object`);
  const { name, kind } = value;
  if (typeof name !== "string" || name === "") fail(`${where} has no name`);
  if (!(CASE_KINDS as readonly unknown[]).includes(kind)) {
    fail(`${where} (${name}) has the unknown kind ${JSON.stringify(kind)}`);
  }
  const required = REQUIRED_MEMBERS[kind as CaseKind];
  for (const member of required) {
    if (!(member in value)) fail(`${where} (${name}) has no ${member}`);
  }
  // A member this suite does not know would be ignored, and the case judged
  // with the wrong view: a misspelt `extraLogs` must not pass unnoticed.
  const optional = OPTIONAL_MEMBERS[kind as CaseKind] ?? [];
  for (const member of Object.keys(value)) {
    if (
      !required.includes(member) &&
      !optional.includes(member) &&
      !(COMMON_MEMBERS as readonly string[]).includes(member)
    ) {
      fail(`${where} (${name}) has the unknown member ${JSON.stringify(member)}`);
    }
  }
  const shapes: [member: string, ok: (found: unknown) => boolean, what: string][] = [
    ["extraLogs", isLogs, "an array of logs"],
    ["branches", isCopies, "an array of copies of a log, each an array"],
    ["extraRecords", isLog, "an array of records"],
    ["log", isLog, "a log"],
    ["records", isLog, "an array of records"],
    ["mind", (found) => typeof found === "string", "an address"],
    ["author", (found) => typeof found === "string", "an address"],
    ["receiver", (found) => typeof found === "string", "an address"],
    ["to", (found) => typeof found === "string", "an address"],
    ["randomness", (found) => isHex(found, 32), "32 bytes in hexadecimal"],
    ["sealed", isObject, "a record"],
    [
      "agreementKeys",
      (found) => isObject(found) && Object.values(found).every((key) => isHex(key, 32)),
      "a map of private keys, each 32 bytes in hexadecimal",
    ],
    ["origin", (found) => typeof found === "string", "an origin"],
    ["entries", (found) => Array.isArray(found), "an array"],
    ["packets", isLog, "an array of packets"],
    ["locations", isLog, "an array of records"],
    ["checkpoint", isObject, "a record"],
    ["arrived", isObject, "a record"],
    ["session", isObject, "a record"],
    ["hello", isObject, "a record"],
    ["ack", isObject, "a record"],
    ["packet", isObject, "a record"],
    [
      "window",
      (found) => typeof found === "number" && Number.isSafeInteger(found) && found >= 0,
      "a whole number of seconds",
    ],
    ["holdsChain", (found) => typeof found === "boolean", "true or false"],
    [
      "issued",
      (found) => isObject(found) && Object.values(found).every((time) => typeof time === "string"),
      "a map of timestamps",
    ],
    ["at", (found) => typeof found === "string", "a timestamp"],
    // What a case expects is a status or a level, and for a sealing the record made.
    kind === "seal"
      ? ["expect", isObject, "a record"]
      : ["expect", (found) => typeof found === "string", "a string"],
    ["text", (found) => typeof found === "string", "a string"],
    [
      "seen",
      (found) => isObject(found) && Object.values(found).every((time) => typeof time === "string"),
      "a map of timestamps",
    ],
  ];
  for (const [member, ok, what] of shapes) {
    if (member in value && !ok(value[member])) fail(`${where} (${name}): ${member} is not ${what}`);
  }
}

/**
 * Checks that a parsed `vectors.json` has the shape this suite relies on, and
 * returns it typed. It throws, naming what is wrong, rather than let a
 * malformed file make cases pass by being skipped.
 */
export function parseVectors(value: unknown): Vectors {
  if (!isObject(value)) fail("not an object");
  for (const member of Object.keys(value)) {
    if (!(TOP_LEVEL_MEMBERS as readonly string[]).includes(member)) {
      fail(`unknown member ${JSON.stringify(member)}: this suite would not run what it holds`);
    }
  }
  if (typeof value["spec_revision"] !== "string") fail("no spec_revision");
  if (!isObject(value["cases"])) fail("no cases");
  if (!isObject(value["keys"])) fail("no keys");
  const baseline = value["baseline"];
  if (
    !isObject(baseline) ||
    !Array.isArray(baseline["logs"]) ||
    !Array.isArray(baseline["records"])
  ) {
    fail("no baseline of logs and records");
  }
  for (const name of [...(baseline["logs"] as unknown[]), ...(baseline["records"] as unknown[])]) {
    if (typeof name !== "string" || !(name in value["cases"])) {
      fail(`the baseline names ${JSON.stringify(name)}, which is not in cases`);
    }
  }
  const names = new Set<string>();
  for (const section of SECTIONS) {
    const list = value[section];
    if (!Array.isArray(list)) fail(`no ${section}`);
    list.forEach((item: unknown, index) => {
      checkCase(section, item, index);
      const key = `${section}/${(item as VectorCase).name}`;
      if (names.has(key)) fail(`${key} appears twice`);
      names.add(key);
    });
  }
  return value as unknown as Vectors;
}

/** The record called `name` in the positive part of the vectors. */
export function namedRecord(vectors: Vectors, name: string): JsonObject {
  const value = vectors.cases[name];
  if (!isObject(value)) fail(`cases.${name} is not a record`);
  return value;
}

/** The identity log called `name` in the positive part of the vectors. */
export function namedLog(vectors: Vectors, name: string): Log {
  const value = vectors.cases[name];
  if (!Array.isArray(value) || !value.every(isObject)) fail(`cases.${name} is not a log`);
  return value;
}

/** Every record in the positive part of the vectors: single records and each event of each log. */
export function positiveRecords(vectors: Vectors): { name: string; record: JsonObject }[] {
  const found: { name: string; record: JsonObject }[] = [];
  const isRecord = (value: unknown): value is JsonObject =>
    isObject(value) && value["oip"] === "1" && typeof value["type"] === "string";
  for (const [name, value] of Object.entries(vectors.cases)) {
    if (isRecord(value)) {
      found.push({ name, record: value });
    } else if (Array.isArray(value)) {
      value.forEach((item: unknown, i) => {
        if (isRecord(item)) found.push({ name: `${name}[${i}]`, record: item });
      });
    }
  }
  return found;
}
