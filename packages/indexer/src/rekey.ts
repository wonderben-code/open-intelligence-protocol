// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * A new key for the indexer's own mind.
 *
 * The indexer signs what it answers with one operational key, which is a
 * file on the machine it runs on. Whoever read that file can sign as the
 * indexer. This gives the key up and puts another in its place: one
 * identity event that removes the old key, says since when it was in
 * another's hands if it was, and names the new one (Layer 1, 3.7).
 *
 * The event is signed with the control key the mind's last event committed
 * to, which `oip-indexer init` wrote to `next-control.key` and the operator
 * was told to keep off the machine. It is used once and kept nowhere: the
 * event commits to a new one, which is written in its place.
 *
 * As in `init`, a key goes into a file that only its owner can read, and
 * nowhere else: nothing here returns one, logs one or puts one in an error.
 */

import { existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import {
  base64urlToBytes,
  bytesToBase64url,
  contentId,
  formatTimestamp,
  type Instant,
  keyHash,
  parseJson,
  parseTimestamp,
  signerFromPrivateKey,
  type SyncSigner,
} from "@oip/core";
import { draftUpdate, FirstSeen, signEventSync, verifyLog } from "@oip/identity";
import { ConfigError, type Randomness } from "@oip/server";

import { INIT_FILES } from "./init.ts";

/** What the key is changed with. */
export interface RekeyOptions {
  /** The directory `oip-indexer init` wrote: the mind's bundle and its operational key. */
  readonly directory: string;
  /**
   * The file with the control key that the mind's next event needs.
   * Default: `next-control.key` in the directory.
   */
  readonly controlFile?: string;
  /**
   * Since when the key that is given up was in another's hands, as a
   * timestamp, if it was. What that key signed from then on counts for
   * nobody who has seen the event (Layer 1, 6.2).
   */
  readonly compromisedSince?: string;
  /** The present. */
  readonly now: Instant;
  /** Where the new keys come from. */
  readonly randomness: Randomness;
}

/** What was done. Nothing of a private key is here. */
export interface Rekeyed {
  /** The mind's address. */
  readonly address: string;
  /** The version of the mind's identity that the new event makes. */
  readonly versionId: string;
  /** The key that was given up, as a Multikey: its public part. */
  readonly gaveUp: string;
  /** The key the indexer signs with now, as a Multikey: its public part. */
  readonly signsWith: string;
  /** The mind's `Bundle`, with the new event: publish it to the mind's resolvers. */
  readonly bundleFile: string;
  /** The new operational key. */
  readonly keyFile: string;
  /** The control key for the event after this one. The indexer never reads it. */
  readonly nextControlKeyFile: string;
  /**
   * The file the control key was read from, where that is not the file in
   * the directory. The key in it has been used: the operator destroys it.
   */
  readonly usedControlFile?: string;
  /**
   * Whether an earlier run that was stopped between its writes had changed
   * the key already, and this one put its files in place and did no more.
   */
  readonly finished?: true;
}

/** What marks a file that an interrupted run wrote and had not yet put in its place. */
const PENDING = ".new";

/** A private key from a file that only its owner can read. Nothing the file holds is in an error. */
function keyIn(path: string, what: string): SyncSigner {
  let held: string;
  try {
    if (process.platform !== "win32" && (statSync(path).mode & 0o077) !== 0) {
      throw new ConfigError([`${path} can be read by others than its owner: give it mode 600`]);
    }
    held = readFileSync(path, "utf8");
  } catch (error) {
    if (error instanceof ConfigError) throw error;
    throw new ConfigError([`${path} cannot be read: it is to hold ${what}`]);
  }
  const key = base64urlToBytes(held.trim());
  if (key?.length !== 32) {
    throw new ConfigError([`${path} does not hold the 32 bytes of a private key as base64url`]);
  }
  return signerFromPrivateKey(key);
}

/** The events of the bundle in a file. */
function logIn(path: string): { readonly mind: string; readonly log: readonly unknown[] } {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new ConfigError([`${path} cannot be read: it is to hold the mind's bundle`]);
  }
  const parsed = parseJson(text);
  const bundle = parsed.ok ? parsed.value : undefined;
  if (typeof bundle !== "object" || bundle === null || Array.isArray(bundle)) {
    throw new ConfigError([`${path} holds no bundle of a mind`]);
  }
  const { type, mind, log } = bundle as { type?: unknown; mind?: unknown; log?: unknown };
  if (type !== "Bundle" || typeof mind !== "string" || !Array.isArray(log)) {
    throw new ConfigError([`${path} holds no bundle of a mind`]);
  }
  return { mind, log: log as readonly unknown[] };
}

/** The state of the mind whose log a bundle file holds, as that log verifies now. */
function stateIn(bundleFile: string, now: Instant) {
  const { log } = logIn(bundleFile);
  // The operator's own file, read now: each event is seen now, and no earlier.
  const seen = new FirstSeen();
  for (const event of log) {
    if (typeof event === "object" && event !== null) seen.sawEvent(contentId(event), now);
  }
  const verified = verifyLog(log, { evidence: seen, asOf: now });
  if (!verified.ok) {
    throw new ConfigError([
      `${bundleFile} holds no log that verifies: ${verified.issues[0].message}`,
    ]);
  }
  const { state } = verified.value.entries[verified.value.entries.length - 1] ?? {};
  if (state === undefined || state.retired || state.controller.kind !== "key") {
    throw new ConfigError([
      `the mind in ${bundleFile} is retired, or is not controlled by a key: this command changes neither`,
    ]);
  }
  return { log, seen, state, next: state.controller.next };
}

/**
 * Finishes or undoes a run that was stopped between its writes.
 *
 * A run writes the new bundle beside the old one first, then the new keys
 * beside theirs, and then puts each in its place, the bundle first. So
 * while the new bundle waits beside the old one nothing has taken effect,
 * and what was written is removed, the bundle last. Once it is gone the
 * event stands, and the keys that wait are the ones it names: they are put
 * where the indexer looks for them. A file that waits and is not what the
 * bundle names was written by nothing here: it is left, and said.
 */
function settle(
  files: Pick<Rekeyed, "bundleFile" | "keyFile" | "nextControlKeyFile">,
  now: Instant,
): "nothing" | "undone" | "finished" {
  const pending = (file: string): string => `${file}${PENDING}`;
  const keys = [files.keyFile, files.nextControlKeyFile].filter((file) =>
    existsSync(pending(file)),
  );
  if (existsSync(pending(files.bundleFile))) {
    for (const file of [...keys, files.bundleFile]) rmSync(pending(file), { force: true });
    return "undone";
  }
  if (keys.length === 0) return "nothing";
  const { state, next } = stateIn(files.bundleFile, now);
  for (const file of keys) {
    const { publicKey } = keyIn(pending(file), "a key that an earlier run made");
    const named =
      file === files.keyFile ? state.keys.includes(publicKey) : next.includes(keyHash(publicKey));
    if (!named) {
      throw new ConfigError([
        `${pending(file)} is not a key that the mind's bundle names. An earlier run did not leave it: look at it, and remove it, before anything else is done`,
      ]);
    }
  }
  for (const file of keys) renameSync(pending(file), file);
  return "finished";
}

/**
 * Gives the indexer's operational key up and makes another.
 *
 * It writes the new bundle, the new operational key and the control key
 * for the event after, each beside the file it replaces, and then puts
 * them in place: the bundle first. A run that is stopped in between is
 * finished by the next.
 *
 * @throws ConfigError if a file is missing or is not what it is to be, the
 *   log in the bundle does not verify, the mind cannot be changed, or the
 *   control key is not the one the mind's next event needs. Nothing is
 *   changed then.
 */
export function rekey(options: RekeyOptions): Rekeyed {
  const { directory, randomness, now } = options;
  const files = {
    bundleFile: join(directory, INIT_FILES.bundle),
    keyFile: join(directory, INIT_FILES.key),
    nextControlKeyFile: join(directory, INIT_FILES.nextControlKey),
  };
  const controlFile = options.controlFile ?? files.nextControlKeyFile;
  const since = options.compromisedSince;
  if (since !== undefined) {
    const at = parseTimestamp(since);
    if (at === undefined || at > now) {
      throw new ConfigError([
        "--compromised-since takes a timestamp that is not in the future, as 2031-01-31T12:00:00Z",
      ]);
    }
  }
  if (settle(files, now) === "finished") {
    // The key was changed by the run that was stopped, and that is all that was asked for:
    // a second event is not made on top of it.
    const stands = stateIn(files.bundleFile, now);
    const [last] = stands.log.slice(-1) as [{ revoked?: readonly { key?: unknown }[] }?];
    const [gone] = last?.revoked ?? [];
    return {
      address: stands.state.mind,
      versionId: stands.state.versionId,
      gaveUp: typeof gone?.key === "string" ? gone.key : "",
      signsWith: keyIn(files.keyFile, "the key the indexer signs with").publicKey,
      ...files,
      finished: true,
    };
  }
  const { log, seen, state, next: committed } = stateIn(files.bundleFile, now);
  const old = keyIn(files.keyFile, "the key the indexer signs with");
  if (!state.keys.includes(old.publicKey)) {
    throw new ConfigError([
      `${files.keyFile} holds no key that the mind in ${files.bundleFile} signs with`,
    ]);
  }
  const control = keyIn(controlFile, "the control key the mind's next identity event needs");
  if (!committed.includes(keyHash(control.publicKey))) {
    throw new ConfigError([
      `${controlFile} does not hold the control key that the mind's next identity event needs`,
    ]);
  }
  const [operational, next] = [randomness.bytes(32), randomness.bytes(32)];
  const signsWith = signerFromPrivateKey(operational).publicKey;
  // Not earlier than the event before it (Layer 1, 3.2), whatever this clock says, and to the
  // second, as the genesis is.
  const present = now - (now % 1_000_000_000n);
  const created = formatTimestamp(present > state.created ? present : state.created);
  const event = signEventSync(
    draftUpdate(state, created, {
      controller: {
        keys: [control.publicKey],
        next: [keyHash(signerFromPrivateKey(next).publicKey)],
      },
      // The other keys the mind signs with stay: the one in the file is the one given up.
      keys: [...state.keys.filter((key) => key !== old.publicKey), signsWith].map((key) => ({
        key,
      })),
      revoked: [
        { key: old.publicKey, ...(since === undefined ? {} : { compromisedSince: since }) },
      ],
    }),
    [{ control }],
  );
  const extended = [...log, event];
  seen.sawEvent(contentId(event), now);
  const after = verifyLog(extended, { evidence: seen, asOf: now });
  if (!after.ok) {
    throw new ConfigError([`the event does not verify: ${after.issues[0].message}`]);
  }
  const secret = { mode: 0o600, flag: "wx" } as const;
  const pending = (file: string): string => `${file}${PENDING}`;
  // The bundle is written first and put in place first. While it waits beside the old one,
  // nothing has taken effect, whatever else was written (`settle`).
  const bundle = { oip: "1", type: "Bundle", mind: state.mind, log: extended };
  writeFileSync(pending(files.bundleFile), `${JSON.stringify(bundle, undefined, 2)}\n`, {
    mode: 0o644,
    flag: "wx",
  });
  writeFileSync(pending(files.keyFile), `${bytesToBase64url(operational)}\n`, secret);
  writeFileSync(pending(files.nextControlKeyFile), `${bytesToBase64url(next)}\n`, secret);
  // Once the bundle is in place the event stands, and the keys follow it.
  renameSync(pending(files.bundleFile), files.bundleFile);
  renameSync(pending(files.keyFile), files.keyFile);
  // The control key that signed is used up (Layer 1, 7.4): where it was the file in the
  // directory, the new one takes its place and nothing of it is left.
  renameSync(pending(files.nextControlKeyFile), files.nextControlKeyFile);
  const last = after.value.entries[after.value.entries.length - 1];
  return {
    address: state.mind,
    versionId: last?.state.versionId ?? "",
    gaveUp: old.publicKey,
    signsWith,
    ...files,
    ...(controlFile === files.nextControlKeyFile ? {} : { usedControlFile: controlFile }),
  };
}

/** How `oip-indexer rekey` is used. */
export const REKEY_USAGE = `Usage: oip-indexer rekey <directory> [--control <file>] [--compromised-since <timestamp>]

Gives up the key the indexer signs with, and makes another. Stop the indexer first.
It reads, in <directory>:

  ${INIT_FILES.bundle}        the mind's Bundle, to which it adds one identity event
  ${INIT_FILES.key}    the key that is given up: the new one is written in its place

and the control key that the mind's next identity event needs, which \`init\` wrote to
${INIT_FILES.nextControlKey} and told you to keep somewhere safer: name the file with --control,
or put it back in <directory>. The key is used once. A new one, for the event after
this, is written to <directory>/${INIT_FILES.nextControlKey}: move that one off the machine too.

  --compromised-since <timestamp>   since when the old key was in another's hands, as
                                    2031-01-31T12:00:00Z. What it signed from then on
                                    counts for nobody who has seen the event.

Then publish the Bundle to the mind's resolvers, and start the indexer again.
`;

/**
 * The command `oip-indexer rekey`.
 *
 * @param args - The arguments after `rekey`.
 * @param edges - The clock, the randomness, and where to write.
 * @returns The exit code: 0 if the key was changed, 1 if it was not, 2 for wrong arguments.
 */
export function rekeyCommand(
  args: readonly string[],
  edges: {
    readonly now: Instant;
    readonly randomness: Randomness;
    readonly out: (text: string) => void;
    readonly err: (text: string) => void;
  },
): number {
  const wrong = (why: string): number => {
    edges.err(`oip-indexer rekey: ${why}\n\n${REKEY_USAGE}`);
    return 2;
  };
  const positional: string[] = [];
  let controlFile: string | undefined;
  let compromisedSince: string | undefined;
  for (let at = 0; at < args.length; at++) {
    const arg = args[at] ?? "";
    if (arg === "--help" || arg === "-h") {
      edges.out(REKEY_USAGE);
      return 0;
    }
    if (arg === "--control") {
      controlFile = args[++at];
      if (controlFile === undefined) return wrong("--control takes a file");
    } else if (arg === "--compromised-since") {
      compromisedSince = args[++at];
      if (compromisedSince === undefined) return wrong("--compromised-since takes a timestamp");
    } else if (arg.startsWith("--")) return wrong(`${arg} is no option of this command`);
    else positional.push(arg);
  }
  const [directory, ...more] = positional;
  if (directory === undefined || more.length > 0) return wrong("give one directory");
  try {
    const done = rekey({
      directory,
      now: edges.now,
      randomness: edges.randomness,
      ...(controlFile === undefined ? {} : { controlFile }),
      ...(compromisedSince === undefined ? {} : { compromisedSince }),
    });
    edges.out(
      [
        ...(done.finished === true
          ? ["An earlier run had changed the key and was stopped. It is finished now:"]
          : []),
        `The mind ${done.address} is now at version ${done.versionId}.`,
        `It gave up the key ${done.gaveUp}, and signs with ${done.signsWith}.`,
        `  OIP_INDEXER_BUNDLE_FILE=${done.bundleFile}`,
        `  OIP_INDEXER_KEY_FILE=${done.keyFile}`,
        `The control key for its next identity event is in ${done.nextControlKeyFile}.`,
        "The indexer never reads that file: keep it somewhere safer than this machine.",
        ...(done.usedControlFile === undefined
          ? []
          : [
              `The key in ${done.usedControlFile} has been used, and signs nothing more: destroy it.`,
            ]),
        "Publish the Bundle to the mind's resolvers before the indexer is started again:",
        "until they have the event, nobody knows that the old key was given up.",
        "",
      ].join("\n"),
    );
    return 0;
  } catch (error) {
    // What went wrong is said without anything a key file holds: an error here never has it.
    edges.err(
      `oip-indexer rekey: ${error instanceof ConfigError ? error.problems.join("; ") : "the key could not be changed"}\n`,
    );
    return 1;
  }
}
