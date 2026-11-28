// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** A new key for the indexer's own mind, made by `oip-indexer rekey`. */

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  base64urlToBytes,
  bytesToBase64url,
  contentId,
  keyHash,
  sha256,
  signerFromPrivateKey,
  utf8,
} from "@oip/core";
import { draftRetire, FirstSeen, LogBook, signEventSync } from "@oip/identity";
import { ConfigError, type Randomness } from "@oip/server";
import { clause, repoRoot } from "@oip/testkit";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  init,
  INIT_FILES,
  rekey,
  REKEY_USAGE,
  rekeyCommand,
  type Running,
  start,
} from "../src/index.ts";

const CREATED = "2026-11-20T04:00:00Z";
/** A day after the mind was made. */
const NOW = 1_795_233_600_000_000_000n;

let directory: string;
let running: Running[];

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "oip-indexer-rekey-"));
  running = [];
});
afterEach(async () => {
  for (const service of running) await service.stop("test over");
  rmSync(directory, { recursive: true, force: true });
});

/** Randomness that is the same in every run: hashes of a counter, under a name. */
function counting(name: string): Randomness & { given: number } {
  const drawn = {
    given: 0,
    bytes: (length: number): Uint8Array => {
      drawn.given += 1;
      return sha256(utf8(`${name}/${String(drawn.given)}`)).subarray(0, length);
    },
  };
  return drawn;
}

/** The public key of the private key a file holds. */
const publicKeyIn = (path: string): string =>
  signerFromPrivateKey(base64urlToBytes(readFileSync(path, "utf8").trim()) ?? new Uint8Array(0))
    .publicKey;

interface Event {
  type: string;
  seq?: number;
  prev?: string;
  created: string;
  controller: { keys: string[]; next: string[] };
  keys: { key: string }[];
  revoked?: { key: string; compromisedSince?: string }[];
}
const logIn = (file: string): Event[] =>
  (JSON.parse(readFileSync(file, "utf8")) as { log: Event[] }).log;

/** What the directory holds, file by file. */
const held = (): Record<string, string> =>
  Object.fromEntries(
    readdirSync(directory)
      .toSorted()
      .map((name) => [name, readFileSync(join(directory, name), "utf8")]),
  );

/** Whether a log verifies for someone who sees all of it now. */
function verifies(log: readonly unknown[]): boolean {
  const seen = new FirstSeen();
  return new LogBook(seen).witness(log, NOW + 1_000_000_000n, seen).ok;
}

const file = (name: keyof typeof INIT_FILES): string => join(directory, INIT_FILES[name]);

describe(`${clause("L1 3.7", "L1 6.2")} a new key for the indexer's mind`, () => {
  it("is one event that gives the old key up, names the new one, and commits to the control key after", () => {
    const made = init({ directory, created: CREATED, randomness: counting("init") });
    const before = {
      operational: publicKeyIn(made.keyFile),
      control: publicKeyIn(made.nextControlKeyFile),
    };
    const done = rekey({ directory, now: NOW, randomness: counting("rekey") });
    const [genesis, update] = logIn(made.bundleFile);
    expect(logIn(made.bundleFile)).toHaveLength(2);
    expect(verifies(logIn(made.bundleFile))).toBe(true);
    expect(update).toMatchObject({
      type: "Update",
      seq: 1,
      prev: contentId(genesis ?? {}),
      // To the second, a day after the genesis.
      created: "2026-11-21T04:00:00Z",
      // Signed by the control key the genesis committed to, which is revealed here.
      controller: { keys: [before.control] },
      revoked: [{ key: before.operational }],
    });
    expect(genesis?.controller.next).toStrictEqual([keyHash(before.control)]);
    // The key the indexer signs with now is the one in its file, and no other is the mind's.
    const now = {
      operational: publicKeyIn(made.keyFile),
      control: publicKeyIn(file("nextControlKey")),
    };
    expect(update?.keys).toStrictEqual([{ key: now.operational }]);
    expect(update?.controller.next).toStrictEqual([keyHash(now.control)]);
    expect(new Set([before.operational, before.control, now.operational, now.control]).size).toBe(
      4,
    );
    expect(done).toStrictEqual({
      address: made.address,
      versionId: `1-${contentId(update ?? {})}`,
      gaveUp: before.operational,
      signsWith: now.operational,
      bundleFile: made.bundleFile,
      keyFile: made.keyFile,
      nextControlKeyFile: made.nextControlKeyFile,
    });
    // The files are the three there were, each for its owner as before.
    expect(readdirSync(directory).toSorted()).toStrictEqual(Object.values(INIT_FILES).toSorted());
    expect(statSync(made.keyFile).mode & 0o777).toBe(0o600);
    expect(statSync(made.nextControlKeyFile).mode & 0o777).toBe(0o600);
    expect(statSync(made.bundleFile).mode & 0o777).toBe(0o644);
    // And again: the key that was kept for the next event is the one that signs it.
    const again = rekey({ directory, now: NOW + 5_000_000_000n, randomness: counting("again") });
    const [, , third] = logIn(made.bundleFile);
    expect(third).toMatchObject({ seq: 2, controller: { keys: [now.control] } });
    expect(again.versionId).toBe(`2-${contentId(third ?? {})}`);
    expect(verifies(logIn(made.bundleFile))).toBe(true);
  });

  it("says since when the old key was in another's hands, where it was", () => {
    init({ directory, created: CREATED, randomness: counting("init") });
    const old = publicKeyIn(file("key"));
    rekey({
      directory,
      now: NOW,
      randomness: counting("rekey"),
      compromisedSince: "2026-11-20T09:30:00Z",
    });
    expect(logIn(file("bundle"))[1]?.revoked).toStrictEqual([
      { key: old, compromisedSince: "2026-11-20T09:30:00Z" },
    ]);
    expect(verifies(logIn(file("bundle")))).toBe(true);
    // A time that is none, or that has not come, is refused before anything is read.
    const before = held();
    for (const since of ["yesterday", "2026-11-22T00:00:00Z"]) {
      expect(() =>
        rekey({ directory, now: NOW, randomness: counting("no"), compromisedSince: since }),
      ).toThrow(ConfigError);
    }
    expect(held()).toStrictEqual(before);
  });

  it("is dated no earlier than the event before it, and is not made by a clock that is far behind", () => {
    init({ directory, created: CREATED, randomness: counting("init") });
    const before = held();
    // A clock that is a week behind the genesis cannot tell that the log verifies (core 9.5):
    // the operator's clock is to be set right first.
    const far = NOW - 8n * 86_400_000_000_000n;
    expect(() => rekey({ directory, now: far, randomness: counting("no") })).toThrow(
      /holds no log that verifies: /u,
    );
    expect(held()).toStrictEqual(before);
    // One that is a minute and a half behind is within what clocks may differ by. The event
    // is dated as the genesis is, and not before it (Layer 1, 3.2).
    const behind = NOW - 86_400_000_000_000n - 90_000_000_000n;
    rekey({ directory, now: behind, randomness: counting("rekey") });
    expect(logIn(file("bundle"))[1]?.created).toBe(CREATED);
    expect(verifies(logIn(file("bundle")))).toBe(true);
  });

  it("takes the control key from where the operator kept it, and says that it is used", () => {
    init({ directory, created: CREATED, randomness: counting("init") });
    const safe = mkdtempSync(join(tmpdir(), "oip-indexer-safe-"));
    try {
      const kept = join(safe, "control.key");
      renameSync(file("nextControlKey"), kept);
      const used = readFileSync(kept, "utf8");
      // Without it, in the directory or named, nothing is done.
      const before = held();
      expect(() => rekey({ directory, now: NOW, randomness: counting("no") })).toThrow(
        new ConfigError([
          `${file("nextControlKey")} cannot be read: it is to hold the control key the mind's next identity event needs`,
        ]),
      );
      expect(held()).toStrictEqual(before);
      const done = rekey({ directory, now: NOW, randomness: counting("rekey"), controlFile: kept });
      expect(done.usedControlFile).toBe(kept);
      // The operator's file is the operator's to destroy: it is as it was.
      expect(readFileSync(kept, "utf8")).toBe(used);
      // The key for the event after is in the directory, to be moved off the machine in turn.
      expect(logIn(file("bundle"))[1]?.controller.next).toStrictEqual([
        keyHash(publicKeyIn(file("nextControlKey"))),
      ]);
      expect(publicKeyIn(file("nextControlKey"))).not.toBe(publicKeyIn(kept));
    } finally {
      rmSync(safe, { recursive: true, force: true });
    }
  });

  it("changes nothing where a file is not what it is to be", () => {
    init({ directory, created: CREATED, randomness: counting("init") });
    const before = held();
    const other = bytesToBase64url(sha256(utf8("another key")));
    const cases: [string, () => void, string][] = [
      [
        "a control key that is not the one the mind's next event needs",
        () => {
          writeFileSync(file("nextControlKey"), `${other}\n`, { mode: 0o600 });
        },
        `${file("nextControlKey")} does not hold the control key that the mind's next identity event needs`,
      ],
      [
        "an operational key that is not the mind's",
        () => {
          writeFileSync(file("key"), `${other}\n`, { mode: 0o600 });
        },
        `${file("key")} holds no key that the mind in ${file("bundle")} signs with`,
      ],
      [
        "a key that others can read",
        () => {
          chmodSync(file("key"), 0o644);
        },
        `${file("key")} can be read by others than its owner: give it mode 600`,
      ],
      [
        "a key file that holds no key",
        () => {
          writeFileSync(file("nextControlKey"), "not a key\n", { mode: 0o600 });
        },
        `${file("nextControlKey")} does not hold the 32 bytes of a private key as base64url`,
      ],
      [
        "no bundle",
        () => {
          rmSync(file("bundle"));
        },
        `${file("bundle")} cannot be read: it is to hold the mind's bundle`,
      ],
      [
        "a bundle that is none",
        () => {
          writeFileSync(file("bundle"), '{"type":"Bundle","mind":7}');
        },
        `${file("bundle")} holds no bundle of a mind`,
      ],
      [
        "what is no JSON",
        () => {
          writeFileSync(file("bundle"), "{");
        },
        `${file("bundle")} holds no bundle of a mind`,
      ],
    ];
    for (const [what, spoil, why] of cases) {
      spoil();
      const spoilt = held();
      const drawn = counting("no");
      expect(() => rekey({ directory, now: NOW, randomness: drawn }), what).toThrow(
        new ConfigError([why]),
      );
      // No key was drawn, and nothing was written.
      expect(drawn.given, what).toBe(0);
      expect(held(), what).toStrictEqual(spoilt);
      for (const [name, text] of Object.entries(before)) {
        writeFileSync(join(directory, name), text);
      }
      chmodSync(file("key"), 0o600);
    }
    // A log that does not verify: its genesis with another date, under the same signature.
    const bundle = JSON.parse(before[INIT_FILES.bundle] ?? "{}") as { log: [Event] };
    bundle.log[0].created = "2026-11-20T04:00:01Z";
    writeFileSync(file("bundle"), JSON.stringify(bundle));
    expect(() => rekey({ directory, now: NOW, randomness: counting("no") })).toThrow(
      /holds no log that verifies: /u,
    );
    // And a mind that has retired: its log has ended, and no key of it signs anything.
    const whole = JSON.parse(before[INIT_FILES.bundle] ?? "{}") as { mind: string; log: [Event] };
    const control = signerFromPrivateKey(
      base64urlToBytes((before[INIT_FILES.nextControlKey] ?? "").trim()) ?? new Uint8Array(0),
    );
    const retire = signEventSync(
      draftRetire(
        { mind: whole.mind, seq: 0, head: contentId(whole.log[0]) },
        "2026-11-20T05:00:00Z",
        { controller: { keys: [control.publicKey], next: [] } },
      ),
      [{ control }],
    );
    writeFileSync(file("bundle"), JSON.stringify({ ...whole, log: [...whole.log, retire] }));
    const retired = held();
    expect(() => rekey({ directory, now: NOW, randomness: counting("no") })).toThrow(
      new ConfigError([
        `the mind in ${file("bundle")} is retired, or is not controlled by a key: this command changes neither`,
      ]),
    );
    expect(held()).toStrictEqual(retired);
  });
});

describe("a run of oip-indexer rekey that was stopped between its writes", () => {
  const pending = (name: keyof typeof INIT_FILES): string => `${file(name)}.new`;

  /** The directory as a finished run leaves it, and as it was before that run. */
  function ran(): { before: Record<string, string>; after: Record<string, string> } {
    init({ directory, created: CREATED, randomness: counting("init") });
    const before = held();
    rekey({ directory, now: NOW, randomness: counting("rekey") });
    return { before, after: held() };
  }
  const put = (files: Record<string, string>): void => {
    for (const name of readdirSync(directory)) rmSync(join(directory, name));
    for (const [name, text] of Object.entries(files)) {
      writeFileSync(join(directory, name), text, { mode: name.endsWith(".json") ? 0o644 : 0o600 });
    }
  };

  it("is undone where the new bundle had not been put in place: the mind is as it was, and the key is changed afresh", () => {
    const { before, after } = ran();
    // Stopped after each write in turn, before the first rename.
    for (const written of [
      ["bundle"],
      ["bundle", "key"],
      ["bundle", "key", "nextControlKey"],
    ] as const) {
      put({
        ...before,
        ...Object.fromEntries(
          written.map((name) => [`${INIT_FILES[name]}.new`, after[INIT_FILES[name]] ?? ""]),
        ),
      });
      const done = rekey({ directory, now: NOW, randomness: counting("afresh") });
      expect(done.finished, written.join()).toBeUndefined();
      expect(readdirSync(directory).toSorted()).toStrictEqual(Object.values(INIT_FILES).toSorted());
      // One event on the log, signed anew: the keys of the run that was stopped are gone.
      const log = logIn(file("bundle"));
      expect(log).toHaveLength(2);
      expect(verifies(log)).toBe(true);
      expect(held()).not.toStrictEqual(after);
      expect(log[1]?.keys).toStrictEqual([{ key: publicKeyIn(file("key")) }]);
    }
  });

  it("is finished where the new bundle was in place: its keys are put where the indexer looks, and no second event is made", () => {
    const { before, after } = ran();
    // Stopped after the bundle was put in place, and after the operational key was.
    for (const placed of [["bundle"], ["bundle", "key"]] as const) {
      const waiting = (["key", "nextControlKey"] as const).filter(
        (name) => !(placed as readonly string[]).includes(name),
      );
      put({
        ...before,
        ...Object.fromEntries(
          placed.map((name) => [INIT_FILES[name], after[INIT_FILES[name]] ?? ""]),
        ),
        ...Object.fromEntries(
          waiting.map((name) => [`${INIT_FILES[name]}.new`, after[INIT_FILES[name]] ?? ""]),
        ),
      });
      const drawn = counting("none");
      const done = rekey({ directory, now: NOW, randomness: drawn });
      expect(drawn.given).toBe(0);
      expect(held(), placed.join()).toStrictEqual(after);
      const [, update] = logIn(file("bundle"));
      expect(done).toStrictEqual({
        address: done.address,
        versionId: `1-${contentId(update ?? {})}`,
        gaveUp: update?.revoked?.[0]?.key,
        signsWith: publicKeyIn(file("key")),
        bundleFile: file("bundle"),
        keyFile: file("key"),
        nextControlKeyFile: file("nextControlKey"),
        finished: true,
      });
    }
  });

  it("leaves alone a file that waits and is nothing the bundle names, and says so", () => {
    const { after } = ran();
    const stray = bytesToBase64url(sha256(utf8("a stray key")));
    for (const name of ["key", "nextControlKey"] as const) {
      put({ ...after, [`${INIT_FILES[name]}.new`]: `${stray}\n` });
      const as = held();
      expect(() => rekey({ directory, now: NOW, randomness: counting("no") })).toThrow(
        new ConfigError([
          `${pending(name)} is not a key that the mind's bundle names. An earlier run did not leave it: look at it, and remove it, before anything else is done`,
        ]),
      );
      expect(held()).toStrictEqual(as);
    }
  });
});

describe("the command oip-indexer rekey", () => {
  /** Runs the command and keeps what it wrote. */
  const run = (args: string[], name = "rekey") => {
    const text = { out: "", err: "" };
    const code = rekeyCommand(args, {
      now: NOW,
      randomness: counting(name),
      out: (more) => {
        text.out += more;
      },
      err: (more) => {
        text.err += more;
      },
    });
    return { code, ...text };
  };

  it("changes the key and says what to do next, and nothing of a key that is secret", () => {
    const made = init({ directory, created: CREATED, randomness: counting("init") });
    const secrets = [
      readFileSync(file("key"), "utf8"),
      readFileSync(file("nextControlKey"), "utf8"),
    ];
    const old = publicKeyIn(file("key"));
    const { code, out, err } = run([directory, "--compromised-since", "2026-11-20T09:30:00Z"]);
    expect([code, err]).toStrictEqual([0, ""]);
    secrets.push(readFileSync(file("key"), "utf8"), readFileSync(file("nextControlKey"), "utf8"));
    for (const secret of secrets) expect(out).not.toContain(secret.trim());
    const [, update] = logIn(file("bundle"));
    expect(out).toBe(
      [
        `The mind ${made.address} is now at version 1-${contentId(update ?? {})}.`,
        `It gave up the key ${old}, and signs with ${publicKeyIn(file("key"))}.`,
        `  OIP_INDEXER_BUNDLE_FILE=${file("bundle")}`,
        `  OIP_INDEXER_KEY_FILE=${file("key")}`,
        `The control key for its next identity event is in ${file("nextControlKey")}.`,
        "The indexer never reads that file: keep it somewhere safer than this machine.",
        "Publish the Bundle to the mind's resolvers before the indexer is started again:",
        "until they have the event, nobody knows that the old key was given up.",
        "",
      ].join("\n"),
    );
    expect(update?.revoked?.[0]?.compromisedSince).toBe("2026-11-20T09:30:00Z");
    // With the control key in a file elsewhere, it says that the file's key is used up.
    const kept = join(directory, "kept.key");
    copyFileSync(file("nextControlKey"), kept);
    const again = run([directory, "--control", kept], "again");
    expect(again.code).toBe(0);
    expect(again.out).toContain(
      `The key in ${kept} has been used, and signs nothing more: destroy it.\n`,
    );
  });

  it("says how it is used, what is wrong with how it was, and why a key was not changed", () => {
    expect(run(["--help"])).toStrictEqual({ code: 0, out: REKEY_USAGE, err: "" });
    expect(run(["-h"])).toStrictEqual({ code: 0, out: REKEY_USAGE, err: "" });
    const wrong: [string[], string][] = [
      [[], "give one directory"],
      [[directory, "another"], "give one directory"],
      [[directory, "--control"], "--control takes a file"],
      [[directory, "--compromised-since"], "--compromised-since takes a timestamp"],
      [[directory, "--force"], "--force is no option of this command"],
    ];
    for (const [args, why] of wrong) {
      expect(run(args)).toStrictEqual({
        code: 2,
        out: "",
        err: `oip-indexer rekey: ${why}\n\n${REKEY_USAGE}`,
      });
    }
    // A directory with no mind in it: said, with 1, and nothing made.
    const none = run([directory]);
    expect([none.code, none.out]).toStrictEqual([1, ""]);
    expect(none.err).toBe(
      `oip-indexer rekey: ${file("bundle")} cannot be read: it is to hold the mind's bundle\n`,
    );
    expect(readdirSync(directory)).toStrictEqual([]);
    init({ directory, created: CREATED, randomness: counting("init") });
    const future = run([directory, "--compromised-since", "2031-01-01T00:00:00Z"]);
    expect(future.code).toBe(1);
    expect(future.err).toContain("--compromised-since takes a timestamp that is not in the future");
  });

  it(`gives the indexer a key it starts with and signs as, and the old key starts nothing ${clause("L1 18.3")}`, async () => {
    const bin = join(repoRoot, "packages", "indexer", "src", "bin.ts");
    const node = (...args: string[]) =>
      spawnSync(process.execPath, ["--conditions=@oip/source", bin, ...args], {
        encoding: "utf8",
        env: { PATH: process.env["PATH"] ?? "" },
      });
    const home = join(directory, "mind");
    expect(node("init", home).status).toBe(0);
    const old = join(directory, "old.key");
    copyFileSync(join(home, INIT_FILES.key), old);
    const changed = node("rekey", home);
    expect([changed.status, changed.stderr]).toStrictEqual([0, ""]);
    const settings = (key: string) => ({
      OIP_INDEXER_ORIGIN: "https://indexer.example",
      OIP_INDEXER_HOST: "127.0.0.1",
      OIP_INDEXER_PORT: "0",
      OIP_INDEXER_DATABASE: join(directory, "indexer.db"),
      OIP_INDEXER_BUNDLE_FILE: join(home, INIT_FILES.bundle),
      OIP_INDEXER_KEY_FILE: key,
    });
    // The key that was given up is no key of the mind the bundle is of.
    await expect(start(settings(old), { sink: () => undefined })).rejects.toThrow(ConfigError);
    const service = await start(settings(join(home, INIT_FILES.key)), { sink: () => undefined });
    running.push(service);
    const answered = await fetch(`http://127.0.0.1:${String(service.port)}/oip/v1/query`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ want: "anything" }),
    });
    const result = (await answered.json()) as {
      author: string;
      proof: { verificationMethod: string }[];
    };
    expect(result.author).toBe(service.address);
    // Signed with the new key, at the version the new event made.
    const [, update] = logIn(join(home, INIT_FILES.bundle));
    expect(result.proof[0]?.verificationMethod).toBe(
      `${service.address}?versionId=1-${contentId(update ?? {})}#${publicKeyIn(join(home, INIT_FILES.key))}`,
    );
  });
});
