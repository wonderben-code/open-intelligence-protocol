// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/** One process at a time for a piece of work in a directory. */

import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { hold, HOLD_STALE_MS, UsageError } from "../src/index.ts";

let root: string;
let count = 0;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "oip-local-hold-"));
});
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

/** A directory of its own for a test. */
const fresh = (): string => join(root, `d${String(++count)}`);

/** Makes a file look as if it was last touched so long ago. */
function aged(file: string, ms: number): void {
  const then = new Date(Date.now() - ms);
  utimesSync(file, then, then);
}

describe("a hold on a directory", () => {
  it("is one process's at a time, and another's once it is let go", () => {
    const dir = fresh();
    const first = hold(dir, "serve.hold", "relays for this gateway");
    expect(first.held).toBe(true);
    expect(readFileSync(join(dir, "serve.hold"), "utf8")).toMatch(
      new RegExp(`^${String(process.pid)} [0-9a-f]{24}\\n$`, "u"),
    );
    expect(() => hold(dir, "serve.hold", "relays for this gateway")).toThrow(UsageError);
    expect(() => hold(dir, "serve.hold", "relays for this gateway")).toThrow(
      /another process relays for this gateway, in .*One at a time/u,
    );
    // Another name in the directory is another hold.
    const other = hold(dir, "other.hold", "does something else");
    other.release();
    first.release();
    expect(first.held).toBe(false);
    expect(existsSync(join(dir, "serve.hold"))).toBe(false);
    const second = hold(dir, "serve.hold", "relays for this gateway");
    expect(second.held).toBe(true);
    second.release();
    // Letting go twice lets nothing else go.
    const third = hold(dir, "serve.hold", "relays for this gateway");
    second.release();
    first.release();
    expect(third.held).toBe(true);
    third.release();
  });

  it("is kept by touching it, and taken over once nobody has touched it for half a minute", () => {
    const dir = fresh();
    const file = join(dir, "serve.hold");
    const left = hold(dir, "serve.hold", "relays");
    // Its holder is alive as long as it touches the file, however long it has had it.
    aged(file, HOLD_STALE_MS - 2000);
    expect(() => hold(dir, "serve.hold", "relays")).toThrow(UsageError);
    aged(file, HOLD_STALE_MS + 1000);
    left.beat();
    expect(() => hold(dir, "serve.hold", "relays")).toThrow(UsageError);
    // A holder that ended without letting go touches nothing.
    aged(file, HOLD_STALE_MS + 1000);
    const next = hold(dir, "serve.hold", "relays");
    expect(next.held).toBe(true);
    expect(existsSync(`${file}.taking`)).toBe(false);
    // The one that was taken over finds out at its next touch, and removes nothing of the other's.
    expect(left.held).toBe(true);
    left.beat();
    expect(left.held).toBe(false);
    left.release();
    expect(next.held).toBe(true);
    expect(() => hold(dir, "serve.hold", "relays")).toThrow(UsageError);
    next.release();
  });

  it("is taken over by one process, whoever else tries at the same moment", () => {
    const dir = fresh();
    const file = join(dir, "serve.hold");
    hold(dir, "serve.hold", "relays");
    aged(file, HOLD_STALE_MS + 1000);
    // Another process is taking it over just now.
    writeFileSync(`${file}.taking`, "1 another\n");
    expect(() => hold(dir, "serve.hold", "relays")).toThrow(UsageError);
    expect(existsSync(`${file}.taking`)).toBe(true);
    // That one ended in the middle of it: its mark is removed, and the next try takes the hold.
    aged(`${file}.taking`, HOLD_STALE_MS + 1000);
    expect(() => hold(dir, "serve.hold", "relays")).toThrow(UsageError);
    expect(existsSync(`${file}.taking`)).toBe(false);
    const taken = hold(dir, "serve.hold", "relays");
    expect(taken.held).toBe(true);
    taken.release();
  });

  it("removes nothing of another process's when it is let go", () => {
    const dir = fresh();
    const file = join(dir, "serve.hold");
    const mine = hold(dir, "serve.hold", "relays");
    // Another process took the hold over, and this one has not looked since.
    writeFileSync(file, "1 0123456789abcdef01234567\n");
    expect(mine.held).toBe(true);
    mine.release();
    expect(mine.held).toBe(false);
    expect(readFileSync(file, "utf8")).toBe("1 0123456789abcdef01234567\n");
    // Or the file is gone already.
    rmSync(file);
    const next = hold(dir, "serve.hold", "relays");
    rmSync(file);
    next.release();
    expect(next.held).toBe(false);
    expect(existsSync(file)).toBe(false);
  });

  it("is not lost by a touch that fails once: it is lost when it was not touched for as long as makes it another's to take", () => {
    const dir = fresh();
    const file = join(dir, "serve.hold");
    const mine = hold(dir, "serve.hold", "relays");
    const mark = readFileSync(file, "utf8");
    // What stands at the file's place cannot be read as a file, this once.
    rmSync(file);
    mkdirSync(file);
    mine.beat();
    expect(mine.held).toBe(true);
    // The next touch finds the file as it was, and the hold is this process's still.
    rmSync(file, { recursive: true });
    writeFileSync(file, mark);
    aged(file, 20_000);
    mine.beat();
    expect(mine.held).toBe(true);
    expect(Date.now() - statSync(file).mtimeMs).toBeLessThan(5000);
    // A hold that cannot be touched for half a minute is another's to take: it is not known
    // to be this one's any more.
    rmSync(file);
    mkdirSync(file);
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(Date.now() + HOLD_STALE_MS - 1000);
      mine.beat();
      expect(mine.held).toBe(true);
      vi.setSystemTime(Date.now() + 1000);
      mine.beat();
      expect(mine.held).toBe(false);
    } finally {
      vi.useRealTimers();
    }
    // Let go, it leaves nothing of its own behind: the next start is not told of a process
    // that is not there.
    rmSync(file, { recursive: true });
    writeFileSync(file, mark);
    mine.release();
    expect(existsSync(file)).toBe(false);
    hold(dir, "serve.hold", "relays").release();
  });

  it("counts the half minute from its last touch, and not from when it was made: a hold that has been kept for long is not lost by one touch that fails", () => {
    const dir = fresh();
    const file = join(dir, "serve.hold");
    const mine = hold(dir, "serve.hold", "relays");
    const mark = readFileSync(file, "utf8");
    const began = Date.now();
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      // Kept for forty seconds: a touch that succeeds renews it.
      vi.setSystemTime(began + 40_000);
      mine.beat();
      expect(mine.held).toBe(true);
      // Five seconds on, what stands at the file's place cannot be touched, this once. The
      // hold was touched five seconds ago, and is this process's still.
      rmSync(file);
      mkdirSync(file);
      vi.setSystemTime(began + 45_000);
      mine.beat();
      expect(mine.held).toBe(true);
      // Not touched for half a minute since: it is another's to take, and known to be lost.
      vi.setSystemTime(began + 40_000 + HOLD_STALE_MS - 1);
      mine.beat();
      expect(mine.held).toBe(true);
      vi.setSystemTime(began + 40_000 + HOLD_STALE_MS);
      mine.beat();
      expect(mine.held).toBe(false);
    } finally {
      vi.useRealTimers();
    }
    rmSync(file, { recursive: true });
    writeFileSync(file, mark);
    mine.release();
    expect(existsSync(file)).toBe(false);
  });

  it("is lost where its file is removed, and says so", () => {
    const dir = fresh();
    const mine = hold(dir, "serve.hold", "relays");
    rmSync(join(dir, "serve.hold"));
    mine.beat();
    expect(mine.held).toBe(false);
    mine.release();
    mine.beat();
    expect(mine.held).toBe(false);
  });
});
