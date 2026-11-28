// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The stretching of a passphrase (ADR-0040): Node's own scrypt on Node, and
 * that of `@noble/hashes` elsewhere. They are one function, and each is held
 * to RFC 7914 before it is trusted (ADR-0002).
 */

import { afterEach, describe, expect, it, vi } from "vitest";

import { nobleScrypt, nodeScrypt, type Stretch, stretch } from "../src/stretch.ts";

import { hex } from "./helpers.ts";

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

/** RFC 7914, Section 12: the first three test vectors. The fourth takes a gibibyte. */
const RFC_7914 = [
  {
    password: "",
    salt: "",
    work: { n: 16, r: 1, p: 1 },
    key: "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
  },
  {
    password: "password",
    salt: "NaCl",
    work: { n: 1024, r: 8, p: 16 },
    key: "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
  },
  {
    password: "pleaseletmein",
    salt: "SodiumChloride",
    work: { n: 16384, r: 8, p: 1 },
    key: "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
  },
];
const MAXMEM = 64 * 2 ** 20;

afterEach(() => {
  vi.restoreAllMocks();
  vi.resetModules();
});

/** What was found, or the test fails: there is one to be found where these tests run. */
function found(stretching: Stretch | undefined): Stretch {
  if (stretching === undefined) throw new Error("no scrypt of Node's was found");
  return stretching;
}

describe("the scrypt a passphrase is stretched with", () => {
  it("is Node's own on Node, and gives the keys of RFC 7914, Section 12", async () => {
    const ofNode = found(nodeScrypt());
    for (const { password, salt, work, key } of RFC_7914) {
      const derived = await ofNode(utf8(password), utf8(salt), {
        ...work,
        length: 64,
        maxmem: MAXMEM,
      });
      expect(hex(derived)).toBe(key);
      // A plain array of bytes, as the other gives: not a Buffer of Node's.
      expect(Object.getPrototypeOf(derived)).toBe(Uint8Array.prototype);
    }
  });

  it("is that of @noble/hashes elsewhere, which gives the same keys", async () => {
    for (const { password, salt, work, key } of RFC_7914) {
      const derived = await nobleScrypt(utf8(password), utf8(salt), {
        ...work,
        length: 64,
        maxmem: MAXMEM,
      });
      expect(hex(derived)).toBe(key);
    }
  });

  it("is one function: both give the same key for what a keystore asks", async () => {
    const work = { n: 2 ** 14, r: 8, p: 1, length: 32, maxmem: 128 * 2 ** 20 * 8 + 2 ** 20 };
    const ofNode = found(nodeScrypt());
    for (const [secret, salt] of [
      ["correct horse battery staple", "0123456789abcdef"],
      ["été — a passphrase with more than ASCII", "fedcba9876543210"],
    ] as const) {
      const one = await ofNode(utf8(secret), utf8(salt), work);
      const other = await nobleScrypt(utf8(secret), utf8(salt), work);
      expect(one).toHaveLength(32);
      expect(hex(one)).toBe(hex(other));
    }
  });

  it("is found on Node alone: where there is no such module, there is none of Node's", () => {
    expect(nodeScrypt({})).toBeUndefined();
    expect(nodeScrypt({ process: {} })).toBeUndefined();
    expect(nodeScrypt({ process: { getBuiltinModule: "no function" } })).toBeUndefined();
    expect(nodeScrypt({ process: { getBuiltinModule: () => undefined } })).toBeUndefined();
    expect(nodeScrypt({ process: { getBuiltinModule: () => ({}) } })).toBeUndefined();
    expect(nodeScrypt({ process: { getBuiltinModule: () => ({ scrypt: 7 }) } })).toBeUndefined();
  });

  it("asks Node for its module by name, and its scrypt for what was asked of it", async () => {
    const asked: unknown[] = [];
    const made = Uint8Array.of(1, 2, 3, 4);
    const stretching = nodeScrypt({
      process: {
        getBuiltinModule(this: unknown, id: string) {
          asked.push(id, this !== undefined);
          return {
            scrypt: (
              password: Uint8Array,
              salt: Uint8Array,
              length: number,
              options: object,
              done: (error: Error | null, key: Uint8Array) => void,
            ) => {
              asked.push(hex(password), hex(salt), length, options);
              done(null, made);
            },
          };
        },
      },
    });
    const derived = await found(stretching)(Uint8Array.of(0xaa), Uint8Array.of(0xbb), {
      n: 32,
      r: 8,
      p: 1,
      length: 4,
      maxmem: 4096,
    });
    expect(asked).toStrictEqual([
      "node:crypto",
      true,
      "aa",
      "bb",
      4,
      { N: 32, r: 8, p: 1, maxmem: 4096 },
    ]);
    expect([...derived]).toStrictEqual([1, 2, 3, 4]);
    // The buffer that Node made holds the key no longer.
    expect([...made]).toStrictEqual([0, 0, 0, 0]);
  });

  it("fails as Node's scrypt fails", async () => {
    const failing = nodeScrypt({
      process: {
        getBuiltinModule: () => ({
          scrypt: (
            _password: Uint8Array,
            _salt: Uint8Array,
            _length: number,
            _options: object,
            done: (error: Error | null, key: Uint8Array) => void,
          ) => {
            done(new Error("the memory limit is exceeded"), new Uint8Array());
          },
        }),
      },
    });
    await expect(
      found(failing)(Uint8Array.of(1), Uint8Array.of(2), {
        n: 16,
        r: 1,
        p: 1,
        length: 32,
        maxmem: 1,
      }),
    ).rejects.toThrow("the memory limit is exceeded");
    // And Node's own refuses what would take more memory than it was allowed.
    await expect(
      found(nodeScrypt())(utf8("a"), utf8("b"), {
        n: 2 ** 14,
        r: 8,
        p: 1,
        length: 32,
        maxmem: 1024,
      }),
    ).rejects.toThrow();
  });

  it("is the one a passphrase lock uses on Node, and the other where Node's is not to be had", async () => {
    expect(stretch).not.toBe(nobleScrypt);
    const crypto = process.getBuiltinModule("node:crypto");
    const used = vi.spyOn(crypto, "scrypt");
    vi.resetModules();
    const { passphrase, SCRYPT_MIN_N } = await import("../src/lock.ts");
    const { systemRandomness } = await import("../src/randomness.ts");
    const lock = passphrase("a passphrase of a test", { n: SCRYPT_MIN_N });
    const context = { keystore: "a-keystore", role: "signing" } as const;
    const fresh = await lock.fresh(context, systemRandomness);
    expect(used).toHaveBeenCalledTimes(1);
    expect(fresh.key).toHaveLength(32);
    // The header says how the key is found again, and it is.
    const again = await lock.key(fresh.header, context);
    expect(hex(again)).toBe(hex(fresh.key));
    expect(used).toHaveBeenCalledTimes(2);

    // Where Node's module is not to be had, the module chooses the other at once.
    vi.resetModules();
    vi.spyOn(process, "getBuiltinModule").mockReturnValue(undefined);
    const elsewhere = await import("../src/stretch.ts");
    expect(elsewhere.stretch).toBe(elsewhere.nobleScrypt);
  });
});
