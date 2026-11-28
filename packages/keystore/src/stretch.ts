// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Stretching a secret with scrypt (RFC 7914). Nothing here implements it.
 *
 * Where the keystore runs on Node, the scrypt is Node's own, which is that of
 * OpenSSL. Elsewhere it is that of `@noble/hashes`. They are one function:
 * the same bytes for the same input (ADR-0040). Node's does its work off the
 * thread that runs JavaScript, and is much the faster in a process that counts
 * what it runs, as a test run with coverage does.
 */

import { scryptAsync } from "@noble/hashes/scrypt.js";

/** What a stretching takes: the parameters of scrypt, the length asked for, and the memory allowed. */
export interface Stretching {
  /** The work factor N. */
  readonly n: number;
  /** The block size r. */
  readonly r: number;
  /** The parallelisation p. */
  readonly p: number;
  /** The length of what is derived, in bytes. */
  readonly length: number;
  /** The most memory the derivation may take, in bytes. */
  readonly maxmem: number;
}

/** Stretches a secret under a salt. */
export type Stretch = (
  secret: Uint8Array,
  salt: Uint8Array,
  work: Stretching,
) => Promise<Uint8Array>;

/** The scrypt of `@noble/hashes`: wherever JavaScript runs. */
export const nobleScrypt: Stretch = (secret, salt, work) =>
  scryptAsync(secret, salt, {
    N: work.n,
    r: work.r,
    p: work.p,
    dkLen: work.length,
    maxmem: work.maxmem,
  });

/** The scrypt of `node:crypto`, as far as it is used here. */
type NodeScrypt = (
  password: Uint8Array,
  salt: Uint8Array,
  keylen: number,
  options: { N: number; r: number; p: number; maxmem: number },
  callback: (error: Error | null, key: Uint8Array) => void,
) => void;

/**
 * Node's own scrypt, where there is one.
 *
 * The module is asked for with `process.getBuiltinModule`, so this file names
 * no module of Node in an import: a bundler for a browser finds nothing here
 * to look for.
 *
 * @param host - Where to look for `process`. Default: the global object.
 */
export function nodeScrypt(host: object = globalThis): Stretch | undefined {
  const { process } = host as { process?: { getBuiltinModule?: (id: string) => unknown } };
  if (typeof process?.getBuiltinModule !== "function") return undefined;
  const crypto = process.getBuiltinModule("node:crypto") as { scrypt?: NodeScrypt } | undefined;
  if (typeof crypto?.scrypt !== "function") return undefined;
  const { scrypt } = crypto;
  return (secret, salt, work) =>
    new Promise((resolve, reject) => {
      scrypt(
        secret,
        salt,
        work.length,
        { N: work.n, r: work.r, p: work.p, maxmem: work.maxmem },
        (error, key) => {
          if (error !== null) {
            reject(error);
            return;
          }
          // What is handed on is a plain array of bytes. The buffer Node made is wiped.
          const bytes = Uint8Array.from(key);
          key.fill(0);
          resolve(bytes);
        },
      );
    });
}

/** The scrypt this keystore uses where it runs. */
export const stretch: Stretch = nodeScrypt() ?? nobleScrypt;
