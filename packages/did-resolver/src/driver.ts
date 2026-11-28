// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * Resolving `did:oip` (Layer 1, Section 5), in the shape the DID Resolution
 * specification gives a result, and as a driver for the DIF `did-resolver`
 * library.
 *
 * A `did:oip` address is resolved by asking resolvers for the mind's
 * identity log, verifying the log, and replaying it. Nothing is taken on a
 * resolver's word: a log that does not verify gives no document. This
 * module runs anywhere the client does, a browser too.
 */

import { Lookup, type LookupOptions, TransportError } from "@oip/client";
import { isMindAddress, OipError } from "@oip/core";
import { didDocument, type DidDocument, type DidDocumentMetadata } from "@oip/identity";

/** The one representation of a DID document this method has: JSON (DID Core, 6.2). */
export const DID_JSON = "application/did+json";

/** The errors of a resolution (DID Resolution, Section 10), as far as this method gives them. */
export type DidResolutionError =
  | "invalidDid"
  | "invalidDidUrl"
  | "notFound"
  | "representationNotSupported"
  | "methodNotSupported"
  | "internalError";

/**
 * A thing whose lists can be written to: the tools of the DID ecosystem
 * declare their documents so, and a result is theirs to keep.
 */
export type Writable<T> = T extends readonly (infer Item)[]
  ? Writable<Item>[]
  : T extends object
    ? { -readonly [Key in keyof T]: Writable<T[Key]> }
    : T;

/** What a resolution says of itself. */
export interface DidResolutionMetadata {
  /** The media type of the document, where there is one. */
  readonly contentType?: typeof DID_JSON;
  /** Why there is no document. */
  readonly error?: DidResolutionError;
  /** The same in words, for a person. */
  readonly message?: string;
}

/**
 * The result of resolving a DID (DID Resolution, Section 4). It is the
 * `DIDResolutionResult` of the DIF `did-resolver` library.
 */
export interface DidResolutionResult {
  /** What the resolution says of itself: the media type of the document, or why there is none. */
  readonly didResolutionMetadata: DidResolutionMetadata;
  /** The document (Layer 1, 5.2), or `null` where there is none. */
  readonly didDocument: Writable<DidDocument> | null;
  /** What the log holds and the document does not (Layer 1, 5.2). Empty where there is no document. */
  readonly didDocumentMetadata: Writable<DidDocumentMetadata> | Record<string, never>;
}

/** A DID URL as the DIF `did-resolver` library has parsed it: what a driver is given. */
export interface ParsedDid {
  /** The DID alone: `did:`, the method, a colon and the identifier. */
  readonly did: string;
  /** The whole DID URL, as it was given. */
  readonly didUrl: string;
  /** The name of the method: `oip` for this driver. */
  readonly method: string;
  /** The identifier the method gives: what follows the method's colon in the DID. */
  readonly id: string;
  /** The path, with the slash it begins with, if the DID URL has one. */
  readonly path?: string;
  /** The fragment, without its `#`, if the DID URL has one. */
  readonly fragment?: string;
  /** The query, without its `?`, if the DID URL has one. */
  readonly query?: string;
}

/** A driver of the DIF `did-resolver` library: its `DIDResolver`. */
export type DidResolver = (
  did: string,
  parsed: ParsedDid,
  resolver: unknown,
  options: { readonly accept?: string },
) => Promise<DidResolutionResult>;

const none = (error: DidResolutionError, message: string): DidResolutionResult => ({
  didResolutionMetadata: { error, message },
  didDocument: null,
  didDocumentMetadata: {},
});

/** Whether a caller that names what it accepts would take the JSON representation. */
function takesJson(accept: string | undefined): boolean {
  if (accept === undefined || accept.trim() === "") return true;
  return accept
    .split(",")
    .map((range) => (range.split(";")[0] ?? "").trim().toLowerCase())
    .some(
      (type) =>
        type === DID_JSON ||
        type === "application/json" ||
        type === "*/*" ||
        type === "application/*",
    );
}

/**
 * Resolves a `did:oip` DID, or a DID URL of one.
 *
 * Of a DID URL the DID is resolved, with the parameter `versionId` if it
 * has one (Layer 1, 2.4): the document is then of the log up to that event,
 * and its keys are named as a proof pinned to that version names them.
 * Whether the mind is deactivated is said of the mind as its log stands,
 * whichever version is asked for (5.2). A path, a fragment, or a parameter
 * that says what to follow in the document (`service`, `relativeRef`) is
 * the caller's to follow: the document it is followed in is the same. A
 * `versionTime` is refused: this method names no version by a time.
 *
 * The aliases a mind lists are not shown: a document shows the aliases that
 * were verified in both directions (Layer 1, 5.3), and this driver fetches
 * from nowhere but the resolvers it is given. `Lookup.aliases` of
 * `@oip/client` verifies them.
 *
 * Nothing a DID or a resolver can do makes it throw: what goes wrong is in
 * the result. A mistake in the options is the caller's own, and is thrown.
 *
 * @param didUrl - The DID or DID URL.
 * @param options - The resolvers to ask, and how: what a `Lookup` takes.
 * @param accept - The media types the caller takes. Default: any.
 */
export async function resolveDid(
  didUrl: string,
  options: LookupOptions,
  accept?: string,
): Promise<DidResolutionResult> {
  const [beforeFragment = ""] = didUrl.split("#");
  // A query runs from the first `?` to the fragment. A `?` after that is a character of the
  // query (RFC 3986, 3.4), and what follows it is no less a part of what was asked.
  const mark = beforeFragment.indexOf("?");
  const beforeQuery = mark === -1 ? beforeFragment : beforeFragment.slice(0, mark);
  const query = mark === -1 ? "" : beforeFragment.slice(mark + 1);
  const [did = ""] = beforeQuery.split("/");
  // DID Core, 3.1: `did:`, a method in small letters and digits, a colon, and what the method names.
  if (!/^did:[a-z0-9]+:/u.test(did)) {
    return none("invalidDid", "That is no DID: a DID is did:, a method, a colon and a name.");
  }
  if (!did.startsWith("did:oip:")) {
    return none("methodNotSupported", "This driver resolves did:oip, and no other method.");
  }
  if (!isMindAddress(did)) {
    return none("invalidDid", "That is no did:oip address: did:oip: and 56 characters of base32.");
  }
  if (!takesJson(accept)) {
    return none(
      "representationNotSupported",
      `A did:oip document is represented as ${DID_JSON}, and in no other way.`,
    );
  }
  const parameters = new URLSearchParams(query);
  // A version is named by its identifier (Layer 1, 2.4). A caller that names one by a time is
  // not given today's document in its place.
  if (parameters.has("versionTime")) {
    return none(
      "invalidDidUrl",
      "A version of a did:oip mind is named by versionId: this method has no document by versionTime.",
    );
  }
  // One version is asked for, or none. Of two, a caller would be given whichever came first.
  if (parameters.getAll("versionId").length > 1) {
    return none("invalidDidUrl", "A DID URL names one version: versionId is there more than once.");
  }
  const versionId = parameters.get("versionId");
  try {
    // A lookup of its own for each resolution: nothing one caller asked about is kept for another.
    const resolved = await new Lookup(options).resolve(did);
    let resolution = resolved.did;
    if (versionId !== null) {
      // The document of the log up to that event, with its keys named as a proof pinned to the
      // version names them. Where the mind takes packets is said of now alone, by its location
      // record: it is part of the document of the latest version, and of no earlier one.
      const latest = versionId === resolved.state.versionId;
      const endpoints = resolved.location?.record.endpoints.map(({ url }) => url);
      const pinned = didDocument(resolved.log, {
        versionId,
        ...(latest && endpoints !== undefined ? { endpoints } : {}),
      });
      if (!pinned.ok) return none("notFound", "versionId names no event of the mind's log.");
      resolution = pinned.value;
    }
    // A copy of its own: what a caller does with a result changes nothing of the next.
    const copied = structuredClone(resolution) as Writable<typeof resolution>;
    return {
      didResolutionMetadata: { contentType: DID_JSON },
      didDocument: copied.didDocument,
      didDocumentMetadata: copied.didDocumentMetadata,
    };
  } catch (error) {
    if (error instanceof OipError && error.code === "not-found") {
      return none("notFound", "No resolver that was asked holds that mind.");
    }
    if (error instanceof OipError) {
      // What a resolver served does not verify: there is no document to give.
      return none("internalError", `The mind's log could not be verified: ${error.code}.`);
    }
    if (error instanceof TransportError) {
      return none("internalError", `No resolver could be asked: ${error.failure}.`);
    }
    throw error;
  }
}

/**
 * The driver for the DIF `did-resolver` library:
 *
 * ```ts
 * import { Resolver } from "did-resolver";
 * import { getResolver } from "@oip/did-resolver";
 *
 * const resolver = new Resolver(getResolver({ resolvers: ["https://resolver.example"] }));
 * const { didDocument } = await resolver.resolve("did:oip:…");
 * ```
 *
 * @param options - The resolvers to ask, and how: what a `Lookup` of
 *   `@oip/client` takes. Name two, run by different people.
 */
export function getResolver(options: LookupOptions): { readonly oip: DidResolver } {
  return {
    oip: (_did, parsed, _resolver, asked) => resolveDid(parsed.didUrl, options, asked.accept),
  };
}
