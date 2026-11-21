// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * A client as the page makes one, for a test with no browser: its requests
 * are kept to the services chosen, as the page keeps them, and carried to
 * the network of a telling on this machine.
 */

import { join } from "node:path";

import { LOCAL } from "@oip/cli";
import { Lookup, Reader } from "@oip/client";
import { readNetwork, routed } from "@oip/local";
import type { Stage } from "@oip/translation-demo";

import { Asked } from "../src/oip/asked.ts";

/** What a page holds for the services its reader chose, with every request that left it. */
export interface PageClient {
  readonly asked: Asked;
  readonly lookup: Lookup;
  readonly reader: Reader;
  /** The origin of each request that was made, in order. */
  readonly made: string[];
}

/**
 * @param chosen - The services chosen. Default: the telling's resolver and indexer.
 * @param down - Origins that cannot be reached.
 * @param instead - What a service that is not honest answers in place of the network's own:
 *   a value to send as JSON, or `undefined` to leave a request to the network.
 */
export function pageClient(
  stage: Stage,
  chosen: { readonly resolvers?: readonly string[]; readonly indexers?: readonly string[] } = {},
  down: readonly string[] = [],
  instead: (url: URL) => object | undefined = () => undefined,
): PageClient {
  const { resolvers = [LOCAL.resolver], indexers = [LOCAL.indexer] } = chosen;
  const { routes } = readNetwork(join(stage.root, "network"));
  const carry = routed(routes, (request) => fetch(request));
  const made: string[] = [];
  const asked = new Asked([...resolvers, ...indexers], (request) => {
    const url = new URL(request.url);
    const { origin } = url;
    made.push(origin);
    if (down.includes(origin)) return Promise.reject(new TypeError("fetch failed"));
    const answer = instead(url);
    return answer === undefined
      ? carry(request)
      : Promise.resolve(
          new Response(JSON.stringify(answer), {
            headers: { "content-type": "application/oip+json" },
          }),
        );
  });
  const lookup = new Lookup({ resolvers, indexers, fetch: asked.fetch });
  return { asked, lookup, reader: new Reader({ lookup }), made };
}
