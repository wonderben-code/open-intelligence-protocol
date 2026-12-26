// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * What a service's listener is held to.
 *
 * Node.js gives a client a minute for the headers of a request, five
 * minutes for the request, and any number of connections. A service that
 * is reached with no proxy in front is then held open by a few clients
 * that send a byte now and then, or nothing. A service sets its own
 * limits, and they are settings like its others.
 */

import type { Server, ServerOptions } from "node:http";

import { ConfigError, integer } from "./config.ts";

/** The settings of a listener, which every service reads under its own prefix. */
export const LISTENER_SETTINGS = {
  HEADERS_TIMEOUT_MS: integer(
    "how long a client has to send the headers of a request, in milliseconds",
    { min: 100, max: 600_000, fallback: 10_000 },
  ),
  REQUEST_TIMEOUT_MS: integer("how long a client has to send a whole request, in milliseconds", {
    min: 100,
    max: 3_600_000,
    fallback: 30_000,
  }),
  MAX_CONNECTIONS: integer("the most connections open at once, of every kind", {
    min: 1,
    max: 10_000_000,
    fallback: 4096,
  }),
} as const;

/** What a listener is held to. */
export interface ListenerLimits {
  /** How long a client has to send the headers of a request, in milliseconds. */
  readonly headersMs: number;
  /** How long a client has to send a whole request, in milliseconds. */
  readonly requestMs: number;
  /** The most connections open at once. One more is closed as it arrives. */
  readonly connections: number;
}

/**
 * The limits a configuration states.
 *
 * @param prefix - The prefix of the service's settings, for what is said of a wrong one.
 * @throws ConfigError if the headers are given longer than the request they are part of.
 */
export function listenerLimits(
  config: {
    readonly HEADERS_TIMEOUT_MS: number;
    readonly REQUEST_TIMEOUT_MS: number;
    readonly MAX_CONNECTIONS: number;
  },
  prefix: string,
): ListenerLimits {
  if (config.HEADERS_TIMEOUT_MS > config.REQUEST_TIMEOUT_MS) {
    throw new ConfigError([
      `${prefix}HEADERS_TIMEOUT_MS: the headers are part of the request, and have no longer than ${prefix}REQUEST_TIMEOUT_MS`,
    ]);
  }
  return {
    headersMs: config.HEADERS_TIMEOUT_MS,
    requestMs: config.REQUEST_TIMEOUT_MS,
    connections: config.MAX_CONNECTIONS,
  };
}

/** How often, at the least, Node.js is told to look at how long its connections have taken. */
const LOOK_MS = 5000;

/**
 * The options an HTTP server of Node.js is made with, for these limits.
 * The times are the client's to send in: a response may take longer, as a
 * stream does.
 */
export function listenerOptions(limits: ListenerLimits): ServerOptions {
  return {
    headersTimeout: limits.headersMs,
    requestTimeout: limits.requestMs,
    // Node.js looks at its connections at intervals, and a limit is as sharp as the interval:
    // thirty seconds, left alone.
    connectionsCheckingInterval: Math.min(limits.headersMs, LOOK_MS),
  };
}

/** Holds a server that was made with `listenerOptions` to the most connections. */
export function holdListener(server: Server, limits: ListenerLimits): void {
  server.maxConnections = limits.connections;
}
