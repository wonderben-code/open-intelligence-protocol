// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { createServer, type Server } from "node:http";
import { type AddressInfo, connect, type Socket } from "node:net";

import { afterEach, describe, expect, it } from "vitest";

import {
  ConfigError,
  holdListener,
  LISTENER_SETTINGS,
  type ListenerLimits,
  listenerLimits,
  listenerOptions,
  readConfig,
} from "../src/index.ts";

let server: Server | undefined;
const sockets: Socket[] = [];
afterEach(async () => {
  for (const socket of sockets.splice(0)) socket.destroy();
  server?.closeAllConnections();
  await new Promise((resolve) =>
    server === undefined ? resolve(undefined) : server.close(resolve),
  );
  server = undefined;
});

/** A server held to limits, which answers every request after a wait. */
async function listening(limits: ListenerLimits, answerAfterMs = 0): Promise<number> {
  const made = createServer(listenerOptions(limits), (request, response) => {
    request.resume();
    request.on("end", () => {
      setTimeout(() => response.end("done"), answerAfterMs);
    });
  });
  holdListener(made, limits);
  server = made;
  await new Promise<void>((resolve) => made.listen(0, "127.0.0.1", resolve));
  return (made.address() as AddressInfo).port;
}

/** A connection, with what the server sent over it and when the server ended it. */
function client(port: number): { socket: Socket; received: () => string; ended: Promise<number> } {
  const socket = connect(port, "127.0.0.1");
  sockets.push(socket);
  let text = "";
  const started = Date.now();
  socket.on("data", (data: Buffer) => (text += data.toString("latin1")));
  socket.on("error", () => undefined);
  const ended = new Promise<number>((resolve) => {
    socket.on("close", () => {
      resolve(Date.now() - started);
    });
  });
  return { socket, received: () => text, ended };
}

const wait = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
const LIMITS: ListenerLimits = { headersMs: 200, requestMs: 400, connections: 16 };

describe("a listener that is held to its limits", () => {
  it("cuts a client that takes longer over its headers than a client may", async () => {
    const one = client(await listening(LIMITS));
    one.socket.write("GET / HTTP/1.1\r\nHost: service.example\r\n");
    const dribble = setInterval(() => one.socket.write("X-More: 1\r\n"), 40);
    const took = await one.ended;
    clearInterval(dribble);
    expect(one.received()).toMatch(/^HTTP\/1\.1 408 /u);
    expect(took).toBeGreaterThanOrEqual(190);
    // As sharp as the look Node.js takes at its connections: within two of them.
    expect(took).toBeLessThan(1000);
  });

  it("cuts a client that connects and says nothing", async () => {
    const one = client(await listening(LIMITS));
    const took = await one.ended;
    expect(took).toBeGreaterThanOrEqual(190);
    expect(took).toBeLessThan(1000);
  });

  it("cuts a client that takes longer over its request than a client may", async () => {
    const one = client(await listening(LIMITS));
    one.socket.write("POST / HTTP/1.1\r\nHost: service.example\r\nContent-Length: 1000\r\n\r\n");
    const dribble = setInterval(() => one.socket.write("x"), 40);
    const took = await one.ended;
    clearInterval(dribble);
    expect(one.received()).toMatch(/^HTTP\/1\.1 408 /u);
    expect(took).toBeGreaterThanOrEqual(390);
    expect(took).toBeLessThan(1500);
  });

  it("gives an answer as long as it takes: the times are the client's to send in", async () => {
    const one = client(await listening(LIMITS, 900));
    one.socket.write("GET / HTTP/1.1\r\nHost: service.example\r\nConnection: close\r\n\r\n");
    await one.ended;
    expect(one.received()).toMatch(/^HTTP\/1\.1 200 /u);
    expect(one.received()).toMatch(/done$/u);
  });

  it("has so many connections open and no more: one more is closed as it arrives", async () => {
    const port = await listening({ headersMs: 5000, requestMs: 5000, connections: 2 });
    const held = [client(port), client(port)];
    await wait(50);
    const third = client(port);
    expect(await third.ended).toBeLessThan(1000);
    expect(third.received()).toBe("");
    // The two that were there are answered.
    for (const one of held) {
      one.socket.write("GET / HTTP/1.1\r\nHost: service.example\r\nConnection: close\r\n\r\n");
      await one.ended;
      expect(one.received()).toMatch(/^HTTP\/1\.1 200 /u);
    }
    // And there is room again.
    const fourth = client(port);
    fourth.socket.write("GET / HTTP/1.1\r\nHost: service.example\r\nConnection: close\r\n\r\n");
    await fourth.ended;
    expect(fourth.received()).toMatch(/^HTTP\/1\.1 200 /u);
  });
});

describe("the limits of a listener, as a service is configured", () => {
  const read = (environment: Record<string, string>) =>
    listenerLimits(readConfig("OIP_X_", LISTENER_SETTINGS, environment), "OIP_X_");

  it("are ten seconds for the headers, thirty for a request and 4,096 connections, left alone", () => {
    expect(read({})).toStrictEqual({ headersMs: 10_000, requestMs: 30_000, connections: 4096 });
  });

  it("are what the operator says", () => {
    expect(
      read({
        OIP_X_HEADERS_TIMEOUT_MS: "2000",
        OIP_X_REQUEST_TIMEOUT_MS: "2000",
        OIP_X_MAX_CONNECTIONS: "7",
      }),
    ).toStrictEqual({ headersMs: 2000, requestMs: 2000, connections: 7 });
  });

  it("are refused where the headers have longer than the request they are part of", () => {
    expect(() => read({ OIP_X_HEADERS_TIMEOUT_MS: "30001" })).toThrow(ConfigError);
    expect(() => read({ OIP_X_HEADERS_TIMEOUT_MS: "30001" })).toThrow(
      /OIP_X_HEADERS_TIMEOUT_MS: .* OIP_X_REQUEST_TIMEOUT_MS/u,
    );
    expect(() => read({ OIP_X_REQUEST_TIMEOUT_MS: "9999" })).toThrow(ConfigError);
  });

  it("are no shorter than a tenth of a second, and no fewer than one connection", () => {
    for (const wrong of [
      { OIP_X_HEADERS_TIMEOUT_MS: "99" },
      { OIP_X_REQUEST_TIMEOUT_MS: "99" },
      { OIP_X_MAX_CONNECTIONS: "0" },
      { OIP_X_HEADERS_TIMEOUT_MS: "600001" },
    ]) {
      expect(() => read(wrong), JSON.stringify(wrong)).toThrow(ConfigError);
    }
  });

  it("have Node.js look at its connections every five seconds, or sooner where a client has less", () => {
    expect(listenerOptions({ headersMs: 10_000, requestMs: 30_000, connections: 1 })).toStrictEqual(
      {
        headersTimeout: 10_000,
        requestTimeout: 30_000,
        connectionsCheckingInterval: 5000,
      },
    );
    expect(
      listenerOptions({ headersMs: 300, requestMs: 900, connections: 1 })
        .connectionsCheckingInterval,
    ).toBe(300);
  });
});
