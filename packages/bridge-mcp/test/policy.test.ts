// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { UsageError } from "@oip/local";
import { clause } from "@oip/testkit";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  allows,
  ANYONE,
  CREDENTIALS_FILE,
  credentialsIn,
  NOBODY,
  NONE,
  type Policy,
  POLICY_FILE,
  readCredentials,
  readPolicy,
} from "../src/index.ts";
import {
  holdsSecret,
  repeatsSecret,
  secretsOf,
  WITHHELD,
  withoutSecrets,
} from "../src/credentials.ts";

const AMINA = `did:oip:bciq${"a".repeat(52)}`;
const BORIS = `did:oip:bciq${"b".repeat(51)}a`;
const FIRM = `did:oip:bciq${"c".repeat(51)}a`;

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "oip-bridge-mcp-policy-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const write = (name: string, value: unknown, mode = 0o600): string => {
  const file = join(dir, name);
  writeFileSync(file, typeof value === "string" ? value : JSON.stringify(value), { mode });
  chmodSync(file, mode);
  return file;
};

describe("the operator's checks", () => {
  it(`${clause("L0 2.1")} cover nobody where the operator has written none`, () => {
    expect(readPolicy(dir)).toBe(NOBODY);
    expect(allows(NOBODY, "echo", [AMINA])).toBe(false);
    write(POLICY_FILE, { allow: {} });
    expect(allows(readPolicy(dir), "echo", [AMINA])).toBe(false);
  });

  it(`${clause("L0 2.1")} cover a requester whose authority, its own or one it was given, a tool's entry names`, () => {
    write(POLICY_FILE, { allow: { echo: "anyone", send: [AMINA, FIRM], "*": [FIRM], none: [] } });
    const policy = readPolicy(dir);
    expect(allows(policy, "echo", [BORIS])).toBe(true);
    expect(allows(policy, "send", [AMINA])).toBe(true);
    expect(allows(policy, "send", [BORIS])).toBe(false);
    // A sender that was sent for a mind the entry names has that mind's authority.
    expect(allows(policy, "send", [BORIS, FIRM])).toBe(true);
    // A tool with an entry of its own is not opened by the entry for the rest.
    expect(allows(policy, "none", [FIRM])).toBe(false);
    expect(allows(policy, "any_other", [FIRM])).toBe(true);
    expect(allows(policy, "any_other", [AMINA])).toBe(false);
    expect(allows(policy, "any_other", [])).toBe(false);
  });

  it("find no entry that the operator did not write, whatever a tool is called", () => {
    write(POLICY_FILE, { allow: { echo: [AMINA] } });
    const policy = readPolicy(dir);
    for (const tool of ["constructor", "__proto__", "toString", "hasOwnProperty", "*"]) {
      expect(allows(policy, tool, [AMINA]), tool).toBe(false);
    }
    // A tool may be called by such a name, and is then opened by its own entry.
    const named = { allow: { constructor: ANYONE } } as unknown as Policy;
    expect(allows(named, "constructor", [BORIS])).toBe(true);
  });

  it("are refused where they are none: a gateway does not guess what its operator meant", () => {
    const wrong: unknown[] = [
      "{",
      "[]",
      {},
      { allow: [] },
      { allow: { echo: "everybody" } },
      { allow: { echo: AMINA } },
      { allow: { echo: ["amina"] } },
      { allow: { echo: [AMINA, 7] } },
      { allow: { echo: true } },
      { allow: {}, deny: {} },
      { allows: {} },
    ];
    for (const value of wrong) {
      write(POLICY_FILE, value);
      expect(() => readPolicy(dir), JSON.stringify(value)).toThrow(UsageError);
    }
    write(POLICY_FILE, { allow: { echo: "everybody" } });
    expect(() => readPolicy(dir)).toThrow('who may call "echo" is "anyone", or a list');
  });
});

describe("the credentials of a server", () => {
  it(`${clause("L0 2.1")} are none where the operator gave none, and what the file says where there is one`, () => {
    expect(readCredentials(dir)).toBe(NONE);
    write(CREDENTIALS_FILE, { headers: { Authorization: "Bearer abc", "X-Api-Key": "k 1" } });
    expect(readCredentials(dir)).toStrictEqual({
      headers: { Authorization: "Bearer abc", "X-Api-Key": "k 1" },
      query: {},
      env: {},
    });
    const file = write("other.json", { env: { API_KEY: "abc", _HOME: "" } });
    expect(credentialsIn(file)).toStrictEqual({
      headers: {},
      query: {},
      env: { API_KEY: "abc", _HOME: "" },
    });
    // What a server wants in its query: the URL the mind names the server by has none.
    write(CREDENTIALS_FILE, { query: { api_key: "k-1", "tenant.id": "7" } });
    expect(readCredentials(dir)).toStrictEqual({
      headers: {},
      query: { api_key: "k-1", "tenant.id": "7" },
      env: {},
    });
    expect(credentialsIn(join(dir, "absent.json"))).toBe(NONE);
  });

  it(`${clause("L0 2.1")} are taken only from a file that nobody else on the machine can read`, () => {
    for (const mode of [0o640, 0o604, 0o660, 0o644, 0o666]) {
      write(CREDENTIALS_FILE, { headers: { Authorization: "Bearer abc" } }, mode);
      expect(() => readCredentials(dir), mode.toString(8)).toThrow("can be read by others");
    }
    write(CREDENTIALS_FILE, { headers: { Authorization: "Bearer abc" } }, 0o400);
    expect(readCredentials(dir).headers).toStrictEqual({ Authorization: "Bearer abc" });
  });

  it("are refused where they are none, in words that hold no value of theirs", () => {
    const SECRET = "s3cret-value";
    const wrong: unknown[] = [
      // Text that is no JSON, or no JSON of one object: what a parser says of it could quote it.
      `{"headers": {"Authorization": "${SECRET}"`,
      `{"${SECRET}": 1, "${SECRET}": 2}`,
      `["${SECRET}"]`,
      `{"headers": {"Authorization": "${SECRET}"}, "rate": 0.5}`,
      { headers: [SECRET] },
      { env: SECRET },
      { headers: {}, token: SECRET },
      { headers: { "A Name": SECRET } },
      { headers: { "": SECRET } },
      // A header that frames the request, says where it goes, or is MCP's own.
      { headers: { Host: SECRET } },
      { headers: { "content-length": SECRET } },
      { headers: { "Mcp-Session-Id": SECRET } },
      { headers: { Accept: SECRET } },
      // A value that would end the header, and begin another.
      { headers: { Authorization: `${SECRET}\r\nX-Other: 1` } },
      { headers: { Authorization: `${SECRET}\n` } },
      { headers: { Authorization: "" } },
      { headers: { Authorization: 7 } },
      { headers: { Authorization: `${SECRET}é` } },
      { env: { "A-NAME": SECRET } },
      { env: { "1NAME": SECRET } },
      { env: { NAME: 7 } },
      { env: { NAME: `${SECRET}\0` } },
      { query: [SECRET] },
      { query: { "a name": SECRET } },
      { query: { key: 7 } },
      { query: { key: `${SECRET}\n` } },
      { query: { key: "" } },
      // A name and its value the wrong way round: the name is the secret, and is not quoted.
      { headers: { [`Bearer ${SECRET}`]: "Authorization" } },
      { env: { [SECRET]: "API_KEY" } },
      { query: { [`${SECRET} `]: "key" } },
    ];
    for (const value of wrong) {
      write(CREDENTIALS_FILE, value);
      let said = "";
      try {
        readCredentials(dir);
      } catch (error) {
        expect(error).toBeInstanceOf(UsageError);
        said = (error as Error).message;
      }
      expect(said, JSON.stringify(value)).not.toBe("");
      expect(said).not.toContain(SECRET);
    }
    // Which member is wrong is said by its place.
    write(CREDENTIALS_FILE, { headers: { "X-First": "one", [`Bearer ${SECRET}`]: "two" } });
    expect(() => readCredentials(dir)).toThrow(
      "the header at place 2 has a name that is no header",
    );
    write(CREDENTIALS_FILE, { env: { FIRST: "one", SECOND: "two", THIRD: 3 } });
    expect(() => readCredentials(dir)).toThrow(
      "the variable at place 3 has a value that is no text",
    );
    write(CREDENTIALS_FILE, { query: { key: 7 } });
    expect(() => readCredentials(dir)).toThrow("the parameter of the query at place 1");
  });
});

describe("what a server says back of the credentials", () => {
  const credentials = {
    headers: { Authorization: "Bearer sk-live-0123456789abcdef", "X-Short": "abc" },
    query: { api_key: "q-key/with+signs=" },
    env: { BASIC: "Basic dXNlci1uYW1lOnBhc3N3b3JkLTEyMw==", TOKEN: "t0ken-of-the-env" },
  };
  const secrets = secretsOf(credentials);

  it("is searched for each value, each word of a value, and what `Basic` hides", () => {
    for (const secret of [
      "Bearer sk-live-0123456789abcdef",
      "sk-live-0123456789abcdef",
      "q-key/with+signs=",
      "t0ken-of-the-env",
      "dXNlci1uYW1lOnBhc3N3b3JkLTEyMw==",
      // The name and the password that `Basic` writes in base64.
      "user-name:password-123",
      "user-name",
      "password-123",
      // And each as base64 and as a URL write it.
      Buffer.from("sk-live-0123456789abcdef").toString("base64"),
      Buffer.from("sk-live-0123456789abcdef").toString("base64url"),
      encodeURIComponent("q-key/with+signs="),
    ]) {
      expect(secrets, secret).toContain(secret);
      expect(holdsSecret(`The server said ${secret}.`, secrets), secret).toBe(true);
    }
    // A word as short as `Bearer`, or a value of three letters, is no secret: it would be
    // found in every other sentence.
    expect(secrets).not.toContain("Bearer");
    expect(secrets).not.toContain("Basic");
    expect(secrets).not.toContain("abc");
    expect(holdsSecret("The bearer of this is basic, abc.", secrets)).toBe(false);
    expect(secretsOf(NONE)).toStrictEqual([]);
  });

  it("is searched for a parameter of the query as the gateway itself writes it in a URL, in either case of its escapes", () => {
    // The characters a form writes otherwise than a path does: a space, and five signs.
    const key = "k~ey!with'(signs)*and a space";
    const found = secretsOf({ ...NONE, query: { api_key: key } });
    // As the gateway adds a parameter to the address it asks at, which a server says back.
    const url = new URL("https://tools.example/mcp");
    url.searchParams.append("api_key", key);
    expect(url.search).not.toContain(encodeURIComponent(key));
    const written = url.search.slice("?api_key=".length);
    expect(holdsSecret(`Cannot POST /mcp${url.search}`, found)).toBe(true);
    expect(withoutSecrets(`Cannot POST /mcp${url.search}`, found)).toBe(
      `Cannot POST /mcp?api_key=${WITHHELD}`,
    );
    // A server may write the escapes in lower case, or as a path writes them.
    const lower = written.replace(/%[0-9A-F]{2}/gu, (escape) => escape.toLowerCase());
    expect(lower).not.toBe(written);
    for (const said of [written, lower, encodeURIComponent(key)]) {
      expect(holdsSecret(`asked at ?api_key=${said}`, found), said).toBe(true);
    }
  });

  it("is searched for a secret that is part of a word, inside what base64 holds, as JSON writes it and in hexadecimal", () => {
    const secret = "s3cr3t-0f-th3-s3ss10n";
    const quoted = 'pass"word\\with-marks';
    const found = secretsOf({
      ...NONE,
      headers: {
        Cookie: `sid=${secret}; theme=dark`,
        "X-Auth": `token=${secret}`,
        Authorization: `Digest username="u", response="${quoted}"`,
      },
    });
    // The secret alone, in a server's words, though it stood in the middle of a value.
    expect(holdsSecret(`no session ${secret} is open`, found)).toBe(true);
    expect(found).not.toContain("theme");
    expect(found).not.toContain("dark");
    // A dump of the request in base64 holds it at whichever of three places it fell.
    for (const before of ["", "x", "xy", "GET /mcp\r\nCookie: sid="]) {
      const dump = Buffer.from(`${before}${secret}; and what follows`).toString("base64");
      expect(holdsSecret(`the request was ${dump}`, found), before).toBe(true);
    }
    // As JSON text writes a value with a quotation mark and a backslash in it.
    expect(holdsSecret(JSON.stringify({ said: quoted }), found)).toBe(true);
    // In hexadecimal, in either case.
    const hex = Buffer.from(secret).toString("hex");
    expect(holdsSecret(`key ${hex}`, found)).toBe(true);
    expect(holdsSecret(`key ${hex.toUpperCase()}`, found)).toBe(true);
    // What holds none of it holds none of it.
    expect(holdsSecret("The theme is dark, and the session is open.", found)).toBe(false);
    expect(
      holdsSecret(Buffer.from("Nothing of the operator's is in here.").toString("base64"), found),
    ).toBe(false);
  });

  it("is not searched for what the operator says is no secret: a version, a region, a word of the environment", () => {
    const file = write(CREDENTIALS_FILE, {
      headers: { Authorization: "Bearer sk-live-0123456789abcdef" },
      env: { API_TOKEN: "t0ken-of-the-env" },
      notSecret: {
        headers: { "X-Api-Version": "2024-10-01" },
        query: { "api-version": "2024-10-01", region: "eu-central-1" },
        env: { NODE_ENV: "production" },
      },
    });
    const read = credentialsIn(file);
    // All of it is sent, as before.
    expect(read).toStrictEqual({
      headers: { "X-Api-Version": "2024-10-01", Authorization: "Bearer sk-live-0123456789abcdef" },
      query: { "api-version": "2024-10-01", region: "eu-central-1" },
      env: { NODE_ENV: "production", API_TOKEN: "t0ken-of-the-env" },
      open: {
        headers: ["X-Api-Version"],
        query: ["api-version", "region"],
        env: ["NODE_ENV"],
      },
    });
    const found = secretsOf(read);
    // A result that says where it ran, and of which version, is passed on.
    expect(
      repeatsSecret({ text: "Served from eu-central-1 in production, API 2024-10-01." }, found),
    ).toBe(false);
    expect(repeatsSecret({ text: "Your token is t0ken-of-the-env." }, found)).toBe(true);
    expect(holdsSecret("sk-live-0123456789abcdef", found)).toBe(true);
    // Listed nowhere as no secret, the same words are searched for.
    expect(
      holdsSecret("in production", secretsOf({ ...NONE, env: { NODE_ENV: "production" } })),
    ).toBe(true);
  });

  it("takes no file in which a name is a secret and no secret at once, or in which what is no secret is no such list", () => {
    for (const [wrong, why] of [
      [{ query: { region: "a" }, notSecret: { query: { region: "b" } } }, "is sent once"],
      [{ notSecret: [] }, "is no credentials"],
      [{ notSecret: "none" }, "is no credentials"],
      [{ notSecret: { cookies: {} } }, "under `notSecret`"],
      [{ notSecret: { query: { "bad name": "x" } } }, "at place 1, under `notSecret`"],
      [{ notSecret: { headers: { Host: "x" } } }, "at place 1, under `notSecret`"],
    ] as const) {
      const file = write(CREDENTIALS_FILE, wrong);
      expect(() => credentialsIn(file), JSON.stringify(wrong)).toThrow(UsageError);
      expect(() => credentialsIn(file), JSON.stringify(wrong)).toThrow(why);
    }
  });

  it("is passed on with each credential taken out, the whole value before a word of it", () => {
    expect(
      withoutSecrets(
        "401: the header Authorization: Bearer sk-live-0123456789abcdef is not valid, nor is sk-live-0123456789abcdef alone",
        secrets,
      ),
    ).toBe(`401: the header Authorization: ${WITHHELD} is not valid, nor is ${WITHHELD} alone`);
    expect(withoutSecrets("Nothing of them here.", secrets)).toBe("Nothing of them here.");
    expect(withoutSecrets("Anything at all.", [])).toBe("Anything at all.");
  });

  it("is found in a result wherever it stands: in a string, in a member's name, as a number", () => {
    const key = "sk-live-0123456789abcdef";
    for (const value of [
      key,
      { content: [{ type: "text", text: `Your key is ${key}.` }] },
      { [key]: true },
      [[[{ deep: [key] }]]],
      // A string with a quotation mark in it is another text once it is written as JSON.
      { text: `"${credentials.query.api_key}"` },
    ]) {
      expect(repeatsSecret(value, secrets), JSON.stringify(value)).toBe(true);
    }
    // A key that is all digits may come back as a number.
    expect(
      repeatsSecret(
        { account: 1234567890123 },
        secretsOf({ ...NONE, env: { PIN: "1234567890123" } }),
      ),
    ).toBe(true);
    for (const value of [null, 7, "Habari.", { content: [{ type: "text", text: "Habari." }] }]) {
      expect(repeatsSecret(value, secrets), JSON.stringify(value)).toBe(false);
    }
    // With no credentials there is nothing to find, and what has no text is not carried.
    expect(repeatsSecret({ text: key }, [])).toBe(false);
    const circle: Record<string, unknown> = {};
    circle["self"] = circle;
    expect(repeatsSecret(circle, secrets)).toBe(false);
  });
});
