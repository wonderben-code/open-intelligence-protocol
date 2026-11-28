// SPDX-FileCopyrightText: 2026 Ekram Alam and the Open Intelligence Protocol contributors
// SPDX-License-Identifier: Apache-2.0

/**
 * The Explorer in a real browser, against the demo network (BUILD.md,
 * M11): a resolver, a host and an indexer on ports of this machine, with
 * the scenario of the papers played on them.
 *
 * The site is built as it is shipped and served to a page of Chromium. The
 * page's requests to the three services leave it by its own `fetch`, are
 * caught on their way out, and are carried to the services as a network
 * would carry them. Every request the page makes is written down whole,
 * with its address, its method and what it says of where it comes from: the
 * last test reads the list.
 *
 * It needs a browser, and is skipped without one. Set `OIP_CHROMIUM` to the
 * path of a Chromium, or to `installed` for the one Playwright installed.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LOCAL, type Network, startNetwork } from "@oip/cli";
import { NETWORK_FILE } from "@oip/local";
import { Stage, tell, type Told } from "@oip/translation-demo";
import type { AxeResults } from "axe-core";
import { type Browser, chromium, type Page } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { buildSite, serveTo, SITE } from "../demo/window.ts";

const CHROMIUM = process.env["OIP_CHROMIUM"];

/**
 * axe, as source. The test runs it in the page as a debugger would: it is
 * no part of the site, and the page's policy would not let the site load it.
 */
const AXE = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");

/**
 * What axe finds wrong with a page as it stands, in the light scheme and in
 * the dark: each rule that is broken, with the elements that break it.
 * Lighthouse scores the pages a reader meets first (`lighthouse.test.ts`).
 * The pages that show a mind are held here, by the engine Lighthouse runs.
 */
async function wrongWith(page: Page): Promise<string[]> {
  const found: string[] = [];
  for (const colorScheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme });
    await page.evaluate(`${AXE}\n;undefined`);
    const { violations } = await page.evaluate(() =>
      (window as unknown as { axe: { run: () => Promise<AxeResults> } }).axe.run(),
    );
    for (const { id, nodes } of violations) {
      found.push(
        `${colorScheme}: ${id}: ${nodes.map(({ target }) => target.join(" ")).join(", ")}`,
      );
    }
  }
  await page.emulateMedia({ colorScheme: "light" });
  return found;
}

/** The address of a mind that nobody knows of. */
const UNKNOWN = `did:oip:bciq${"a".repeat(52)}`;

/** Every kind of request the walk makes of a service, with the minds, records and numbers left out. */
const SHAPES: readonly string[] = [
  "GET https://host.oip.localhost/.well-known/oip/mind/<mind>/feed?limit=<n>",
  "GET https://host.oip.localhost/.well-known/oip/mind/<mind>/obj/<record>",
  "GET https://resolver.oip.localhost/oip/v1/resolve/<mind>",
  "POST https://indexer.oip.localhost/oip/v1/query",
];

describe.skipIf(CHROMIUM === undefined)("the Explorer in a browser", () => {
  let root: string;
  let network: Network;
  let stage: Stage;
  let told: Told;
  let browser: Browser;
  let page: Page;
  /** The site's files, by path. */
  let files: Map<string, string>;
  /** The origin of every request the page made, in order. */
  const asked: string[] = [];
  /** Every request the page made, whole. */
  const made: { url: URL; method: string; referer: string | undefined }[] = [];
  /** What the host's answers wait for, while a test holds them back. */
  let held: Promise<void> | undefined;
  /** The minds that signed what the indexer answered: an indexer signs its results (Layer 1, 18.3). */
  const indexers = new Set<string>();
  /** What the page wrote to its console as an error, and what it threw. */
  const errors: string[] = [];

  beforeAll(async () => {
    // The network first, then the scenario on it, as `oip demo` and `pnpm demo --network` do.
    root = mkdtempSync(join(tmpdir(), "oip-explorer-test-"));
    const directory = join(root, "network");
    network = await startNetwork({ directory });
    writeFileSync(
      join(directory, NETWORK_FILE),
      JSON.stringify({ ...LOCAL, routes: network.routes }),
    );
    stage = await Stage.open(directory);
    told = await tell(stage, () => undefined);

    // The site, built as it is shipped.
    files = await buildSite();
    expect([...files.keys()]).toContain("/index.html");

    browser = await chromium.launch(
      CHROMIUM === undefined || CHROMIUM === "installed" ? {} : { executablePath: CHROMIUM },
    );
    // A context that can hold a second tab: the test of the page's policy opens one.
    const context = await browser.newContext();
    page = await context.newPage();
    page.on("console", (message) => {
      if (message.type() === "error") errors.push(message.text());
    });
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("request", (request) => {
      const url = new URL(request.url());
      asked.push(url.origin);
      made.push({ url, method: request.method(), referer: request.headers()["referer"] });
    });
    page.on("response", (response) => {
      if (response.url() !== `${LOCAL.indexer}/oip/v1/query`) return;
      void response.json().then(
        (result: { author?: unknown }) => {
          if (typeof result.author === "string") indexers.add(result.author);
        },
        () => undefined,
      );
    });
    // The site's own files, and the three services, each reached where the network says it is.
    const host = network.routes[LOCAL.host] ?? "no route to the host";
    await serveTo(context, files, { ...LOCAL, routes: network.routes }, async (request) => {
      if (held !== undefined && request.url.startsWith(host)) await held;
      return fetch(request);
    });
  });
  afterAll(async () => {
    await browser.close();
    await stage.close();
    await network.stop();
    rmSync(root, { recursive: true, force: true });
  });

  it("asks nobody anything until its reader has chosen whom to ask", async () => {
    await page.goto(`${SITE}/`);
    await expect(page.getByRole("heading", { level: 1 }).textContent()).resolves.toBe(
      "OIP Explorer",
    );
    expect(await page.textContent("main")).toContain("No resolver is chosen yet.");
    expect(await wrongWith(page)).toStrictEqual([]);
    expect(new Set(asked)).toStrictEqual(new Set([SITE]));
  });

  it("is held by its own policy: nothing of anywhere else is run, shown or asked, and no request says where it comes from", async () => {
    // Another tab of the same site, so that what is tried here is not in the list of what the
    // walk asked.
    const tab = await page.context().newPage();
    await tab.goto(`${SITE}/`);
    const policy = await tab
      .locator('meta[http-equiv="Content-Security-Policy"]')
      .getAttribute("content");
    expect(
      Object.fromEntries(
        (policy ?? "").split(";").map((directive) => {
          const [name = "", ...sources] = directive.trim().split(/\s+/u);
          return [name, sources];
        }),
      ),
    ).toStrictEqual({
      "default-src": ["'none'"],
      "script-src": ["'self'"],
      "style-src": ["'self'"],
      "img-src": ["'self'", "data:"],
      "connect-src": ["https:"],
      "base-uri": ["'none'"],
      "form-action": ["'none'"],
    });
    expect(await tab.locator('meta[name="referrer"]').getAttribute("content")).toBe("no-referrer");
    // The words of the policy are one thing, and a browser that applies them another: each of
    // these is tried, and the browser says which of the policy's rules refused it.
    const refused = await tab.evaluate(async () => {
      const seen: string[] = [];
      document.addEventListener("securitypolicyviolation", (event) => {
        seen.push(event.effectiveDirective);
      });
      const script = document.createElement("script");
      script.textContent = "document.title = 'a script of no file ran'";
      const style = document.createElement("style");
      style.textContent = "main { display: none }";
      const styled = document.createElement("p");
      styled.setAttribute("style", "position: fixed");
      const image = document.createElement("img");
      image.src = "https://elsewhere.example/mark.png";
      const frame = document.createElement("iframe");
      frame.src = "https://elsewhere.example/";
      const base = document.createElement("base");
      base.href = "https://elsewhere.example/";
      document.head.append(script, style, base);
      document.body.append(styled, image, frame);
      // A request that is not over HTTPS, though it would leave no machine.
      const fetched = await fetch("data:text/plain,nothing").then(
        () => "fetched",
        () => "not fetched",
      );
      // In a turn of the page's own: what a test runs in a page is let through by the browser.
      const made = await new Promise<string>((resolve) => {
        setTimeout(() => {
          try {
            // eslint-disable-next-line @typescript-eslint/no-implied-eval -- that the page refuses it is what is tested
            const code = new Function("return 'code made of a string ran'") as () => string;
            resolve(code());
          } catch {
            resolve("no code is made of a string");
          }
        }, 0);
      });
      await new Promise((resolve) => setTimeout(resolve, 250));
      for (const added of [script, style, base, styled, image, frame]) added.remove();
      return { seen: [...new Set(seen)].sort(), fetched, made, title: document.title };
    });
    expect(refused).toStrictEqual({
      seen: [
        "base-uri",
        "connect-src",
        "frame-src",
        "img-src",
        "script-src",
        "script-src-elem",
        "style-src-attr",
        "style-src-elem",
      ],
      fetched: "not fetched",
      made: "no code is made of a string",
      title: "OIP Explorer",
    });
    await tab.close();
  });

  it("keeps the services its reader names, and refuses what is no HTTPS origin", async () => {
    await page.getByRole("link", { name: "Services", exact: true }).click();
    // A reader who does not see the page is told that it changed: its heading has the focus.
    expect(
      await page.evaluate(() => [
        document.activeElement?.tagName,
        document.activeElement?.textContent,
      ]),
    ).toStrictEqual(["H1", "The services to ask"]);
    // One line of two is no HTTPS origin: the page says which, and keeps neither.
    await page
      .getByLabel("Resolvers, one HTTPS origin to a line")
      .fill(`${LOCAL.resolver}\nhttp://plain.example`);
    await page.getByLabel("Indexers, one HTTPS origin to a line").fill(LOCAL.indexer);
    await page.getByRole("button", { name: "Keep these" }).click();
    expect(await page.locator("form p.failed").innerText()).toBe(
      "Not an HTTPS origin, such as https://resolver.example: http://plain.example",
    );
    expect(await page.innerText("main")).not.toContain("Kept");
    expect(await page.evaluate(() => localStorage.length)).toBe(0);
    expect(await wrongWith(page)).toStrictEqual([]);
    await page.getByLabel("Resolvers, one HTTPS origin to a line").fill(LOCAL.resolver);
    await page.getByLabel("Indexers, one HTTPS origin to a line").fill(LOCAL.indexer);
    await page.getByRole("button", { name: "Keep these" }).click();
    expect(await page.textContent("main")).toContain("Kept, in this browser.");
    expect(await page.title()).toBe("The services to ask · OIP Explorer");
    expect(await wrongWith(page)).toStrictEqual([]);
  });

  it("lists the minds the indexer knows, and each is a way to its page", async () => {
    await page.getByRole("link", { name: "OIP Explorer", exact: true }).click();
    await page.getByRole("button", { name: "List the minds the indexers know" }).click();
    const amina = page.getByRole("link", { name: "Amina", exact: true });
    await amina.waitFor();
    const listed = await page.locator("ul.minds > li").allTextContents();
    expect(listed).toHaveLength(5);
    expect(listed.join("\n")).toContain("Lexis translation agent, agent");
    expect(listed.join("\n")).toContain("translate-legal-sw-en");
    // Narrowed by what a mind can do: one of the five translates Swahili.
    await page.getByLabel("Only minds that can do what these tags say (optional)").fill("lang:sw");
    await page.getByRole("button", { name: "List the minds the indexers know" }).click();
    await expect.poll(() => page.locator("ul.minds > li").count()).toBe(1);
    expect(await page.locator("ul.minds > li").textContent()).toContain("Lexis translation agent");
    await page.getByLabel("Only minds that can do what these tags say (optional)").fill("lang:xx");
    await page.getByRole("button", { name: "List the minds the indexers know" }).click();
    await page.getByText("The indexers that answered list no such mind.").waitFor();
    // Who was asked is said, with what each answered.
    expect(await page.textContent("section[aria-labelledby=browse-title]")).toContain(
      `${LOCAL.indexer}: answered, with 0 results`,
    );
    await page.getByLabel("Only minds that can do what these tags say (optional)").fill("");
    await page.getByRole("button", { name: "List the minds the indexers know" }).click();
    await amina.waitFor();
    expect(await wrongWith(page)).toStrictEqual([]);
    await amina.click();
    await page.getByRole("heading", { name: "Verified in this browser" }).waitFor();
    expect(page.url()).toBe(`${SITE}/#/mind/${told.cast["amina"] ?? ""}`);
  });

  it("shows a mind: its log, its keys and what it says of itself, each verified in the page", async () => {
    const main = (await page.textContent("main")) ?? "";
    expect(main).toContain(told.cast["amina"]);
    expect(main).toContain("1 event of the identity log was verified here");
    expect(main).toContain("0. Genesis");
    expect(main).toContain("Signed by each control key it names:");
    expect(main).toContain("its own control keys");
    expect(await page.locator("ul.keys > li").count()).toBeGreaterThanOrEqual(2);
    expect(main).toContain("Still the mind's.");
    // What no signature settles is said to be the resolvers' word.
    expect(main).toContain("is the word of the resolvers you chose, as witnesses");
    // The profile's name, which is the mind's own word.
    expect(await page.locator("#said-title + p + dl dd").first().textContent()).toBe("Amina");
    expect(await page.title()).toBe("A mind · OIP Explorer");
    expect(await wrongWith(page)).toStrictEqual([]);
    // Nothing was asked of the mind's home: the reader has not said to.
    expect(asked).not.toContain(LOCAL.host);
  });

  it("says why, with the clause of the specification behind each thing it shows", async () => {
    const why = page.locator("#log-title ~ details.why").first();
    await why.locator("summary").click();
    expect(await why.textContent()).toContain("Every signature was verified in this browser.");
    const links = await why
      .locator("a")
      .evaluateAll((all) => all.map((link) => [link.textContent, link.getAttribute("href")]));
    expect(links).toContainEqual([
      "core 4.4",
      "https://github.com/wonderben-code/open-intelligence-protocol/blob/main/spec/core.md#4-keys",
    ]);
    expect(await page.locator("details.why").count()).toBeGreaterThan(6);
  });

  it("reads the feed when its reader says so, and shows how each record stands", async () => {
    await page.getByRole("button", { name: "Read the feed" }).click();
    await page.locator("ol.entries").waitFor();
    const entries = await page.locator("ol.entries > li > h4").allTextContents();
    expect(entries).toStrictEqual(["0. Intent satisfied", "1. Commitment fulfilled", "2. Receipt"]);
    expect(await page.textContent("ol.entries")).toContain(told.commitment);
    // A reader who does not see the page is told in a line that it was read, and how far.
    expect(
      await page.locator("section[aria-labelledby=feed-title] [role=status]").textContent(),
    ).toBe("3 of 3 entries read.");
    // The button that was pressed has the focus still.
    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe(
      "Read the feed again",
    );
    // And what a checkpoint over the feed must say, worked out here.
    const feed = (await page.textContent("section[aria-labelledby=feed-title]")) ?? "";
    expect(feed).toContain("What a checkpoint over this feed must say");
    // Whose word each record is, and what a status is judged by.
    expect(feed).toContain(
      `It counts for its author, ${told.cast["amina"] ?? ""}, whose feed this is.`,
    );
    expect(feed).toContain("from the records this page has read and from nothing else");
    // The Commitment is the agent's, signed for the firm under the firm's delegation: whether
    // the firm took that back is on the firm's feed, which was not read.
    const promised = page.locator("ol.entries > li").nth(1);
    expect(await promised.textContent()).toContain(
      `A delegate signed it, under a delegation of ${told.cast["lexis-ltd"] ?? ""}`,
    );
    expect(await promised.textContent()).toContain("its feed was not read here whole");
    expect(await promised.locator("a").first().getAttribute("href")).toBe(
      `#/mind/${told.cast["lexis-ltd"] ?? ""}`,
    );
    expect(feed).toContain(`${LOCAL.host}: answered`);
    expect(feed).toMatch(/Merkle rootbciq[a-z2-7]{52}/u);
    // The homes were asked now, and not before.
    expect(asked).toContain(LOCAL.host);
    // A picture of the page as it stands, where one is asked for: `OIP_EXPLORER_SHOT=<file>`.
    const shot = process.env["OIP_EXPLORER_SHOT"];
    if (shot !== undefined) await page.screenshot({ path: shot, fullPage: true });
    // The record itself can be read, as text.
    // It is laid out only once its reader opens it.
    expect(await promised.locator("pre").count()).toBe(0);
    await promised.locator("details:not(.why) > summary").click();
    expect(await promised.locator("pre").textContent()).toContain('"type": "Commitment"');
    // The reason beside a status is the one for the type of the record that was read.
    const why = promised.locator("details.why").last();
    expect(await why.locator("summary").textContent()).toBe("Why: the status of entry 1");
    expect(await why.locator("a").allTextContents()).toStrictEqual(["L2 7.3", "L2 8.3"]);
    expect(
      await page
        .locator("ol.entries > li")
        .nth(0)
        .locator("details.why")
        .last()
        .locator("a")
        .allTextContents(),
    ).toStrictEqual(["L2 8.1"]);
  });

  it("reads a feed once, however often its button is pressed while it is read", async () => {
    let release = (): void => undefined;
    held = new Promise((resolve) => {
      release = resolve;
    });
    const before = made.length;
    const feed = page.locator("section[aria-labelledby=feed-title]");
    const button = feed.locator("p.buttons button").first();
    const status = feed.locator("[role=status]");
    await button.click();
    await expect
      .poll(() => status.textContent())
      .toBe("Reading the feed, and verifying each entry.");
    // The button stays where the focus is, says that it does nothing now, and does nothing.
    expect(await button.getAttribute("aria-disabled")).toBe("true");
    expect(await feed.getByRole("button", { name: "Stop" }).count()).toBe(1);
    await button.dispatchEvent("click");
    await button.dispatchEvent("click");
    release();
    held = undefined;
    await expect.poll(() => status.textContent()).toBe("3 of 3 entries read.");
    expect(await button.getAttribute("aria-disabled")).toBe("false");
    expect(await feed.getByRole("button", { name: "Stop" }).count()).toBe(0);
    expect(made.slice(before).filter(({ url }) => url.pathname.endsWith("/feed"))).toHaveLength(1);
  });

  it("has nothing on a mind's page that axe finds wrong, with its feed read and all of it opened, at the width of a desk and of a phone", async () => {
    // Everything a reader can open is opened: each reason, each record.
    await page.evaluate(() => {
      for (const part of document.querySelectorAll("details")) part.open = true;
    });
    await page.locator("ol.entries pre").first().waitFor();
    expect(await page.locator("details:not([open])").count()).toBe(0);
    expect(await page.locator("ol.entries span.status").count()).toBe(2);
    for (const width of [1280, 320]) {
      await page.setViewportSize({ width, height: 800 });
      expect(await wrongWith(page), `at ${String(width)} px`).toStrictEqual([]);
      // Nothing is wider than the window: a reader does not scroll sideways to read a line.
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth),
        `at ${String(width)} px`,
      ).toBeLessThanOrEqual(0);
    }
    await page.setViewportSize({ width: 1280, height: 720 });
  });

  it("shows nothing of a mind whose log does not verify, and says what was not met", async () => {
    // A resolver that is not honest: it serves the log with the date of its first event changed,
    // so that the event is no longer the one the address names.
    const context = await browser.newContext();
    await serveTo(context, files, { ...LOCAL, routes: network.routes }, async (request) => {
      const answer = await fetch(request);
      if (!new URL(request.url).pathname.startsWith("/oip/v1/resolve/")) return answer;
      const bundle = (await answer.json()) as { log?: { created?: string }[] };
      const [genesis] = bundle.log ?? [];
      if (genesis !== undefined) genesis.created = "2020-01-01T00:00:00Z";
      return new Response(JSON.stringify(bundle), {
        status: answer.status,
        headers: { "content-type": answer.headers.get("content-type") ?? "application/json" },
      });
    });
    const lied = await context.newPage();
    await lied.goto(`${SITE}/#/settings`);
    await lied.getByLabel("Resolvers, one HTTPS origin to a line").fill(LOCAL.resolver);
    await lied.getByRole("button", { name: "Keep these" }).click();
    await lied.getByText("Kept, in this browser.").waitFor();
    await lied.goto(`${SITE}/#/mind/${told.cast["amina"] ?? ""}`);
    await lied.locator("div.failed").waitFor();
    const main = await lied.innerText("main");
    expect(main).toContain("This mind could not be shown.");
    expect(main).toContain(
      `${LOCAL.resolver} served a log of ${told.cast["amina"] ?? ""} that does not verify`,
    );
    // The rule that was not met is named, with a way to it in the specification.
    expect(main).toContain("The rule is L1 4.1: Verifying an identity log.");
    expect(await lied.locator("div.failed a").getAttribute("href")).toBe(
      "https://github.com/wonderben-code/open-intelligence-protocol/blob/main/spec/layer-1-mind-network.md#4-verifying-an-identity-log",
    );
    // Nothing of the mind is shown in part: no section of the page is there.
    expect(main).not.toContain("Verified in this browser");
    expect(await lied.locator("main h2").count()).toBe(0);
    expect(await lied.locator("main button").count()).toBe(0);
    await context.close();
  });

  it("looks up an address that is typed, and says so where what is typed is none", async () => {
    await page.getByRole("link", { name: "OIP Explorer", exact: true }).click();
    await page.getByLabel("The address of a mind").fill("did:oip:not-an-address");
    await page.getByRole("button", { name: "Look it up" }).click();
    // It is there to be seen, and not only in the page's markup.
    expect(await page.locator("#address-wrong").isVisible()).toBe(true);
    expect(await page.locator("#address-wrong").innerText()).toContain(
      "That is no address of a mind.",
    );
    expect(await wrongWith(page)).toStrictEqual([]);
    await page.getByLabel("The address of a mind").fill(told.collective);
    await page.getByRole("button", { name: "Look it up" }).click();
    await page.getByRole("heading", { name: "Verified in this browser" }).waitFor();
    const main = (await page.textContent("main")) ?? "";
    expect(main).toContain("its members, a collective: 2 of 3 members must sign");
    expect(main).toContain("Signed by each of its founding members:");
    for (const name of ["amina", "lexis-agent", "researcher"]) {
      expect(main, name).toContain(told.cast[name]);
    }
    // A collective signs by its members: it has no key of its own.
    expect(main).toContain("A collective signs by its members.");
    expect(await wrongWith(page)).toStrictEqual([]);
    // Up to here nothing the page did failed, or was refused by its own policy.
    expect(errors).toStrictEqual([]);
    // A mind nobody knows of is said to be unknown, and nothing else is shown.
    await page.goto(`${SITE}/#/mind/${UNKNOWN}`);
    await page.locator("div.failed").waitFor();
    expect(await page.textContent("main")).toContain("This mind could not be shown");
    const failed = await wrongWith(page);
    await page.goto(`${SITE}/#/elsewhere`);
    await page.getByRole("heading", { name: "No such page" }).waitFor();
    expect([...failed, ...(await wrongWith(page))]).toStrictEqual([]);
  });

  it("sends nothing anywhere but to the services its reader chose, and to the homes it was told to read", () => {
    expect(new Set(asked)).toStrictEqual(
      new Set([SITE, LOCAL.resolver, LOCAL.indexer, LOCAL.host]),
    );
    // Each request whole, and not its origin only: a page that told its own host which mind was
    // looked at, or a service more than the protocol asks, would be seen here.
    const own = made.filter(({ url }) => url.origin === SITE);
    for (const { url, method } of own) {
      expect(method, url.href).toBe("GET");
      expect(files.has(url.pathname === "/" ? "/index.html" : url.pathname), url.href).toBe(true);
      expect(url.search, url.href).toBe("");
    }
    // What the services were asked is what Layer 1, 13.2, 17.1 and 18.3 name, of the minds this
    // walk looked at and of the records they published, and nothing besides.
    // The minds this walk looked at, and the indexer's own: a page verifies what an indexer
    // signed, and so looks its mind up at the resolvers.
    expect(indexers.size).toBe(1);
    const known = new Set(
      [...Object.values(told.cast), told.collective, UNKNOWN, ...indexers].map((mind) =>
        mind.slice("did:oip:".length),
      ),
    );
    const shapes = new Set<string>();
    for (const { url, method } of made.filter(({ url }) => url.origin !== SITE)) {
      const mind = /\/(?:resolve|duplicity|mind)\/(?<id>[^/]+)/u.exec(url.pathname)?.groups?.["id"];
      if (mind !== undefined) expect(known.has(mind), url.href).toBe(true);
      const path = url.pathname
        .replace(/\/(?<kind>resolve|duplicity|mind)\/[^/]+/u, "/$<kind>/<mind>")
        .replace(/\/obj\/bciq[a-z2-7]{52}$/u, "/obj/<record>");
      shapes.add(`${method} ${url.origin}${path}${url.search.replace(/(?<==)\d+/gu, "<n>")}`);
    }
    expect([...shapes].sort()).toStrictEqual(SHAPES);
    // And no request said where it came from: the address of the page has the mind's in it.
    expect(made.filter(({ referer }) => referer !== undefined)).toStrictEqual([]);
    // The one thing that failed is the one that was asked to: a resolver that knows of no such
    // mind says so, and the browser notes the answer.
    expect(errors.length).toBeGreaterThan(0);
    expect(errors.every((error) => error.includes("404 (Not Found)"))).toBe(true);
  });
});
