/// The built web client, served by the Thrum server itself as in a real
/// install, under the security policy the server sends. The other browser
/// tests run on Vite's development server, which sends no policy.

import { expect, test, type Page } from "@playwright/test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { accept, createGroup, openConversation, register, send } from "./helpers";

test.use({ baseURL: "http://127.0.0.1:8082" });

/** Collect everything the page's security policy blocks. */
async function watchPolicy(page: Page): Promise<string[]> {
  const blocked: string[] = [];
  await page.exposeFunction("reportBlocked", (what: string) => blocked.push(what));
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (event) => {
      const report = (window as unknown as { reportBlocked(what: string): void }).reportBlocked;
      report(`${event.effectiveDirective} ${event.blockedURI}`);
    });
  });
  return blocked;
}

test("the built client works under the server's security policy", async ({ browser, baseURL }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext({ baseURL })));
  const [ada, ben] = await Promise.all(contexts.map((context) => context.newPage()));
  const blocked = [await watchPolicy(ada), await watchPolicy(ben)];
  const page = await ada.goto("/");
  expect(page!.headers()["content-security-policy"]).toContain("default-src 'self'");

  await register(ada, "ada");
  await register(ben, "ben");
  await createGroup(ada, "built", ["ben"]);
  await accept(ben, "ada");
  await expect(ben.getByRole("link", { name: "built", exact: true })).toBeVisible({
    timeout: 20_000,
  });
  await openConversation(ben, "built");
  await send(ada, '<img src=x onerror="document.title=1"><b>hello</b>');
  await expect(ben.getByText("<b>hello</b>")).toBeVisible({ timeout: 20_000 });
  await send(ben, "hello back");
  await expect(ada.getByText("hello back")).toBeVisible({ timeout: 20_000 });

  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "thrum-built-")), "note.txt");
  fs.writeFileSync(file, "under the policy");
  await ada.setInputFiles('input[type="file"]', file);
  const link = ben.getByRole("link", { name: /note\.txt/ });
  await expect(link).toBeVisible({ timeout: 20_000 });
  const saved = ben.waitForEvent("download");
  await link.click();
  expect(fs.readFileSync(await (await saved).path(), "utf8")).toBe("under the policy");

  // Nothing the client does needs more than the policy allows, and the
  // policy is in force: a script from elsewhere is blocked.
  expect(blocked.flat()).toEqual([]);
  await ada.evaluate(() => {
    const script = document.createElement("script");
    script.textContent = "document.title = 'injected'";
    document.head.append(script);
  });
  await expect.poll(() => blocked[0].length).toBe(1);
  expect(blocked[0][0]).toContain("script-src");
  expect(await ada.title()).not.toBe("injected");
  for (const context of contexts) await context.close();
});
