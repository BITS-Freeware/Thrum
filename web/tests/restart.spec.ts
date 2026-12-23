/// The admin starts a group over that no device is in any more (decision 0027).

import { expect, test, type Page } from "@playwright/test";

import { accept, createGroup, openConversation, register, send } from "./helpers";

/** Drop this browser's copy of its groups, as after a change it could not
 * apply, and load the page again. */
async function dropGroups(page: Page): Promise<void> {
  const url = page.url();
  await page.route("**/blank", (route) =>
    route.fulfill({ contentType: "text/html", body: "<!doctype html>" }),
  );
  await page.goto("/blank");
  await page.evaluate(async (modules) => {
    const [db, wasm, loader] = await Promise.all(modules.map((path) => import(path)));
    await loader.initWasm();
    const { username } = await db.loadSession();
    const device = wasm.deviceFromJson(await db.loadDeviceJson(username));
    for (const { id } of await db.loadConversations()) device.forget_group(id);
    await db.saveDeviceJson(username, device.toJSON());
  }, ["/src/db.ts", "/src/wasm/thrum_wasm.js", "/src/wasmModule.ts"]);
  await page.goto(url);
}

test("an admin restarts a group nobody is in, without the member they removed", async ({
  browser,
}) => {
  const contexts = await Promise.all([1, 2, 3].map(() => browser.newContext()));
  const [ruth, seth, thea] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(ruth, "ruth");
  await register(seth, "seth");
  await register(thea, "thea");
  await createGroup(ruth, "phoenix", ["seth", "thea"]);
  await accept(seth, "ruth");
  await accept(thea, "ruth");
  for (const page of [seth, thea]) {
    await openConversation(page, "phoenix");
    await expect(page.getByText(/^Waiting for/)).toHaveCount(0, { timeout: 20_000 });
  }
  await send(ruth, "before");
  for (const page of [seth, thea]) {
    await expect(page.getByText("before", { exact: true })).toBeVisible({ timeout: 20_000 });
  }

  // Ruth and Seth lose the group. Thea still has it, but goes away.
  await contexts[2]!.close();
  await dropGroups(ruth);
  await dropGroups(seth);
  await expect(ruth.getByText(/you can restart the encryption/)).toBeVisible();
  await expect(seth.getByText(/the admin can restart the encryption/)).toBeVisible();
  await seth.getByRole("link", { name: "Details", exact: true }).click();
  await expect(seth.getByText(/ask ruth to restart/)).toBeVisible();
  await expect(seth.getByRole("button", { name: "restart encryption" })).toHaveCount(0);
  await seth.getByRole("link", { name: "Back", exact: true }).click();

  await ruth.getByRole("link", { name: "Details", exact: true }).click();
  await ruth.getByRole("button", { name: "remove thea" }).click();
  await expect(ruth.getByRole("button", { name: "remove thea" })).toHaveCount(0);
  await ruth.getByRole("button", { name: "restart encryption" }).click();
  await expect(ruth.getByText("not in the encrypted group")).toHaveCount(0, { timeout: 20_000 });
  await ruth.getByRole("link", { name: "Back", exact: true }).click();

  // Seth's open page is let in by itself, and both can write again.
  await expect(seth.getByText(/can restart the encryption/)).toHaveCount(0, { timeout: 20_000 });
  await send(ruth, "after");
  await expect(seth.getByText("after", { exact: true })).toBeVisible({ timeout: 20_000 });
  await send(seth, "here too");
  await expect(ruth.getByText("here too")).toBeVisible({ timeout: 20_000 });
  await expect(seth.getByText("before", { exact: true })).toBeVisible();
  for (const context of contexts.slice(0, 2)) await context.close();
});
