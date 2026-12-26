/// The account page: the caller's data, and deleting the account (decision
/// 0010).

import { expect, test, type Page } from "@playwright/test";
import * as fs from "node:fs";

import { accept, createGroup, openConversation, PASSWORD, register, send } from "./helpers";

async function openAccount(page: Page): Promise<void> {
  await page.getByRole("link", { name: "Chats", exact: true }).click();
  await page.getByRole("link", { name: "Devices", exact: true }).click();
  await page.getByRole("link", { name: "Account", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Delete your account" })).toBeVisible();
}

/** Everything the page's database holds, as text. */
async function stored(page: Page): Promise<string[]> {
  return await page.evaluate(
    () =>
      new Promise<string[]>((resolve, reject) => {
        const open = indexedDB.open("thrum");
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const names = [...open.result.objectStoreNames];
          const tx = open.result.transaction(names, "readonly");
          const all = names.map((name) => tx.objectStore(name).getAll());
          tx.oncomplete = () => {
            open.result.close();
            resolve(all.flatMap((request) => request.result.map((row) => JSON.stringify(row))));
          };
          tx.onerror = () => reject(tx.error);
        };
      }),
  );
}

test("an account's data can be downloaded, and the account deleted", async ({ browser }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [tilda, sten] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(tilda, "tilda");
  await register(sten, "sten");
  await createGroup(tilda, "last words", ["sten"]);
  await accept(sten, "tilda");
  await openConversation(sten, "last words");
  await send(tilda, "keep this");
  await expect(sten.getByText("keep this")).toBeVisible({ timeout: 20_000 });
  await send(sten, "i will");
  await expect(tilda.getByText("i will")).toBeVisible({ timeout: 20_000 });

  await openAccount(tilda);
  const saved = tilda.waitForEvent("download");
  await tilda.getByRole("button", { name: "Download my data" }).click();
  const download = await saved;
  expect(download.suggestedFilename()).toBe("thrum-export.json");
  const text = fs.readFileSync(await download.path(), "utf8");
  const data = JSON.parse(text);
  expect(data.account.username).toBe("tilda");
  expect(data.conversations.map((entry: { name: string }) => entry.name)).toEqual(["last words"]);
  expect(text).not.toContain("keep this");

  // A wrong password deletes nothing, and says so. A message that comes in
  // meanwhile takes away neither that nor what is typed.
  const password = tilda.getByLabel("Password");
  const remove = tilda.getByRole("button", { name: "Delete my account" });
  await password.fill("not the password");
  await remove.click();
  await expect(tilda.getByText("Wrong password. Nothing was deleted.")).toBeVisible();
  await password.fill(PASSWORD);
  await send(sten, "still there?");
  await expect(async () => {
    expect((await stored(tilda)).join()).toContain("still there?");
  }).toPass({ timeout: 20_000 });
  await tilda.waitForTimeout(500);
  await expect(password).toHaveValue(PASSWORD);
  await expect(tilda.getByText("Wrong password. Nothing was deleted.")).toBeVisible();

  // With the right one, the account is gone, and so is what this browser
  // held: the keys, the history, and the session.
  await remove.click();
  await expect(tilda.getByText("Your account is deleted.")).toBeVisible();
  await expect(tilda.getByRole("button", { name: "Log in" })).toBeVisible();
  expect(await stored(tilda)).toEqual([]);
  await tilda.reload();
  await tilda.getByLabel("Username").fill("tilda");
  await tilda.getByLabel("Password").fill(PASSWORD);
  await tilda.getByRole("button", { name: "Log in" }).click();
  await expect(tilda.getByText("Wrong username or password.")).toBeVisible();

  // Sten keeps what they have and is alone in the group.
  await expect(sten.getByText("keep this")).toBeVisible();
  await sten.getByRole("link", { name: "Details", exact: true }).click();
  await expect(sten.getByText("sten", { exact: false }).first()).toBeVisible();
  await expect(sten.getByText("tilda")).toHaveCount(0);
  for (const context of contexts) await context.close();
});
