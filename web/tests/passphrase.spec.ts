/// A passphrase encrypts everything this browser saves (decision 0031).

import { expect, test, type Page } from "@playwright/test";

import { accept, createGroup, openConversation, PASSWORD, register, send } from "./helpers";

const FIRST = "a first passphrase";
const SECOND = "a second passphrase";

/** Everything in the page's database, keys and all, as one text. */
async function saved(page: Page): Promise<string> {
  return await page.evaluate(
    () =>
      new Promise<string>((resolve, reject) => {
        const open = indexedDB.open("thrum");
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const names = [...open.result.objectStoreNames];
          const tx = open.result.transaction(names, "readonly");
          const all = names.flatMap((name) => [
            tx.objectStore(name).getAllKeys(),
            tx.objectStore(name).getAll(),
          ]);
          tx.oncomplete = () => {
            open.result.close();
            const text = (_: string, value: unknown) =>
              value instanceof Uint8Array ? new TextDecoder("latin1").decode(value) : value;
            resolve(JSON.stringify(all.map((request) => request.result), text));
          };
          tx.onerror = () => reject(tx.error);
        };
      }),
  );
}

async function openAccount(page: Page): Promise<void> {
  await page.evaluate(() => {
    window.location.hash = "#/account";
  });
  await expect(page.getByRole("heading", { name: "Passphrase for this browser" })).toBeVisible();
}

async function enter(page: Page, passphrase: string): Promise<void> {
  await expect(page.getByRole("heading", { name: "Thrum is locked" })).toBeVisible();
  await page.getByLabel("Passphrase").fill(passphrase);
  await page.getByRole("button", { name: "Unlock" }).click();
}

test("a passphrase encrypts what the browser saves, and is asked for after a reload", async ({
  browser,
}) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [vesna, lars] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(vesna, "vesna");
  await register(lars, "lars");
  await createGroup(vesna, "strongbox", ["lars"]);
  await accept(lars, "vesna");
  await openConversation(lars, "strongbox");
  await send(vesna, "before the passphrase");
  await expect(lars.getByText("before the passphrase")).toBeVisible({ timeout: 20_000 });
  const secrets = ["before the passphrase", "strongbox", "vesna", "lars", "token", "signer"];
  const plain = await saved(vesna);
  for (const secret of secrets) expect(plain).toContain(secret);

  await openAccount(vesna);
  const setting = async (values: Record<string, string>, button: string) => {
    for (const [label, value] of Object.entries(values)) {
      await vesna.getByLabel(label, { exact: true }).fill(value);
    }
    await vesna.getByRole("button", { name: button }).click();
  };
  await setting({ "New passphrase": "short", "Repeat it": "short" }, "Set passphrase");
  await expect(vesna.getByText(/needs at least 8 characters/)).toBeVisible();
  await setting({ "New passphrase": FIRST, "Repeat it": SECOND }, "Set passphrase");
  await expect(vesna.getByText("The two passphrases differ.")).toBeVisible();
  expect(await saved(vesna)).toContain("strongbox");
  // Messages that come in while everything is encrypted are not lost.
  const flood = (async () => {
    for (const text of ["one", "two", "three"]) await send(lars, `${text} meanwhile`);
  })();
  await setting({ "New passphrase": FIRST, "Repeat it": FIRST }, "Set passphrase");
  await expect(vesna.getByText("Passphrase set.")).toBeVisible();
  await flood;
  const sealed = await saved(vesna);
  for (const secret of [...secrets, "meanwhile"]) expect(sealed).not.toContain(secret);

  // The page goes on as before, and after a reload it asks.
  await vesna.getByRole("link", { name: "Back", exact: true }).click();
  await vesna.getByRole("link", { name: "Back", exact: true }).click();
  await openConversation(vesna, "strongbox");
  for (const text of ["before the passphrase", "one meanwhile", "three meanwhile"]) {
    await expect(vesna.getByText(text)).toBeVisible({ timeout: 20_000 });
  }
  await vesna.reload();
  await enter(vesna, SECOND);
  await expect(vesna.getByText("Wrong passphrase.")).toBeVisible();
  await expect(vesna.getByText("strongbox")).toHaveCount(0);
  await enter(vesna, FIRST);
  await expect(vesna.getByText("two meanwhile")).toBeVisible();
  await send(vesna, "still here");
  await expect(lars.getByText("still here")).toBeVisible({ timeout: 20_000 });
  expect(await saved(vesna)).not.toContain("still here");

  // Changing it takes the current one, and so does removing it.
  await openAccount(vesna);
  const next = { "New passphrase": SECOND, "Repeat it": SECOND };
  await setting({ "Current passphrase": SECOND, ...next }, "Change passphrase");
  await expect(vesna.getByText("Wrong passphrase. Nothing has changed.")).toBeVisible();
  await setting({ "Current passphrase": FIRST, ...next }, "Change passphrase");
  await expect(vesna.getByText("Passphrase changed.")).toBeVisible();
  await vesna.reload();
  await enter(vesna, FIRST);
  await expect(vesna.getByText("Wrong passphrase.")).toBeVisible();
  await enter(vesna, SECOND);
  await expect(vesna.getByRole("heading", { name: "Passphrase for this browser" })).toBeVisible();
  await setting({ "Current passphrase": SECOND }, "Remove passphrase");
  await expect(vesna.getByText("Passphrase removed.")).toBeVisible();
  const again = await saved(vesna);
  for (const secret of [...secrets, "still here", "two meanwhile"]) {
    expect(again).toContain(secret);
  }
  await vesna.reload();
  await expect(vesna.getByRole("button", { name: "Set passphrase" })).toBeVisible();
  for (const context of contexts) await context.close();
});

test("a forgotten passphrase means starting over as a new device", async ({ page }) => {
  await register(page, "ovid");
  await openAccount(page);
  await page.getByLabel("New passphrase").fill(FIRST);
  await page.getByLabel("Repeat it").fill(FIRST);
  await page.getByRole("button", { name: "Set passphrase" }).click();
  await expect(page.getByText("Passphrase set.")).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Thrum is locked" })).toBeVisible();
  await page.getByText("Forgot it?").click();
  await page.getByRole("button", { name: "Clear this browser and start over" }).click();
  await page.getByLabel("Username").fill("ovid");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page.getByRole("heading", { name: "Chats" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Chats" })).toBeVisible();
});
