/// Someone new asks before they share a conversation (decision 0026).

import { expect, test } from "@playwright/test";

import { accept, createGroup, openConversation, register, send } from "./helpers";

test("someone new joins only after accepting, and reads what comes after", async ({ browser }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [asta, bram] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(asta, "asta");
  await register(bram, "bram");
  await createGroup(asta, "BUY NOW", ["bram"]);

  // Bram sees who asks, and neither the group nor its name.
  await expect(
    bram.getByText("asta asks you to join a conversation (1 member)"),
  ).toBeVisible({ timeout: 20_000 });
  await expect(bram.getByText("BUY NOW")).toHaveCount(0);
  await expect(bram.getByText("No conversations yet.")).toBeVisible();

  // Asta cannot send into an empty room, and keeps what she typed.
  await expect(asta.getByText("Waiting for bram to join")).toBeVisible();
  await asta.getByLabel("message text").fill("good to see you");
  await expect(asta.getByRole("button", { name: "Send" })).toBeDisabled();
  await expect(asta.getByRole("button", { name: "Attach", exact: true })).toBeDisabled();

  // Her browser lets him in as soon as he accepts, with that page open.
  await accept(bram, "asta");
  await expect(asta.getByRole("button", { name: "Send" })).toBeEnabled({ timeout: 20_000 });
  await expect(asta.getByText("Waiting for bram")).toHaveCount(0);
  await expect(asta.getByLabel("message text")).toHaveValue("good to see you");
  await asta.getByRole("button", { name: "Send" }).click();
  await openConversation(bram, "BUY NOW");
  await expect(bram.getByText("good to see you")).toBeVisible({ timeout: 20_000 });
  await send(bram, "likewise");
  await expect(asta.getByText("likewise")).toBeVisible({ timeout: 20_000 });

  // They know each other now: the next conversation needs no request.
  await bram.getByRole("link", { name: "Chats", exact: true }).click();
  await asta.getByRole("link", { name: "Chats", exact: true }).click();
  await createGroup(asta, "second", ["bram"]);
  await expect(bram.getByRole("link", { name: "second", exact: true })).toBeVisible({
    timeout: 20_000,
  });
  for (const context of contexts) await context.close();
});

test("a request can be declined, taken back, or answered with a block", async ({ browser }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [cleo, dirk] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(cleo, "cleo");
  await register(dirk, "dirk");
  const asks = dirk.getByText("cleo asks you to join");

  await createGroup(cleo, "first", ["dirk"]);
  await dirk.getByRole("button", { name: "decline the request from cleo" }).click();
  await expect(asks).toHaveCount(0);

  // Asked again, he sees it, until she takes it back.
  await cleo.getByRole("link", { name: "Details", exact: true }).click();
  await cleo.getByLabel("Add member by username").fill("dirk");
  await cleo.getByRole("button", { name: "Add", exact: true }).click();
  await expect(cleo.getByText("dirk (asked to join)")).toBeVisible();
  await expect(asks).toBeVisible({ timeout: 20_000 });
  await cleo.getByRole("button", { name: "take back the request to dirk" }).click();
  await expect(cleo.getByText("dirk (asked to join)")).toHaveCount(0);
  await expect(asks).toHaveCount(0, { timeout: 20_000 });

  // A block ends it: she cannot ask again until he lifts it.
  const add = async () => {
    await cleo.getByLabel("Add member by username").fill("dirk");
    await cleo.getByRole("button", { name: "Add", exact: true }).click();
  };
  await add();
  await dirk.getByRole("button", { name: "block cleo", exact: true }).click();
  await expect(asks).toHaveCount(0);
  await add();
  await expect(cleo.getByText(/they have blocked you/)).toBeVisible();
  await expect(asks).toHaveCount(0);
  await dirk.getByRole("link", { name: "Devices", exact: true }).click();
  await dirk.getByRole("button", { name: "unblock cleo" }).click();
  await expect(dirk.getByText("People you block")).toHaveCount(0);
  await dirk.getByRole("link", { name: "Back", exact: true }).click();
  await add();
  await expect(asks).toBeVisible({ timeout: 20_000 });
  for (const context of contexts) await context.close();
});
