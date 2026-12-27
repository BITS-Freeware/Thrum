/// An admin hands a group to another member (decision 0030).

import { expect, test } from "@playwright/test";

import { accept, createGroup, openConversation, register } from "./helpers";

test("an admin hands a group over, and the new admin runs it", async ({ browser }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [wanda, yuri] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(wanda, "wanda");
  await register(yuri, "yuri");
  await createGroup(wanda, "relay", ["yuri"]);
  await accept(yuri, "wanda");
  await openConversation(yuri, "relay");
  await yuri.getByRole("link", { name: "Details", exact: true }).click();
  await expect(yuri.getByText("wanda", { exact: true })).toBeVisible();
  await expect(yuri.getByRole("button", { name: /^(remove|make) / })).toHaveCount(0);

  // It takes a confirmation, and can be called off.
  await wanda.getByRole("link", { name: "Details", exact: true }).click();
  await wanda.getByRole("button", { name: "make yuri the admin" }).click();
  await expect(wanda.getByRole("heading", { name: "Make yuri the admin?" })).toBeVisible();
  await wanda.getByRole("button", { name: "keep the admin role" }).click();
  await expect(wanda.getByRole("heading", { name: "Make yuri the admin?" })).toHaveCount(0);
  await wanda.getByRole("button", { name: "make yuri the admin" }).click();
  await wanda.getByRole("button", { name: "hand over to yuri" }).click();
  await expect(wanda.getByRole("button", { name: /^(remove|make|hand over) / })).toHaveCount(0);

  // Yuri's open page offers it all by itself, and both conversations say so.
  await expect(yuri.getByRole("button", { name: "make wanda the admin" })).toBeVisible({
    timeout: 20_000,
  });
  for (const page of [wanda, yuri]) {
    await page.getByRole("link", { name: "Back", exact: true }).click();
    await expect(page.getByText("yuri is the admin now")).toBeVisible();
  }

  await yuri.getByRole("link", { name: "Details", exact: true }).click();
  await yuri.getByRole("button", { name: "remove wanda" }).click();
  await expect(yuri.getByText("wanda", { exact: true })).toHaveCount(0);
  for (const context of contexts) await context.close();
});
