/// Steps the browser tests share.

import { expect, type Page } from "@playwright/test";

export const PASSWORD = "correct-horse-battery-staple";

/** Register a fresh account through the UI and land on the chat list. */
export async function register(page: Page, username: string): Promise<void> {
  await page.goto("/");
  // Log console messages and network activity during registration
  const consoleMessages: string[] = [];
  page.on("console", (msg) => consoleMessages.push(`${msg.type()}: ${msg.text()}`));
  page.on("pageerror", (err) => consoleMessages.push(`pageerror: ${err.message}`));
  const networkLog: string[] = [];
  page.on("request", (req) => networkLog.push(`REQ ${req.method()} ${req.url()}`));
  page.on("response", (res) => networkLog.push(`RES ${res.status()} ${res.url()}`));
  page.on("requestfailed", (req) => networkLog.push(`FAIL ${req.method()} ${req.url()} :: ${req.failure()?.errorText ?? "?"}`));
  const logsBefore = consoleMessages.length;

  await page.getByRole("button", { name: "Create an account" }).click();
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();

  // Wait for either success (Chats heading) or error message
  const chatsHeading = page.getByRole("heading", { name: "Chats" });
  const errorMsg = page.locator(".error");

  try {
    await expect(
      Promise.race([
        chatsHeading.waitFor({ state: "visible", timeout: 30_000 }).then(() => "ok"),
        errorMsg.waitFor({ state: "visible", timeout: 30_000 }).then(async () => {
          const text = await errorMsg.textContent();
          throw new Error(`Registration error: ${text}`);
        }),
      ]),
    ).resolves.toBe("ok");
  } catch (caught) {
    console.log("Console logs during registration:", consoleMessages.slice(logsBefore));
    console.log("Network activity during registration:", networkLog);
    throw caught;
  }
}

export async function openConversation(page: Page, label: string): Promise<void> {
  // Click the conversation link directly (no "Chats" nav link in current UI)
  await page.getByRole("link", { name: label, exact: true }).click();
  await expect(page.getByRole("heading", { name: label }).first()).toBeVisible();
  // Listed is not joined yet: wait until a member's device let this one in.
  await expect(page.getByLabel("message text")).toBeVisible();
  await expect(page.getByText(/^Waiting for another member's device/)).toHaveCount(0, {
    timeout: 20_000,
  });
}

/** Start a named group from the chat list and wait until its page shows. */
export async function createGroup(page: Page, name: string, members: string[]): Promise<void> {
  await page.getByRole("link", { name: "New chat" }).click();
  await page.getByLabel("Members (comma-separated usernames)").fill(members.join(", "));
  await page.getByLabel("Group name (optional)").fill(name);
  await page.getByRole("button", { name: "Create" }).click();
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
}

/** On an open chat list, wait for `from`'s request to join and accept it. */
export async function accept(page: Page, from: string): Promise<void> {
  await page
    .getByRole("button", { name: `accept the request from ${from}` })
    .click({ timeout: 20_000 });
}

/** Type a message on an open conversation and press Send. */
export async function send(page: Page, text: string): Promise<void> {
  await page.getByLabel("message text").fill(text);
  await page.getByRole("button", { name: "Send" }).click();
}
