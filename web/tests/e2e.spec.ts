/// End-to-end test of the web client against a real server: two users
/// register, chat live over WebSocket, form a group, and share an
/// encrypted attachment whose downloaded bytes must match the original.

import { expect, test, type Page } from "@playwright/test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const ALICE = "alice";
const BOB = "bob";
const PASSWORD = "correct-horse-battery-staple";

/** Register a fresh account through the UI and land on the chat list. */
async function register(page: Page, username: string): Promise<void> {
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

async function openConversation(page: Page, label: string): Promise<void> {
  // Click the conversation link directly (no "Chats" nav link in current UI)
  await page.getByRole("link", { name: label, exact: true }).click();
  await expect(page.getByRole("heading", { name: label }).first()).toBeVisible();
}

test("two users chat live, form a group, and share an encrypted attachment", async ({
  browser,
}) => {
  const aliceContext = await browser.newContext();
  const bobContext = await browser.newContext();
  const alice = await aliceContext.newPage();
  const bob = await bobContext.newPage();

  await register(alice, ALICE);
  await register(bob, BOB);
  await expect(alice.getByRole("link", { name: "Source" })).toHaveAttribute(
    "href",
    "https://github.com/BITS-Freeware/Thrum",
  );

  // --- direct messages ---

  await alice.getByRole("link", { name: "New chat" }).click();
  await alice
    .getByLabel("Members (comma-separated usernames)")
    .fill(BOB);
  await alice.getByRole("button", { name: "Create" }).click();
  // The DM is unnamed, so it is labeled by the other member's username.
  await expect(alice.getByRole("heading", { name: BOB, exact: true })).toBeVisible();

  await alice.getByLabel("message text").fill("hello bob");
  await alice.getByRole("button", { name: "Send" }).click();
  await expect(alice.getByText("hello bob")).toBeVisible();

  // Bob sees the conversation appear live and reads the message.
  await expect(
    bob.getByRole("link", { name: ALICE, exact: true }),
  ).toBeVisible({ timeout: 20_000 });
  await openConversation(bob, ALICE);
  await expect(bob.getByText("hello bob")).toBeVisible({ timeout: 20_000 });

  // Bob replies; alice sees the reply without reloading.
  await bob.getByLabel("message text").fill("hi alice");
  await bob.getByRole("button", { name: "Send" }).click();
  await expect(alice.getByText("hi alice")).toBeVisible({ timeout: 20_000 });

  // --- group ---

  await alice.getByRole("link", { name: "Chats", exact: true }).click();
  await alice.getByRole("link", { name: "New chat" }).click();
  await alice
    .getByLabel("Members (comma-separated usernames)")
    .fill(BOB);
  await alice.getByLabel("Group name (optional)").fill("group1");
  await alice.getByRole("button", { name: "Create" }).click();
  await expect(alice.getByRole("heading", { name: "group1", exact: true })).toBeVisible({ timeout: 10_000 });

  await alice.getByLabel("message text").fill("group hello");
  await alice.getByRole("button", { name: "Send" }).click();
  await expect(alice.getByText("group hello")).toBeVisible();

  // Bob, sitting on the chat list, sees the group appear live.
  await bob.getByRole("link", { name: "Chats", exact: true }).click();
  await expect(
    bob.getByRole("link", { name: "group1", exact: true }),
  ).toBeVisible({ timeout: 20_000 });
  await openConversation(bob, "group1");
  await expect(bob.getByText("group hello")).toBeVisible({ timeout: 20_000 });

  // Group details: the member list shows both users and renaming works.
  await alice
    .getByRole("link", { name: "Details", exact: true })
    .click();
  await expect(
    alice.getByRole("listitem").filter({ hasText: BOB }),
  ).toBeVisible();
  await alice.getByLabel("Rename group").fill("group2");
  await alice.getByRole("button", { name: "Rename" }).click();
  // The heading updates only once the rename round-trips through the
  // server, so give it the same window as the other live assertions.
  await expect(
    alice.getByRole("heading", { name: "group2", exact: true }),
  ).toBeVisible({ timeout: 20_000 });

  // --- attachment ---

  const payload = `thrum e2e attachment\nline ${"x".repeat(200)}\n`.repeat(50);
  const filePath = path.join(os.tmpdir(), "sample note.txt");
  fs.writeFileSync(filePath, payload, "utf8");

  // Back out of the group screens to the chat lists first.
  await alice.getByRole("link", { name: "Back", exact: true }).click();
  await alice.getByRole("link", { name: "Chats", exact: true }).click();
  await openConversation(alice, BOB);
  await bob.getByRole("link", { name: "Chats", exact: true }).click();
  await openConversation(bob, ALICE);
  await alice.setInputFiles('input[type="file"]', filePath);
  await expect(
    alice.getByRole("link", { name: /sample note\.txt/ }),
  ).toBeVisible({ timeout: 20_000 });

  // The attachment reaches bob live; he downloads it and the bytes match.
  await expect(
    bob.getByRole("link", { name: /sample note\.txt/ }),
  ).toBeVisible({ timeout: 20_000 });
  const downloadPromise = bob.waitForEvent("download");
  await bob.getByRole("link", { name: /sample note\.txt/ }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("sample note.txt");
  const received = fs.readFileSync(await download.path(), "utf8");
  expect(received).toBe(payload);

  await aliceContext.close();
  await bobContext.close();
});

test("a second tab waits while the first one runs the device", async ({ browser }) => {
  const context = await browser.newContext();
  const first = await context.newPage();
  await register(first, "carol");
  const second = await context.newPage();
  await second.goto("/");
  await expect(
    second.getByRole("heading", { name: "Thrum is open in another tab" }),
  ).toBeVisible();
  await first.close();
  await expect(second.getByRole("heading", { name: "Chats" })).toBeVisible();
  await context.close();
});

test("messages that can never be read are dropped, not replayed", async ({
  browser,
  request,
}) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  const warnings: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "warning") warnings.push(msg.text());
  });
  await register(page, "dave");

  // Another member sends bytes no client can read: no envelope at all, and
  // an envelope whose data is not base64.
  expect(
    (await request.post("/v1/accounts", { data: { username: "mallory", password: PASSWORD } }))
      .status(),
  ).toBe(201);
  const session = await (
    await request.post("/v1/sessions", {
      data: { username: "mallory", password: PASSWORD, device_label: "api" },
    })
  ).json();
  const headers = { authorization: `Bearer ${session.token}` };
  const conversation = await (
    await request.post("/v1/conversations", {
      headers,
      data: { members: ["dave"], name: "junk" },
    })
  ).json();
  const junk = [
    "not an envelope",
    '{"kind":"mls","data":"%%%"}',
    // A blob id no server could have issued never goes into a request.
    '{"kind":"welcome","blob":{"id":"../../v1/account","size":1,"sha256":"00"}}',
  ];
  for (const body of junk) {
    const sent = await request.post(`/v1/conversations/${conversation.id}/messages`, {
      headers,
      data: Buffer.from(body),
    });
    expect(sent.status()).toBe(201);
  }
  const dropped = () => warnings.filter((w) => w.includes("undecodable")).length;
  await expect.poll(dropped).toBe(3);

  // A well-formed envelope naming a blob that does not exist is dropped
  // too, once the server says the blob is gone.
  const missing = await request.post(`/v1/conversations/${conversation.id}/messages`, {
    headers,
    data: Buffer.from(
      `{"kind":"mls","blob":{"id":"${"ab".repeat(16)}","size":1,"sha256":"${"00".repeat(32)}"}}`,
    ),
  });
  expect(missing.status()).toBe(201);
  await expect.poll(() => warnings.filter((w) => w.includes("is gone")).length).toBe(1);

  // Connecting again offers nothing: both were acknowledged.
  warnings.length = 0;
  await page.reload();
  await expect(page.getByRole("heading", { name: "Chats" })).toBeVisible();
  await page.waitForTimeout(2_000);
  expect(
    warnings.filter(
      (w) => w.includes("undecodable") || w.includes("before its group") || w.includes("is gone"),
    ),
  ).toEqual([]);
  await context.close();
});

test("peer text that changes direction is shown escaped", async ({ browser }) => {
  const erinContext = await browser.newContext();
  const frankContext = await browser.newContext();
  const erin = await erinContext.newPage();
  const frank = await frankContext.newPage();
  await register(erin, "erin");
  await register(frank, "frank");

  await erin.getByRole("link", { name: "New chat" }).click();
  await erin.getByLabel("Members (comma-separated usernames)").fill("frank");
  await erin.getByRole("button", { name: "Create" }).click();
  await expect(erin.getByRole("heading", { name: "frank", exact: true })).toBeVisible();

  // A right-to-left override would show "pay ‮etanod" as "pay donate",
  // and "invoice‮fdp.exe" as "invoiceexe.pdf".
  await erin.getByLabel("message text").fill("pay ‮etanod");
  await erin.getByRole("button", { name: "Send" }).click();
  await erin.setInputFiles('input[type="file"]', {
    name: "invoice‮fdp.exe",
    mimeType: "application/octet-stream",
    buffer: Buffer.from("not really a pdf"),
  });

  await expect(frank.getByRole("link", { name: "erin", exact: true })).toBeVisible({
    timeout: 20_000,
  });
  await openConversation(frank, "erin");
  await expect(frank.getByText("pay \\u{202e}etanod")).toBeVisible({ timeout: 20_000 });
  const link = frank.getByRole("link", { name: /invoice\\u\{202e\}fdp\.exe/ });
  await expect(link).toBeVisible({ timeout: 20_000 });
  const html = await frank.locator("main, body").first().innerText();
  expect(html).not.toContain("‮");
  const downloadPromise = frank.waitForEvent("download");
  await link.click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("invoice_fdp.exe");

  await erinContext.close();
  await frankContext.close();
});

test("an add whose commit does not get through splits nobody off the group", async ({
  browser,
}) => {
  const contexts = await Promise.all([1, 2, 3].map(() => browser.newContext()));
  const [gina, hank, iris] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(gina, "gina");
  await register(hank, "hank");
  await register(iris, "iris");

  // Gina's commits carry the epoch they were built in (decision 0018).
  const commitUrls: string[] = [];
  gina.on("request", (request) => {
    if (request.method() === "POST" && request.url().includes("/messages")) {
      const body = request.postData() ?? "";
      if (body.includes('"kind":"mls"') || request.url().includes("commit_epoch")) {
        commitUrls.push(request.url());
      }
    }
  });

  await gina.getByRole("link", { name: "New chat" }).click();
  await gina.getByLabel("Members (comma-separated usernames)").fill("iris");
  await gina.getByLabel("Group name (optional)").fill("trio");
  await gina.getByRole("button", { name: "Create" }).click();
  await expect(gina.getByRole("heading", { name: "trio", exact: true })).toBeVisible();
  await expect(iris.getByRole("link", { name: "trio", exact: true })).toBeVisible({
    timeout: 20_000,
  });
  await openConversation(iris, "trio");
  await gina.getByLabel("message text").fill("before the add");
  await gina.getByRole("button", { name: "Send" }).click();
  await expect(iris.getByText("before the add")).toBeVisible({ timeout: 20_000 });
  expect(commitUrls.some((url) => url.includes("commit_epoch=0"))).toBe(true);

  // Adding hank: every commit Gina sends is lost on the way, and nothing
  // else may go out in its place: no welcome before the commit is taken.
  const lost: string[] = [];
  const welcomes: string[] = [];
  await gina.route("**/v1/conversations/*/messages*", async (route) => {
    const body = route.request().postData() ?? "";
    if (body.includes('"kind":"welcome"')) welcomes.push(route.request().url());
    if (body.includes('"kind":"mls"')) {
      lost.push(route.request().url());
      await route.abort("connectionreset");
      return;
    }
    await route.continue();
  });
  await gina.getByRole("link", { name: "Details", exact: true }).click();
  await gina.getByLabel("Add member by username").fill("hank");
  await gina.getByRole("button", { name: "Add" }).click();
  await expect.poll(() => lost.length, { timeout: 20_000 }).toBeGreaterThan(0);
  await gina.waitForTimeout(1_000);
  expect(welcomes).toEqual([]);

  // The network recovers. The next sync sends the pending commit again,
  // then the welcome, and all three end up in one group.
  await gina.unroute("**/v1/conversations/*/messages*");
  await gina.getByRole("link", { name: "Back", exact: true }).click();
  await gina.getByRole("link", { name: "Chats", exact: true }).click();
  await expect(hank.getByRole("link", { name: "trio", exact: true })).toBeVisible({
    timeout: 20_000,
  });
  await openConversation(gina, "trio");
  await openConversation(hank, "trio");
  await gina.getByLabel("message text").fill("after the add");
  await gina.getByRole("button", { name: "Send" }).click();
  await expect(hank.getByText("after the add")).toBeVisible({ timeout: 20_000 });
  await expect(iris.getByText("after the add")).toBeVisible({ timeout: 20_000 });

  // Iris answers; both others read it, so nobody was left in an old epoch.
  await iris.getByLabel("message text").fill("iris here");
  await iris.getByRole("button", { name: "Send" }).click();
  await expect(gina.getByText("iris here")).toBeVisible({ timeout: 20_000 });
  await expect(hank.getByText("iris here")).toBeVisible({ timeout: 20_000 });

  for (const context of contexts) await context.close();
});

/** Start a named group from the chat list and wait until its page shows. */
async function createGroup(page: Page, name: string, members: string[]): Promise<void> {
  await page.getByRole("link", { name: "New chat" }).click();
  await page.getByLabel("Members (comma-separated usernames)").fill(members.join(", "));
  await page.getByLabel("Group name (optional)").fill(name);
  await page.getByRole("button", { name: "Create" }).click();
  await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
}

/** Type a message on an open conversation and press Send. */
async function send(page: Page, text: string): Promise<void> {
  await page.getByLabel("message text").fill(text);
  await page.getByRole("button", { name: "Send" }).click();
}

test("a message overtaken by a change to the group is encrypted again", async ({ browser }) => {
  const contexts = await Promise.all([1, 2, 3].map(() => browser.newContext()));
  const [jane, kurt, lena] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(jane, "jane");
  await register(kurt, "kurt");
  await register(lena, "lena");
  await createGroup(jane, "overtaken", ["kurt"]);
  await expect(kurt.getByRole("link", { name: "overtaken", exact: true })).toBeVisible({
    timeout: 20_000,
  });
  await openConversation(kurt, "overtaken");

  // Kurt's message leaves his browser, and is held on the way while Jane
  // adds Lena. Her commit takes the epoch it was encrypted in.
  const answers: number[] = [];
  let release = (): void => {};
  const released = new Promise<void>((resolve) => (release = resolve));
  let held = (): void => {};
  const onItsWay = new Promise<void>((resolve) => (held = resolve));
  await kurt.route("**/v1/conversations/*/messages?epoch=*", async (route) => {
    held();
    await released;
    const response = await route.fetch();
    answers.push(response.status());
    await route.fulfill({ response });
  });
  await send(kurt, "for all three");
  await onItsWay;
  await jane.getByRole("link", { name: "Details", exact: true }).click();
  await jane.getByLabel("Add member by username").fill("lena");
  await jane.getByRole("button", { name: "Add" }).click();
  await expect(lena.getByRole("link", { name: "overtaken", exact: true })).toBeVisible({
    timeout: 20_000,
  });
  await openConversation(lena, "overtaken");
  release();

  // The server refuses it, Kurt's browser applies the commit and encrypts
  // it again, and Lena, who joined in between, can read it.
  await expect(lena.getByText("for all three")).toBeVisible({ timeout: 20_000 });
  await expect(kurt.getByText("for all three")).toHaveCount(1);
  expect(answers[0]).toBe(409);
  expect(answers).toContain(201);
  for (const context of contexts) await context.close();
});

test("a member added back does not send into the group they were removed from", async ({
  browser,
  request,
}) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [mona, nils] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(mona, "mona");
  await register(nils, "nils");
  await createGroup(mona, "revolving", ["nils"]);
  await expect(nils.getByRole("link", { name: "revolving", exact: true })).toBeVisible({
    timeout: 20_000,
  });
  await openConversation(nils, "revolving");

  // Mona removes Nils: the server's half through the API, then her browser
  // removes his device from the group when it next syncs.
  const session = await (
    await request.post("/v1/sessions", {
      data: { username: "mona", password: PASSWORD, device_label: "api" },
    })
  ).json();
  const headers = { authorization: `Bearer ${session.token}` };
  const [conversation] = await (await request.get("/v1/conversations", { headers })).json();
  const members = `/v1/conversations/${conversation.id}/members`;
  expect((await request.delete(`${members}/nils`, { headers })).status()).toBe(204);
  await mona.getByRole("link", { name: "Chats", exact: true }).click();
  await expect
    .poll(async () => {
      const [entry] = await (await request.get("/v1/conversations", { headers })).json();
      return entry.epoch;
    })
    .toBeGreaterThan(conversation.epoch);

  // The server lists him again, but nobody has brought his device back in.
  const added = await request.post(members, { headers, data: { members: ["nils"] } });
  expect(added.ok()).toBe(true);
  await send(nils, "can anyone read this?");
  await expect(nils.getByText(/it was not sent/)).toBeVisible({ timeout: 30_000 });
  await expect(nils.getByRole("listitem").filter({ hasText: "can anyone" })).toHaveCount(0);

  // Mona's browser adds him, and then his message goes through.
  await openConversation(mona, "revolving");
  await mona.getByRole("link", { name: "Details", exact: true }).click();
  await mona.getByLabel("Add member by username").fill("nils");
  await mona.getByRole("button", { name: "Add" }).click();
  await mona.getByRole("link", { name: "Back", exact: true }).click();
  await expect(async () => {
    await send(nils, "now you can");
    await expect(mona.getByText("now you can").first()).toBeVisible({ timeout: 3_000 });
  }).toPass({ timeout: 40_000 });
  for (const context of contexts) await context.close();
});

test("a device saved before post-quantum key agreement asks to start over", async ({
  browser,
}) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await register(page, "olivia");

  // Make the saved device look like one from before the switch: state
  // then carried no ciphersuite.
  await page.evaluate(
    () =>
      new Promise<void>((resolve, reject) => {
        const open = indexedDB.open("thrum");
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const tx = open.result.transaction("keys", "readwrite");
          const store = tx.objectStore("keys");
          const get = store.get("olivia");
          get.onsuccess = () => {
            const state = JSON.parse(get.result as string);
            delete state.ciphersuite;
            store.put(JSON.stringify(state), "olivia");
          };
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        };
      }),
  );
  await page.reload();
  await expect(
    page.getByRole("heading", { name: "This browser's Thrum data is from an older version" }),
  ).toBeVisible();
  await expect(page.getByText("before post-quantum key agreement")).toBeVisible();

  await page.getByRole("button", { name: "Start over" }).click();
  await expect(page.getByRole("button", { name: "Create an account" })).toBeVisible();
  // Nothing old is left to refuse on the next visit.
  await page.reload();
  await expect(page.getByRole("button", { name: "Create an account" })).toBeVisible();
  await context.close();
});
