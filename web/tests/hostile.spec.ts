/// What the web client does with a hostile member, a hostile server, and
/// devices nobody has approved. The core and the CLI have these checks and
/// tests of their own; these are for the web client's own code.

import { expect, test, type Page } from "@playwright/test";

import { PASSWORD, accept, createGroup, openConversation, register, send } from "./helpers";

type Crafted = { app?: Record<string, unknown>; file?: { claimedSize?: number; claimedSha256?: string } };

/**
 * Send an application message of any shape as this page's member, the way a
 * modified client could: encrypted correctly, with content the real client
 * would not send. The page must not send anything itself afterwards, since
 * the copy of its keys used here moves on without it.
 */
async function sendCrafted(page: Page, group: string, crafted: Crafted): Promise<string> {
  return await page.evaluate(
    async ({ group, crafted, modules }) => {
      const [db, api, wasm, loader] = await Promise.all(modules.map((path) => import(path)));
      await loader.initWasm();
      const session = await db.loadSession();
      const holder = window as unknown as { hostile?: unknown };
      holder.hostile ??= wasm.deviceFromJson(await db.loadDeviceJson(session.username));
      const device = holder.hostile as { encrypt(id: string, bytes: Uint8Array): Uint8Array };
      const relay = new api.Api(location.origin);
      relay.setToken(session.token);
      const conversations = await db.loadConversations();
      const id = conversations.find((entry: { name: string }) => entry.name === group).id;
      let app = crafted.app;
      if (crafted.file) {
        const bytes = new TextEncoder().encode("what the file really says");
        const key = wasm.newFileKey();
        const blobId = [...crypto.getRandomValues(new Uint8Array(16))]
          .map((byte) => byte.toString(16).padStart(2, "0"))
          .join("");
        await relay.uploadBlob(
          blobId,
          wasm.encryptFile(key.key_base64, key.nonce_base64, blobId, bytes),
        );
        const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
        app = {
          type: "attachment",
          blob_id: blobId,
          key_b64: key.key_base64,
          nonce_b64: key.nonce_base64,
          name: crafted.app?.["name"],
          mime: "text/plain",
          size: crafted.file.claimedSize ?? bytes.length,
          sha256:
            crafted.file.claimedSha256 ??
            [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
        };
      }
      const wire = device.encrypt(id, wasm.encodeAppMessage(app));
      return await relay.sendMessage(id, wasm.prepareEnvelope("mls", wire).payload);
    },
    {
      group,
      crafted,
      modules: ["/src/db.ts", "/src/api.ts", "/src/wasm/thrum_wasm.js", "/src/wasmModule.ts"],
    },
  );
}

/** The relay id of a message on an open conversation, from its edit button. */
async function ownMessageId(page: Page, text: string): Promise<string> {
  const label = await page
    .getByRole("listitem")
    .filter({ hasText: text })
    .getByRole("button", { name: /^edit message/ })
    .getAttribute("aria-label");
  return label!.replace("edit message ", "");
}

test("a member cannot edit or delete another member's message", async ({ browser }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [olga, mallet] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(olga, "olga");
  await register(mallet, "mallet");
  await createGroup(olga, "tamper", ["mallet"]);
  await accept(mallet, "olga");
  await openConversationWhenListed(mallet, "tamper");
  await send(olga, "what olga said");
  await expect(mallet.getByText("what olga said")).toBeVisible({ timeout: 20_000 });
  const target = await ownMessageId(olga, "what olga said");

  await sendCrafted(mallet, "tamper", {
    app: { type: "edit", message_id: target, text: "what mallet wrote" },
  });
  await sendCrafted(mallet, "tamper", { app: { type: "delete", message_id: target } });
  const own = await sendCrafted(mallet, "tamper", {
    app: { type: "text", text: "sent last" },
  });

  // Everything before the last message has been applied once it shows.
  await expect(olga.getByText("sent last")).toBeVisible({ timeout: 20_000 });
  await expect(olga.getByText("what olga said", { exact: true })).toBeVisible();
  await expect(olga.getByText("what mallet wrote")).toHaveCount(0);

  // The same two messages do apply to one of mallet's own.
  await sendCrafted(mallet, "tamper", {
    app: { type: "edit", message_id: own, text: "sent and edited" },
  });
  await expect(olga.getByText("sent and edited (edited)")).toBeVisible({ timeout: 20_000 });
  await sendCrafted(mallet, "tamper", { app: { type: "delete", message_id: own } });
  await expect(olga.getByText("deleted", { exact: true })).toBeVisible({ timeout: 20_000 });
  for (const context of contexts) await context.close();
});

test("an attachment that is not what its sender declared is not saved", async ({ browser }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [petra, quill] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(petra, "petra");
  await register(quill, "quill");
  await createGroup(petra, "files", ["quill"]);
  await accept(quill, "petra");
  await openConversationWhenListed(quill, "files");

  await sendCrafted(quill, "files", {
    app: { name: "digest.txt" },
    file: { claimedSha256: "ab".repeat(32) },
  });
  await sendCrafted(quill, "files", { app: { name: "size.txt" }, file: { claimedSize: 3 } });
  await sendCrafted(quill, "files", { app: { name: "honest.txt" }, file: {} });

  let downloads = 0;
  petra.on("download", () => (downloads += 1));
  await petra.getByRole("link", { name: /digest\.txt/ }).click();
  await expect(petra.getByText(/failed its checksum/)).toBeVisible();
  await petra.getByRole("link", { name: /size\.txt/ }).click();
  await expect(petra.getByText(/not the size its sender declared/)).toBeVisible();
  expect(downloads).toBe(0);
  const saved = petra.waitForEvent("download");
  await petra.getByRole("link", { name: /honest\.txt/ }).click();
  await saved;
  for (const context of contexts) await context.close();
});

test("a message delivered twice shows once, and its sender's next one arrives", async ({
  browser,
  request,
}) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [rhea, sven] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(rhea, "rhea");
  await register(sven, "sven");
  await createGroup(rhea, "twice", ["sven"]);
  await accept(sven, "rhea");
  await openConversationWhenListed(sven, "twice");

  // The same ciphertext again, as a relay could replay it.
  let copies = 0;
  await sven.route("**/v1/conversations/*/messages?epoch=*", async (route) => {
    const original = await route.fetch();
    if ((route.request().postData() ?? "").includes('"kind":"mls"') && copies === 0) {
      copies += 1;
      const again = await request.fetch(route.request());
      expect(again.status()).toBe(201);
    }
    await route.fulfill({ response: original });
  });
  await send(sven, "only once");
  await expect(rhea.getByText("only once")).toBeVisible({ timeout: 20_000 });
  await send(sven, "and then this");
  await expect(rhea.getByText("and then this")).toBeVisible({ timeout: 20_000 });
  expect(copies).toBe(1);
  await expect(rhea.getByText("only once")).toHaveCount(1);
  for (const context of contexts) await context.close();
});

test("a new device of an account waits for approval, and then shares its messages", async ({
  browser,
}) => {
  const contexts = await Promise.all([1, 2, 3].map(() => browser.newContext()));
  const [tess, tessPhone, uwe] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(tess, "tess");
  await register(uwe, "uwe");
  await createGroup(tess, "devices", ["uwe"]);
  await accept(uwe, "tess");
  await openConversationWhenListed(uwe, "devices");
  await send(tess, "from the first device");
  await expect(uwe.getByText("from the first device")).toBeVisible({ timeout: 20_000 });

  // Tess signs in somewhere else. No client lets that device in by itself.
  await tessPhone.goto("/");
  await tessPhone.getByLabel("Username").fill("tess");
  await tessPhone.getByLabel("Password").fill(PASSWORD);
  await tessPhone.getByRole("button", { name: "Log in" }).click();
  await expect(tessPhone.getByRole("heading", { name: "Chats" })).toBeVisible();
  await uwe.getByRole("link", { name: "Chats", exact: true }).click();
  await expect(uwe.getByText(/waiting for your approval/)).toBeVisible({ timeout: 20_000 });
  await tess.getByRole("link", { name: "Chats", exact: true }).click();
  await expect(tess.getByText(/waiting for your approval/)).toBeVisible({ timeout: 20_000 });
  await openConversation(tess, "devices");
  await send(tess, "not for the new device");
  await openConversation(uwe, "devices");
  await expect(uwe.getByText("not for the new device")).toBeVisible({ timeout: 20_000 });

  // Tess approves it on the first device, and it joins from there on.
  await tess.getByRole("link", { name: "Chats", exact: true }).click();
  await tess.getByRole("link", { name: "Devices", exact: true }).click();
  await tess.getByRole("button", { name: /^trust device tess#/ }).click();
  await openConversationWhenListed(tessPhone, "devices");
  await tess.getByRole("link", { name: "Back", exact: true }).click();
  await openConversation(tess, "devices");
  await send(tess, "for both devices");
  await expect(tessPhone.getByText("for both devices")).toBeVisible({ timeout: 20_000 });
  await expect(tessPhone.getByText("not for the new device")).toHaveCount(0);

  // A message is its account's on every device: the second one offers to
  // edit what the first one sent, and everyone applies the edit.
  tessPhone.on("dialog", (dialog) => void dialog.accept("changed on the second device"));
  await tessPhone
    .getByRole("listitem")
    .filter({ hasText: "for both devices" })
    .getByRole("button", { name: /^edit message/ })
    .click();
  for (const page of [tess, uwe]) {
    await expect(page.getByText("changed on the second device (edited)")).toBeVisible({
      timeout: 20_000,
    });
  }
  await expect(uwe.getByRole("button", { name: /^edit message/ })).toHaveCount(0);
  for (const context of contexts) await context.close();
});

test("a key package of another device than the one asked for is not added", async ({
  browser,
  request,
}) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [vera, walt] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(vera, "vera");
  await register(walt, "walt");
  await register(await (await browser.newContext()).newPage(), "xeno");

  // The server answers a request for walt's key package with one of xeno's.
  const account = { username: "relay", password: PASSWORD };
  expect((await request.post("/v1/accounts", { data: account })).status()).toBe(201);
  const login = await request.post("/v1/sessions", {
    data: { username: "relay", password: PASSWORD, device_label: "api" },
  });
  const headers = { authorization: `Bearer ${(await login.json()).token}` };
  const devices = await (
    await request.get("/v1/users/xeno/key-package-devices", { headers })
  ).json();
  const otherId: string = devices.devices[0];
  let swapped = 0;
  await vera.route("**/v1/devices/*/key-package", async (route) => {
    const response = await request.get(`/v1/devices/${otherId}/key-package`, { headers });
    expect(response.status()).toBe(200);
    swapped += 1;
    await route.fulfill({ response });
  });
  const refused: string[] = [];
  vera.on("console", (message) => {
    if (message.text().includes("not adding")) refused.push(message.text());
  });
  await createGroup(vera, "swapped", ["walt"]);
  await accept(walt, "vera");
  await expect.poll(() => refused.length, { timeout: 20_000 }).toBeGreaterThan(0);
  expect(swapped).toBeGreaterThan(0);
  expect(refused[0]).toContain("walt#");
  const leaves = await vera.evaluate(async (modules) => {
    const [db, wasm, loader] = await Promise.all(modules.map((path) => import(path)));
    await loader.initWasm();
    const session = await db.loadSession();
    const device = wasm.deviceFromJson(await db.loadDeviceJson(session.username));
    const [conversation] = await db.loadConversations();
    return [...device.group_members(conversation.id)] as string[];
  }, ["/src/db.ts", "/src/wasm/thrum_wasm.js", "/src/wasmModule.ts"]);
  expect(leaves.length).toBe(1);
  expect(leaves[0]).toMatch(/^vera#/);

  // An honest answer lets walt in at the next sync.
  await vera.unroute("**/v1/devices/*/key-package");
  await vera.getByRole("link", { name: "Details", exact: true }).click();
  await vera.getByLabel("Add member by username").fill("walt");
  await vera.getByRole("button", { name: "Add" }).click();
  await openConversationWhenListed(walt, "swapped");
  for (const context of contexts) await context.close();
});

test("a message pushed ahead of the welcome it needs is read after it", async ({ browser }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [yara, zeno] = await Promise.all(contexts.map((context) => context.newPage()));

  // On zeno's first connection, the welcome is held back until the message
  // after it has been handed over.
  let connections = 0;
  let overtook = false;
  await zeno.routeWebSocket("**/v1/ws", (socket) => {
    connections += 1;
    const server = socket.connectToServer();
    const reorder = connections === 1;
    let held: string | Buffer | null = null;
    server.onMessage((frame) => {
      const { type, payload_base64: payload } = JSON.parse(String(frame));
      const welcome =
        type === "message" && atob(payload as string).includes('"kind":"welcome"');
      if (reorder && welcome) {
        held = frame;
        return;
      }
      socket.send(frame);
      if (held !== null && type === "message") {
        overtook = true;
        socket.send(held);
        held = null;
      }
    });
  });
  await register(yara, "yara");
  await register(zeno, "zeno");
  await createGroup(yara, "overtaken", ["zeno"]);
  await accept(zeno, "yara");
  await send(yara, "first words");

  await openConversationWhenListed(zeno, "overtaken");
  await expect(zeno.getByText("first words")).toBeVisible({ timeout: 20_000 });
  expect(overtook).toBe(true);
  expect(connections).toBe(2);
  for (const context of contexts) await context.close();
});

test("payloads that lead nowhere are dealt with once", async ({ browser }) => {
  const contexts = await Promise.all([1, 2].map(() => browser.newContext()));
  const [abel, bela] = await Promise.all(contexts.map((context) => context.newPage()));
  await register(abel, "abel");
  await register(bela, "bela");
  await createGroup(abel, "junk", ["bela"]);
  await accept(bela, "abel");
  await openConversationWhenListed(bela, "junk");
  let downloads = 0;
  bela.on("request", (request) => {
    if (request.method() === "GET" && request.url().includes("/v1/blobs/")) downloads += 1;
  });
  let connections = 0;
  bela.on("websocket", (socket) => {
    if (socket.url().endsWith("/v1/ws")) connections += 1;
  });

  // One blob that holds no MLS message, named many times; one that is not
  // what the message says; one of a size no number can hold; and none.
  await abel.evaluate(async (modules) => {
    const [db, api] = await Promise.all(modules.map((path) => import(path)));
    const session = await db.loadSession();
    const relay = new api.Api(location.origin);
    relay.setToken(session.token);
    const [conversation] = await db.loadConversations();
    const bytes = new TextEncoder().encode("not an MLS message");
    const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))]
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
    const other = "ab".repeat(16);
    await relay.uploadBlob(digest.slice(0, 32), bytes);
    await relay.uploadBlob(other, bytes);
    const name = async (blob: string) =>
      await relay.sendMessage(
        conversation.id,
        new TextEncoder().encode(`{"kind":"mls","blob":${blob}}`),
      );
    for (let round = 0; round < 4; round += 1) {
      await name(`{"id":"${digest.slice(0, 32)}","size":${bytes.length},"sha256":"${digest}"}`);
      await name(`{"id":"${other}","size":1,"sha256":"${digest}"}`);
      await name(`{"id":"${"cd".repeat(16)}","size":18446744073709551615,"sha256":"${digest}"}`);
      await name(`{"id":"${"ef".repeat(16)}","size":1,"sha256":"${digest}"}`);
    }
  }, ["/src/db.ts", "/src/api.ts"]);
  await send(abel, "still talking");
  await expect(bela.getByText("still talking")).toBeVisible({ timeout: 20_000 });
  // Once, three tries, never, and once.
  expect(downloads).toBe(5);
  expect(connections).toBe(0);

  // None of it is offered again.
  const warnings: string[] = [];
  bela.on("console", (message) => {
    if (message.type() === "warning") warnings.push(message.text());
  });
  await bela.reload();
  await expect(bela.getByText("connected", { exact: true })).toBeVisible({ timeout: 20_000 });
  await bela.waitForTimeout(1_000);
  expect(warnings).toEqual([]);
  for (const context of contexts) await context.close();
});

/** Wait for a conversation to appear in the chat list, then open it. */
async function openConversationWhenListed(page: Page, label: string): Promise<void> {
  await expect(page.getByRole("link", { name: label, exact: true })).toBeVisible({
    timeout: 20_000,
  });
  await openConversation(page, label);
}
