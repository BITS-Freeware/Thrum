/// Thrum web client: a small chat client over the same protocol as the
/// CLI. Screens: register/login, chat list, new chat, conversation, group
/// details, devices, account. All rendering is plain DOM, all state lives in
/// IndexedDB plus the CryptoSession.

import { Api, ApiError, type JoinRequest } from "./api";
import { LiveConnection } from "./live";
import { CryptoSession } from "./session";
import { clean, cleanFileName, cleanMessage } from "./text";
import {
  changePassphrase,
  hasPassphrase,
  isLocked,
  LOCAL_NOTE,
  loadConversations,
  loadMessages,
  saveMessage,
  type StoredConversation,
  type StoredMessage,
  unlock,
  wipeEverything,
} from "./db";
import { minPassphraseChars } from "./wasm/thrum_wasm.js";

const screen = document.getElementById("screen") as HTMLElement;

let session: CryptoSession | null = null;
let live: LiveConnection | null = null;
let connected = false;
/** The member an admin is about to hand a conversation to, until they
 * confirm. Kept here so that a live re-render does not take it back. */
let successor: { conversationId: string; member: string } | null = null;
/** Unsent composer text per conversation, so live re-renders keep it. */
const drafts: Record<string, string> = {};

let renderChain: Promise<void> = Promise.resolve();

/**
 * Values of the named inputs of the screen about to be replaced, but
 * only when that screen really is the one the new build will draw
 * (same hash). Live re-renders (an incoming frame schedules one 120 ms
 * later) must not silently discard what the user is typing on a form,
 * so callers restore these values after the rebuild.
 */
function savedInputValues(
  expectedHash: string,
  names: string[],
): Record<string, string> {
  const saved: Record<string, string> = {};
  if (window.location.hash !== expectedHash) return saved;
  for (const name of names) {
    const input = screen.querySelector<HTMLInputElement>(`input[name="${name}"]`);
    if (input) saved[name] = input.value;
  }
  return saved;
}

/**
 * Queue one screen render; only one runs at a time. A burst of triggers
 * (a click's navigation, a live-refresh after incoming frames) must not
 * interleave at await points and stack two partial screens — two headers
 * or two message lists — into the DOM. Each job reads the current hash
 * when it runs, so a queued render behind a newer one still shows the
 * newest state.
 */
function enqueueRender(job: () => Promise<void>): Promise<void> {
  const run = renderChain.then(job, job);
  renderChain = run.catch(() => {});
  return run;
}

/** Render the current route; replaces the screen's content. */
function render(): Promise<void> {
  return enqueueRender(async () => {
    const hash = window.location.hash || "#/";
    const parts = hash.slice(2).split("/"); // "#/x/y" -> ["x","y"]
    if (!session) {
      if (parts[0] === "login") renderAuth();
      else window.location.hash = "#/login";
      return;
    }
    switch (parts[0]) {
      case "":
        window.location.hash = "#/chats";
        break;
      case "chats":
        await renderChats();
        break;
      case "new":
        renderNewChat(parts[1] === "invite");
        break;
      case "chat":
        if (parts[1]) await renderConversation(parts[1]);
        break;
      case "group":
        if (parts[1]) await renderGroup(parts[1]);
        break;
      case "devices":
        await renderDevices();
        break;
      case "account":
        // Nothing on it changes with incoming messages, and drawing it again
        // would drop a password being typed.
        if (!document.getElementById("delete-account")) await renderAccount();
        break;
      default:
        window.location.hash = "#/chats";
    }
  });
}

window.addEventListener("hashchange", () => {
  successor = null;
  void render();
});

/** Error text for an API failure, for inline display near forms. */
function errorText(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "invalid_credentials") return "Wrong username or password.";
    if (error.code === "username_taken") return "That name is already taken.";
    if (error.code === "invalid_token") {
      return "This browser is signed out. Log out here, then log in again.";
    }
    if (error.code === "too_large") return "That file is over this server's size limit.";
    if (error.code === "quota_exceeded") return "Daily upload quota reached on this server.";
    if (error.code === "not_admin") return "Only the group's admin can do that.";
    if (error.code === "not_a_member") return "They are not in this conversation any more.";
    if (error.code === "blocked") return "You have blocked them, or they have blocked you.";
    if (error.code === "too_many_requests_waiting") {
      return "Too many people you asked have not answered yet. Wait for them, or take a request back on the group's page.";
    }
    if (error.status === 0) return `Cannot reach the server (${error.code}).`;
    return error.message;
  }
  return String(error);
}

function header(title: string, actions: HTMLElement[] = []): HTMLElement {
  const bar = document.createElement("header");
  bar.className = "topbar";
  const heading = document.createElement("h1");
  heading.textContent = title;
  bar.append(heading);
  if (connected) {
    const status = document.createElement("span");
    status.className = "status ok";
    status.textContent = "connected";
    bar.append(status);
  } else {
    const status = document.createElement("span");
    status.className = "status";
    status.textContent = "offline";
    bar.append(status);
  }
  for (const action of actions) bar.append(action);
  return bar;
}

function navLink(label: string, hash: string): HTMLAnchorElement {
  const link = document.createElement("a");
  link.href = hash;
  link.textContent = label;
  return link;
}

function logoutLink(): HTMLAnchorElement {
  const link = document.createElement("a");
  link.href = "#";
  link.textContent = "Log out";
  link.addEventListener("click", (event) => {
    event.preventDefault();
    void (async () => {
      await live?.stop();
      await session?.logout();
      showLogin();
    })();
  });
  return link;
}

/** After the session is gone from this browser. */
function showLogin(): void {
  session = null;
  for (const conversation of Object.keys(drafts)) delete drafts[conversation];
  window.location.hash = "#/login";
  void render();
}

/** Hand `blob` to the browser as a download named `name`. */
function saveFile(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

// --- register / login ---

function renderAuth(): void {
  screen.replaceChildren();
  const main = document.createElement("main");
  main.className = "auth";
  const heading = document.createElement("h1");
  heading.textContent = "Thrum";
  const tagline = document.createElement("p");
  tagline.textContent = "Small, end-to-end encrypted chat. Keys stay in this browser.";
  const form = document.createElement("form");
  const nameLabel = document.createElement("label");
  nameLabel.textContent = "Username";
  const nameInput = document.createElement("input");
  nameInput.name = "username";
  nameInput.autocomplete = "username";
  nameInput.required = true;
  nameInput.spellcheck = false;
  nameLabel.append(nameInput);
  const passLabel = document.createElement("label");
  passLabel.textContent = "Password";
  const passInput = document.createElement("input");
  passInput.name = "password";
  passInput.type = "password";
  passInput.autocomplete = "current-password";
  passInput.required = true;
  passLabel.append(passInput);
  const submit = document.createElement("button");
  submit.type = "submit";
  submit.textContent = "Log in";
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "linkish";
  toggle.textContent = "Create an account";
  const error = document.createElement("p");
  error.className = "error";
  error.setAttribute("role", "alert");
  error.hidden = true;
  let registering = false;
  toggle.addEventListener("click", () => {
    registering = !registering;
    submit.textContent = registering ? "Create account" : "Log in";
    toggle.textContent = registering ? "I have an account" : "Create an account";
    passInput.autocomplete = registering ? "new-password" : "current-password";
    error.hidden = true;
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      error.hidden = true;
      submit.disabled = true;
      const server = window.location.origin;
      try {
        if (registering) {
          session = await CryptoSession.register(
            server,
            nameInput.value.trim(),
            passInput.value,
          );
        } else {
          session = await CryptoSession.login(
            server,
            nameInput.value.trim(),
            passInput.value,
          );
        }
        // Connect first: sync waits for the queued frames to be applied.
        startLive();
        await session.sync();
        window.location.hash = "#/chats";
        render();
      } catch (caught) {
        error.textContent = errorText(caught);
        error.hidden = false;
      } finally {
        submit.disabled = false;
      }
    })();
  });
  form.append(nameLabel, passLabel, submit);
  main.append(heading, tagline, form, toggle, error);
  screen.append(main);
  nameInput.focus();
}

// --- chat list ---

async function renderChats(): Promise<void> {
  screen.replaceChildren();
  const newChat = document.createElement("a");
  newChat.className = "button";
  newChat.href = "#/new";
  newChat.textContent = "New chat";
  const devices = navLink("Devices", "#/devices");
  screen.append(header("Chats", [devices, newChat, logoutLink()]));
  try {
    await session?.sync();
  } catch (error) {
    showNotice(errorText(error));
  }
  const pending = (await session?.pendingDevices()) ?? [];
  if (pending.length > 0) {
    const banner = document.createElement("p");
    banner.className = "banner";
    const link = document.createElement("a");
    link.href = "#/devices";
    link.textContent =
      pending.length === 1
        ? "1 device is waiting for your approval"
        : `${pending.length} devices are waiting for your approval`;
    banner.append(link);
    screen.append(banner);
  }
  try {
    const requests = (await session?.api.requests()) ?? [];
    if (requests.length > 0) screen.append(requestList(requests));
  } catch (error) {
    showNotice(errorText(error));
  }
  const conversations = await loadConversations();
  const list = document.createElement("ul");
  list.className = "chat-list";
  for (const conversation of conversations) {
    const item = document.createElement("li");
    const link = document.createElement("a");
    link.href = `#/chat/${conversation.id}`;
    const label = titleOf(conversation);
    link.textContent = label;
    item.append(link);
    const details = document.createElement("a");
    details.className = "details-link";
    details.href = `#/group/${conversation.id}`;
    details.textContent = "details";
    details.setAttribute("aria-label", `details of ${label}`);
    item.append(details);
    list.append(item);
  }
  if (conversations.length === 0) {
    const empty = document.createElement("li");
    empty.textContent = "No conversations yet.";
    list.append(empty);
  }
  screen.append(list);
}

/** The people who ask the user to join a conversation (decision 0026). */
function requestList(requests: JoinRequest[]): HTMLElement {
  const section = document.createElement("section");
  section.className = "panel";
  const heading = document.createElement("h2");
  heading.textContent = "Requests";
  const list = document.createElement("ul");
  list.className = "members";
  for (const request of requests) {
    const from = clean(request.from);
    const item = document.createElement("li");
    const text = document.createElement("span");
    const size = request.members === 1 ? "1 member" : `${request.members} members`;
    text.textContent = `${from} asks you to join a conversation (${size})`;
    item.append(
      text,
      actionButton("Accept", `accept the request from ${from}`, () =>
        session!.acceptRequest(request.conversation_id),
      ),
      actionButton("Decline", `decline the request from ${from}`, () =>
        session!.api.declineRequest(request.conversation_id),
      ),
      actionButton("Block", `block ${from}`, () => session!.api.block(request.from)),
    );
    list.append(item);
  }
  const hint = document.createElement("p");
  hint.className = "hint";
  hint.textContent =
    "You can read what is sent after you accept. Nobody is told if you decline or block; you can unblock people under Devices.";
  section.append(heading, list, hint);
  return section;
}

/** A button that runs one action, and then draws the screen again. */
function actionButton(
  label: string,
  description: string,
  action: () => Promise<unknown>,
): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.setAttribute("aria-label", description);
  button.addEventListener("click", () => {
    void (async () => {
      button.disabled = true;
      try {
        await action();
        await render();
      } catch (caught) {
        showNotice(errorText(caught));
        button.disabled = false;
      }
    })();
  });
  return button;
}

// --- new chat ---

function renderNewChat(inviteMode: boolean): void {
  const hash = inviteMode ? "#/new/invite" : "#/new";
  const saved = savedInputValues(hash, inviteMode ? ["token"] : ["members", "name"]);
  screen.replaceChildren();
  const back = navLink("Back", "#/chats");
  screen.append(header(inviteMode ? "Join with invite" : "New chat", [back]));
  const main = document.createElement("div");
  main.className = "panel";
  const form = document.createElement("form");
  const error = document.createElement("p");
  error.className = "error";
  error.setAttribute("role", "alert");
  error.hidden = true;
  let membersInput: HTMLInputElement | null = null;
  let nameInput: HTMLInputElement | null = null;
  if (inviteMode) {
    const label = document.createElement("label");
    label.textContent = "Invite token";
    const input = document.createElement("input");
    input.name = "token";
    input.value = saved.token ?? "";
    input.required = true;
    label.append(input);
    form.append(label);
  } else {
    const label = document.createElement("label");
    label.textContent = "Members (comma-separated usernames)";
    membersInput = document.createElement("input");
    membersInput.name = "members";
    membersInput.required = true;
    membersInput.spellcheck = false;
    membersInput.value = saved.members ?? "";
    label.append(membersInput);
    const nameLabel = document.createElement("label");
    nameLabel.textContent = "Group name (optional)";
    nameInput = document.createElement("input");
    nameInput.name = "name";
    nameInput.value = saved.name ?? "";
    nameLabel.append(nameInput);
    form.append(label, nameLabel);
  }
  const submit = document.createElement("button");
  submit.type = "submit";
  submit.textContent = inviteMode ? "Join" : "Create";
  form.append(submit);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      error.hidden = true;
      submit.disabled = true;
      try {
        if (inviteMode) {
          const token = (form.elements.namedItem("token") as HTMLInputElement).value.trim();
          const id = await session!.joinConversation(token);
          window.location.hash = `#/chat/${id}`;
          return;
        }
        const members = (membersInput?.value ?? "")
          .split(",")
          .map((member) => member.trim().toLowerCase())
          .filter(Boolean);
        const name = nameInput?.value.trim();
        const id = await session!.createConversation(
          members,
          name ? name : undefined,
        );
        window.location.hash = `#/chat/${id}`;
      } catch (caught) {
        error.textContent = errorText(caught);
        error.hidden = false;
      } finally {
        submit.disabled = false;
      }
    })();
  });
  const switchLine = document.createElement("p");
  const switchLink = document.createElement("a");
  switchLink.href = inviteMode ? "#/new" : "#/new/invite";
  switchLink.textContent = inviteMode ? "Start a new chat instead" : "Have an invite token?";
  switchLine.append(switchLink);
  main.append(form, switchLine, error);
  screen.append(main);
}

// --- conversation view ---

async function renderConversation(conversationId: string): Promise<void> {
  const details = navLink("Details", `#/group/${conversationId}`);
  screen.replaceChildren();
  const label = await labelFor(conversationId);
  screen.append(header(label, [navLink("Chats", "#/chats"), details, logoutLink()]));
  const messages = await loadMessages(conversationId);
  messages.sort((a, b) => a.createdAt - b.createdAt);
  const list = document.createElement("ol");
  list.className = "messages";
  list.setAttribute("aria-label", `messages in ${label}`);
  for (const message of messages) {
    list.append(messageItem(conversationId, message));
  }
  screen.append(list);
  const conversation = (await loadConversations()).find((entry) => entry.id === conversationId);
  const waiting = conversation && session ? session.waitingFor(conversation) : null;
  const state = document.createElement("p");
  state.className = "banner";
  if (conversation && !session?.hasGroup(conversationId)) {
    state.textContent = `Waiting for another member's device to let this one in. If nobody can, ${
      isAdmin(conversation) ? "you" : "the admin"
    } can restart the encryption under Details.`;
    screen.append(state);
  } else if (waiting) {
    state.textContent =
      waiting.length > 0
        ? `Waiting for ${clean(waiting.join(", "))} to join. They can read only what is sent after that.`
        : "Nobody else is in this conversation.";
    screen.append(state);
  }
  const composer = document.createElement("form");
  composer.className = "composer";
  const input = document.createElement("input");
  input.id = "composer-input";
  input.name = "text";
  input.placeholder = "Write a message";
  input.setAttribute("aria-label", "message text");
  input.autocomplete = "off";
  // Drafts survive live re-renders triggered by incoming frames.
  input.value = drafts[conversationId] ?? "";
  input.addEventListener("input", () => {
    drafts[conversationId] = input.value;
  });
  const send = document.createElement("button");
  send.type = "submit";
  send.textContent = "Send";
  // What is sent now would reach nobody, not even later.
  const tooEarly = waiting !== null && waiting.length > 0;
  send.disabled = tooEarly;
  const attach = document.createElement("button");
  attach.type = "button";
  attach.textContent = "Attach";
  attach.disabled = tooEarly;
  const fileInput = document.createElement("input");
  fileInput.type = "file";
  fileInput.hidden = true;
  fileInput.setAttribute("aria-label", "choose a file to attach");
  attach.addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    void (async () => {
      attach.disabled = true;
      try {
        await session!.sendAttachment(conversationId, file);
        await render();
      } catch (caught) {
        showNotice(errorText(caught));
      } finally {
        attach.disabled = false;
      }
    })();
  });
  composer.addEventListener("submit", (event) => {
    event.preventDefault();
    const text = input.value.trim();
    if (!text || tooEarly) return;
    void (async () => {
      send.disabled = true;
      // Whatever is typed from here on is the next message.
      delete drafts[conversationId];
      input.value = "";
      try {
        await session!.sendText(conversationId, text);
        await render();
      } catch (caught) {
        // Back to where it was, unless the next one has been started.
        drafts[conversationId] ||= text;
        await render();
        showNotice(errorText(caught));
      } finally {
        send.disabled = false;
      }
    })();
  });
  composer.append(input, send, attach, fileInput);
  screen.append(composer);
  input.focus();
  input.setSelectionRange(input.value.length, input.value.length);
  // Send read receipts for what is now on screen, and remember locally
  // that this device read them so they are not re-sent on every render.
  const me = session?.current?.username ?? "";
  const unread = messages
    // Notes this client wrote about who joined or left were never sent.
    .filter((message) => !message.messageId.startsWith(LOCAL_NOTE))
    .filter((message) => message.sender !== me)
    .filter((message) => !(message.readBy ?? []).includes(me));
  if (unread.length > 0) {
    try {
      await session?.sendRead(
        conversationId,
        unread.map((message) => message.messageId),
      );
      for (const message of unread) {
        if (!message.readBy.includes(me)) {
          await saveMessage({ ...message, readBy: [...message.readBy, me] });
        }
      }
    } catch {
      // Receipts are best-effort.
    }
  }
}

function messageItem(conversationId: string, message: StoredMessage): HTMLLIElement {
  const item = document.createElement("li");
  if (message.sender === session?.current?.username) item.className = "own";
  if (message.sender === "thrum") item.className = "system";
  const sender = document.createElement("span");
  sender.className = "sender";
  sender.textContent = clean(message.sender);
  const body = document.createElement("p");
  body.className = "body";
  if (message.deleted) {
    body.textContent = "deleted";
    body.className = "body deleted";
  } else if (message.text !== null) {
    body.textContent = cleanMessage(message.text) + (message.edited ? " (edited)" : "");
  } else if (message.attachment) {
    const link = document.createElement("a");
    link.href = "#";
    const name = clean(message.attachment.name);
    link.textContent = `${name} (${message.attachment.size} bytes)`;
    link.setAttribute("aria-label", `download attachment ${name}`);
    link.addEventListener("click", (event) => {
      event.preventDefault();
      void (async () => {
        try {
          const { meta, bytes } = await session!.fetchAttachment(message.messageId);
          const binary = new Uint8Array(bytes);
          saveFile(new Blob([binary], { type: meta.mime }), cleanFileName(meta.name));
        } catch (caught) {
          showNotice(errorText(caught));
        }
      })();
    });
    body.replaceChildren(link);
  }
  const meta = document.createElement("span");
  meta.className = "meta";
  const readers = message.readBy ?? [];
  meta.textContent = readers.length > 0 ? clean(`read by ${readers.join(", ")}`) : "";
  item.append(sender, body);
  if (meta.textContent) item.append(meta);
  // Own text messages can be edited or deleted.
  if (
    !message.deleted &&
    message.text !== null &&
    message.sender === session?.current?.username
  ) {
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "linkish small";
    edit.textContent = "edit";
    edit.setAttribute("aria-label", `edit message ${message.messageId}`);
    edit.addEventListener("click", () => {
      const replacement = window.prompt("New text", message.text ?? "");
      if (replacement === null) return;
      void (async () => {
        try {
          await session!.sendEdit(conversationId, message.messageId, replacement);
          await saveMessage({ ...message, text: replacement, edited: true });
          await render();
        } catch (caught) {
          showNotice(errorText(caught));
        }
      })();
    });
    const del = document.createElement("button");
    del.type = "button";
    del.className = "linkish small";
    del.textContent = "delete";
    del.setAttribute("aria-label", `delete message ${message.messageId}`);
    del.addEventListener("click", () => {
      void (async () => {
        try {
          await session!.sendDelete(conversationId, message.messageId);
          await saveMessage({ ...message, deleted: true });
          await render();
        } catch (caught) {
          showNotice(errorText(caught));
        }
      })();
    });
    item.append(edit, del);
  }
  return item;
}

async function labelFor(conversationId: string): Promise<string> {
  const conversations = await loadConversations();
  const conversation = conversations.find((entry) => entry.id === conversationId);
  return conversation ? titleOf(conversation) : conversationId;
}

/** A conversation's name, or else the people in it and those asked. */
function titleOf(conversation: StoredConversation): string {
  const others = [...conversation.members, ...(conversation.pending ?? [])].filter(
    (name) => name !== session?.current?.username,
  );
  return clean(conversation.name || others.join(", ") || conversation.members.join(", "));
}

// --- group details ---

async function renderGroup(conversationId: string): Promise<void> {
  const saved = savedInputValues(`#/group/${conversationId}`, ["member", "name"]);
  screen.replaceChildren();
  const back = navLink("Back", `#/chat/${conversationId}`);
  screen.append(header("Group", [back]));
  const conversations = await loadConversations();
  const conversation = conversations.find((entry) => entry.id === conversationId);
  if (!conversation) {
    showNotice("Unknown conversation.");
    return;
  }
  const main = document.createElement("div");
  main.className = "panel";
  const heading = document.createElement("h2");
  heading.textContent = clean(conversation.name || conversationId);
  const memberList = document.createElement("ul");
  memberList.className = "members";
  for (const member of conversation.members) {
    const item = document.createElement("li");
    const text = document.createElement("span");
    text.textContent = clean(member);
    item.append(text);
    if (isAdmin(conversation) && member !== session?.current?.username) {
      item.append(
        actionButton("Make admin", `make ${clean(member)} the admin`, async () => {
          successor = { conversationId, member };
        }),
        actionButton("Remove", `remove ${clean(member)}`, () =>
          session!.removeMember(conversationId, member),
        ),
      );
    }
    memberList.append(item);
  }
  for (const name of conversation.pending ?? []) {
    const item = document.createElement("li");
    const text = document.createElement("span");
    text.textContent = `${clean(name)} (asked to join)`;
    item.append(
      text,
      actionButton("Take back", `take back the request to ${clean(name)}`, () =>
        session!.withdrawRequest(conversationId, name),
      ),
    );
    memberList.append(item);
  }
  main.append(heading, memberList);
  if (
    successor?.conversationId === conversationId &&
    isAdmin(conversation) &&
    conversation.members.includes(successor.member)
  ) {
    main.append(handOverSection(conversationId, successor.member));
  }
  if (!session?.hasGroup(conversationId)) main.append(restartSection(conversation));

  const addForm = document.createElement("form");
  const addLabel = document.createElement("label");
  addLabel.textContent = "Add member by username";
  const addInput = document.createElement("input");
  addInput.name = "member";
  addInput.value = saved.member ?? "";
  addLabel.append(addInput);
  const addSubmit = document.createElement("button");
  addSubmit.type = "submit";
  addSubmit.textContent = "Add";
  addForm.append(addLabel, addSubmit);
  addForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      try {
        await session!.addMembers(conversationId, [addInput.value.trim().toLowerCase()]);
        addInput.value = "";
        await render();
      } catch (caught) {
        showNotice(errorText(caught));
      }
    })();
  });

  const renameForm = document.createElement("form");
  const renameLabel = document.createElement("label");
  renameLabel.textContent = "Rename group";
  const renameInput = document.createElement("input");
  renameInput.name = "name";
  renameInput.value = saved.name ?? conversation.name ?? "";
  renameLabel.append(renameInput);
  const renameSubmit = document.createElement("button");
  renameSubmit.type = "submit";
  renameSubmit.textContent = "Rename";
  renameForm.append(renameLabel, renameSubmit);
  renameForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      try {
        await session!.renameConversation(conversationId, renameInput.value.trim());
        await render();
      } catch (caught) {
        showNotice(errorText(caught));
      }
    })();
  });

  const inviteForm = document.createElement("form");
  const inviteSubmit = document.createElement("button");
  inviteSubmit.type = "submit";
  inviteSubmit.textContent = "Create invite link";
  inviteForm.append(inviteSubmit);
  const inviteOut = document.createElement("output");
  inviteForm.append(inviteOut);
  inviteForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      try {
        const token = await session!.createInvite(conversationId);
        inviteOut.textContent = token;
      } catch (caught) {
        showNotice(errorText(caught));
      }
    })();
  });
  main.append(addForm, renameForm, inviteForm);
  screen.append(main);
}

function isAdmin(conversation: StoredConversation): boolean {
  return !!conversation.admin && conversation.admin === session?.current?.username;
}

/** Ask before the role is given away: only the new admin can undo it. */
function handOverSection(conversationId: string, member: string): HTMLElement {
  const section = document.createElement("section");
  const heading = document.createElement("h2");
  heading.textContent = `Make ${clean(member)} the admin?`;
  const text = document.createElement("p");
  text.className = "hint";
  text.textContent =
    "You stay a member, and only they can give the role back. Invite links stop working, and " +
    "people who have not answered your request to join are no longer asked.";
  const actions = document.createElement("div");
  actions.className = "actions";
  actions.append(
    actionButton("Hand over", `hand over to ${clean(member)}`, async () => {
      await session!.handOver(conversationId, member);
      successor = null;
    }),
    actionButton("Cancel", "keep the admin role", async () => {
      successor = null;
    }),
  );
  section.append(heading, text, actions);
  return section;
}

/** What to do when nobody lets this device into the group (decision 0027). */
function restartSection(conversation: StoredConversation): HTMLElement {
  const section = document.createElement("section");
  const heading = document.createElement("h2");
  heading.textContent = "This device is not in the encrypted group";
  const text = document.createElement("p");
  text.className = "hint";
  section.append(heading, text);
  if (!isAdmin(conversation)) {
    text.textContent = `It joins when another member's device is online. If that does not happen, ask ${clean(
      conversation.admin || "the admin",
    )} to restart the encryption.`;
    return section;
  }
  const last = conversation.lastChangeBy;
  const whose =
    last && last !== session?.current?.username
      ? ` The last change to the group came from ${clean(last)}.`
      : "";
  text.textContent = `It joins when another member's device is online. If no device is left in the group, start a new one with the members above. Remove anyone who should not be in it first.${whose}`;
  section.append(
    actionButton("Restart encryption", "restart encryption", () =>
      session!.restart(conversation.id),
    ),
  );
  return section;
}

// --- devices ---

async function renderDevices(): Promise<void> {
  screen.replaceChildren();
  const back = navLink("Back", "#/chats");
  screen.append(header("Devices", [back, navLink("Account", "#/account")]));
  const main = document.createElement("div");
  main.className = "panel";
  const list = document.createElement("ul");
  list.className = "members";
  try {
    const devices = (await session!.api.listDevices()) ?? [];
    for (const device of devices) {
      const item = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = clean(`${device.label} (${device.active ? "active" : "revoked"})`);
      item.append(label);
      if (device.active && device.id !== session?.current?.device_id) {
        const revoke = document.createElement("button");
        revoke.type = "button";
        revoke.textContent = "Revoke";
        revoke.setAttribute("aria-label", clean(`revoke device ${device.label}`));
        revoke.addEventListener("click", () => {
          void (async () => {
            try {
              await session!.api.revokeDevice(device.id);
              await render();
            } catch (caught) {
              showNotice(errorText(caught));
            }
          })();
        });
        item.append(revoke);
      }
      list.append(item);
    }
  } catch (caught) {
    showNotice(errorText(caught));
  }
  main.append(list);
  const pending = (await session?.pendingDevices()) ?? [];
  if (pending.length > 0) {
    const heading = document.createElement("h2");
    heading.textContent = "Waiting for approval";
    const waiting = document.createElement("ul");
    waiting.className = "members";
    for (const entry of pending) {
      const item = document.createElement("li");
      const label = document.createElement("span");
      label.textContent = clean(entry.identity);
      const trust = document.createElement("button");
      trust.type = "button";
      trust.textContent = "Trust";
      trust.setAttribute("aria-label", clean(`trust device ${entry.identity}`));
      trust.addEventListener("click", () => {
        void (async () => {
          try {
            await session!.trustDevice(entry.identity);
            await render();
          } catch (caught) {
            showNotice(errorText(caught));
          }
        })();
      });
      item.append(label, trust);
      waiting.append(item);
    }
    main.append(heading, waiting);
  }
  try {
    const blocked = await session!.api.blocks();
    if (blocked.length > 0) {
      const heading = document.createElement("h2");
      heading.textContent = "People you block";
      const people = document.createElement("ul");
      people.className = "members";
      for (const name of blocked) {
        const item = document.createElement("li");
        const text = document.createElement("span");
        text.textContent = clean(name);
        item.append(
          text,
          actionButton("Unblock", `unblock ${clean(name)}`, () => session!.api.unblock(name)),
        );
        people.append(item);
      }
      main.append(heading, people);
    }
  } catch (caught) {
    showNotice(errorText(caught));
  }
  screen.append(main);
}

// --- account ---

async function renderAccount(): Promise<void> {
  const protection = await passphraseSection();
  screen.replaceChildren();
  screen.append(header("Account", [navLink("Back", "#/devices"), logoutLink()]));

  const data = document.createElement("section");
  data.className = "panel";
  const dataHeading = document.createElement("h2");
  dataHeading.textContent = "Your data";
  const dataText = document.createElement("p");
  dataText.textContent =
    "Download everything the server holds about you as a JSON file. Your messages are in it " +
    "encrypted, because the server cannot read them.";
  const download = document.createElement("button");
  download.type = "button";
  download.textContent = "Download my data";
  download.addEventListener("click", () => {
    void (async () => {
      download.disabled = true;
      try {
        saveFile(await session!.api.exportAccount(), "thrum-export.json");
      } catch (caught) {
        showNotice(errorText(caught));
      } finally {
        download.disabled = false;
      }
    })();
  });
  data.append(dataHeading, dataText, download);

  const removal = document.createElement("section");
  removal.className = "panel";
  removal.id = "delete-account";
  const heading = document.createElement("h2");
  heading.textContent = "Delete your account";
  const text = document.createElement("p");
  text.textContent =
    "This signs out all your devices and deletes your account, your files, and your place in " +
    "every conversation from the server. It also clears this browser. Other people keep the " +
    "messages they already have, and nobody can use your username again. It cannot be undone.";
  const form = document.createElement("form");
  const label = document.createElement("label");
  label.textContent = "Password";
  const password = document.createElement("input");
  password.name = "password";
  password.type = "password";
  password.autocomplete = "current-password";
  password.required = true;
  label.append(password);
  const submit = document.createElement("button");
  submit.type = "submit";
  submit.className = "danger";
  submit.textContent = "Delete my account";
  const error = document.createElement("p");
  error.className = "error";
  error.setAttribute("role", "alert");
  error.hidden = true;
  form.append(label, submit);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      error.hidden = true;
      submit.disabled = true;
      try {
        await session!.api.deleteAccount(password.value);
      } catch (caught) {
        error.textContent =
          caught instanceof ApiError && caught.code === "invalid_credentials"
            ? "Wrong password. Nothing was deleted."
            : errorText(caught);
        error.hidden = false;
        submit.disabled = false;
        return;
      }
      await live?.stop();
      await session?.forgetEverything();
      showLogin();
      showNotice("Your account is deleted.");
    })();
  });
  removal.append(heading, text, form, error);
  screen.append(protection, data, removal);
}

/** A labeled passphrase field. */
function passphraseField(
  text: string,
  name: string,
  autocomplete: "current-password" | "new-password",
): [HTMLLabelElement, HTMLInputElement] {
  const label = document.createElement("label");
  label.textContent = text;
  const input = document.createElement("input");
  input.name = name;
  input.type = "password";
  input.autocomplete = autocomplete;
  input.required = true;
  label.append(input);
  return [label, input];
}

/** Let the page show what it is about to do before a step that keeps it
 * busy: a passphrase takes about a second to turn into keys. */
async function shown(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 50));
}

/** Set, change, or remove the passphrase of this browser (decision 0031). */
async function passphraseSection(): Promise<HTMLElement> {
  const isSet = await hasPassphrase();
  const section = document.createElement("section");
  section.className = "panel";
  const heading = document.createElement("h2");
  heading.textContent = "Passphrase for this browser";
  const text = document.createElement("p");
  text.textContent = isSet
    ? "What this browser saves is encrypted. It asks for the passphrase each time you open Thrum."
    : "Encrypt your keys, messages, and session in this browser, so that nobody who gets hold of " +
      "this device can read them. It asks for the passphrase each time you open Thrum. If you " +
      "forget it, nobody can recover it, and this browser starts over without its messages.";
  const form = document.createElement("form");
  const [currentLabel, currentInput] = passphraseField(
    "Current passphrase",
    "current",
    "current-password",
  );
  const [newLabel, newInput] = passphraseField("New passphrase", "new", "new-password");
  const [againLabel, againInput] = passphraseField("Repeat it", "again", "new-password");
  const submit = document.createElement("button");
  submit.type = "submit";
  submit.textContent = isSet ? "Change passphrase" : "Set passphrase";
  if (isSet) form.append(currentLabel);
  form.append(newLabel, againLabel, submit);
  const remove = document.createElement("button");
  remove.type = "button";
  remove.textContent = "Remove passphrase";
  if (isSet) form.append(remove);
  const error = document.createElement("p");
  error.className = "error";
  error.setAttribute("role", "alert");
  error.hidden = true;

  const change = async (passphrase: string | null, done: string): Promise<void> => {
    error.hidden = true;
    submit.disabled = remove.disabled = true;
    await shown();
    try {
      await changePassphrase(isSet ? currentInput.value : null, passphrase);
    } catch (caught) {
      const wrong = caught instanceof Error && caught.name === "WrongPassphraseError";
      error.textContent = wrong ? "Wrong passphrase. Nothing has changed." : errorText(caught);
      error.hidden = false;
      submit.disabled = remove.disabled = false;
      return;
    }
    section.replaceWith(await passphraseSection());
    showNotice(done);
  };
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const least = minPassphraseChars();
    if ([...newInput.value].length < least) {
      error.textContent = `A passphrase needs at least ${least} characters. A few words are better.`;
    } else if (newInput.value !== againInput.value) {
      error.textContent = "The two passphrases differ.";
    } else {
      void change(newInput.value, isSet ? "Passphrase changed." : "Passphrase set.");
      return;
    }
    error.hidden = false;
  });
  remove.addEventListener("click", () => {
    // The new passphrase plays no part in this, so the form is not checked.
    if (currentInput.reportValidity()) void change(null, "Passphrase removed.");
  });
  section.append(heading, text, form, error);
  return section;
}

// --- shared bits ---

/** AGPL source link. The server's configured URL replaces the default. */
function ensureSourceLink(): void {
  let footer = document.getElementById("source-link");
  if (!footer) {
    footer = document.createElement("footer");
    footer.id = "source-link";
    const link = document.createElement("a");
    link.href = "https://github.com/BITS-Freeware/Thrum";
    link.textContent = "Source";
    link.rel = "noreferrer";
    footer.append(link);
    document.getElementById("app")?.append(footer);
  }
  const link = footer.querySelector("a");
  if (!link) return;
  void (async () => {
    try {
      const info = await new Api(window.location.origin).serverInfo();
      if (info.sourceUrl) {
        link.href = info.sourceUrl;
      }
    } catch {
      // Keep the default repository link when the server is unreachable.
    }
  })();
}

/**
 * Show a message at the bottom for a while, in place of the one before. It
 * is not part of the screen, which an incoming message can draw again at
 * any moment.
 */
function showNotice(text: string): void {
  document.querySelector(".notice")?.remove();
  const notice = document.createElement("p");
  notice.className = "notice";
  notice.setAttribute("role", "status");
  notice.textContent = clean(text);
  document.getElementById("app")?.append(notice);
  setTimeout(() => notice.remove(), 8000);
}

let refreshTimer: number | null = null;

/** Coalesce bursts of incoming frames into one re-render. */
function scheduleLiveRefresh(): void {
  if (refreshTimer !== null) return;
  refreshTimer = window.setTimeout(() => {
    refreshTimer = null;
    render();
  }, 120);
}

/**
 * The server says something changed that no message carries. Drawing the
 * chat list looks at the requests and syncs; anywhere else, sync first, so
 * that someone who just accepted is let in whatever screen is open.
 */
function followServerChange(): void {
  if (window.location.hash === "#/chats") {
    scheduleLiveRefresh();
    return;
  }
  void (async () => {
    try {
      await session?.sync();
    } catch (error) {
      console.warn("could not sync after a change on the server", error);
    }
    scheduleLiveRefresh();
  })();
}

function startLive(): void {
  void live?.stop();
  if (!session) return;
  session.onActivity = scheduleLiveRefresh;
  session.onServerChange = followServerChange;
  live = new LiveConnection(session, (isConnected) => {
    connected = isConnected;
    const status = document.querySelector(".status");
    if (status) {
      status.textContent = isConnected ? "connected" : "offline";
      status.classList.toggle("ok", isConnected);
    }
    if (isConnected) {
      // Refresh whatever screen is open so queued messages appear.
      scheduleLiveRefresh();
    }
  });
  const current = live;
  session.catchUp = (since) => current.catchUp(since);
  session.caughtUp = () => current.caughtUp();
  live.start();
}

/**
 * One tab at a time runs this browser's device. Two tabs would each ack
 * frames the other never sees and overwrite each other's MLS state, and a
 * tab that missed a removal would keep encrypting to the removed member.
 * Resolves once this tab holds the lock, which it keeps until it closes;
 * `onWaiting` runs if another tab has it first.
 */
function holdDeviceLock(onWaiting: () => void): Promise<void> {
  if (!("locks" in navigator)) return Promise.resolve();
  const forever = () => new Promise<void>(() => {});
  return new Promise((granted) => {
    void navigator.locks.request("thrum-device", { ifAvailable: true }, async (lock) => {
      if (lock) {
        granted();
        return forever();
      }
      onWaiting();
      await navigator.locks.request("thrum-device", async () => {
        granted();
        return forever();
      });
    });
  });
}

function renderOtherTabNotice(): void {
  screen.replaceChildren();
  const main = document.createElement("main");
  main.className = "auth";
  const heading = document.createElement("h1");
  heading.textContent = "Thrum is open in another tab";
  const text = document.createElement("p");
  text.textContent =
    "This browser runs one Thrum device, in one tab at a time. Use the other tab, " +
    "or close it and this one takes over.";
  main.append(heading, text);
  screen.append(main);
}

/**
 * This browser's saved device is from a Thrum version before post-quantum
 * key agreement (decision 0023). Nothing converts it: offer to start over
 * with fresh browser storage, and wait until the person chooses to.
 */
function renderOldStateNotice(message: string): Promise<void> {
  return new Promise((done) => {
    screen.replaceChildren();
    const main = document.createElement("main");
    main.className = "auth";
    const heading = document.createElement("h1");
    heading.textContent = "This browser's Thrum data is from an older version";
    const text = document.createElement("p");
    text.textContent =
      "Thrum now uses post-quantum key agreement, and the keys, conversations and " +
      "messages this browser saved before cannot be used with it. Start over to " +
      "clear them from this browser, then log in again.";
    const detail = document.createElement("p");
    detail.textContent = message;
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = "Start over";
    button.addEventListener("click", () => {
      button.disabled = true;
      void (async () => {
        await wipeEverything();
        done();
      })();
    });
    main.append(heading, text, detail, button);
    screen.append(main);
  });
}

/** Ask for the passphrase of this browser's data until it is right, or the
 * person chooses to start over without the data. */
function renderUnlock(): Promise<void> {
  return new Promise((done) => {
    screen.replaceChildren();
    const main = document.createElement("main");
    main.className = "auth";
    const heading = document.createElement("h1");
    heading.textContent = "Thrum is locked";
    const text = document.createElement("p");
    text.textContent = "What this browser saved is encrypted. Enter its passphrase to go on.";
    const form = document.createElement("form");
    const [label, input] = passphraseField("Passphrase", "passphrase", "current-password");
    const submit = document.createElement("button");
    submit.type = "submit";
    submit.textContent = "Unlock";
    form.append(label, submit);
    const error = document.createElement("p");
    error.className = "error";
    error.setAttribute("role", "alert");
    error.hidden = true;
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void (async () => {
        error.hidden = true;
        submit.disabled = true;
        await shown();
        try {
          await unlock(input.value);
          done();
        } catch (caught) {
          const wrong = caught instanceof Error && caught.name === "WrongPassphraseError";
          error.textContent = wrong ? "Wrong passphrase." : errorText(caught);
          error.hidden = false;
          submit.disabled = false;
          input.select();
        }
      })();
    });

    const forgotten = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = "Forgot it?";
    const advice = document.createElement("p");
    advice.textContent =
      "Nobody can recover a passphrase. You can start over: this clears the keys and messages " +
      "from this browser, and you log in again as a new device. It cannot be undone.";
    const wipe = document.createElement("button");
    wipe.type = "button";
    wipe.textContent = "Clear this browser and start over";
    wipe.addEventListener("click", () => {
      wipe.disabled = true;
      void (async () => {
        await wipeEverything();
        done();
      })();
    });
    forgotten.append(summary, advice, wipe);
    main.append(heading, text, form, error, forgotten);
    screen.append(main);
    input.focus();
  });
}

/** Boot: take the device lock, unlock what is saved, restore a stored
 * session, then render. */
void (async () => {
  ensureSourceLink();
  await holdDeviceLock(renderOtherTabNotice);
  if (await isLocked()) await renderUnlock();
  try {
    session = await CryptoSession.restore(window.location.origin);
  } catch (error) {
    session = null;
    if (error instanceof Error && error.name === "OldStateError") {
      await renderOldStateNotice(error.message);
    } else {
      console.warn("could not restore session", error);
    }
  }
  if (session) {
    // Connect first: sync waits for the queued frames to be applied.
    startLive();
    try {
      await session.sync();
    } catch (error) {
      console.warn("sync failed", error);
    }
  }
  render();
})();
