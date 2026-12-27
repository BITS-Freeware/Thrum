/// IndexedDB persistence for the web client.
///
/// The database stays on this device. It holds the session (token and device
/// id, which the server also knows), the device's MLS key material, the
/// conversations, the message history, and what this browser remembers about
/// other devices. With a passphrase (decision 0031) every record is
/// encrypted, and kept under a key that says nothing about it.

import type { Session } from "./api";
import { Vault } from "./wasm/thrum_wasm.js";
import { initWasm } from "./wasmModule";

const DB_NAME = "thrum";
const DB_VERSION = 2;

/** Starts the id of a note this client wrote itself, such as who joined. */
export const LOCAL_NOTE = "local-";

export interface StoredMessage {
  conversationId: string;
  messageId: string;
  sender: string;
  text: string | null;
  edited: boolean;
  deleted: boolean;
  createdAt: number;
  /** Set when the message quotes another message by relay id. */
  replyTo: string | null;
  /** Attachment metadata, when the message carries one. */
  attachment: StoredAttachment | null;
  /** Usernames confirmed to have read this message. */
  readBy: string[];
}

export interface StoredAttachment {
  blobId: string;
  keyB64: string;
  nonceB64: string;
  name: string;
  mime: string;
  size: number;
  sha256: string;
}

export interface StoredConversation {
  id: string;
  members: string[];
  name: string | null;
  admin?: string;
  /** Who made the last change to the group, as far as the server knows. */
  lastChangeBy?: string | null;
  /** People asked to join who have not answered, as the admin sees them. */
  pending?: string[];
}

let databasePromise: Promise<IDBDatabase> | null = null;

function open(): Promise<IDBDatabase> {
  if (databasePromise) return databasePromise;
  databasePromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains("session")) db.createObjectStore("session");
      if (!db.objectStoreNames.contains("keys")) db.createObjectStore("keys");
      if (!db.objectStoreNames.contains("conversations")) {
        const store = db.createObjectStore("conversations", { keyPath: "id" });
        store.createIndex("byName", "name");
      }
      if (!db.objectStoreNames.contains("messages")) {
        const store = db.createObjectStore("messages", { keyPath: ["conversationId", "messageId"] });
        store.createIndex("byConversation", "conversationId");
      }
      if (!db.objectStoreNames.contains("meta")) db.createObjectStore("meta");
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  return databasePromise;
}

// --- the passphrase ---
//
// Either every record is sealed under one vault, or none is. The vault's
// header, which is not secret, lies beside the session. Its keys are only in
// this page's memory, so a reload asks for the passphrase again.

const STORES = ["session", "keys", "conversations", "messages", "meta"];
const LOCK = "lock";

let vault: Vault | null = null;
/** The saved header, null without a passphrase, undefined before a look. */
let header: string | null | undefined;

/** Operations under way, and the change that waits for them or runs. */
let running = 0;
let changing: Promise<void> | null = null;
let idle: (() => void) | null = null;

/** Run one operation on the records as the current vault has them. */
async function shared<T>(work: () => Promise<T>): Promise<T> {
  while (changing) await changing;
  running += 1;
  try {
    return await work();
  } finally {
    running -= 1;
    if (running === 0) idle?.();
  }
}

/** Run `work` once nothing else is under way, and keep the rest waiting. */
async function alone<T>(work: () => Promise<T>): Promise<T> {
  while (changing) await changing;
  let done = () => {};
  changing = new Promise((resolve) => {
    done = resolve;
  });
  try {
    if (running > 0) {
      await new Promise<void>((resolve) => {
        idle = resolve;
      });
    }
    return await work();
  } finally {
    idle = null;
    changing = null;
    done();
  }
}

async function readHeader(): Promise<string | null> {
  if (header === undefined) {
    const saved = await transact<string | undefined>("session", "readonly", (tx) =>
      tx.objectStore("session").get(LOCK),
    );
    header ??= saved ?? null;
  }
  return header;
}

/** Whether this browser's data is encrypted with a passphrase. */
export async function hasPassphrase(): Promise<boolean> {
  return (await readHeader()) !== null;
}

/** Whether the passphrase is needed before anything can be read. */
export async function isLocked(): Promise<boolean> {
  return (await hasPassphrase()) && vault === null;
}

/** Open this browser's data; throws a `WrongPassphraseError` if it is not. */
export async function unlock(passphrase: string): Promise<void> {
  await initWasm();
  const saved = await readHeader();
  if (saved !== null && vault === null) vault = Vault.unlock(saved, passphrase);
}

/**
 * Encrypt everything with a new passphrase, or save it in the clear for
 * null. Takes the current passphrase if there is one. One transaction
 * rewrites every record, so a crash leaves all of them as they were or all
 * of them changed.
 */
export async function changePassphrase(
  current: string | null,
  passphrase: string | null,
): Promise<void> {
  await initWasm();
  await alone(async () => {
    const saved = await readHeader();
    if (saved !== null) Vault.unlock(saved, current ?? "").free();
    const before = vault;
    if (saved !== null && before === null) throw new Error("unlock this browser's data first");
    const after = passphrase === null ? null : Vault.create(passphrase);
    try {
      await transact(STORES, "readwrite", (tx) => {
        for (const name of STORES) {
          const store = tx.objectStore(name);
          const keys = store.getAllKeys();
          const rows = store.getAll();
          rows.onsuccess = guarded(tx, () => {
            const records = rows.result
              .map((row, index) => ({ key: keys.result[index]!, row }))
              .filter(({ key }) => name !== "session" || key !== LOCK)
              .map(({ key, row }) => read(name, before, key, row));
            store.clear();
            for (const { key, value } of records) write(store, after, key, value);
            if (name === "session" && after) store.put(after.header, LOCK);
          });
        }
      });
    } catch (error) {
      after?.free();
      throw error;
    }
    vault = after;
    header = after?.header ?? null;
    before?.free();
  });
}

/** `work` for an event of `tx`, which is given up if it throws. */
function guarded(tx: IDBTransaction, work: () => void): () => void {
  return () => {
    try {
      work();
    } catch (error) {
      failures.set(tx, error);
      tx.abort();
    }
  };
}

/** Why a transaction was given up, when this page did it. */
const failures = new WeakMap<IDBTransaction, unknown>();

/** One transaction; resolves with what `run` asked for once it is saved. */
async function transact<T>(
  stores: string | string[],
  mode: IDBTransactionMode,
  run: (tx: IDBTransaction) => IDBRequest<T> | void,
): Promise<T> {
  const db = await open();
  return await new Promise<T>((resolve, reject) => {
    const tx = db.transaction(stores, mode);
    let request: IDBRequest<T> | void;
    tx.oncomplete = () => {
      if (request && "result" in request) resolve(request.result);
      else resolve(undefined as T);
    };
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(failures.get(tx) ?? tx.error);
    guarded(tx, () => {
      request = run(tx);
    })();
  });
}

// --- records ---
//
// A record is a value under a key. `conversations` and `messages` have
// their keys inside the value; a sealed record there holds stand-ins for
// them. Sealing binds a record to its store and its key.

type Key = string | [string, string];

/** The key a record is kept under: itself, or a stand-in for it. */
function keyFor(storeName: string, sealing: Vault | null, key: Key): Key {
  if (!sealing) return key;
  if (typeof key === "string") return sealing.tag(`${storeName}/${key}`);
  const [conversationId, messageId] = key;
  return [
    sealing.tag(`${storeName}/${conversationId}`),
    sealing.tag(`${storeName}/${conversationId}/${messageId}`),
  ];
}

function nameOf(storeName: string, storedKey: IDBValidKey): string {
  return `${storeName}/${[storedKey].flat().join("/")}`;
}

function write(store: IDBObjectStore, sealing: Vault | null, key: Key, value: unknown): void {
  const inside = store.keyPath !== null;
  const stored = keyFor(store.name, sealing, key);
  if (!sealing) {
    if (inside) store.put(value);
    else store.put(value, stored);
    return;
  }
  const sealed = sealing.seal(nameOf(store.name, stored), JSON.stringify({ key, value }));
  if (typeof stored !== "string") {
    store.put({ conversationId: stored[0], messageId: stored[1], sealed });
  } else if (inside) store.put({ id: stored, sealed });
  else store.put({ sealed }, stored);
}

function read(
  storeName: string,
  sealing: Vault | null,
  storedKey: IDBValidKey,
  row: unknown,
): { key: Key; value: unknown } {
  if (!sealing) return { key: storedKey as Key, value: row };
  const { sealed } = row as { sealed: Uint8Array };
  return JSON.parse(sealing.open(nameOf(storeName, storedKey), sealed));
}

/** The vault for one operation; refuses while the data is locked, so that
 * nothing is saved in the clear beside it. */
async function current(): Promise<Vault | null> {
  if (await isLocked()) throw new Error("this browser's data is locked with a passphrase");
  return vault;
}

async function load<T>(storeName: string, key: Key): Promise<T | null> {
  return await shared(async () => {
    const sealing = await current();
    const stored = keyFor(storeName, sealing, key);
    const row = await transact<unknown>(storeName, "readonly", (tx) =>
      tx.objectStore(storeName).get(stored),
    );
    return row === undefined ? null : (read(storeName, sealing, stored, row).value as T);
  });
}

async function save(storeName: string, key: Key, value: unknown): Promise<void> {
  await shared(async () => {
    const sealing = await current();
    await transact(storeName, "readwrite", (tx) =>
      write(tx.objectStore(storeName), sealing, key, value),
    );
  });
}

// --- session ---

export async function loadSession(): Promise<Session | null> {
  return await load<Session>("session", "current");
}

export async function saveSession(session: Session): Promise<void> {
  await save("session", "current", session);
}

// --- device keys (never leaves the page) ---

export async function loadDeviceJson(username: string): Promise<string | null> {
  return await load<string>("keys", username);
}

export async function saveDeviceJson(username: string, json: string): Promise<void> {
  await save("keys", username, json);
}

// --- conversations ---

export async function saveConversation(conversation: StoredConversation): Promise<void> {
  await save("conversations", conversation.id, conversation);
}

export async function loadConversations(): Promise<StoredConversation[]> {
  return await shared(async () => {
    const sealing = await current();
    const rows = await transact<StoredConversation[]>("conversations", "readonly", (tx) =>
      tx.objectStore("conversations").getAll(),
    );
    return rows
      .map((row) => read("conversations", sealing, row.id, row).value as StoredConversation)
      .sort((a, b) => order(a.id, b.id));
  });
}

export async function deleteConversation(id: string): Promise<void> {
  await shared(async () => {
    const stored = keyFor("conversations", await current(), id);
    await transact("conversations", "readwrite", (tx) => {
      tx.objectStore("conversations").delete(stored);
    });
  });
}

// --- messages ---

export async function saveMessage(message: StoredMessage): Promise<void> {
  await save("messages", [message.conversationId, message.messageId], message);
}

export async function getMessage(
  conversationId: string,
  messageId: string,
): Promise<StoredMessage | null> {
  return await load<StoredMessage>("messages", [conversationId, messageId]);
}

export async function loadMessages(conversationId: string): Promise<StoredMessage[]> {
  return await shared(async () => {
    const sealing = await current();
    const [stored] = keyFor("messages", sealing, [conversationId, ""]) as [string, string];
    const rows = await transact<StoredMessage[]>("messages", "readonly", (tx) =>
      tx.objectStore("messages").index("byConversation").getAll(stored),
    );
    return rows
      .map((row) => {
        const key = [row.conversationId, row.messageId];
        return read("messages", sealing, key, row).value as StoredMessage;
      })
      .sort((a, b) => order(a.messageId, b.messageId));
  });
}

/** The order records have without a passphrase, which stand-ins do not keep. */
function order(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// --- everything else ---

export async function loadMeta(key: string): Promise<string | null> {
  return await load<string>("meta", key);
}

export async function saveMeta(key: string, value: string): Promise<void> {
  await save("meta", key, value);
}

/** Clear all of it, also when it is locked, and the passphrase with it. */
export async function wipeEverything(): Promise<void> {
  await alone(async () => {
    await transact(STORES, "readwrite", (tx) => {
      for (const name of STORES) tx.objectStore(name).clear();
    });
    vault?.free();
    vault = null;
    header = null;
  });
}
