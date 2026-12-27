/// Crypto session: the web client's equivalent of the CLI's `Chat` struct.
///
/// Owns the device's MLS state (`DeviceState`, from the wasm core), the
/// IndexedDB stores, and the API client. Every message leaves this module
/// already encrypted; every incoming message is decrypted here.

import {
  blobMatches,
  decodeAppMessage,
  decodeEnvelope,
  decodePayload,
  decodeServerFrame,
  departed_members,
  deviceFromJson,
  encodeAppMessage,
  encodeClientFrame,
  encryptFile,
  newFileKey,
  new_device,
  max_rejoined,
  openFile,
  plan_rejoins,
  plan_roster,
  prepareEnvelope,
  prepareEnvelopeAsBlob,
  type DeviceState,
} from "./wasm/thrum_wasm.js";
import { isBlobId } from "./text";
import { initWasm } from "./wasmModule";

import { Api, ApiError, type ConversationInfo, type Session } from "./api";
import {
  LOCAL_NOTE,
  getMessage,
  loadConversations,
  loadDeviceJson,
  loadMeta,
  loadSession,
  saveDeviceJson,
  saveConversation,
  saveMessage,
  saveMeta,
  saveSession,
  wipeEverything,
  type StoredAttachment,
  type StoredConversation,
  type StoredMessage,
} from "./db";

/** A commit staged by the wasm core, waiting for the server. */
interface Staged {
  epoch: number;
  commit: Uint8Array;
  welcome: Uint8Array | null;
  rejoined: string[];
  /** Whether it starts the conversation's group over (decision 0027). */
  restart: boolean;
}

/** What `decodeServerFrame` returns. */
type ServerFrame =
  | { type: "auth_ok"; device_id: string }
  | { type: "ack_ok"; message_id: string }
  | {
      type: "message";
      conversation_id: string;
      message_id: string;
      sender_username: string;
      payload_base64: string;
      created_at: number;
    }
  /** Something changed that no message says (decision 0026). */
  | { type: "changed" };

/** MLS bytes to send in an envelope of their own. */
type MlsPart = { kind: "mls" | "welcome"; bytes: Uint8Array };

/** What `prepareEnvelope` returns: the relay payload, and the blob to upload first. */
type PreparedEnvelope = {
  payload: Uint8Array;
  blob: { id: string; bytes: Uint8Array } | null;
};

/** What `decodeEnvelope` returns: inline MLS bytes, or the blob that holds them. */
type DecodedEnvelope = {
  kind: "mls" | "welcome";
  data?: Uint8Array;
  blob?: { id: string; size: number; sha256: string };
};

/** Downloads of a message's blob before a copy that does not match counts as never sent. */
const BLOB_TRIES = 3;

/** Blobs remembered as done with, so that the memory stays small. */
const SPENT_BLOBS = 1024;

/**
 * Times a live message from a later epoch than its group is left queued
 * before it is dropped (decision 0019; the CLI's `EARLY_TRIES`).
 */
const EARLY_TRIES = 3;

/** Times one message is encrypted before the send fails, when each time a commit took the epoch first. */
const SEND_TRIES = 5;

/** Bytes of randomness in a blob id: 16 bytes, hex encoded. */
function newBlobId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

/** SHA-256 of some bytes, hex encoded. */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Base64 helpers matching the core's STANDARD engine. */
function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export class CryptoSession {
  readonly api: Api;
  private device: DeviceState | null = null;
  private session: Session | null = null;
  /**
   * Resolves once a live connection opened at or after `since` (a
   * `Date.now()` value) has applied everything the server had queued for
   * this device when it connected, reconnecting if the current connection
   * is older; throws when that cannot be done. Set by the live
   * connection. This is the CLI's `catch_up`: planning a change, or
   * encrypting, before a commit the server already took is applied would
   * split the group or encrypt to a removed member.
   */
  catchUp: ((since: number) => Promise<void>) | null = null;
  /**
   * Resolves once the current live connection has applied what the server
   * had queued when it connected; throws when that cannot be done. Cheaper
   * than `catchUp`, which may reconnect: callers use `catchUp` only when the
   * server's epochs show a commit this device has not applied.
   */
  caughtUp: (() => Promise<void>) | null = null;
  /** Server roster JSON per conversation, for checking commits and welcomes. */
  private rosters = new Map<string, string>();
  /** How many times each early live message was left queued. */
  private early = new Map<string, number>();
  /** The blobs of payloads this page is done with (see `envelopeBytes`). */
  private spentBlobs = new Set<string>();
  private keyPackageTarget = 2;

  private constructor(api: Api) {
    this.api = api;
  }

  /** The logged-in session, or null when logged out. */
  get current(): Session | null {
    return this.session;
  }

  /** The device identity (`username#device-id`). */
  get identity(): string {
    if (!this.device) throw new Error("not logged in");
    return this.device.identity;
  }

  /**
   * Restore a logged-in session: load the stored device key material and
   * re-arm the API token. Returns null when there is nothing to restore.
   */
  static async restore(server: string): Promise<CryptoSession | null> {
    await initWasm();
    const stored = await loadSession();
    if (!stored) return null;
    const api = new Api(server);
    api.setToken(stored.token);
    const session = new CryptoSession(api);
    session.session = stored;
    const json = await loadDeviceJson(stored.username);
    if (!json) return null;
    session.device = deviceFromJson(json);
    return session;
  }

  /** Register an account, log in, and create this browser's device keys. */
  static async register(
    server: string,
    username: string,
    password: string,
  ): Promise<CryptoSession> {
    await initWasm();
    const api = new Api(server);
    await api.register(username, password);
    return await CryptoSession.login(server, username, password);
  }

  /** Log in, creating a fresh device in the browser with fresh MLS keys. */
  static async login(
    server: string,
    username: string,
    password: string,
  ): Promise<CryptoSession> {
    await initWasm();
    const api = new Api(server);
    const session = await api.login(username, password, "web");
    api.setToken(session.token);
    const crypto = new CryptoSession(api);
    crypto.session = session;
    crypto.device = new_device(`${session.username}#${session.device_id}`);
    await crypto.topUpKeyPackages();
    await crypto.persist();
    return crypto;
  }

  /** Store the session and the serialized device keys in IndexedDB. */
  private async persist(): Promise<void> {
    if (!this.session || !this.device) return;
    await saveSession(this.session);
    await saveDeviceJson(this.session.username, this.device.toJSON());
  }

  /**
   * Keep at least `keyPackageTarget` one-time packages, plus one last-resort
   * package. Packages the server holds that this device cannot open (its
   * state was restored from an older copy) are withdrawn first, because a
   * welcome built on one could never be read.
   */
  async topUpKeyPackages(): Promise<void> {
    if (!this.device) throw new Error("not logged in");
    for (const stored of await this.api.ownKeyPackages()) {
      if (!this.device.holds_key_package(decodePayload(stored.content))) {
        await this.api.deleteKeyPackage(stored.id);
      }
    }
    const stock = await this.api.keyPackageStock();
    if (!stock.lastResort) {
      await this.api.uploadKeyPackage(this.device.new_last_resort_key_package(), true);
    }
    for (let i = stock.count; i < this.keyPackageTarget; i += 1) {
      await this.api.uploadKeyPackage(this.device.new_key_package());
    }
    await this.persist();
  }

  /**
   * Log out: revoke the session on the server, and drop the keys and the
   * history. The caller stops the live connection first.
   */
  async logout(): Promise<void> {
    if (!this.session) return;
    try {
      await this.api.logout();
    } catch {
      // The session may already be gone; clear locally regardless.
    }
    await this.forgetEverything();
  }

  /**
   * Drop the keys, the history, and everything else this browser holds.
   * It waits for a running job, which could write some of it back.
   */
  async forgetEverything(): Promise<void> {
    await this.exclusive(async () => {
      this.session = null;
      this.device = null;
      await wipeEverything();
    });
  }

  /** Create a conversation and its MLS group; the creator is admin. */
  async createConversation(members: string[], name?: string): Promise<string> {
    return await this.exclusive(async () => {
      if (!this.device) throw new Error("not logged in");
      const created = await this.api.createConversation(members, name);
      this.device.create_group(created.id);
      await this.persist();
      await storeConversation(created);
      await this.syncGroup(created.id, created.members, new Set(created.members));
      await this.approveDevicesOf(created.pending ?? []);
      return created.id;
    });
  }

  /**
   * After asking people to join: approve the devices they have now, as
   * naming someone who joins at once does. A device they add before they
   * accept waits for approval if this browser already knew them.
   */
  private async approveDevicesOf(names: string[]): Promise<void> {
    if (names.length === 0) return;
    const trusted = await loadTrusted();
    for (const name of names) {
      for (const device of await this.api.activeDevices(name)) trusted.add(`${name}#${device}`);
    }
    await saveTrusted(trusted);
  }

  /** Accept a request to join a conversation. The group follows when a
   * member's device lets this one in. */
  async acceptRequest(conversationId: string): Promise<void> {
    await storeConversation(await this.api.acceptRequest(conversationId));
  }

  /**
   * Who still has to come in before anyone else can read what is sent
   * here: null once another person's device is in the group, or when this
   * device has no group yet.
   */
  waitingFor(conversation: StoredConversation): string[] | null {
    const me = this.session?.username.toLowerCase();
    if (!this.device?.has_group(conversation.id)) return null;
    const alone = (this.device.group_members(conversation.id) as unknown as string[]).every(
      (identity) => identity.slice(0, identity.indexOf("#")).toLowerCase() === me,
    );
    if (!alone) return null;
    return [...conversation.members, ...(conversation.pending ?? [])].filter(
      (name) => name.toLowerCase() !== me,
    );
  }

  /** Whether this device is in the conversation's group. */
  hasGroup(conversationId: string): boolean {
    return this.device?.has_group(conversationId) ?? false;
  }

  /** Join a conversation through an invite token. */
  async joinConversation(inviteToken: string): Promise<string> {
    const joined = await this.api.redeemInvite(inviteToken);
    await storeConversation(joined);
    return joined.id;
  }

  /**
   * Bring one conversation's MLS group in line with the server.
   *
   * Usernames in `admit` have their current devices added without a prior
   * approval: the user just named them. Any other new device is kept pending
   * until `trustDevice`. Revoked devices and departed accounts are removed,
   * and devices in `rejoins` that asked to be welcomed again get fresh
   * leaves. Every commit is staged and merged only once the server takes
   * it (decision 0018); the caller catches up first.
   */
  async syncGroup(
    conversationId: string,
    members: string[],
    admit: ReadonlySet<string> = new Set(),
    rejoins: string[] = [],
  ): Promise<void> {
    if (!this.device || !this.session) throw new Error("not logged in");
    await this.settlePending(conversationId);
    const roster = [...(this.device.group_members(conversationId) as unknown as string[])];
    const trusted = await loadTrusted();
    const known = await loadKnown(conversationId);
    const knownAnywhere = await loadKnownAnywhere();
    const packages: Uint8Array[] = [];
    const added: string[] = [];
    const pending: string[] = [];
    const removals = [
      ...(departed_members(this.identity, roster, members) as unknown as string[]),
    ];
    const toReplace: string[] = [];
    const accounts: Record<string, Record<string, string | null>> = {};
    for (const member of members) {
      accounts[member] = await this.api.activeDevicesWithKeys(member);
    }
    const changedKeys = await applyPins(accounts);
    const serverRoster = JSON.stringify(accounts);
    this.rosters.set(conversationId, serverRoster);
    for (const member of members) {
      const active = Object.keys(accounts[member] ?? {});
      const admitMember = [...admit].some((name) => name.toLowerCase() === member.toLowerCase());
      // Trust on first use is per account: a new conversation with an
      // account this browser already knows does not admit new devices.
      const seen = [...known, ...knownAnywhere].some(
        (name) => name.toLowerCase() === member.toLowerCase(),
      );
      const actions = plan_roster(
        this.identity,
        roster,
        member,
        active,
        [...trusted],
        admitMember,
        seen,
      ) as unknown as { kind: string; identity: string }[];
      for (const action of actions) {
        if (action.kind === "remove") {
          // A device that left the server's list is no longer trusted: if
          // it is listed again, it waits for the user.
          trusted.delete(action.identity);
          removals.push(action.identity);
        }
        else if (action.kind === "pending") pending.push(action.identity);
        else if (action.kind === "add") {
          if (changedKeys.has(action.identity)) {
            // The key changed since this browser pinned it: like a new
            // device, it waits for the user.
            pending.push(action.identity);
            continue;
          }
          trusted.add(action.identity);
          const deviceId = action.identity.slice(action.identity.indexOf("#") + 1);
          const packageBytes = await this.api.fetchKeyPackage(deviceId);
          if (!packageBytes) continue;
          try {
            this.device.check_key_package(packageBytes, action.identity, serverRoster);
          } catch (error) {
            // One bad package must not stop the rest of the sync, which
            // may hold removals and other conversations.
            console.warn("not adding", action.identity, error);
            if ((await loadPins())[action.identity]) pending.push(action.identity);
            continue;
          }
          packages.push(packageBytes);
          added.push(action.identity);
        }
      }
      toReplace.push(
        ...(plan_rejoins(this.identity, roster, member, active, rejoins) as unknown as string[]),
      );
      const inGroup = roster.some((identity) => identity.toLowerCase().startsWith(`${member.toLowerCase()}#`));
      if (active.length > 0 || inGroup) known.add(member);
    }
    await saveTrusted(trusted);
    await saveKnown(conversationId, known);
    await savePending(conversationId, pending);
    for (const identity of removals) {
      try {
        if (await this.removeIdentity(conversationId, identity)) {
          await this.noteRoster(conversationId, `${identity} left this conversation`);
        }
      } catch (error) {
        // Another member may have removed it in the same moment; the next
        // sync tries again if the leaf is still there.
        console.warn("could not remove", identity, error);
      }
    }
    await this.replaceRejoining(conversationId, toReplace, changedKeys, serverRoster);
    if (packages.length === 0) return;
    // The server stores the welcome only with the commit, so nobody joins
    // a group state that lost to another commit (decision 0018). If it
    // lost, the next sync adds these devices again.
    const staged = this.device.stage_add_members(conversationId, packages, rejoins) as unknown as Staged;
    if (await this.sendStaged(conversationId, staged)) {
      for (const identity of added) {
        await this.noteRoster(conversationId, `${identity} joined this conversation`);
      }
    } else {
      console.warn("another change to the group came first; the next sync adds", added);
    }
  }

  /**
   * Remove one device identity: stage the commit and send it. If another
   * commit took the epoch first, catch up and try once more (the leaf may
   * be gone by then). True when this device's commit removed it.
   */
  private async removeIdentity(conversationId: string, identity: string): Promise<boolean> {
    if (!this.device) throw new Error("not logged in");
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (attempt > 0) {
        await this.catchUp?.(Date.now());
        const leaves = this.device.group_members(conversationId) as unknown as string[];
        if (!leaves.includes(identity)) return false;
      }
      const staged = this.device.stage_remove_member(conversationId, identity) as unknown as Staged;
      if (await this.sendStaged(conversationId, staged)) return true;
    }
    throw new Error(`another change to the group came first; sync again to remove ${identity}`);
  }

  /**
   * Replace the leaves of devices that asked to be welcomed again with
   * fresh ones, in one commit (decision 0020). A device whose key changed
   * since it was pinned, or whose package does not check out, is left for
   * the next sync, as is everything when another commit came first.
   */
  private async replaceRejoining(
    conversationId: string,
    toReplace: string[],
    changedKeys: Set<string>,
    serverRoster: string,
  ): Promise<void> {
    if (!this.device) throw new Error("not logged in");
    const identities: string[] = [];
    const packages: Uint8Array[] = [];
    for (const identity of toReplace) {
      // One commit answers a limited number; the next sync does the rest.
      if (identities.length === max_rejoined()) break;
      if (changedKeys.has(identity)) continue;
      const deviceId = identity.slice(identity.indexOf("#") + 1);
      const packageBytes = await this.api.fetchKeyPackage(deviceId);
      if (!packageBytes) continue;
      try {
        this.device.check_key_package(packageBytes, identity, serverRoster);
      } catch (error) {
        console.warn("not welcoming", identity, "again", error);
        continue;
      }
      identities.push(identity);
      packages.push(packageBytes);
    }
    if (identities.length === 0) return;
    const staged = this.device.stage_replace_members(
      conversationId,
      identities,
      packages,
    ) as unknown as Staged;
    if (await this.sendStaged(conversationId, staged)) {
      for (const identity of identities) {
        await this.noteRoster(conversationId, `${identity} was welcomed again`);
      }
    }
  }

  /**
   * Send a staged commit with its epoch and settle it: merged when the
   * server takes it (or took it before, for a resend), dropped when another
   * commit took its epoch first (decision 0018). True when taken. A
   * request that keeps failing leaves it pending: the server hands a
   * commit it took back to this device, which then merges it, and the
   * next change resends it. Any other refusal drops it and throws.
   */
  private async sendStaged(conversationId: string, staged: Staged): Promise<boolean> {
    if (!this.device) throw new Error("not logged in");
    await this.persist();
    let lastError: unknown = new Error("the commit was not sent");
    for (let attempt = 0; attempt < 3; attempt += 1) {
      let id: string | null;
      try {
        const parts: MlsPart[] = [{ kind: "mls", bytes: staged.commit }];
        if (staged.welcome) parts.push({ kind: "welcome", bytes: staged.welcome });
        id = await this.sendMls(parts, ([commit, welcome]) =>
          this.api.sendCommit(
            conversationId,
            commit!,
            welcome ?? null,
            staged.epoch,
            staged.rejoined,
          ),
        );
      } catch (error) {
        if (error instanceof ApiError && error.status === 0) {
          lastError = error;
          continue;
        }
        // The server answered and refused it for good: nobody else has it.
        await this.dropRefused(conversationId, staged);
        throw error;
      }
      if (id === null) {
        await this.dropRefused(conversationId, staged);
        return false;
      }
      // The live connection may have merged it already, when the server
      // handed it back before this reply arrived.
      if (this.device.pending_commit(conversationId) !== null) {
        this.device.confirm_commit(conversationId);
      }
      await this.persist();
      await this.pinGroupKeys(conversationId);
      return true;
    }
    throw lastError;
  }

  /**
   * Drop a commit the server refused, if the group still holds it. The group
   * stays in its epoch, unless the commit was a restart: then only this
   * device is in that group, so it goes too, and the device asks the others.
   */
  private async dropRefused(conversationId: string, staged: Staged): Promise<void> {
    if (this.device?.pending_commit(conversationId) !== null) {
      this.device?.discard_commit(conversationId);
    }
    await this.persist();
    if (staged.restart) await this.askToRejoin(conversationId, "could not restart the group");
  }

  /**
   * Start a conversation's encryption group over (decision 0027), for when
   * every device has dropped it and nobody is left to welcome the others
   * back. Admin only, enforced by the server. This device makes a new group
   * and adds the current members' devices to it. Those that were in the
   * group before need no new approval.
   */
  async restart(conversationId: string): Promise<void> {
    await this.exclusive(async () => {
      if (!this.device) throw new Error("not logged in");
      // What is still queued can only be read in the group there was.
      await this.catchUp?.(Date.now());
      const conversations = await this.api.listConversations();
      const state = conversations.find((entry) => entry.id === conversationId);
      if (!state) throw new Error("you are not in this conversation");
      if (state.admin !== this.session?.username) throw new ApiError(403, "not_admin");
      const { pending, former } = this.device.stage_restart(
        conversationId,
        state.epoch ?? undefined,
      ) as unknown as { pending: Staged; former: string[] };
      const trusted = await loadTrusted();
      for (const identity of former) trusted.add(identity);
      await saveTrusted(trusted);
      if (!(await this.sendStaged(conversationId, pending))) {
        throw new Error("another of your devices restarted it first; this one asked to be let in");
      }
      await this.syncGroup(conversationId, state.members);
      await this.refreshConversation(conversationId);
    });
  }

  /** Settle what an earlier change left behind: resend a commit still pending. */
  private async settlePending(conversationId: string): Promise<void> {
    if (!this.device) throw new Error("not logged in");
    const pending = this.device.pending_commit(conversationId) as unknown as Staged | null;
    if (pending) await this.sendStaged(conversationId, pending);
  }

  /**
   * Send MLS bytes with `send`, which posts one relay payload for each
   * part. Mirrors the CLI's `send_commit` and `send_message`: the bytes ride
   * in the envelope when it fits in the relay's message limit, and go to the
   * blob store first otherwise (decision 0023). A server whose limit is
   * lower than the default answers 413, and the same bytes go as blobs.
   */
  private async sendMls<T>(
    parts: MlsPart[],
    send: (payloads: Uint8Array[]) => Promise<T>,
  ): Promise<T> {
    const sendAs = async (prepare: (kind: string, bytes: Uint8Array) => unknown) => {
      const payloads: Uint8Array[] = [];
      for (const { kind, bytes } of parts) {
        const { payload, blob } = prepare(kind, bytes) as PreparedEnvelope;
        if (blob) await this.storeBlob(blob);
        payloads.push(payload);
      }
      return await send(payloads);
    };
    try {
      return await sendAs(prepareEnvelope);
    } catch (error) {
      const tooLarge =
        error instanceof ApiError && error.status === 413 && error.code === "message_too_large";
      if (!tooLarge) throw error;
      return await sendAs(prepareEnvelopeAsBlob);
    }
  }

  /**
   * Upload the blob of a payload. Its id is the digest of its bytes, so an
   * id that is taken was taken by an earlier try whose answer was lost. That
   * try may still be storing the bytes, and a payload sent before they are
   * there would be dropped by whoever reads it first, so the blob counts as
   * sent only once it can be fetched. Until then this fails like a request
   * that got no answer, which callers try again.
   */
  private async storeBlob(blob: { id: string; bytes: Uint8Array }): Promise<void> {
    try {
      await this.api.uploadBlob(blob.id, blob.bytes);
      return;
    } catch (error) {
      const taken =
        error instanceof ApiError && error.status === 409 && error.code === "blob_exists";
      if (!taken) throw error;
    }
    const stored = await this.api.fetchBlob(blob.id);
    if (!stored || !sameBytes(stored, blob.bytes)) {
      throw new ApiError(0, "the server is still storing the upload");
    }
  }

  /**
   * The MLS bytes an envelope carries, fetched from the blob store when
   * they are not inline. Mirrors the CLI's `envelope_bytes`: null when
   * there are none to process (the blob is gone, or every download
   * differs from the digest the sender put in the envelope); throws when
   * the blob store cannot be reached, which leaves the frame queued.
   *
   * MLS never sends the same bytes twice, so a blob whose payload has been
   * dealt with is not downloaded for another one. Otherwise a few bytes
   * from a member could make every other device download as much as a blob
   * holds, each time.
   */
  private async envelopeBytes(envelope: DecodedEnvelope): Promise<Uint8Array | null> {
    if (envelope.data) return envelope.data;
    if (!envelope.blob || this.spentBlobs.has(envelope.blob.id)) return null;
    for (let attempt = 0; attempt < BLOB_TRIES; attempt += 1) {
      const bytes = await this.api.fetchBlob(envelope.blob.id);
      if (bytes === null) {
        console.warn("the blob that held a message is gone; dropped");
        return null;
      }
      if (blobMatches(envelope.blob, bytes)) return bytes;
    }
    console.warn("a message's blob does not match the digest it was sent with; dropped");
    return null;
  }

  /**
   * Ask to be welcomed into a conversation again and drop this device's
   * copy of the group, which can no longer follow the others (decisions
   * 0020 and 0021). A failed request throws and changes nothing, so the
   * caller tries again; a conversation this account left asks nothing.
   */
  private async askToRejoin(conversationId: string, why: string): Promise<void> {
    if (!this.device) throw new Error("not logged in");
    try {
      await this.api.requestRejoin(conversationId);
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 404)) throw error;
    }
    this.device.forget_group(conversationId);
    await this.persist();
    await this.noteRoster(
      conversationId,
      `this device ${why}; it asked to be welcomed again`,
    );
    this.notify();
  }

  /** The group epoch the server knows for a conversation, or null. */
  private async serverEpoch(conversationId: string): Promise<number | null> {
    const conversations = await this.api.listConversations();
    return conversations.find((entry) => entry.id === conversationId)?.epoch ?? null;
  }

  /**
   * Apply every commit the server took for a conversation before this
   * call, before planning a change. Reads the server's epoch first; only when this device's group is
   * behind it does it catch up on a fresh connection, so the common case
   * costs one request. True when the group is still behind afterwards: it
   * missed a commit that is not coming (decision 0021).
   */
  private async applyTakenCommits(conversationId: string): Promise<boolean> {
    if (!this.device) throw new Error("not logged in");
    const since = Date.now();
    const known = await this.serverEpoch(conversationId);
    const behind = () =>
      known !== null &&
      this.device!.has_group(conversationId) &&
      this.device!.group_epoch(conversationId) < known;
    if (!behind()) return false;
    await this.catchUp?.(since);
    return behind();
  }

  /**
   * After the server refused a message because a commit already took the
   * epoch it was encrypted in, apply that commit so the message can be
   * encrypted again. Mirrors the CLI's `catch_up_after_refusal`: the commit
   * was queued for this device before the refusal if it was ever going to
   * be, so a group that is still in `refused` after a fresh catch-up missed
   * it. The device then asks to be welcomed again and does not send.
   */
  private async catchUpAfterRefusal(conversationId: string, refused: number): Promise<void> {
    if (!this.device) throw new Error("not logged in");
    await this.catchUp?.(Date.now());
    if (!this.device.has_group(conversationId)) {
      throw new Error("this device has left this conversation's group; it was not sent");
    }
    if (this.device.group_epoch(conversationId) > refused) return;
    await this.askToRejoin(conversationId, "missed a change to the group");
    throw new Error(
      "this device missed a change to the group and asked to be welcomed again; it was not sent",
    );
  }

  /** Device identities waiting for approval, across conversations. */
  async pendingDevices(): Promise<{ conversationId: string; identity: string }[]> {
    const raw = await loadMeta("pending-devices");
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw) as Record<string, string[]>;
      const rows: { conversationId: string; identity: string }[] = [];
      for (const [conversationId, identities] of Object.entries(parsed)) {
        for (const identity of identities) rows.push({ conversationId, identity });
      }
      return rows;
    } catch {
      return [];
    }
  }

  /** Approve a device identity and add it to the groups it is waiting on. */
  async trustDevice(identity: string): Promise<void> {
    const trusted = await loadTrusted();
    trusted.add(identity);
    await saveTrusted(trusted);
    // The user accepts whatever key the device presents next.
    const pins = await loadPins();
    delete pins[identity];
    await savePins(pins);
    await this.sync();
  }

  /**
   * Refresh the conversation list from the server and sync every group.
   *
   * Everything queued for this device is applied first: planning against
   * a roster that misses a commit already waiting would commit a second
   * change in an old epoch and split the group. A group still behind the
   * epoch the server knew before that catch-up has missed a commit that
   * will never come, so the device asks to be welcomed again (decision
   * 0021).
   */
  async sync(): Promise<void> {
    await this.exclusive(() => this.syncAll());
  }

  private async syncAll(): Promise<void> {
    if (!this.device) throw new Error("not logged in");
    const since = Date.now();
    const epochs = new Map(
      (await this.api.listConversations()).map((entry) => [entry.id, entry.epoch ?? null]),
    );
    await this.caughtUp?.();
    const behind = () =>
      [...epochs].some(
        ([id, known]) =>
          known !== null &&
          this.device!.has_group(id) &&
          this.device!.group_epoch(id) < known,
      );
    // Only a group behind the server needs a fresh catch-up; one still
    // behind after it asks to be welcomed again below.
    if (behind()) await this.catchUp?.(since);
    await this.topUpKeyPackages();
    const conversations: ConversationInfo[] = await this.api.listConversations();
    for (const conversation of conversations) {
      await storeConversation(conversation);
      if (!this.device.has_group(conversation.id)) continue;
      const known = epochs.get(conversation.id) ?? null;
      if (known !== null && this.device.group_epoch(conversation.id) < known) {
        await this.askToRejoin(conversation.id, "missed a change to the group");
        continue;
      }
      await this.syncGroup(
        conversation.id,
        conversation.members,
        new Set(),
        conversation.rejoin ?? [],
      );
    }
  }

  /** Encrypt and send any application message; returns the relay message id. */
  private async sendApp(conversationId: string, app: unknown): Promise<string> {
    return await this.exclusive(() => this.sendAppNow(conversationId, app));
  }

  private async sendAppNow(conversationId: string, app: unknown): Promise<string> {
    if (!this.device) throw new Error("not logged in");
    if (!this.device.has_group(conversationId)) {
      throw new Error("this device has not joined this conversation's group yet");
    }
    const appBytes = encodeAppMessage(app);
    for (let attempt = 0; attempt < SEND_TRIES; attempt += 1) {
      const epoch = this.device.group_epoch(conversationId);
      const wire = this.device.encrypt(conversationId, appBytes);
      await this.persist();
      const id = await this.sendMls([{ kind: "mls", bytes: wire }], ([payload]) =>
        this.api.sendInEpoch(conversationId, payload!, epoch),
      );
      if (id !== null) {
        await this.recordOwnMessage(conversationId, id, app as Record<string, unknown>);
        return id;
      }
      await this.catchUpAfterRefusal(conversationId, epoch);
    }
    throw new Error("the group kept changing while sending; it was not sent, try again");
  }

  /** Remember what this device said, so edits, deletes and receipts work. */
  private async recordOwnMessage(
    conversationId: string,
    messageId: string,
    app: Record<string, unknown>,
  ): Promise<void> {
    const type = app["type"];
    const known = (await getMessage(conversationId, messageId)) !== null;
    if (known) return;
    if (type === "text" || type === "reply") {
      await saveMessage({
        conversationId,
        messageId,
        sender: this.session?.username ?? "",
        text: String(app["text"] ?? ""),
        edited: false,
        deleted: false,
        createdAt: Date.now(),
        replyTo: type === "reply" ? String(app["reply_to"] ?? "") : null,
        attachment: null,
        readBy: [],
      });
    } else if (type === "attachment" && isBlobId(String(app["blob_id"] ?? ""))) {
      await saveMessage({
        conversationId,
        messageId,
        sender: this.session?.username ?? "",
        text: null,
        edited: false,
        deleted: false,
        createdAt: Date.now(),
        replyTo: null,
        attachment: {
          blobId: String(app["blob_id"] ?? ""),
          keyB64: String(app["key_b64"] ?? ""),
          nonceB64: String(app["nonce_b64"] ?? ""),
          name: String(app["name"] ?? ""),
          mime: String(app["mime"] ?? ""),
          size: Number(app["size"] ?? 0),
          sha256: String(app["sha256"] ?? ""),
        },
        readBy: [],
      });
    }
  }

  /** Send a chat text. */
  async sendText(conversationId: string, text: string): Promise<string> {
    return await this.sendApp(conversationId, { type: "text", text });
  }

  /** Edit a message this device sent. */
  async sendEdit(conversationId: string, messageId: string, text: string): Promise<string> {
    return await this.sendApp(conversationId, { type: "edit", message_id: messageId, text });
  }

  /** Delete a message this device sent. */
  async sendDelete(conversationId: string, messageId: string): Promise<string> {
    return await this.sendApp(conversationId, { type: "delete", message_id: messageId });
  }

  /** Send read receipts for the given message ids. */
  async sendRead(conversationId: string, messageIds: string[]): Promise<void> {
    if (messageIds.length === 0) return;
    await this.sendApp(conversationId, { type: "read", message_ids: messageIds });
  }

  /**
   * Encrypt a file and upload it: images are sent as-is (the browser
   * downscales nothing), the ciphertext goes to the blob store under a
   * fresh id, and the key travels inside the MLS message.
   */
  async sendAttachment(
    conversationId: string,
    file: File,
  ): Promise<string> {
    const plaintext = new Uint8Array(await file.arrayBuffer());
    const key = (await newFileKey()) as unknown as { key_base64: string; nonce_base64: string };
    const blobId = newBlobId();
    const ciphertext = encryptFile(key.key_base64, key.nonce_base64, blobId, plaintext);
    await this.api.uploadBlob(blobId, ciphertext);
    return await this.sendApp(conversationId, {
      type: "attachment",
      blob_id: blobId,
      key_b64: key.key_base64,
      nonce_b64: key.nonce_base64,
      name: file.name,
      mime: file.type || "application/octet-stream",
      size: plaintext.length,
      sha256: await sha256Hex(plaintext),
    });
  }

  /**
   * Fetch, decrypt, checksum-verify and return the attachment of a stored
   * message. Throws when the blob is gone, or is not the file its sender
   * declared.
   */
  async fetchAttachment(messageId: string): Promise<{ meta: StoredAttachment; bytes: Uint8Array }> {
    const conversation = await loadConversations();
    let found: StoredMessage | null = null;
    for (const entry of conversation) {
      found = (await getMessage(entry.id, messageId)) ?? found;
    }
    if (!found || !found.attachment) throw new Error(`no attachment for message ${messageId}`);
    const meta = found.attachment;
    if (!isBlobId(meta.blobId)) throw new Error("the attachment has an invalid id");
    const ciphertext = await this.api.fetchBlob(meta.blobId);
    if (!ciphertext) throw new Error("the attachment has expired on the server");
    const plaintext = openFile(
      meta.keyB64,
      meta.nonceB64,
      meta.blobId,
      ciphertext,
      meta.size,
      meta.sha256,
    );
    return { meta, bytes: plaintext };
  }

  /** Add members (admin). People the user is new to are asked first. */
  async addMembers(conversationId: string, members: string[]): Promise<void> {
    await this.exclusive(async () => {
      const changed = await this.api.addMembers(conversationId, members);
      await this.caughtUp?.();
      await this.applyTakenCommits(conversationId);
      const rejoin = await this.refreshConversation(conversationId);
      await this.syncGroup(conversationId, changed.members, new Set(members), rejoin);
      const named = new Set(members.map((name) => name.toLowerCase()));
      await this.approveDevicesOf(
        (changed.pending ?? []).filter((name) => named.has(name.toLowerCase())),
      );
    });
  }

  /**
   * Remove a member (admin): the server removal first, then one removal
   * commit per device. Other devices accept a removal only once the server
   * no longer lists the device. If a commit is lost, the next sync by any
   * member removes the leaves the server no longer lists.
   */
  async removeMember(conversationId: string, username: string): Promise<void> {
    await this.exclusive(() => this.removeMemberNow(conversationId, username));
  }

  /** Take back a request to join that has no answer yet (admin). */
  async withdrawRequest(conversationId: string, username: string): Promise<void> {
    await this.api.removeMember(conversationId, username);
    await this.refreshConversation(conversationId);
  }

  private async removeMemberNow(conversationId: string, username: string): Promise<void> {
    if (!this.device) throw new Error("not logged in");
    await this.api.removeMember(conversationId, username);
    await this.caughtUp?.();
    await this.applyTakenCommits(conversationId);
    await this.refreshConversation(conversationId);
    // Without a group, a member that has one removes the leaves instead.
    if (!this.device.has_group(conversationId)) return;
    await this.settlePending(conversationId);
    const prefix = `${username.toLowerCase()}#`;
    const targets = (this.device.group_members(conversationId) as unknown as string[]).filter(
      (identity) => identity.toLowerCase().startsWith(prefix),
    );
    for (const identity of targets) {
      if (await this.removeIdentity(conversationId, identity)) {
        await this.noteRoster(conversationId, `${identity} left this conversation`);
      }
    }
  }

  /** Rename a conversation (admin). */
  async renameConversation(conversationId: string, name: string): Promise<void> {
    await this.api.renameConversation(conversationId, name);
    await this.refreshConversation(conversationId);
  }

  /** Make another member the admin (admin). */
  async handOver(conversationId: string, username: string): Promise<void> {
    await this.api.handOver(conversationId, username);
    await this.refreshConversation(conversationId);
  }

  /** Mint an invite token (admin). */
  async createInvite(conversationId: string): Promise<string> {
    return await this.api.createInvite(conversationId);
  }

  /** Revoke an invite token (admin). */
  async revokeInvite(conversationId: string, inviteToken: string): Promise<void> {
    await this.api.revokeInvite(conversationId, inviteToken);
  }

  /** Store the server's view of one conversation; returns its open
   * rejoin requests. */
  private async refreshConversation(conversationId: string): Promise<string[]> {
    const conversations = await this.api.listConversations();
    const conversation = conversations.find((entry) => entry.id === conversationId);
    if (conversation) await storeConversation(conversation);
    return conversation?.rejoin ?? [];
  }

  /**
   * Observer notified (fire-and-forget) whenever incoming frames change
   * local state: a welcome joined a group, a commit landed, or an
   * application message was applied. The UI re-renders on this.
   */
  onActivity: (() => void) | null = null;

  /**
   * Observer notified when the server says that something changed which no
   * message carries: a request came in, or someone who joined waits to be
   * let in. The UI looks at both. Not awaited: a sync waits for the frames
   * before it, and this runs while one is handled.
   */
  onServerChange: (() => void) | null = null;

  /** The last job of [`exclusive`], settled or not. */
  private busy: Promise<unknown> = Promise.resolve();

  /**
   * Run one job that changes a group or sends into one, after those before
   * it. A sync can start by itself, so without this it could stage a commit
   * while the user's message is being encrypted or another one is being
   * planned. Incoming frames do not wait: a job may wait for them. A job
   * must not start another through this.
   */
  private exclusive<T>(job: () => Promise<T>): Promise<T> {
    const run = this.busy.then(job, job);
    this.busy = run.catch(() => {});
    return run;
  }

  /** Fire the activity observer without ever breaking message delivery. */
  private notify(): void {
    try {
      this.onActivity?.();
    } catch {
      // Observer errors must not affect the frame pipeline.
    }
  }

  /**
   * Make sure a conversation that just produced traffic is in the local
   * list: a device that was added to a group only learns the group's
   * metadata from the server, never from the welcome itself.
   */
  private async ensureConversationKnown(conversationId: string): Promise<void> {
    const conversations = await loadConversations();
    if (conversations.some((entry) => entry.id === conversationId)) return;
    const list = await this.api.listConversations();
    const found = list.find((entry) => entry.id === conversationId);
    if (found) await storeConversation(found);
  }

  /**
   * Handle one WebSocket server frame. Returns the ack'd message id when
   * the frame was a message that was fully applied (the caller must send
   * the ack), or null when there is nothing to ack. Throws when a message
   * could not be applied yet; the caller then connects again, and the
   * server offers it again, in order. `live` says that the frame came after the server had sent
   * its whole queue.
   */
  async handleServerFrame(text: string, live: boolean): Promise<string | null> {
    let frame: ServerFrame;
    try {
      frame = decodeServerFrame(text) as unknown as ServerFrame;
    } catch (error) {
      console.warn("the server sent a frame this client cannot read", error);
      return null;
    }
    if (frame.type === "message") {
      const payload = decodePayload(frame.payload_base64);
      await this.interpret(
        frame.conversation_id,
        frame.message_id,
        frame.sender_username,
        payload,
        live,
      );
      this.early.delete(frame.message_id);
      return frame.message_id;
    }
    if (frame.type === "changed") this.onServerChange?.();
    return null;
  }

  /** The auth frame to send first on a WebSocket connection. */
  authFrame(): string {
    if (!this.session) throw new Error("not logged in");
    return encodeClientFrame({ type: "auth", token: this.session.token });
  }

  /** Pin the signature key of each current leaf that has none yet. */
  private async pinGroupKeys(conversationId: string): Promise<void> {
    if (!this.device) return;
    const leaves = this.device.group_leaves(conversationId) as unknown as {
      identity: string;
      signatureKey: string;
    }[];
    const pins = await loadPins();
    let added = false;
    for (const leaf of leaves) {
      if (!pins[leaf.identity]) {
        pins[leaf.identity] = leaf.signatureKey;
        added = true;
      }
    }
    if (added) await savePins(pins);
  }

  /**
   * The server's view of a conversation, as the wasm core's roster JSON:
   * every member account with its active devices and their bound keys.
   * Cached per conversation; `refresh` fetches it again.
   */
  private async serverRoster(conversationId: string, refresh: boolean): Promise<string> {
    const cached = this.rosters.get(conversationId);
    if (cached && !refresh) return cached;
    const conversations = await this.api.listConversations();
    const conversation = conversations.find((entry) => entry.id === conversationId);
    const accounts: Record<string, Record<string, string | null>> = {};
    for (const member of conversation?.members ?? []) {
      accounts[member] = await this.api.activeDevicesWithKeys(member);
    }
    await applyPins(accounts);
    const roster = JSON.stringify(accounts);
    this.rosters.set(conversationId, roster);
    return roster;
  }

  /**
   * Turn one relay payload into store updates. Mirrors the CLI's
   * `interpret`/`apply_app_message`. Returns once the frame may be ack'd: it
   * was applied, or it never can be (bad bytes, a refused commit), so
   * offering it again would only replay it. Throws to leave it queued.
   */
  private async interpret(
    conversationId: string,
    messageId: string,
    sender: string,
    payload: Uint8Array,
    live: boolean,
  ): Promise<void> {
    const envelope = (await decodeEnvelope(payload)) as unknown as DecodedEnvelope | null;
    if (!envelope) {
      // Undecodable payload: no later state can read it, so drop it.
      console.warn("message", messageId, "has an undecodable envelope; dropped");
      return;
    }
    const data = await this.envelopeBytes(envelope);
    if (data) {
      await this.applyEnvelope(conversationId, messageId, sender, envelope.kind, data, live);
    }
    if (envelope.blob) {
      if (this.spentBlobs.size === SPENT_BLOBS) this.spentBlobs.clear();
      this.spentBlobs.add(envelope.blob.id);
    }
  }

  /** Apply the MLS bytes of one envelope (see `interpret`). */
  private async applyEnvelope(
    conversationId: string,
    messageId: string,
    sender: string,
    kind: "mls" | "welcome",
    data: Uint8Array,
    live: boolean,
  ): Promise<void> {
    if (!this.device) throw new Error("not logged in");
    if (kind === "welcome") {
      // A welcome only counts for the conversation it arrived in, and
      // only when every member it names is on the server's roster with
      // its bound key. A refusal leaves the device unchanged, so retry
      // once with a fresh roster in case a member was just added. The
      // server's epoch says whether the welcome leads to the group as it is
      // now, and whether a group this device holds is behind it: then it was
      // left by a removal (decision 0018) or a restart (decision 0027), and
      // the welcome replaces it. A failed request throws, which leaves the
      // welcome queued.
      const serverEpoch = await this.serverEpoch(conversationId);
      let refused: string | null = null;
      for (const refresh of [false, true]) {
        const roster = await this.serverRoster(conversationId, refresh);
        try {
          const outcome = this.device.process_welcome(
            conversationId,
            data,
            roster,
            serverEpoch ?? undefined,
          ) as unknown as { kind: "joined" } | { kind: "refused"; reason: string };
          if (outcome.kind === "joined") {
            refused = null;
            await this.persist();
            await this.pinGroupKeys(conversationId);
            break;
          }
          refused = outcome.reason;
        } catch (error) {
          // Stale, foreign or forged; ignore like the CLI does.
          if (refresh) console.warn("welcome rejected", error);
        }
      }
      if (refused !== null) {
        // The welcome brings a device the server no longer lists: a later
        // change overtook it. Ask to be welcomed again (decision 0020).
        console.warn("welcome refused:", refused);
        await this.askToRejoin(conversationId, "refused a welcome a later change overtook");
      }
      await this.ensureConversationKnown(conversationId);
      this.notify();
      return;
    }
    const members = () =>
      this.device!.has_group(conversationId)
        ? [...(this.device!.group_members(conversationId) as unknown as string[])]
        : [];
    const before = members();
    type Processed = { kind: string; sender?: string; payload?: Uint8Array; reason?: string };
    let incoming: Processed = { kind: "ignored" };
    // Commits are checked against the server's roster; a refusal leaves
    // the device unchanged, so retry once with a fresh roster in case the
    // commit follows a membership change this device has not seen. A
    // failed roster fetch throws, which leaves the frame queued.
    for (const refresh of [false, true]) {
      const roster = await this.serverRoster(conversationId, refresh);
      try {
        incoming = this.device.process_incoming(
          conversationId,
          data,
          roster,
        ) as unknown as Processed;
      } catch (error) {
        // The device has the group but cannot apply this message: bytes
        // that are not MLS, or a message for an epoch it will never be in.
        // Frames arrive in order, so a replay would fail the same way;
        // drop it like the CLI does.
        console.warn("message", messageId, "could not be applied; dropped", error);
        return;
      }
      if (incoming.kind !== "rejected") break;
    }
    if (incoming.kind === "early") {
      // From a later epoch than this device's group, or for a group it is
      // not in. Live frames can overtake each other, so the commit or the
      // welcome before it may still be on its way. The queue comes in the
      // order the server stored it, so what is still early there needs one
      // that is not coming, and is dropped (decision 0019).
      const tries = live ? (this.early.get(messageId) ?? 0) + 1 : EARLY_TRIES + 1;
      if (tries > EARLY_TRIES) {
        console.warn("message", messageId, "needs a commit or welcome that is not coming; dropped");
        return;
      }
      this.early.set(messageId, tries);
      throw new Error(`message ${messageId} came before a commit or welcome it needs`);
    }
    if (incoming.kind === "rejected") {
      // Refused against the server's roster even when fresh: a later
      // change overtook it, or it is not allowed. This device cannot
      // follow the group past it, so it asks to be welcomed again
      // (decision 0020). A failed request throws and leaves it queued.
      console.warn("commit refused:", incoming.reason);
      await this.askToRejoin(conversationId, "refused a change to the group");
      return;
    }
    if (incoming.kind === "commit") {
      const after = members();
      await this.persist();
      if (after.length > 0) await this.pinGroupKeys(conversationId);
      await this.noteRosterDiff(conversationId, before, after);
      try {
        // Who is in the conversation, and who runs it, may have changed too.
        await this.refreshConversation(conversationId);
      } catch (error) {
        // The commit is applied; the next look at the chat list catches up.
        console.warn("could not refresh the conversation after a commit", error);
      }
      this.notify();
      return;
    }
    if (incoming.kind !== "application" || !incoming.payload || !incoming.sender) return;
    // The sender is the MLS credential that signed the message. The relay's
    // label is only a hint; one that disagrees means the frame was tampered
    // with, so it is dropped.
    const hash = incoming.sender.indexOf("#");
    const author = hash > 0 ? incoming.sender.slice(0, hash) : "";
    if (!author || author.toLowerCase() !== sender.toLowerCase()) {
      console.warn("dropped a message labeled", sender, "that", incoming.sender, "sent");
      return;
    }
    let app: Record<string, unknown>;
    try {
      app = (await decodeAppMessage(incoming.payload)) as unknown as Record<string, unknown>;
    } catch (error) {
      console.warn("message", messageId, "carries an unreadable app message; dropped", error);
      return;
    }
    await this.applyAppMessage(conversationId, messageId, author, app);
    await this.ensureConversationKnown(conversationId);
    this.notify();
  }

  /** Apply a decrypted application message to the local store. */
  private async applyAppMessage(
    conversationId: string,
    messageId: string,
    sender: string,
    app: Record<string, unknown>,
  ): Promise<void> {
    const type = app["type"];
    const existing = await getMessage(conversationId, messageId);
    await this.persist();
    if (type === "text" || type === "reply") {
      const text = String(app["text"] ?? "");
      if (!existing) {
        await saveMessage({
          conversationId,
          messageId,
          sender,
          text,
          edited: false,
          deleted: false,
          createdAt: Date.now(),
          replyTo: type === "reply" ? String(app["reply_to"] ?? "") : null,
          attachment: null,
          readBy: [],
        });
      }
    } else if (type === "edit") {
      const target = String(app["message_id"] ?? "");
      const message = await getMessage(conversationId, target);
      if (message && message.sender === sender) {
        await saveMessage({ ...message, text: String(app["text"] ?? ""), edited: true });
      }
    } else if (type === "delete") {
      const target = String(app["message_id"] ?? "");
      const message = await getMessage(conversationId, target);
      if (message && message.sender === sender) {
        await saveMessage({ ...message, deleted: true });
      }
    } else if (type === "read") {
      const ids = (app["message_ids"] as string[]) ?? [];
      for (const id of ids) {
        const message = await getMessage(conversationId, id);
        if (message && !message.readBy.includes(sender) && message.sender !== sender) {
          await saveMessage({ ...message, readBy: [...message.readBy, sender] });
        }
      }
    } else if (type === "attachment") {
      // A blob id the server could not have issued is ignored, as the CLI
      // does: it would only ever name a request path the sender chose.
      if (!existing && isBlobId(String(app["blob_id"] ?? ""))) {
        await saveMessage({
          conversationId,
          messageId,
          sender,
          text: null,
          edited: false,
          deleted: false,
          createdAt: Date.now(),
          replyTo: null,
          attachment: {
            blobId: String(app["blob_id"] ?? ""),
            keyB64: String(app["key_b64"] ?? ""),
            nonceB64: String(app["nonce_b64"] ?? ""),
            name: String(app["name"] ?? ""),
            mime: String(app["mime"] ?? ""),
            size: Number(app["size"] ?? 0),
            sha256: String(app["sha256"] ?? ""),
          },
          readBy: [],
        });
      }
    }
  }

  /** Base64 of an attachment's bytes for data-URL downloads. */
  static toBase64(bytes: Uint8Array): string {
    return toBase64(bytes);
  }

  private async noteRoster(conversationId: string, text: string): Promise<void> {
    await saveNote(conversationId, text);
  }

  private async noteRosterDiff(
    conversationId: string,
    before: string[],
    after: string[],
  ): Promise<void> {
    for (const identity of after) {
      if (!before.includes(identity)) {
        await this.noteRoster(conversationId, `${identity} joined this conversation`);
      }
    }
    for (const identity of before) {
      if (!after.includes(identity)) {
        await this.noteRoster(conversationId, `${identity} left this conversation`);
      }
    }
  }
}

/** Add a note of this client's own to a conversation. */
async function saveNote(conversationId: string, text: string): Promise<void> {
  await saveMessage({
    conversationId,
    messageId: `${LOCAL_NOTE}${text}`,
    sender: "thrum",
    text,
    edited: false,
    deleted: false,
    createdAt: Date.now(),
    replyTo: null,
    attachment: null,
    readBy: [],
  });
}

/** Keep the server's view of a conversation for the screens, and note when
 * someone else runs it than before (decisions 0010 and 0030). */
async function storeConversation(info: ConversationInfo): Promise<void> {
  const before = (await loadConversations()).find((entry) => entry.id === info.id);
  if (before?.admin && info.admin && before.admin !== info.admin) {
    await saveNote(info.id, `${info.admin} is the admin now`);
  }
  await saveConversation({
    id: info.id,
    members: info.members,
    name: info.name ?? null,
    admin: info.admin ?? "",
    lastChangeBy: info.last_commit_by ?? null,
    pending: info.pending ?? [],
  });
}

async function loadTrusted(): Promise<Set<string>> {
  const raw = await loadMeta("trusted-devices");
  if (!raw) return new Set();
  try {
    return new Set(JSON.parse(raw) as string[]);
  } catch {
    return new Set();
  }
}

async function saveTrusted(trusted: Set<string>): Promise<void> {
  await saveMeta("trusted-devices", JSON.stringify([...trusted]));
}

async function loadKnown(conversationId: string): Promise<Set<string>> {
  const raw = await loadMeta("known-accounts");
  if (!raw) return new Set();
  try {
    const parsed = JSON.parse(raw) as Record<string, string[]>;
    return new Set(parsed[conversationId] ?? []);
  } catch {
    return new Set();
  }
}

async function saveKnown(conversationId: string, names: Set<string>): Promise<void> {
  const raw = await loadMeta("known-accounts");
  let known: Record<string, string[]> = {};
  if (raw) {
    try {
      known = JSON.parse(raw) as Record<string, string[]>;
    } catch {
      known = {};
    }
  }
  if (names.size === 0) delete known[conversationId];
  else known[conversationId] = [...names];
  await saveMeta("known-accounts", JSON.stringify(known));
}

async function savePending(conversationId: string, identities: string[]): Promise<void> {
  const raw = await loadMeta("pending-devices");
  let pending: Record<string, string[]> = {};
  if (raw) {
    try {
      pending = JSON.parse(raw) as Record<string, string[]>;
    } catch {
      pending = {};
    }
  }
  if (identities.length === 0) delete pending[conversationId];
  else pending[conversationId] = identities;
  await saveMeta("pending-devices", JSON.stringify(pending));
}

/** Accounts this browser has introduced in any conversation. */
async function loadKnownAnywhere(): Promise<Set<string>> {
  const raw = await loadMeta("known-accounts");
  if (!raw) return new Set();
  try {
    const parsed = JSON.parse(raw) as Record<string, string[]>;
    return new Set(Object.values(parsed).flat());
  } catch {
    return new Set();
  }
}

/** Device identity → the signature key (base64) first seen for it. */
async function loadPins(): Promise<Record<string, string>> {
  const raw = await loadMeta("pinned-keys");
  if (!raw) return {};
  try {
    return JSON.parse(raw) as Record<string, string>;
  } catch {
    return {};
  }
}

async function savePins(pins: Record<string, string>): Promise<void> {
  await saveMeta("pinned-keys", JSON.stringify(pins));
}

/**
 * Hold every listed device in a roster to the key this browser pinned for
 * it, whatever key the server reports. Returns the identities whose key
 * the server now reports differently.
 */
async function applyPins(
  accounts: Record<string, Record<string, string | null>>,
): Promise<Set<string>> {
  const pins = await loadPins();
  const changed = new Set<string>();
  for (const [username, devices] of Object.entries(accounts)) {
    for (const [deviceId, reported] of Object.entries(devices)) {
      const identity = `${username}#${deviceId}`;
      const pinned = pins[identity];
      if (!pinned) continue;
      if (reported !== null && reported !== pinned) {
        console.warn("the server reports a new signature key for", identity);
        changed.add(identity);
      }
      devices[deviceId] = pinned;
    }
  }
  return changed;
}
