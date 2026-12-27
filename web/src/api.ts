/// The server's JSON API, mirroring the CLI client (`crates/cli/src/api.rs`).
/// Every request carries the session token; errors surface as `ApiError`
/// with the server's stable error code.

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string) {
    super(`server said ${status}: ${code}`);
    this.status = status;
    this.code = code;
  }
}

export interface ConversationInfo {
  id: string;
  members: string[];
  name?: string | null;
  epoch?: number | null;
  rejoin?: string[];
  /** Username of the admin. */
  admin?: string;
  /** Who sent the last commit the server took. */
  last_commit_by?: string | null;
  /** People asked to join who have not answered; only the admin sees them. */
  pending?: string[];
}

/** Someone new asks the user to join a conversation (decision 0026). */
export interface JoinRequest {
  conversation_id: string;
  /** Username of the person who asks. */
  from: string;
  /** How many members the conversation has now. */
  members: number;
}

export interface Session {
  server: string;
  username: string;
  token: string;
  device_id: string;
}

export class Api {
  readonly server: string;
  private token: string | null = null;

  constructor(server: string) {
    this.server = server.replace(/\/$/, "");
  }

  setToken(token: string | null) {
    this.token = token;
  }

  private async call(
    method: string,
    path: string,
    options: { body?: BodyInit; json?: unknown; headers?: Record<string, string> } = {},
  ): Promise<Response> {
    const headers: Record<string, string> = { ...options.headers };
    if (this.token) headers["authorization"] = `Bearer ${this.token}`;
    if (options.json !== undefined) headers["content-type"] = "application/json";
    let response: Response;
    try {
      response = await fetch(`${this.server}${path}`, {
        method,
        headers,
        body: options.json !== undefined ? JSON.stringify(options.json) : options.body,
      });
    } catch (error) {
      throw new ApiError(0, `request failed: ${String(error)}`);
    }
    return response;
  }

  private async expectOk(response: Response): Promise<Response> {
    if (response.ok) return response;
    let code = "unknown";
    try {
      const body = (await response.json()) as { error?: string };
      if (body.error) code = body.error;
    } catch {
      // keep the fallback code
    }
    throw new ApiError(response.status, code);
  }

  private async expectJson<T>(response: Response): Promise<T> {
    await this.expectOk(response);
    return (await response.json()) as T;
  }

  async register(username: string, password: string): Promise<void> {
    await this.expectOk(
      await this.call("POST", "/v1/accounts", { json: { username, password } }),
    );
  }

  async login(username: string, password: string, deviceLabel: string): Promise<Session> {
    const body = await this.expectJson<{
      username: string;
      token: string;
      device_id: string;
    }>(
      await this.call("POST", "/v1/sessions", {
        json: { username, password, device_label: deviceLabel },
      }),
    );
    return { server: this.server, username: body.username, token: body.token, device_id: body.device_id };
  }

  async logout(): Promise<void> {
    await this.expectOk(await this.call("DELETE", "/v1/sessions/current"));
  }

  /** Everything the server knows about the caller, as a JSON document (decision 0010). */
  async exportAccount(): Promise<Blob> {
    const response = await this.expectOk(await this.call("GET", "/v1/account/export"));
    try {
      return await response.blob();
    } catch (error) {
      // The server streams the document; it broke off part way.
      throw new ApiError(0, `the download broke off: ${String(error)}`);
    }
  }

  /** Delete the caller's account for good. The server checks the password again. */
  async deleteAccount(password: string): Promise<void> {
    await this.expectOk(await this.call("DELETE", "/v1/account", { json: { password } }));
  }

  async listDevices(): Promise<{ id: string; label: string; created_at: number; active: boolean }[]> {
    const body = await this.expectJson<
      { id: string; label: string; created_at: number; active: boolean }[]
    >(await this.call("GET", "/v1/devices"));
    return body ?? [];
  }

  async revokeDevice(deviceId: string): Promise<void> {
    await this.expectOk(await this.call("DELETE", `/v1/devices/${encodeURIComponent(deviceId)}`));
  }

  async uploadKeyPackage(bytes: Uint8Array, lastResort = false): Promise<void> {
    const headers: Record<string, string> = { "content-type": "application/octet-stream" };
    if (lastResort) headers["x-thrum-key-package-role"] = "last-resort";
    await this.expectOk(
      await this.call("POST", "/v1/key-packages", {
        body: bytes as unknown as BodyInit,
        headers,
      }),
    );
  }

  /** The key packages the server holds for this device (content base64). */
  async ownKeyPackages(): Promise<{ id: string; content: string }[]> {
    const body = await this.expectJson<{ packages: { id: string; content: string }[] }>(
      await this.call("GET", "/v1/key-packages"),
    );
    return body.packages ?? [];
  }

  /** Withdraw one of this device's stored key packages; one already gone is fine. */
  async deleteKeyPackage(id: string): Promise<void> {
    const response = await this.call("DELETE", `/v1/key-packages/${encodeURIComponent(id)}`);
    if (response.status === 404) return;
    await this.expectOk(response);
  }

  async keyPackageStock(): Promise<{ count: number; lastResort: boolean }> {
    const body = await this.expectJson<{ count: number; last_resort?: boolean }>(
      await this.call("GET", "/v1/key-packages/count"),
    );
    return { count: body.count, lastResort: body.last_resort === true };
  }

  async activeDevices(username: string): Promise<string[]> {
    return Object.keys(await this.activeDevicesWithKeys(username));
  }

  /**
   * The account's active device ids, each with the signature key the
   * server bound to it (base64), or null while the device has not uploaded
   * a key package yet.
   */
  async activeDevicesWithKeys(username: string): Promise<Record<string, string | null>> {
    const body = await this.expectJson<{
      devices: string[];
      signature_keys?: Record<string, string | null>;
    }>(await this.call("GET", `/v1/users/${encodeURIComponent(username)}/devices`));
    const keys = body.signature_keys ?? {};
    const devices: Record<string, string | null> = {};
    for (const device of body.devices ?? []) devices[device] = keys[device] ?? null;
    return devices;
  }

  async serverInfo(): Promise<{ sourceUrl: string }> {
    const body = await this.expectJson<{ source_url?: string }>(await this.call("GET", "/v1/meta"));
    return { sourceUrl: body.source_url ?? "" };
  }

  async devicesWithKeyPackages(username: string): Promise<string[]> {
    const body = await this.expectJson<{ devices: string[] }>(
      await this.call("GET", `/v1/users/${encodeURIComponent(username)}/key-package-devices`),
    );
    return body.devices ?? [];
  }

  async fetchKeyPackage(deviceId: string): Promise<Uint8Array | null> {
    const response = await this.call(
      "GET",
      `/v1/devices/${encodeURIComponent(deviceId)}/key-package`,
    );
    if (response.status === 404) return null;
    await this.expectOk(response);
    return new Uint8Array(await response.arrayBuffer());
  }

  /** People the caller is new to are asked first and are in `pending`. */
  async createConversation(members: string[], name?: string): Promise<ConversationInfo> {
    const body = await this.expectJson<ConversationInfo>(
      await this.call("POST", "/v1/conversations", { json: name ? { members, name } : { members } }),
    );
    return body;
  }

  /**
   * The caller's conversations. `epoch` is the group epoch after the last
   * commit the server took (decision 0018), and `rejoin` the devices of
   * members that asked to be welcomed again (decision 0020).
   */
  async listConversations(): Promise<ConversationInfo[]> {
    const body = await this.expectJson<ConversationInfo[]>(
      await this.call("GET", "/v1/conversations"),
    );
    return body ?? [];
  }

  /**
   * Send a commit built in epoch `epoch` (decision 0018). Returns the
   * message id, or null when another commit already took the epoch. The
   * server answers a resend of the last commit it took with that commit's
   * id. `rejoined` lists devices the commit welcomes back, and `welcome` is
   * the payload for the devices it adds: the server stores both or neither
   * (decision 0025).
   */
  async sendCommit(
    conversationId: string,
    payload: Uint8Array,
    welcome: Uint8Array | null,
    epoch: number,
    rejoined: string[],
  ): Promise<string | null> {
    const query = new URLSearchParams({ commit_epoch: String(epoch) });
    if (rejoined.length > 0) query.set("rejoined", rejoined.join(","));
    if (welcome === null) return await this.sendOrdered(conversationId, payload, query);
    query.set("welcome", String(welcome.length));
    const both = new Uint8Array(payload.length + welcome.length);
    both.set(payload);
    both.set(welcome, payload.length);
    return await this.sendOrdered(conversationId, both, query);
  }

  /**
   * Send an application message encrypted in `epoch`; returns its id, or
   * null when a commit already took that epoch (decision 0024).
   */
  async sendInEpoch(
    conversationId: string,
    payload: Uint8Array,
    epoch: number,
  ): Promise<string | null> {
    return await this.sendOrdered(
      conversationId,
      payload,
      new URLSearchParams({ epoch: String(epoch) }),
    );
  }

  /** Send a payload the server orders by epoch; null for `409 stale_epoch`. */
  private async sendOrdered(
    conversationId: string,
    payload: Uint8Array,
    query: URLSearchParams,
  ): Promise<string | null> {
    const response = await this.call(
      "POST",
      `/v1/conversations/${encodeURIComponent(conversationId)}/messages?${query}`,
      {
        body: payload as unknown as BodyInit,
        headers: { "content-type": "application/octet-stream" },
      },
    );
    if (response.status === 409) return null;
    const body = await this.expectJson<{ id: string }>(response);
    return body.id;
  }

  /** Ask to be welcomed into a conversation again (decision 0020). */
  async requestRejoin(conversationId: string): Promise<void> {
    await this.expectOk(
      await this.call("POST", `/v1/conversations/${encodeURIComponent(conversationId)}/rejoin`),
    );
  }

  /** People the caller is new to are asked first and are in `pending`. */
  async addMembers(conversationId: string, members: string[]): Promise<ConversationInfo> {
    return await this.expectJson<ConversationInfo>(
      await this.call("POST", `/v1/conversations/${encodeURIComponent(conversationId)}/members`, {
        json: { members },
      }),
    );
  }

  /** Make another member the admin, who alone can give the role back. */
  async handOver(conversationId: string, username: string): Promise<void> {
    await this.expectOk(
      await this.call("PUT", `/v1/conversations/${encodeURIComponent(conversationId)}/admin`, {
        json: { username },
      }),
    );
  }

  /** The requests to join a conversation that wait for the caller. */
  async requests(): Promise<JoinRequest[]> {
    return await this.expectJson<JoinRequest[]>(await this.call("GET", "/v1/requests"));
  }

  async acceptRequest(conversationId: string): Promise<ConversationInfo> {
    return await this.expectJson<ConversationInfo>(
      await this.call("POST", `/v1/requests/${encodeURIComponent(conversationId)}/accept`),
    );
  }

  /** Turn a request down. Nobody is told. */
  async declineRequest(conversationId: string): Promise<void> {
    await this.expectOk(
      await this.call("POST", `/v1/requests/${encodeURIComponent(conversationId)}/decline`),
    );
  }

  async removeMember(conversationId: string, username: string): Promise<void> {
    await this.expectOk(
      await this.call(
        "DELETE",
        `/v1/conversations/${encodeURIComponent(conversationId)}/members/${encodeURIComponent(username)}`,
      ),
    );
  }

  async renameConversation(conversationId: string, name: string): Promise<void> {
    await this.expectOk(
      await this.call("PATCH", `/v1/conversations/${encodeURIComponent(conversationId)}/name`, {
        json: { name },
      }),
    );
  }

  async sendMessage(conversationId: string, payload: Uint8Array): Promise<string> {
    const body = await this.expectJson<{ id: string }>(
      await this.call("POST", `/v1/conversations/${encodeURIComponent(conversationId)}/messages`, {
        body: payload as unknown as BodyInit,
        headers: { "content-type": "application/octet-stream" },
      }),
    );
    return body.id;
  }

  async createInvite(conversationId: string): Promise<string> {
    const body = await this.expectJson<{ token: string }>(
      await this.call("POST", `/v1/conversations/${encodeURIComponent(conversationId)}/invites`, {
        json: {},
      }),
    );
    return body.token;
  }

  async revokeInvite(conversationId: string, inviteToken: string): Promise<void> {
    await this.expectOk(
      await this.call(
        "POST",
        `/v1/conversations/${encodeURIComponent(conversationId)}/invites/revoke`,
        { json: { token: inviteToken } },
      ),
    );
  }

  async redeemInvite(inviteToken: string): Promise<{ id: string; members: string[] }> {
    return await this.expectJson<{ id: string; members: string[] }>(
      await this.call("POST", "/v1/invites/redeem", { json: { token: inviteToken } }),
    );
  }

  /** The usernames the caller blocks. */
  async blocks(): Promise<string[]> {
    const body = await this.expectJson<{ username: string }[]>(await this.call("GET", "/v1/blocks"));
    return body.map((entry) => entry.username);
  }

  async block(username: string): Promise<void> {
    await this.expectOk(
      await this.call("POST", "/v1/blocks", { json: { username } }),
    );
  }

  async unblock(username: string): Promise<void> {
    await this.expectOk(await this.call("DELETE", `/v1/blocks/${encodeURIComponent(username)}`));
  }

  async uploadBlob(blobId: string, bytes: Uint8Array): Promise<void> {
    await this.expectOk(
      await this.call("POST", "/v1/blobs", {
        body: bytes as unknown as BodyInit,
        headers: {
          "content-type": "application/octet-stream",
          "x-thrum-blob-id": blobId,
        },
      }),
    );
  }

  async fetchBlob(blobId: string): Promise<Uint8Array | null> {
    const response = await this.call("GET", `/v1/blobs/${encodeURIComponent(blobId)}`);
    if (response.status === 404) return null;
    await this.expectOk(response);
    return new Uint8Array(await response.arrayBuffer());
  }
}
