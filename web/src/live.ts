/// The live WebSocket connection: authenticates, delivers incoming frames
/// to the session, and acks them. Reconnects with a short backoff.

import type { CryptoSession } from "./session";

/** One socket's place in the server's stream. */
interface Stream {
  socket: WebSocket;
  /** The server has sent the queue it held; what comes after it is live. */
  live: boolean;
  /** A message could not be applied, so nothing after it may be. */
  stopped: boolean;
}

export class LiveConnection {
  private socket: WebSocket | null = null;
  private closed = false;
  private reconnectDelayMs = 1000;
  private onChange: (connected: boolean) => void;
  /**
   * Frames are handled strictly one at a time, in arrival order. Two
   * reasons: the server may deliver the same message both live and from
   * the catch-up queue (clients deduplicate by message id, which only
   * works when handling is serialized), and MLS state must see the
   * welcome before the commit and the application messages that follow.
   */
  private processing: Promise<void> = Promise.resolve();
  /**
   * Whether the current connection has applied the queue the server held
   * when it authenticated: the server's `caught_up` frame was reached in
   * the processing chain, so every frame before it has been handled.
   */
  private drained = false;
  /** When the current socket opened (`Date.now()`); the server reads the
   * queue it sends after this, once the socket authenticates. */
  private openedAt = 0;

  constructor(
    private readonly session: CryptoSession,
    onChange: (connected: boolean) => void,
  ) {
    this.session = session;
    this.onChange = onChange;
  }

  /** Open (or re-open) the WebSocket and pump frames until closed. */
  start(): void {
    this.closed = false;
    this.connect();
  }

  /**
   * Resolves once a connection opened at or after `since` (a `Date.now()`
   * value) has applied the server's queue for this device: its
   * `caught_up` frame has been reached and every frame before it handled.
   * Every message the server stored before `since` was in that queue or
   * came before it. A connection opened earlier is replaced by a new one
   * first. While the socket is connecting it keeps waiting, and it throws
   * after `timeoutMs`, so callers never act on a queue that was not applied.
   */
  async catchUp(since: number, timeoutMs = 20_000): Promise<void> {
    if (this.closed) throw new Error("not connected to the server");
    const socket = this.socket;
    if (socket && socket.readyState === WebSocket.OPEN && this.openedAt < since) {
      this.replace();
    }
    const giveUpAt = Date.now() + timeoutMs;
    while (!this.closed && Date.now() < giveUpAt) {
      const current = this.socket;
      if (
        this.drained &&
        current &&
        current.readyState === WebSocket.OPEN &&
        this.openedAt >= since
      ) {
        await this.processing;
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error("could not catch up with the server; try again");
  }

  /**
   * Resolves once the current connection has applied the queue the server
   * held when it connected; throws after `timeoutMs`.
   */
  caughtUp(timeoutMs = 20_000): Promise<void> {
    return this.catchUp(0, timeoutMs);
  }

  /** Drop the current socket and open a new one at once. */
  private replace(): void {
    const old = this.socket;
    this.socket = null;
    this.drained = false;
    if (old) {
      old.onclose = null;
      old.close();
    }
    this.connect();
  }

  /**
   * Close the connection for good. Resolves once the frame being applied is
   * done, so that nothing is written after it; the ones behind it are left
   * queued.
   */
  async stop(): Promise<void> {
    this.closed = true;
    this.socket?.close();
    this.socket = null;
    this.onChange(false);
    await this.processing;
  }

  private connect(): void {
    if (this.closed) return;
    const session = this.session.current;
    if (!session) return;
    const url = new URL(session.server.replace(/^http/, "ws"));
    url.pathname = "/v1/ws";
    const socket = new WebSocket(url);
    this.socket = socket;
    socket.onopen = () => {
      this.openedAt = Date.now();
      this.drained = false;
      this.onChange(true);
      socket.send(this.session.authFrame());
    };
    const stream: Stream = { socket, live: false, stopped: false };
    socket.onmessage = (event) => {
      if (typeof event.data !== "string") return;
      const text = event.data;
      this.processing = this.processing.then(() => this.deliver(stream, text));
    };
    socket.onclose = () => {
      if (this.socket === socket) {
        this.socket = null;
        this.drained = false;
      }
      this.onChange(false);
      if (!this.closed) {
        setTimeout(() => this.connect(), this.reconnectDelayMs);
        this.reconnectDelayMs = Math.min(this.reconnectDelayMs * 2, 15000);
      }
    };
    socket.onerror = () => {
      socket.close();
    };
  }

  /**
   * Handle one frame: apply it, then ack it. A message that could not be
   * applied yet is left un-acked and ends the connection, as in the CLI:
   * what follows it may need it, and the next connection starts with the
   * server's queue, in order. This method never rejects: the processing
   * chain must keep flowing for later connections.
   */
  private async deliver(from: Stream, text: string): Promise<void> {
    if (from.stopped || this.closed) return;
    if (isCaughtUp(text)) {
      from.live = true;
      if (this.socket === from.socket) this.drained = true;
      // Only now, so that a message that keeps failing is not tried
      // again every second.
      this.reconnectDelayMs = 1000;
      return;
    }
    try {
      const ackId = await this.session.handleServerFrame(text, from.live);
      const socket = this.socket;
      if (ackId && socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ type: "ack", message_id: ackId }));
      }
    } catch (error) {
      console.warn("message left queued", error);
      from.stopped = true;
      from.socket.close();
    }
  }
}

/** Whether a server frame is the `caught_up` marker that ends the queue. */
function isCaughtUp(text: string): boolean {
  try {
    return (JSON.parse(text) as { type?: unknown }).type === "caught_up";
  } catch {
    return false;
  }
}
