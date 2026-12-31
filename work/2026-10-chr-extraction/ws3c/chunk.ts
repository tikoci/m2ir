// WS-3C: WinBox chunked transport framing + streaming TCP reader.
// See profiles/winbox-ipc/transport.yaml: each chunk is
// [len:u1][tag:u1][payload:len], first chunk carries the message tag
// (0x01/0x06), continuations use 0xFF. A message ends with a chunk under
// 0xFF, or at the length its first two bytes announce: the router sends no
// empty chunk after a last one that is full. NOT_ANNOUNCED is what that length
// leaves out: the two bytes, and what stands between them and the body.
import { connect, type Socket } from "node:net";

/** Split an assembled payload into wire chunks under the given first tag. */
export function frameMessage(tag: number, payload: Uint8Array): Uint8Array {
	const pieces: Uint8Array[] = [];
	let off = 0;
	let first = true;
	for (;;) {
		const take = Math.min(0xff, payload.length - off);
		const head = new Uint8Array([take, first ? tag : 0xff]);
		pieces.push(head, payload.subarray(off, off + take));
		off += take;
		first = false;
		// An exact multiple of 255 gets a trailing empty chunk here. The
		// router sends none itself, and takes a message with or without.
		if (off >= payload.length && take < 0xff) break;
	}
	const total = pieces.reduce((n, p) => n + p.length, 0);
	const out = new Uint8Array(total);
	let cursor = 0;
	for (const p of pieces) {
		out.set(p, cursor);
		cursor += p.length;
	}
	return out;
}

/** By tag. 0x06 has an IV of 16; 0x05 is from the router's code, not seen. */
const NOT_ANNOUNCED: Record<number, number> = { 1: 2, 5: 12, 6: 18 };

export interface ChunkedMessage {
	tag: number;
	payload: Uint8Array;
}

interface Waiter {
	need: number;
	resolve: () => void;
	reject: (err: Error) => void;
}

/** Buffered reader that reassembles chunked messages from a socket. */
export class ChunkConn {
	private sock: Socket;
	private buf: Uint8Array = new Uint8Array(0);
	private waiter: Waiter | null = null;
	private failed: Error | null = null;
	private closed = false;

	private constructor(sock: Socket) {
		this.sock = sock;
		sock.on("data", (d: Buffer) => {
			const next = new Uint8Array(this.buf.length + d.length);
			next.set(this.buf, 0);
			next.set(d, this.buf.length);
			this.buf = next;
			this.pump();
		});
		sock.on("error", (e: Error) => this.fail(e));
		sock.on("close", () => {
			this.closed = true;
			this.fail(new Error("ws3c: socket closed"));
		});
		sock.on("timeout", () => {
			this.fail(new Error("ws3c: socket timeout"));
			sock.destroy();
		});
	}

	/** Wrap an already connected socket (the server side of a proxy). */
	static fromSocket(sock: Socket): ChunkConn {
		return new ChunkConn(sock);
	}

	static open(
		host: string,
		port: number,
		timeoutMs: number,
		/** Closes the socket when it aborts, connected or not. */
		signal?: AbortSignal,
	): Promise<ChunkConn> {
		return new Promise((resolve, reject) => {
			signal?.throwIfAborted();
			const sock = connect({ host, port });
			sock.setTimeout(timeoutMs);
			sock.once("connect", () => resolve(new ChunkConn(sock)));
			sock.once("error", (e: Error) => reject(e));
			signal?.addEventListener("abort", () => {
				reject(signal.reason);
				sock.destroy(signal.reason);
			});
		});
	}

	private fail(err: Error): void {
		if (this.failed) return;
		this.failed = err;
		if (this.waiter) {
			const w = this.waiter;
			this.waiter = null;
			w.reject(err);
		}
	}

	private pump(): void {
		if (this.waiter && this.buf.length >= this.waiter.need) {
			const w = this.waiter;
			this.waiter = null;
			w.resolve();
		}
	}

	private async readExactly(n: number): Promise<Uint8Array> {
		while (this.buf.length < n) {
			if (this.failed) throw this.failed;
			if (this.closed) throw new Error("ws3c: EOF reading socket");
			await new Promise<void>((resolve, reject) => {
				this.waiter = { need: n, resolve, reject };
			});
		}
		const out = this.buf.subarray(0, n);
		this.buf = this.buf.subarray(n);
		return out;
	}

	/** Read one reassembled message, see the rule at the top. */
	async readMessage(): Promise<ChunkedMessage> {
		const parts: Uint8Array[] = [];
		let tag = 0;
		let first = true;
		let got = 0;
		let announced = Number.POSITIVE_INFINITY;
		for (;;) {
			const head = await this.readExactly(2);
			const len = head[0] ?? 0;
			const t = head[1] ?? 0;
			if (first) {
				// The trailing empty chunk of the message before.
				if (len === 0 && t === 0xff) continue;
				tag = t;
			} else if (t !== 0xff) {
				throw new Error(`ws3c: continuation tag ${t}, want 0xff`);
			}
			const part = await this.readExactly(len);
			// A handshake message has no length in front, but is one short chunk.
			if (first)
				announced =
					(NOT_ANNOUNCED[tag] ?? Number.POSITIVE_INFINITY) +
					(((part[0] ?? 0) << 8) | (part[1] ?? 0));
			first = false;
			parts.push(part);
			got += len;
			if (len < 0xff || got === announced) break;
		}
		const total = parts.reduce((n, p) => n + p.length, 0);
		const payload = new Uint8Array(total);
		let cursor = 0;
		for (const p of parts) {
			payload.set(p, cursor);
			cursor += p.length;
		}
		return { tag, payload };
	}

	async write(bytes: Uint8Array): Promise<void> {
		if (this.failed) throw this.failed;
		await new Promise<void>((resolve, reject) => {
			this.sock.write(bytes, (e?: Error | null) => (e ? reject(e) : resolve()));
		});
	}

	close(): void {
		this.sock.destroy();
	}
}
