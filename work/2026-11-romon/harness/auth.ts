// cspell:ignore hmac
/**
 * RoMON message authentication, as the 7.25.3 binary reads (candidates.yaml
 * O-flag-authenticated, O-sequence, O-hmac) and R3 confirmed: byte 15 is 1 in a
 * hashed frame, 18-25 hold a u64 sequence, 26-41 the HMAC-MD5 of
 * the whole Ethernet frame with those 16 bytes zero, keyed by the secret.
 */
import { createHmac } from "node:crypto";

const [FLAGS, SEQUENCE, HMAC, HMAC_END] = [15, 18, 26, 42];
const HASHED = 1;

export function frameHmac(frame: Uint8Array, secret: string): Buffer {
	const b = Buffer.from(frame);
	b.fill(0, HMAC, HMAC_END);
	return createHmac("md5", secret).update(b).digest();
}

export interface FrameAuth {
	hashed: boolean;
	sequence: bigint;
	/** Name of the secret that verifies; "zero" for an empty field. */
	key: string;
}

export function readAuth(
	frame: Uint8Array,
	secrets: Readonly<Record<string, string>>,
): FrameAuth {
	const b = Buffer.from(frame);
	if (b.length < HMAC_END) throw new Error(`auth: ${b.length} B, no header`);
	const mac = b.subarray(HMAC, HMAC_END);
	const key = mac.every((x) => x === 0)
		? "zero"
		: (Object.entries(secrets).find(([, s]) =>
				frameHmac(b, s).equals(mac),
			)?.[0] ?? "no known secret");
	return {
		hashed: ((b[FLAGS] ?? 0) & HASHED) !== 0,
		sequence: b.readBigUInt64BE(SEQUENCE),
		key,
	};
}

/** The frame with this sequence, hashed with this secret. */
export function seal(
	frame: Uint8Array,
	sequence: bigint,
	secret: string,
): Buffer {
	const b = Buffer.from(frame);
	b[FLAGS] = (b[FLAGS] ?? 0) | HASHED;
	b.writeBigUInt64BE(sequence, SEQUENCE);
	frameHmac(b, secret).copy(b, HMAC);
	return b;
}
