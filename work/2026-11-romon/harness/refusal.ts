/**
 * An agent refuses a path through a link that is not this session's at once,
 * with ERROR_BRKPATH, but without the request's id (W2, foreign-link.ts). Only
 * the path tells which request it answers. Used live (relay.ts) and on
 * transcripts (make-fixtures.ts), so it needs nothing but decoded entries.
 */
const [REQID, CMD, FROM] = ["0xff0006", "0xff0007", "0xff0002"];
const [STATUS, ERRNO] = ["0xff0004", "0xff0008"];
const [STATUS_ERROR, ERROR_BRKPATH] = [2, 0xfe0002];
const RELAY = 2;

export function isLinkRefusal(
	entries: ReadonlyArray<{ key: string; value: unknown }>,
	to: readonly number[],
): boolean {
	const get = (key: string) => entries.find((e) => e.key === key)?.value;
	const from = get(FROM);
	return (
		to[0] === RELAY &&
		to.length > 2 &&
		get(REQID) === undefined &&
		get(CMD) === undefined &&
		get(STATUS) === STATUS_ERROR &&
		get(ERRNO) === ERROR_BRKPATH &&
		Array.isArray(from) &&
		from.length === to.length &&
		to.every((x, i) => x === from[i])
	);
}
