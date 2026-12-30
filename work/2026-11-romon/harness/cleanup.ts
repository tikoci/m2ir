/**
 * Leave a lab router as it was, also when a leg fails half way.
 *
 * A leg gives every address-list row it adds one list name of its own. Rows
 * are then found by that name on the router, not by the ids a reply gave, so
 * an add whose reply was lost is removed too. Check ownership before calling.
 */
import type { Router } from "./lab-setup.ts";

type Rest = Pick<Router, "rest">;
const PATH = "/ip/firewall/address-list";

async function rowsOf(router: Rest, list: string): Promise<string[]> {
	const rows = (await router.rest("GET", PATH)) as Record<string, string>[];
	return rows.filter((r) => r["list"] === list).map((r) => r[".id"] ?? "");
}

/** The leg's stop condition: throws while a row of `list` is there. */
export async function requireNoRows(
	router: Rest,
	list: string,
	cause?: unknown,
): Promise<void> {
	const left = await rowsOf(router, list);
	if (left.length > 0)
		throw new Error(
			`cleanup: ${left.length} rows of ${list} left${cause instanceof Error ? `, ${cause.message}` : ""}`,
			{ cause },
		);
}

/**
 * Remove what is left of `list`. Every row is tried, whatever happens to the
 * others; the list read back afterwards decides. Returns the number removed.
 */
export async function removeRows(router: Rest, list: string): Promise<number> {
	const ids = await rowsOf(router, list);
	const failures: unknown[] = [];
	await inFlight(ids, 10, async (id) => {
		try {
			await router.rest("DELETE", `${PATH}/${id}`);
		} catch (e) {
			failures.push(e);
		}
	});
	const cause =
		failures.length > 0
			? new AggregateError(failures, `${failures.length} removals failed`)
			: undefined;
	await requireNoRows(router, list, cause);
	return ids.length;
}

/**
 * Remove the static rows of `path` whose ids are not in `known`, the ids read
 * before the leg. For menus without a name of the leg's own; a row whose reply
 * was lost is found too. Returns the number removed.
 */
export async function removeNewRows(
	router: Rest,
	path: string,
	known: ReadonlySet<string>,
): Promise<number> {
	const found = await newRows(router, path, known);
	const failures: unknown[] = [];
	for (const id of found)
		try {
			await router.rest("DELETE", `${path}/${id}`);
		} catch (e) {
			failures.push(e);
		}
	const left = await newRows(router, path, known);
	if (left.length > 0)
		throw new AggregateError(
			failures,
			`cleanup: ${left.length} new rows of ${path} left`,
		);
	return found.length;
}
async function newRows(
	router: Rest,
	path: string,
	known: ReadonlySet<string>,
): Promise<string[]> {
	const rows = (await router.rest("GET", path)) as Record<string, string>[];
	return rows
		.filter((r) => r["dynamic"] !== "true" && !known.has(r[".id"] ?? ""))
		.map((r) => r[".id"] ?? "");
}

/**
 * Run `task` on every item, `width` at a time. After a failure no new item is
 * started, and the failure is thrown only when the running ones have ended, so
 * that cleanup does not race with them.
 */
export async function inFlight<T, R>(
	items: readonly T[],
	width: number,
	task: (item: T) => Promise<R>,
): Promise<R[]> {
	const out: R[] = [];
	const queue = [...items];
	const failures: unknown[] = [];
	await Promise.all(
		Array.from({ length: width }, async () => {
			while (queue.length > 0 && failures.length === 0)
				try {
					out.push(await task(queue.shift() as T));
				} catch (e) {
					failures.push(e);
				}
		}),
	);
	if (failures.length > 0) throw failures[0];
	return out;
}

/**
 * Run `body`, then every step of `cleanup` in order, whatever fails. One
 * failure is thrown as it is, several as an AggregateError with the body's
 * first.
 */
export async function withCleanup(
	body: () => Promise<void>,
	cleanup: Array<(failure: unknown) => unknown>,
): Promise<void> {
	const failures: unknown[] = [];
	try {
		await body();
	} catch (e) {
		failures.push(e);
	}
	for (const step of cleanup)
		try {
			await step(failures[0]);
		} catch (e) {
			failures.push(e);
		}
	if (failures.length === 1) throw failures[0];
	if (failures.length > 1)
		throw new AggregateError(failures, failures.map(String).join("; "));
}

/**
 * The name of an evidence file. A failed run gets one of its own, so that it
 * never overwrites the evidence of a complete one.
 */
export const evidenceName = (name: string, failure: unknown) =>
	failure ? `failed-${name}` : name;
