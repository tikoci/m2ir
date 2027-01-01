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

type Row = Record<string, string>;
/**
 * The rows a leg added to one menu. A row is ours by the id its reply gave, and
 * no longer once we removed it. Only for an add whose reply was lost do the
 * settings decide, all of them, defaults too.
 */
export class AddedRows {
	private readonly ids = new Set<string>();
	private readonly unanswered = new Set<Row>();

	/** `row` is what the new row will read back as; `put` returns the reply. */
	async add(row: Row, put: () => Promise<unknown>): Promise<string> {
		this.unanswered.add(row);
		const id = String(((await put()) as Row)[".id"]);
		this.unanswered.delete(row);
		this.ids.add(id);
		return id;
	}
	removed(id: string): void {
		this.ids.delete(id);
	}
	readonly ours = (row: Row): boolean =>
		this.ids.has(row[".id"] ?? "") ||
		[...this.unanswered].some((asked) =>
			Object.entries(asked).every(([k, v]) => row[k] === v),
		);
}

/**
 * Remove the static rows of `path` that the leg made: `ours` tells them by what
 * it asked for, and `known` has the ids from before it. For menus where a row
 * cannot carry a name; one whose reply was lost is found too.
 */
export async function removeNewRows(
	router: Rest,
	path: string,
	known: ReadonlySet<string>,
	ours: (row: Row) => boolean,
): Promise<void> {
	const failures: unknown[] = [];
	for (const id of await newRows(router, path, known, ours))
		try {
			await router.rest("DELETE", `${path}/${id}`);
		} catch (e) {
			failures.push(e);
		}
	const left = await newRows(router, path, known, ours);
	if (left.length > 0)
		throw new AggregateError(
			failures,
			`cleanup: ${left.length} new rows of ${path} left`,
		);
}
async function newRows(
	router: Rest,
	path: string,
	known: ReadonlySet<string>,
	ours: (row: Row) => boolean,
): Promise<string[]> {
	const rows = (await router.rest("GET", path)) as Row[];
	return rows
		.filter(
			(r) => r["dynamic"] !== "true" && !known.has(r[".id"] ?? "") && ours(r),
		)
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

/** Steps that put a router back, run last first. */
export class UndoStack {
	private steps: Array<() => Promise<unknown>> = [];
	push(step: () => Promise<unknown>): void {
		this.steps.push(step);
	}
	/** run(), and again for the steps that failed, until none does. */
	async runAgain(times: number, pauseMs: number): Promise<void> {
		for (let left = times - 1; ; left--)
			try {
				return await this.run();
			} catch (e) {
				if (left <= 0) throw e;
				await Bun.sleep(pauseMs);
			}
	}
	/** Every step is tried; one that fails stays for the next call. */
	async run(): Promise<void> {
		const failures: unknown[] = [];
		const failed: typeof this.steps = [];
		for (const step of this.steps.splice(0).reverse())
			try {
				await step();
			} catch (e) {
				failures.push(e);
				failed.unshift(step);
			}
		this.steps.unshift(...failed);
		if (failures.length > 0)
			throw new AggregateError(failures, failures.map(String).join("; "));
	}
}

/**
 * The name of an evidence file. A failed run gets one of its own, so that it
 * never overwrites the evidence of a complete one.
 */
export const evidenceName = (name: string, failure: unknown) =>
	failure ? `failed-${name}` : name;
