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
export async function requireNoRows(router: Rest, list: string): Promise<void> {
	const left = await rowsOf(router, list);
	if (left.length > 0)
		throw new Error(`cleanup: ${left.length} rows of ${list} left`);
}

/** Remove what is left of `list` and check. Returns the number removed. */
export async function removeRows(router: Rest, list: string): Promise<number> {
	const ids = await rowsOf(router, list);
	for (const id of ids) await router.rest("DELETE", `${PATH}/${id}`);
	await requireNoRows(router, list);
	return ids.length;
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
