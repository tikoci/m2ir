import { describe, expect, test } from "bun:test";
import { removeRows, requireNoRows, withCleanup } from "../cleanup.ts";

/** An address list; `stuck` ids survive a DELETE. */
function fakeRouter(rows: Record<string, string>[], stuck: string[] = []) {
	return {
		rows,
		async rest(method: string, path: string) {
			if (method === "GET") return [...rows];
			const id = path.split("/").at(-1) ?? "";
			const at = rows.findIndex((r) => r[".id"] === id);
			if (!stuck.includes(id)) rows.splice(at, 1);
			return null;
		},
	};
}
const rows = () => [
	{ ".id": "*1", list: "mine" },
	{ ".id": "*2", list: "other" },
	{ ".id": "*3", list: "mine" },
];

describe("rows", () => {
	test("only the leg's own list is removed", async () => {
		const r = fakeRouter(rows());
		expect(await removeRows(r, "mine")).toBe(2);
		expect(r.rows).toEqual([{ ".id": "*2", list: "other" }]);
		expect(await removeRows(r, "mine")).toBe(0);
	});

	test("a row that stays is an error", async () => {
		const r = fakeRouter(rows(), ["*3"]);
		expect(removeRows(r, "mine")).rejects.toThrow("1 rows of mine left");
		expect(requireNoRows(fakeRouter(rows()), "mine")).rejects.toThrow("2 rows");
	});
});

describe("withCleanup", () => {
	const fail = (what: string) => async () => {
		throw new Error(what);
	};

	test("every step runs after a failure, and the failure is thrown", async () => {
		const ran: string[] = [];
		const run = withCleanup(fail("read"), [
			(e) => ran.push(`rows after ${e}`),
			() => ran.push("sessions"),
		]);
		expect(run).rejects.toThrow("read");
		await run.catch(() => {});
		expect(ran).toEqual(["rows after Error: read", "sessions"]);
	});

	test("a failed step does not hide the first failure or skip the next step", async () => {
		const ran: string[] = [];
		const run = withCleanup(fail("read"), [
			fail("rows"),
			() => ran.push("sessions"),
		]);
		expect(run).rejects.toThrow("Error: read; Error: rows");
		await run.catch(() => {});
		expect(ran).toEqual(["sessions"]);
	});

	test("cleanup runs after success, and its failure counts", async () => {
		await withCleanup(async () => {}, [() => {}]);
		expect(withCleanup(async () => {}, [fail("rows")])).rejects.toThrow("rows");
	});
});
