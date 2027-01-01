import { describe, expect, test } from "bun:test";
import {
	AddedRows,
	evidenceName,
	inFlight,
	removeNewRows,
	removeRows,
	requireNoRows,
	UndoStack,
	withCleanup,
} from "../cleanup.ts";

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
		await expect(removeRows(r, "mine")).rejects.toThrow("1 rows of mine left");
		await expect(requireNoRows(fakeRouter(rows()), "mine")).rejects.toThrow(
			"2 rows",
		);
	});
});

describe("rows, when a removal fails", () => {
	const failing = (ids: string[], how: (message: string) => Promise<null>) => {
		const r = fakeRouter(rows());
		const rest = r.rest.bind(r);
		r.rest = (method: string, path: string) => {
			const id = path.split("/").at(-1) ?? "";
			return method === "DELETE" && ids.includes(id)
				? how(`REST 500 ${id}`)
				: rest(method, path);
		};
		return r;
	};
	const thrown = async (run: Promise<unknown>) =>
		(await run.catch((e: Error) => e)) as Error & { cause: AggregateError };

	test("the others are removed, the list is read back, every cause is kept", async () => {
		const one = failing(["*1"], (m) => Promise.reject(new Error(m)));
		const e = await thrown(removeRows(one, "mine"));
		expect(e.message).toBe("cleanup: 1 rows of mine left, 1 removals failed");
		expect(one.rows.map((x) => x[".id"])).toEqual(["*1", "*2"]);
		const both = failing(["*1", "*3"], (m) => Promise.reject(new Error(m)));
		const f = await thrown(removeRows(both, "mine"));
		expect(f.cause.errors.map((x: Error) => x.message)).toEqual([
			"REST 500 *1",
			"REST 500 *3",
		]);
	});

	test("also when the request throws before it returns a promise", async () => {
		const r = failing(["*1"], (m) => {
			throw new Error(m);
		});
		const e = await thrown(removeRows(r, "mine"));
		expect(e.message).toContain("1 rows of mine left");
		expect(r.rows.map((x) => x[".id"])).toEqual(["*1", "*2"]);
	});
});

test("a failed run gets evidence files of its own", () => {
	expect(evidenceName("a.json", undefined)).toBe("a.json");
	expect(evidenceName("a.json", new Error("x"))).toBe("failed-a.json");
});

describe("inFlight", () => {
	test("runs every item, never more than `width` at once", async () => {
		let [now, most] = [0, 0];
		const out = await inFlight([1, 2, 3, 4, 5], 2, async (x) => {
			most = Math.max(most, ++now);
			await Bun.sleep(2);
			now--;
			return x * 10;
		});
		expect(out.sort()).toEqual([10, 20, 30, 40, 50]);
		expect(most).toBe(2);
	});

	test("after a failure nothing new starts, and what runs ends first", async () => {
		const done: number[] = [];
		const run = inFlight([1, 2, 3, 4, 5, 6], 3, async (x) => {
			if (x === 1) throw new Error("add failed");
			await Bun.sleep(5);
			done.push(x);
		});
		await expect(run).rejects.toThrow("add failed");
		const atThrow = [...done];
		await Bun.sleep(20);
		expect(atThrow).toEqual([2, 3]);
		expect(done).toEqual(atThrow);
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
		await expect(run).rejects.toThrow("read");
		await run.catch(() => {});
		expect(ran).toEqual(["rows after Error: read", "sessions"]);
	});

	test("a failed step does not hide the first failure or skip the next step", async () => {
		const ran: string[] = [];
		const run = withCleanup(fail("read"), [
			fail("rows"),
			() => ran.push("sessions"),
		]);
		await expect(run).rejects.toThrow("Error: read; Error: rows");
		await run.catch(() => {});
		expect(ran).toEqual(["sessions"]);
	});

	test("cleanup runs after success, and its failure counts", async () => {
		await withCleanup(async () => {}, [() => {}]);
		await expect(withCleanup(async () => {}, [fail("rows")])).rejects.toThrow(
			"rows",
		);
	});
});

describe("rows that were not there before", () => {
	const known = new Set(["*1"]);
	const ours = (r: Record<string, string>) =>
		["ether1", "ether9"].includes(r["interface"] ?? "");
	const ports = (): Record<string, string>[] => [
		{ ".id": "*1", interface: "all" },
		{ ".id": "*2", interface: "ether1" },
		{ ".id": "*3", interface: "ether9", dynamic: "true" },
		{ ".id": "*4", interface: "ether2" },
	];

	test("only the row the leg asked for is removed, without its id", async () => {
		const r = fakeRouter(ports());
		await removeNewRows(r, "/ports", known, ours);
		// Known, dynamic, and new but somebody else's.
		expect(r.rows.map((x) => x[".id"])).toEqual(["*1", "*3", "*4"]);
	});

	test("a row that stays is an error", async () => {
		const r = fakeRouter(ports(), ["*2"]);
		await expect(removeNewRows(r, "/ports", known, ours)).rejects.toThrow(
			"1 new rows of /ports left",
		);
	});

	const forbid = { interface: "ether1", forbid: "true" };
	const row = (id: string, flag: string) => ({
		".id": id,
		interface: "ether1",
		forbid: flag,
	});

	test("an answered add owns its id only, until it is removed", async () => {
		const added = new AddedRows();
		expect(await added.add(forbid, async () => row("*5", "true"))).toBe("*5");
		expect(added.ours(row("*5", "true"))).toBe(true);
		expect(added.ours(row("*6", "true"))).toBe(false);
		added.removed("*5");
		expect(added.ours(row("*5", "true"))).toBe(false);
	});

	test("an add whose reply was lost owns a row with its settings", async () => {
		const added = new AddedRows();
		const lost = () => Promise.reject(new Error("reply lost"));
		await expect(added.add(forbid, lost)).rejects.toThrow("reply lost");
		expect(added.ours(row("*5", "true"))).toBe(true);
		expect(added.ours(row("*5", "false"))).toBe(false);
	});
});

describe("undo", () => {
	test("a failing step stops no other and is tried again", async () => {
		const [undo, ran] = [new UndoStack(), [] as string[]];
		let broken = true;
		undo.push(async () => ran.push("first"));
		undo.push(async () => {
			if (broken) throw new Error("no answer");
			ran.push("second");
		});
		undo.push(async () => ran.push("third"));
		await expect(undo.run()).rejects.toThrow("no answer");
		expect(ran).toEqual(["third", "first"]);
		broken = false;
		await undo.run();
		await undo.run();
		expect(ran).toEqual(["third", "first", "second"]);
	});
	test("runAgain repeats only what failed, and gives up in the end", async () => {
		const [undo, ran] = [new UndoStack(), [] as string[]];
		let tries = 0;
		undo.push(async () => ran.push("first"));
		undo.push(async () => {
			if (++tries < 3) throw new Error("no answer");
			ran.push("second");
		});
		await undo.runAgain(3, 1);
		expect(ran).toEqual(["first", "second"]);
		tries = -10;
		undo.push(async () => {
			tries++;
			throw new Error("gone");
		});
		await expect(undo.runAgain(3, 1)).rejects.toThrow("gone");
		expect(tries).toBe(-7);
	});
});
