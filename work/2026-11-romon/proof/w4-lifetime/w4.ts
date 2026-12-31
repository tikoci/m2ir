/**
 * W4: how long a link lives and how many fit (#24 question 4). One part per
 * run, on a lab nobody else uses:
 *
 *   bun w4.ts address   address lists of the winbox service and of the user
 *   bun w4.ts end       ways to end a link, one at a time
 *   bun w4.ts row       which users may end their own link, and which row it is
 *   bun w4.ts close     links left behind by closed sessions, for 12 minutes
 *   bun w4.ts policy    which policy lets a user remove a session
 *   bun w4.ts idle      when the agent drops links nobody uses, for 9 minutes
 *   bun w4.ts full      what a full agent does about links nobody holds; with
 *                       `count` only at which count direct logins fail
 *   bun w4.ts limit     links until the agent or the target refuses more
 *   bun w4.ts evict     which links a login to a full agent ends
 *   bun w4.ts late      links whose connect was answered before the login
 *
 * "Alive" is measured three ways: a read through the link, the target's list
 * of sessions, and the segments of the link's stream.
 */
import {
	encBool,
	encodeM2,
	encU32,
	encU32Array,
	findEntry,
} from "../../../2026-10-chr-extraction/ws3c/m2.ts";
import {
	buildRequest,
	CMD_GET,
	CMD_GETALL,
} from "../../../2026-10-chr-extraction/ws3c/probe.ts";
import { losslessMessage } from "../../../2026-11-winbox-attributes/harness/capture.ts";
import { splitPage } from "../../../2026-11-winbox-attributes/harness/paging.ts";
import { removeRows, requireNoRows, withCleanup } from "../../harness/cleanup.ts";
import { labSecret } from "../../harness/lab-secrets.ts";
import {
	add,
	agent,
	brief,
	briefConnect,
	type Checkpoint,
	change,
	checkpoint,
	connect,
	type Json,
	logoutMs,
	type Machine,
	mustOpen,
	now,
	onRestore,
	open,
	type Part,
	pushesSince,
	read,
	records,
	restore,
	runPart,
	segmentsSince,
	sessions,
	settled,
	spent,
	target,
	tryLogin,
	waitFor,
	write,
} from "../../harness/leg.ts";
import { type AgentSession, CMD_LOGOUT, linkPath } from "../../harness/relay.ts";

const [STD_ID, REMOVEOBJ, ADOPT] = [0xfe0001, 0xfe0006, 7];
const SUBSCRIBE = 0xfe0012;
const [SESSIONS, ADDRESS_LIST] = [
	[13, 4],
	[20, 35],
];
const pick = (rows: Array<Record<string, string>>, ...keys: string[]) =>
	rows.map((r) => Object.fromEntries(keys.map((k) => [k, r[k]])));

async function snapshot(): Promise<Json> {
	const of = async (m: Machine) => ({
		romon: ((await m.rest.rest("GET", "/tool/romon")) as Json)["enabled"],
		winbox: pick(
			(await m.rows("/ip/service")).filter(
				(s) => s["name"] === "winbox" && s["dynamic"] !== "true",
			),
			...["name", "disabled", "available-from", "max-sessions"],
		),
		users: pick(await m.rows("/user"), "name", "group", "address"),
		groups: pick(await m.rows("/user/group"), "name", "policy"),
		"our address-list rows": (await m.rows("/ip/firewall/address-list")).filter(
			(r) => r["list"] === LIST,
		).length,
	});
	return { agent: await of(agent), target: await of(target) };
}

/** WinBox sessions as the router lists them; `by-romon` are the links. */
const LIST = "m2ir-w4";
const winboxService = async (m: Machine) => {
	const row = (await m.rows("/ip/service")).find(
		(s) => s["name"] === "winbox" && s["dynamic"] !== "true",
	);
	if (!row) throw new Error(`w4: no winbox service on ${m.name}`);
	return row;
};
const winboxRows = async (m: Machine) =>
	(await m.rows("/user/active")).filter((r) => r["via"] === "winbox");
const linkRows = async () =>
	(await winboxRows(target)).filter((r) => r["by-romon"] !== undefined);
const idOf = (row: Record<string, string>) =>
	Number.parseInt((row[".id"] ?? "").slice(1), 16);

interface Link {
	link: number;
	/** The target's row for it. */
	row: number;
	/** The agent's port of its stream. */
	port: number;
}
async function openLink(
	s: AgentSession,
	note: string,
	user = "lab-target",
): Promise<Link> {
	const known = new Set((await linkRows()).map(idOf));
	const c = checkpoint();
	const link = await mustOpen(s, note, user);
	const rows = (await linkRows()).map(idOf).filter((id) => !known.has(id));
	const ports = segmentsSince(c)
		.filter((x) => x.from === "agent" && x.type === 0)
		.map((x) => x.port);
	const [row, port] = [rows[0], ports.at(-1)];
	if (rows.length !== 1 || row === undefined || port === undefined)
		throw new Error(`w4: ${rows.length} new rows, port ${port} for ${note}`);
	return { link, row, port };
}
/** Data and ends of one stream: "ms sender type bytes", bare acks left out. */
function streamOf(c: Checkpoint, port: number): string[] {
	const all = segmentsSince(c).filter((x) => x.port === port);
	const t0 = all[0]?.t ?? 0;
	return all
		.filter((x) => x.type !== 3)
		.map((x) => `${Math.round((x.t - t0) * 1000)} ${x.from} ${x.type} ${x.bytes}B`);
}

// ── address ─────────────────────────────────────────────────────────────
async function address(report: (row: Json) => void): Promise<void> {
	const a = await open("a", agent, "lab-agent");
	const service = (value: string): [string, Json] => [
		"/ip/service/set",
		{ numbers: "winbox", address: value },
	];
	const user = (value: string): [string, Json] => [
		"/user/set",
		{ numbers: "lab-target", address: value },
	];
	const [OTHER, OURS, ANY4, ANY6] = [
		"203.0.113.0/24",
		"10.0.2.0/24",
		"0.0.0.0/0",
		"::/0",
	];
	const CASES: Array<[string, typeof service | null, string]> = [
		["control", null, ""],
		["service: another network", service, OTHER],
		["service: the client's network", service, OURS],
		["service: any IPv4", service, ANY4],
		["service: any IPv6", service, ANY6],
		["user: another network", user, OTHER],
		["user: the client's network", user, OURS],
		["user: any IPv4", user, ANY4],
		["user: any IPv6", user, ANY6],
		["control again", null, ""],
	];
	for (const [name, what, value] of CASES) {
		const before = await openLink(a, `opened before, ${name}`);
		if (what) {
			const [path, on] = what(value);
			const had =
				what === service
					? (await winboxService(target))["available-from"]
					: (await target.rows("/user")).find((u) => u["name"] === "lab-target")?.[
							"address"
						];
			await change(target, path, on, { ...on, address: had ?? "" });
		}
		const inForce = ((await snapshot())["target"] as Json) ?? {};
		const known = new Set((await target.rows("/log")).map((r) => r[".id"]));
		const relayed = await connect(a, name);
		const used =
			relayed.status === "open"
				? brief(await read(a, relayed.link, name))
				: null;
		const old = brief(await read(a, before.link, `old link, ${name}`));
		const direct = await tryLogin(target, "lab-target");
		const log = (await target.rows("/log"))
			.filter((r) => !known.has(r[".id"]))
			.map((r) => `${r["topics"]}: ${r["message"]}`);
		report({
			case: name,
			"read back": {
				service: inForce["winbox"],
				user: (inForce["users"] as Json[]).find(
					(u) => u["name"] === "lab-target",
				),
			},
			relayed: briefConnect(relayed),
			read: used,
			"link opened before": old,
			"direct login": direct,
			log,
		});
		await restore();
	}
}

// ── end ─────────────────────────────────────────────────────────────────
type Way = (s: AgentSession, l: Link) => Promise<Json | null>;
async function end(report: (row: Json) => void): Promise<void> {
	const send =
		(to: (l: Link) => number[], cmd: number, withId = false): Way =>
		async (s, l) =>
			brief(
				await s.request(to(l), cmd, withId ? [encU32(STD_ID, l.link)] : [], {
					timeoutMs: 1500,
					note: "way",
				}),
			);
	/** As the agent's own logouts are: no SYS_REQID and no SYS_REPLYEXP. */
	const push =
		(to: (l: Link) => number[]): Way =>
		async (s, l) => {
			await s.send(
				encodeM2([
					encU32(0xff0007, CMD_LOGOUT),
					encU32Array(0xff0001, to(l)),
					encU32Array(0xff0002, [0, s.sourceId]),
				]),
				"way",
			);
			return null;
		};
	/** With request id 0, and SYS_REPLYEXP twice: true, then false. */
	const idZero =
		(to: (l: Link) => number[]): Way =>
		async (s, l) => {
			await s.send(
				buildRequest(to(l), CMD_LOGOUT, s.sourceId, 0, [
					encBool(0xff0005, false),
				]),
				"way",
			);
			return null;
		};
	/** The id a session gets when it asks [13,4] who it is. */
	const ownId = async (s: AgentSession, l: Link) => {
		const o = await s.request(linkPath(l.link, SESSIONS), ADOPT, [], {
			timeoutMs: 1500,
			note: "who am I",
		});
		if (o.status === "timeout") return null;
		const to = findEntry(o.reply, 0xff0001)?.value;
		return { reply: brief(o), "sys-to": to, "std-id": findEntry(o.reply, STD_ID)?.value };
	};
	const WAYS: Array<[string, Way]> = [
		["nothing", async () => null],
		["logout request to [2, link]", send((l) => [2, l.link], CMD_LOGOUT)],
		["logout push to [2, link]", push((l) => [2, l.link])],
		["logout with request id 0 to [2, link]", idZero((l) => [2, l.link])],
		["logout request to [0xff0003, link]", send((l) => [0xff0003, l.link], CMD_LOGOUT)],
		["logout request to [2] with the id", send(() => [2], CMD_LOGOUT, true)],
		["remove from [2] with the id", send(() => [2], REMOVEOBJ, true)],
		["logout request to [2, link, 2]", send((l) => [2, l.link, 2], CMD_LOGOUT)],
		["logout request to [2, link, 13, 4]", send((l) => linkPath(l.link, SESSIONS), CMD_LOGOUT)],
		[
			"remove its own row in [13, 4], through the link",
			async (s, l) => {
				const who = await ownId(s, l);
				const o = await s.request(
					linkPath(l.link, SESSIONS),
					REMOVEOBJ,
					[encU32(STD_ID, l.row)],
					{ timeoutMs: 1500, note: "way" },
				);
				return { "who am I": who, remove: brief(o) };
			},
		],
		[
			"removed from /user/active on the target",
			async (_s, l) => {
				await write(target, "DELETE", `/user/active/*${l.row.toString(16)}`);
				return null;
			},
		],
	];
	const s = await open("a", agent, "lab-agent");
	for (const [name, way] of WAYS) {
		const l = await openLink(s, name);
		const c = checkpoint();
		const answer = await way(s, l);
		await waitFor(() => logoutMs(c, "a", l.link) !== null, 1000);
		const logout = logoutMs(c, "a", l.link);
		const listed = (await linkRows()).some((r) => idOf(r) === l.row);
		const after = brief(await read(s, l.link, `after ${name}`, [24, 2]));
		report({
			case: name,
			row: l.row,
			answer,
			"logout ms": logout,
			"still listed on the target": listed,
			"read afterwards": after,
			pushes: pushesSince(c),
			stream: streamOf(c, l.port),
		});
	}
}

// ── row ─────────────────────────────────────────────────────────────────
/** Which target users may end their own link, and which row is whose. */
async function row(report: (row: Json) => void): Promise<void> {
	const s = await open("a", agent, "lab-agent");
	const known = new Set((await target.rows("/user/active")).map(idOf));
	const list = async (link: number) => {
		const o = await s.request(linkPath(link, SESSIONS), CMD_GETALL, [], {
			note: "sessions",
		});
		if (o.status !== "ok") return brief(o);
		const rows = splitPage(o.reply).rows;
		return {
			"rows in all": rows.length,
			"rows of this part": rows
				.filter((r) => !known.has(Number(findEntry(r, STD_ID)?.value)))
				.map((r) =>
					Object.fromEntries(
						losslessMessage(r).map((e) => [
							e.key,
							"value" in e ? e.value : null,
						]),
					),
				),
		};
	};
	const GROUPS: Record<string, string> = {
		"lab-read-only": "read,winbox,rest-api",
		"lab-winbox-only": "winbox,rest-api",
	};
	for (const [name, policy] of Object.entries(GROUPS))
		await add(target, "/user/group", { name, policy });
	for (const group of ["read", "full", ...Object.keys(GROUPS)]) {
		const user = `lab-target-${group}`;
		await add(target, "/user", { name: user, group, password: labSecret(user) });
		const direct = await open(`direct ${group}`, target, user);
		const [theirs, theirs2, theirs3] = [
			await openLink(s, `${group}, of lab-target`),
			await openLink(s, `${group}, of lab-target, for the direct session`),
			await openLink(s, `${group}, of lab-target, for REST`),
		];
		const [mine, other] = [
			await openLink(s, group, user),
			await openLink(s, `${group}, second link`, user),
		];
		const seen = await list(mine.link);
		const remove = async (l: Link, through: Link | null) => {
			const c = checkpoint();
			const o = await (through ? s : direct).request(
				through ? linkPath(through.link, SESSIONS) : SESSIONS,
				REMOVEOBJ,
				[encU32(STD_ID, l.row)],
				{ timeoutMs: 1500, note: "remove" },
			);
			await waitFor(() => logoutMs(c, "a", l.link) !== null, 1000);
			return { answer: brief(o), "logout ms": logoutMs(c, "a", l.link) };
		};
		report({
			case: group,
			"group row": (await target.rows("/user/group")).find(
				(g) => g["name"] === group,
			)?.[".id"],
			rows: { mine: mine.row, other: other.row, theirs: [theirs.row, theirs2.row, theirs3.row] },
			"sessions as the link lists them": seen,
			"removes a row of lab-target": await remove(theirs, mine),
			"removes a row of lab-target, from a direct session": await remove(
				theirs2,
				null,
			),
			"removes a row of lab-target, over REST": {
				"may read the list": (
					await target.restAs(user, "GET", "/user/active")
				).status,
				answer: await target.restAs(
					user,
					"DELETE",
					`/user/active/*${theirs3.row.toString(16).toUpperCase()}`,
				),
				gone: !(await linkRows()).some((r) => idOf(r) === theirs3.row),
			},
			"removes the row of its other link": await remove(other, mine),
			"removes its own row": await remove(mine, mine),
			"still listed": (await linkRows()).map(idOf).filter((id) => !known.has(id)),
		});
	}
}

// ── close ───────────────────────────────────────────────────────────────
async function close(report: (row: Json) => void): Promise<void> {
	const MINUTES = Number(process.argv[3] ?? 12);
	const witness = await open("witness", agent, "lab-agent");
	// Left by earlier parts, whose sessions are closed. Rows are [id, login].
	const left = (await linkRows()).map((r) => [idOf(r), r["when"]]);
	const kept = await openLink(witness, "kept in use");
	const idle = await openLink(witness, "idle, session open");
	const groups: Array<{ name: string; links: Link[] }> = [
		{ name: "in use", links: [kept] },
		{ name: "idle, session open", links: [idle] },
	];
	const c = checkpoint();
	// Three links per way, opened before the session goes away.
	for (const [name, bye] of [
		["client closed its socket", (s: AgentSession) => s.close()],
		[
			"session removed on the agent",
			async () => {
				const row = (await winboxRows(agent)).at(-1);
				if (!row) throw new Error("w4: no session row on the agent");
				await write(agent, "DELETE", `/user/active/${row[".id"]}`);
			},
		],
	] as Array<[string, (s: AgentSession) => Promise<unknown>]>) {
		const s = await open(name, agent, "lab-agent");
		const links: Link[] = [];
		for (let i = 0; i < 3; i++) links.push(await openLink(s, name));
		await bye(s);
		sessions.splice(sessions.indexOf(s), 1);
		groups.push({ name, links });
		report({ case: `gone: ${name}`, at: now() - c.at, error: s.error?.message });
	}
	const listedAt: string[] = [];
	let last = "";
	const t0 = Date.now();
	while (Date.now() - t0 < MINUTES * 60_000) {
		const ids = new Set((await linkRows()).map(idOf));
		const state = [
			...groups.map((g) => g.links.filter((l) => ids.has(l.row)).length),
			left.filter(([id]) => ids.has(id as number)).length,
		].join(" ");
		if (state !== last) listedAt.push(`${now() - c.at} ${state}`);
		last = state;
		await read(witness, kept.link, "keep in use");
		await Bun.sleep(5000);
	}
	const segments = segmentsSince(c);
	const start = segments[0]?.t ?? 0;
	for (const g of groups)
		for (const l of g.links) {
			const own = segments.filter((x) => x.port === l.port);
			const ends = own.filter((x) => x.type > 3);
			const s = (x?: { t: number }) =>
				x ? Math.round((x.t - start) * 10) / 10 : null;
			report({
				case: g.name,
				link: l.link,
				row: l.row,
				"logout at ms": logoutMs(c, "witness", l.link),
				"last segment at s": s(own.at(-1)),
				"last data at s": s(own.filter((x) => x.type === 2).at(-1)),
				ends: ends.map((x) => `${s(x)} ${x.from} ${x.type}`),
			});
		}
	report({
		case: "links listed on the target",
		groups: [...groups.map((g) => g.name), "left by earlier parts"],
		"left by earlier parts": { count: left.length, oldest: left[0], at: new Date().toISOString() },
		changes: listedAt,
		"idle link afterwards": brief(await read(witness, idle.link, "idle")),
	});
}

// ── limit ───────────────────────────────────────────────────────────────
const MAX = 300;
async function limit(report: (row: Json) => void): Promise<void> {
	const service = async (m: Machine, n: string) =>
		change(
			m,
			"/ip/service/set",
			{ numbers: "winbox", "max-sessions": n },
			{
				numbers: "winbox",
				"max-sessions": (await winboxService(m))["max-sessions"],
			},
		);
	const fill = async (name: string, max: number) => {
		const inForce = async (m: Machine) =>
			(await winboxService(m))["max-sessions"];
		const maxSessions = {
			agent: await inForce(agent),
			target: await inForce(target),
		};
		const known = {
			agent: new Set((await agent.rows("/log")).map((r) => r[".id"])),
			target: new Set((await target.rows("/log")).map((r) => r[".id"])),
		};
		const [s, other] = [
			await open(`${name}: opener`, agent, "lab-agent"),
			await open(`${name}: other`, agent, "lab-agent"),
		];
		const links: number[] = [];
		const early: string[] = [];
		let refusal: Json | null = null;
		for (let i = 0; i < max && !refusal; i++) {
			const r = await connect(s, `${name} ${i + 1}`);
			let link: number | null = null;
			if (r.status === "open") {
				if (!r.loggedIn) early.push(`0x${r.link.toString(16)}`);
				link = r.loggedIn ? r.link : await settled(s, r.link);
			}
			// It may come to life yet, so this filling cannot be counted.
			if (link === null && r.status === "open")
				throw new Error(`w4: a link of ${name} never logged in`);
			if (link === null) refusal = briefConnect(r);
			else links.push(link);
		}
		const listed = {
			agent: (await winboxRows(agent)).length,
			target: (await linkRows()).length,
		};
		const reads = await Promise.all(
			links.map((l) => read(s, l, "all in use")),
		);
		const full = {
			"another session's connect": briefConnect(
				await connect(other, `${name}: other`),
			),
			"direct login, agent": await tryLogin(agent, "lab-agent"),
			"direct login, target": await tryLogin(target, "lab-target"),
			"links that answer": reads.filter((r) => r.status === "ok").length,
		};
		// Links nobody holds: does a full router drop them for new ones?
		await s.close();
		sessions.splice(sessions.indexOf(s), 1);
		const c = checkpoint();
		const again = {
			connect: briefConnect(await connect(other, `${name}: after the close`)),
			"direct login, agent": await tryLogin(agent, "lab-agent"),
		};
		await Bun.sleep(1000);
		const log = async (m: Machine, k: Set<string | undefined>) => {
			const texts = (await m.rows("/log"))
				.filter((r) => !k.has(r[".id"]) && !/logged (in|out)/.test(r["message"] ?? ""))
				.map((r) => `${r["topics"]}: ${r["message"]}`);
			return [...new Set(texts)];
		};
		report({
			case: name,
			"max-sessions, read back": maxSessions,
			opened: links.length,
			"answered before the login": early,
			refusal,
			listed,
			full,
			"after the opener closed": again,
			// The logouts of closed sessions look alike, so only our own links.
			"links ended by that": links.filter(
				(l) => logoutMs(c, `${name}: other`, l) !== null,
			).length,
			log: {
				agent: await log(agent, known.agent),
				target: await log(target, known.target),
			},
		});
		await other.close();
		sessions.splice(sessions.indexOf(other), 1);
		await reset();
	};
	await reset();
	await fill("as set up", MAX);
	await service(target, "5");
	await fill("target max-sessions 5", 12);
	await restore();
	await service(agent, "5");
	await fill("agent max-sessions 5", 12);
	await restore();
	await fill("as set up, again", MAX);
}

// ── full ────────────────────────────────────────────────────────────────
async function full(report: (row: Json) => void): Promise<void> {
	const connectMany = async (s: AgentSession, n: number) => {
		const links: number[] = [];
		for (let i = 0; i < n; i++) links.push(await mustOpen(s, `link ${i + 1}`));
		return links;
	};
	const leave = async (s: AgentSession) => {
		sessions.splice(sessions.indexOf(s), 1);
		await s.close();
	};
	// How many links leave no room for a direct login?
	await reset();
	const counter = await open("counter", agent, "lab-agent");
	const held = await connectMany(counter, 85);
	/** What the router lists right before a probe, and how the probe went. */
	const probe = async (m: Machine, user: string) => {
		const [own, there] = [await winboxRows(m), await linkRows()];
		const c = { at: now(), record: records.length, pcap: 0 };
		const answer = await tryLogin(m, user);
		// The agent tells every session of each link it ends, long before the
		// target's list shows it.
		const gone = () => held.filter((l) => logoutMs(c, "counter", l) !== null);
		if (answer === "open") await waitFor(() => gone().length > 0, 300);
		return {
			"links on the target": there.length,
			"other sessions": own.filter((r) => r["by-romon"] === undefined).length,
			"direct login": answer,
			// A login that made room for itself says nothing about the limit.
			"links it ended": gone().length,
		};
	};
	const probes = { agent: [] as Json[], target: [] as Json[] };
	for (let n = 85; n <= 110; n++) {
		// The target first: a login to a full agent can end links.
		const t = await probe(target, "lab-target");
		const a = await probe(agent, "lab-agent");
		probes.target.push(t);
		probes.agent.push(a);
		if (a["direct login"] !== "open" && t["direct login"] !== "open") break;
		// The target lists ended links for a while, so the next counts are off.
		if (a["links it ended"] !== 0 || t["links it ended"] !== 0) break;
		held.push(...(await connectMany(counter, 1)));
	}
	const isOpen = (p: Json) => p["direct login"] === "open";
	const failed = (p: Json) => !isOpen(p);
	for (const [on, all] of Object.entries(probes))
		report({
			case: `direct logins to the ${on} while the links grow`,
			"last that worked": all.findLast((p) => isOpen(p) && p["links it ended"] === 0),
			"first that failed": all.find(failed),
			"logins that ended links": all.filter((p) => p["links it ended"] !== 0).length,
			"none worked after a failure": all.some(failed)
				? all.findLastIndex(isOpen) < all.findIndex(failed)
				: null,
		});
	await leave(counter);
	if (process.argv[3] === "count") return reset();

	const TRIGGERS: Array<[string, boolean, (o: AgentSession) => Promise<unknown>]> =
		[
			["nothing", true, async () => null],
			[
				"a connect of another session",
				true,
				async (o) => briefConnect(await connect(o, "trigger")),
			],
			[
				"a direct login to the agent",
				true,
				() => tryLogin(agent, "lab-agent"),
			],
			[
				"a direct login to the target",
				true,
				() => tryLogin(target, "lab-target"),
			],
			[
				"a direct login to the agent, opener still there",
				false,
				() => tryLogin(agent, "lab-agent"),
			],
		];
	for (const round of [1, 2])
		for (const [name, gone, trigger] of TRIGGERS) {
			await reset();
			const [opener, other] = [
				await open("opener", agent, "lab-agent"),
				await open("other", agent, "lab-agent"),
			];
			const c = checkpoint();
			const links = await connectMany(opener, 120);
			const opened = now() - c.at;
			if (gone) await leave(opener);
			const closedAt = now() - c.at;
			// A quiet stretch first: does closing alone end anything?
			await Bun.sleep(3000);
			const ended = () => {
				const at = links
					.map((l) => logoutMs(c, "other", l))
					.filter((x) => x !== null)
					.sort((x, y) => x - y);
				return { n: at.length, first: at[0] ?? null, last: at.at(-1) ?? null };
			};
			const quiet = ended();
			const triggeredAt = now() - c.at;
			const answer = await trigger(other);
			const tookMs = now() - c.at - triggeredAt;
			await Bun.sleep(4000);
			const second = await trigger(other);
			await Bun.sleep(3000);
			report({
				case: name,
				round,
				"opened in ms": opened,
				"opener closed at": gone ? closedAt : null,
				"ended in the 3 s before": quiet,
				"triggered at": triggeredAt,
				answer,
				"took ms": tookMs,
				"answer 4 s later": second,
				"ended in the end": ended(),
				"left on the target": (await linkRows()).length,
			});
			if (!gone) await leave(opener);
			await leave(other);
		}
}

// ── late ────────────────────────────────────────────────────────────────
/**
 * A connect with a good login that is answered with a link id but without the
 * logged-in key: what is that link good for, and when? Seen when many links are
 * open and direct logins come in between, so make it so and wait for some.
 */
async function late(report: (row: Json) => void): Promise<void> {
	let [connects, found] = [0, 0];
	for (let round = 1; round <= 6 && found < 4; round++) {
		await reset();
		const s = await open(`late ${round}`, agent, "lab-agent");
		for (let i = 0; i < 88; i++) await mustOpen(s, `link ${i + 1}`);
		for (let i = 0; i < 20 && found < 4; i++) {
			await tryLogin(target, "lab-target");
			await tryLogin(agent, "lab-agent");
			const known = new Set((await linkRows()).map(idOf));
			const c = await connect(s, "after two direct logins");
			connects++;
			if (c.status !== "open" || c.loggedIn) continue;
			found++;
			const t0 = now();
			const as06 = ((c.link & ~0xff) | 0x06) >>> 0;
			const hex = (id: number) => `0x${id.toString(16)}`;
			const tries: Json[] = [];
			const waiting: Promise<unknown>[] = [];
			const probe = (id: number) => {
				const row: Json = { id: hex(id), "sent at ms": Math.round(now() - t0) };
				tries.push(row);
				waiting.push(
					s
						.request(linkPath(id, [24, 1]), CMD_GET, [], {
							note: "late",
							timeoutMs: 3000,
						})
						.then((o) => Object.assign(row, brief(o))),
				);
			};
			let rowAt: number | null = null;
			// The id as given in every other case only: it may do something too.
			const both = found % 2 === 1;
			for (let k = 0; k < 16; k++) {
				probe(as06);
				if (both) probe(c.link);
				if (rowAt === null && (await linkRows()).some((r) => !known.has(idOf(r))))
					rowAt = Math.round(now() - t0);
				await Bun.sleep(Math.max(0, t0 + (k + 1) * 250 - now()));
			}
			await Promise.all(waiting);
			report({
				round,
				connect: briefConnect(c),
				link: hex(c.link),
				"listed on the target at ms": rowAt,
				"tried, ms from the reply": tries,
			});
		}
		sessions.splice(sessions.indexOf(s), 1);
		await s.close();
	}
	report({ case: "connects after two direct logins", connects, "without the logged-in key": found });
	await reset();
}

// ── evict ───────────────────────────────────────────────────────────────
/** How recently a link must have been used to outlive a login to a full agent. */
async function evict(report: (row: Json) => void): Promise<void> {
	for (const round of [1, 2, 3]) {
		await reset();
		const [s, other] = [
			await open("holder", agent, "lab-agent"),
			await open("other", agent, "lab-agent"),
		];
		const c = checkpoint();
		const links: number[] = [];
		for (let i = 0; i < 120; i++) links.push(await mustOpen(s, `link ${i + 1}`));
		await Bun.sleep(1000);
		// Each link is read once, 50 ms after the one before. The agent goes by the
		// reply, the last data from the target (ends.ts), so nothing else may make
		// the target send: no login or logout until the end of the round.
		const usedAt = new Map<number, number>();
		for (const l of links) {
			await read(s, l, "last use");
			usedAt.set(l, now());
			await Bun.sleep(50);
		}
		const at = now();
		const answer = await tryLogin(agent, "lab-agent");
		await Bun.sleep(1500);
		const age = (l: number) => at - (usedAt.get(l) ?? 0);
		const gone = links.filter((l) => logoutMs(c, "other", l) !== null);
		const kept = links.filter((l) => !gone.includes(l));
		report({
			round,
			"direct login to the agent": answer,
			ended: gone.length,
			kept: kept.length,
			"youngest ended, ms since its last use": Math.min(...gone.map(age)),
			"oldest kept, ms since its last use": Math.max(...kept.map(age)),
		});
		for (const x of [s, other]) {
			sessions.splice(sessions.indexOf(x), 1);
			await x.close();
		}
	}
}

// ── policy ──────────────────────────────────────────────────────────────
/** Which policy lets a user remove a session: each alone, then the read group's own. */
async function policy(report: (row: Json) => void): Promise<void> {
	const s = await open("a", agent, "lab-agent");
	const base = ["read", "winbox"];
	const group = "lab-one-policy";
	const user = "lab-target-one-policy";
	const policiesOf = async (name: string) =>
		(
			(await target.rows("/user/group")).find((g) => g["name"] === name)?.[
				"policy"
			] ?? ""
		).split(",");
	const all = (await policiesOf("read")).map((p) => p.replace("!", ""));
	const read = (await policiesOf("read")).filter((p) => !p.startsWith("!"));
	await add(target, "/user/group", { name: group, policy: base.join() });
	await add(target, "/user", { name: user, group, password: labSecret(user) });
	const works = async (policies: string[]) => {
		await write(target, "POST", "/user/group/set", {
			numbers: group,
			// A set only changes what it names, so name the others with a "!".
			policy: all
				.map((p) => (policies.includes(p) ? p : `!${p}`))
				.join(),
		});
		const inForce = (await policiesOf(group)).filter((p) => !p.startsWith("!"));
		if (inForce.sort().join() !== [...policies].sort().join())
			throw new Error(`w4: the group has ${inForce}, not ${policies}`);
		const l = await openLink(s, policies.join(), user);
		const c = checkpoint();
		const o = await s.request(
			linkPath(l.link, SESSIONS),
			REMOVEOBJ,
			[encU32(STD_ID, l.row)],
			{ timeoutMs: 1000, note: "remove" },
		);
		// A late logout must not be taken for that of our own removal below.
		await waitFor(() => logoutMs(c, "a", l.link) !== null, 500);
		if (logoutMs(c, "a", l.link) !== null) return { result: "removed" };
		// The logouts from here on are of our own removal.
		const cleanup = { "removed by the script at": now() };
		await write(target, "DELETE", `/user/active/*${l.row.toString(16)}`);
		return { result: brief(o), ...cleanup };
	};
	const extra = all.filter((p) => !base.includes(p));
	report({ case: "read and winbox", ...(await works(base)) });
	for (const p of extra)
		report({ case: `read, winbox and ${p}`, ...(await works([...base, p])) });
	report({ case: "the read group's own", policies: read, ...(await works(read)) });
}

// ── idle ────────────────────────────────────────────────────────────────
/** When the agent drops links nobody uses. Times are the capture's. */
async function idle(report: (row: Json) => void): Promise<void> {
	const MINUTES = Number(process.argv[3] ?? 9);
	await reset();
	const s = await open("a", agent, "lab-agent");
	const direct = {
		agent: await open("direct agent", agent, "lab-agent"),
		target: await open("direct target", target, "lab-target"),
	};
	await requireNoRows(target.rest, LIST);
	onRestore(() => removeRows(target.rest, LIST));
	const c = checkpoint();
	const t0 = Date.now();
	type Kind = "idle" | "read every 50 s" | "read every 100 s" | "pushes only";
	const links: Array<Link & { kind: Kind }> = [];
	const add1 = async (kind: Kind) => {
		const l = { ...(await openLink(s, kind)), kind };
		links.push(l);
		return l;
	};
	const [fast, slow, pushed] = [
		await add1("read every 50 s"),
		await add1("read every 100 s"),
		await add1("pushes only"),
	];
	await s.request(linkPath(pushed.link, ADDRESS_LIST), SUBSCRIBE, [
		encBool(0xff0017, true),
	]);
	const every = (ms: number, what: () => Promise<unknown>) => {
		let next = Date.now() + ms;
		return async () => {
			if (Date.now() < next) return;
			next += ms;
			await what();
		};
	};
	const jobs = [
		every(50_000, () => read(s, fast.link, "50 s")),
		every(100_000, () => read(s, slow.link, "100 s")),
		// A row that comes and goes makes two pushes.
		every(20_000, async () => {
			const r = (await target.rest.rest("PUT", "/ip/firewall/address-list", {
				list: LIST,
				address: "198.51.100.1",
			})) as Record<string, string>;
			spent.writes++;
			await write(target, "DELETE", `/ip/firewall/address-list/${r[".id"]}`);
		}),
		// Thirty idle links, 10 s apart, so each sweep meets every age.
		every(10_000, async () => {
			if (links.filter((l) => l.kind === "idle").length < 30) await add1("idle");
		}),
	];
	while (Date.now() - t0 < MINUTES * 60_000) {
		for (const job of jobs) await job();
		await Bun.sleep(200);
	}
	const segments = segmentsSince(c);
	const lastBefore = (own: typeof segments, from: string, t: number) =>
		own.filter((x) => x.type === 2 && x.from === from && x.t < t).at(-1)?.t;
	const rows = links.map((l) => {
		const own = segments.filter((x) => x.port === l.port);
		const end = own.find((x) => x.type > 3);
		const t = end?.t ?? own.at(-1)?.t ?? 0;
		const ago = (x?: number) =>
			x === undefined ? null : Math.round((t - x) * 10) / 10;
		return {
			kind: l.kind,
			"opened at": Math.round((own[0]?.t ?? 0) * 10) / 10,
			"ended at": end ? Math.round(end.t * 10) / 10 : null,
			by: end ? `${end.from} ${end.type}` : null,
			"s since opened": ago(own[0]?.t),
			"s since target data": ago(lastBefore(own, "target", t)),
			"s since agent data": ago(lastBefore(own, "agent", t)),
		};
	});
	report({ case: "links", rows });
	report({
		case: "direct sessions, idle all along",
		agent: direct.agent.error?.message ?? brief(await ask(direct.agent)),
		target: direct.target.error?.message ?? brief(await ask(direct.target)),
	});
}
const ask = (s: AgentSession) =>
	s.request([24, 1], CMD_GET, [], { note: "still there" });

/** RoMON off on the agent ends every link at once (W3). */
async function reset(): Promise<void> {
	const romon = (await agent.rest.rest("GET", "/tool/romon")) as Json;
	if (romon["enabled"] !== "true") throw new Error("w4: RoMON is off on the agent");
	await change(agent, "/tool/romon/set", { enabled: "no" }, { enabled: "yes" });
	await Bun.sleep(500);
	await restore();
	if (!(await waitFor(async () => (await linkRows()).length === 0, 90_000, 1000)))
		throw new Error("w4: links left on the target");
}

/** If a part fails, end the links it left, which closing its sessions does not. */
const orReset =
	(body: Part["body"]): Part["body"] =>
	(report) =>
		withCleanup(
			() => body(report),
			[(failure) => (failure ? reset() : Promise.resolve())],
		);

const PARTS: Record<string, Pick<Part, "commands" | "body">> = {
	address: {
		body: address,
		commands: [
			"/ip/service/set numbers=winbox address=203.0.113.0/24",
			"/user/set numbers=lab-target address=203.0.113.0/24",
		],
	},
	row: {
		body: row,
		commands: [
			"/user/group/add name=lab-read-only policy=read,winbox,rest-api",
			"/user/add name=lab-target-read group=read password=PLACEHOLDER",
		],
	},
	end: { body: end, commands: ["/user/active/remove numbers=*10"] },
	close: { body: close, commands: ["/user/active/remove numbers=*10"] },
	full: { body: orReset(full), commands: ["/tool/romon/set enabled=no"] },
	late: { body: orReset(late), commands: ["/tool/romon/set enabled=no"] },
	evict: { body: orReset(evict), commands: ["/tool/romon/set enabled=no"] },
	policy: {
		body: policy,
		commands: [
			"/user/group/set numbers=lab-one-policy policy=read,winbox",
			"/user/active/remove numbers=*10",
		],
	},
	idle: {
		body: orReset(idle),
		commands: [
			"/ip/firewall/address-list/add list=m2ir-w4 address=198.51.100.1",
		],
	},
	limit: {
		body: orReset(limit),
		commands: [
			"/ip/service/set numbers=winbox max-sessions=5",
			"/tool/romon/set enabled=no",
		],
	},
};
const name = process.argv[2] ?? "";
const part = PARTS[name];
if (!part) throw new Error("usage: w4.ts address|end|row|policy|close|idle|limit|full|evict|late");
await runPart({ dir: import.meta.dir, leg: "w4", name, snapshot, ...part });
