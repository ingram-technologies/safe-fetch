/**
 * `fetch` for URLs you did not choose.
 *
 * A server that dereferences user-supplied URLs — webhook sinks, MCP servers,
 * OAuth endpoints, "import from URL" — is a request-forgery primitive unless
 * every fetch is guarded. Four things have to be true, and each is load-bearing:
 *
 * 1. Judge the parsed URL, never the submitted string. WHATWG canonicalisation
 *    collapses the obfuscated literals (`0177.0.0.1`, `2130706433`, `127.1`)
 *    into `127.0.0.1`, so the parser does the de-obfuscation a hand-rolled
 *    string check gets wrong.
 * 2. Allowlist the scheme. Bun's `fetch` honours `file:` URLs, so an
 *    unrestricted scheme is a local file read, not merely an SSRF.
 * 3. Judge the resolved address, and connect to the address you judged. A name
 *    that resolves to 169.254.169.254 passes any name-based check; and
 *    validating a name then handing it to `fetch` re-resolves it, which is the
 *    DNS-rebinding window. Resolution happens once, every answer is validated,
 *    and the connection is pinned to that address with SNI and certificate
 *    verification kept on the original name.
 * 4. Re-validate every redirect hop. `fetch` follows redirects by default, so an
 *    external endpoint can 302 into link-local space past a check that only saw
 *    the configured URL. Redirects are driven manually and the whole guard runs
 *    again on each `Location`.
 *
 * The address predicate is an allowlist ("is this globally routable?"), not a
 * denylist of private ranges.
 */
import type { LookupAddress } from "node:dns";
import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";

/** The URL must not be dereferenced. */
export class EgressBlocked extends Error {
	override readonly name = "EgressBlocked";
}

export type Lookup = (host: string) => Promise<LookupAddress[]>;

export interface SafeFetchOptions {
	/** Allow `http:` and loopback targets. For local development only. */
	allowInsecure?: boolean;
	/** Replace DNS resolution. Tests use this to stay offline. */
	lookup?: Lookup;
	/** Redirect hops followed before giving up. Default 3. */
	maxRedirects?: number;
	/** The underlying `fetch`. Default: the global. */
	fetch?: typeof globalThis.fetch;
}

/** Hostnames that name infrastructure rather than the public internet. Only
 *  consulted for names; literal addresses are decided by `isPublicAddress`. */
const PRIVATE_SUFFIX = /(^|\.)(internal|local|localhost|home\.arpa)$/i;

/** IPv4 blocks that are not globally routable (IANA special-purpose registry).
 *  IPv4 has no single "global unicast" prefix to allowlist against, so this is
 *  the one place the predicate is expressed as exclusions. */
const V4_BLOCKS: Array<[string, number]> = [
	["0.0.0.0", 8], // this network
	["10.0.0.0", 8], // RFC1918
	["100.64.0.0", 10], // CGNAT
	["127.0.0.0", 8], // loopback
	["169.254.0.0", 16], // link-local: cloud metadata, ECS task credentials
	["172.16.0.0", 12], // RFC1918
	["192.0.0.0", 24], // IETF protocol assignments
	["192.168.0.0", 16], // RFC1918
	["198.18.0.0", 15], // benchmarking
	["224.0.0.0", 4], // multicast
	["240.0.0.0", 4], // reserved + broadcast
];

function v4ToInt(ip: string): number {
	const p = ip.split(".").map(Number);
	return (
		(((p[0] ?? 0) << 24) >>> 0) +
		((p[1] ?? 0) << 16) +
		((p[2] ?? 0) << 8) +
		(p[3] ?? 0)
	);
}

function isPublicV4(ip: string): boolean {
	const addr = v4ToInt(ip);
	for (const [base, bits] of V4_BLOCKS) {
		const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
		if ((addr & mask) >>> 0 === (v4ToInt(base) & mask) >>> 0) return false;
	}
	return true;
}

/** Expand an IPv6 literal to its eight 16-bit groups. `getaddrinfo` renders
 *  v4-mapped addresses with a dotted tail (`::ffff:169.254.169.254`) while
 *  WHATWG renders the same address in hex (`::ffff:a9fe:a9fe`), so the trailing
 *  quad is folded into two groups before parsing. */
const parseGroups = (s: string): number[] =>
	s ? s.split(":").map((g) => Number.parseInt(g, 16)) : [];

function v6Groups(ip: string): number[] {
	let norm = ip;
	if (ip.includes(".")) {
		const parts = ip.split(":");
		const o = (parts.pop() ?? "").split(".").map(Number);
		norm = [
			...parts,
			(((o[0] ?? 0) << 8) | (o[1] ?? 0)).toString(16),
			(((o[2] ?? 0) << 8) | (o[3] ?? 0)).toString(16),
		].join(":");
	}
	const [head = "", tail] = norm.split("::");
	const left = parseGroups(head);
	if (tail === undefined) return left;
	const right = parseGroups(tail);
	return [
		...left,
		...Array<number>(8 - left.length - right.length).fill(0),
		...right,
	];
}

/** Some IPv6 forms carry an IPv4 address and route to it:
 *  `::ffff:0:0/96` (IPv4-mapped), `64:ff9b::/96` (NAT64), `2002::/16` (6to4). */
const v4 = (hi = 0, lo = 0): string =>
	[hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join(".");

function embeddedV4(g: number[]): string | null {
	const zeros = (n: number): boolean => g.slice(0, n).every((x) => x === 0);
	if (zeros(5) && g[5] === 0xffff) return v4(g[6], g[7]);
	if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0))
		return v4(g[6], g[7]);
	if (g[0] === 0x2002) return v4(g[1], g[2]);
	return null;
}

function isPublicV6(ip: string): boolean {
	const g = v6Groups(ip);
	if (g.length !== 8) return false;
	const inner = embeddedV4(g);
	if (inner) return isPublicV4(inner);
	// Global unicast is 2000::/3. Everything else — unspecified, loopback, ULA,
	// link-local, multicast — is not somewhere a user URL may point.
	return ((g[0] ?? 0) & 0xe000) === 0x2000;
}

function isLoopback(ip: string, family: number): boolean {
	if (family === 6) {
		const g = v6Groups(ip);
		return g.length === 8 && g.every((x, i) => (i === 7 ? x === 1 : x === 0));
	}
	return v4ToInt(ip) >>> 24 === 127;
}

function isPublicAddress(ip: string, family: number, insecure: boolean): boolean {
	if (insecure && isLoopback(ip, family)) return true;
	return family === 6 ? isPublicV6(ip) : isPublicV4(ip);
}

/** WHATWG returns IPv6 hosts bracketed (`[::1]`); `isIP` wants them bare. A
 *  root-anchored name keeps its trailing dot (`localhost.`), which no
 *  certificate carries and which would walk past the suffix check. */
function bareHost(u: URL): string {
	return u.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

/**
 * Validate a URL without resolving it: the scheme, and the host when it is a
 * literal address. Synchronous, so a form can reject a bad URL at write time.
 *
 * Passing is necessary, never sufficient: a hostname is only judged once
 * `safeFetch` resolves it.
 */
export function assertPublicUrl(raw: string, options: SafeFetchOptions = {}): URL {
	const insecure = options.allowInsecure === true;
	let u: URL;
	try {
		u = new URL(raw);
	} catch {
		throw new EgressBlocked("must be an absolute http(s) URL");
	}
	const scheme = u.protocol;
	if (scheme !== "https:" && !(scheme === "http:" && insecure)) {
		throw new EgressBlocked(
			`scheme '${scheme.replace(":", "")}' is not allowed; use https`,
		);
	}
	const host = bareHost(u);
	const family = isIP(host);
	if (family) {
		if (!isPublicAddress(host, family, insecure))
			throw new EgressBlocked(`address ${host} is not publicly routable`);
	} else if (!insecure && PRIVATE_SUFFIX.test(host)) {
		// With `allowInsecure`, `localhost` is left to resolution: loopback passes
		// there, anything else the name points at is still blocked.
		throw new EgressBlocked(`host '${host}' names a private network`);
	}
	return u;
}

const isBun = () => typeof (globalThis as { Bun?: unknown }).Bun !== "undefined";

/** Connect to `pin` while presenting `host` for SNI and certificate checks.
 *  Bun reads `tls.serverName`; Node's fetch needs an undici dispatcher whose
 *  connector resolves to the pinned address. */
async function pinnedInit(
	host: string,
	pin: LookupAddress,
	u: URL,
	init: RequestInit,
): Promise<[URL, RequestInit]> {
	if (isBun()) {
		const target = new URL(u);
		target.hostname = pin.family === 6 ? `[${pin.address}]` : pin.address;
		const headers = new Headers(init.headers);
		headers.set("Host", u.host);
		return [target, { ...init, headers, tls: { serverName: host } } as RequestInit];
	}
	const { Agent } = await import("undici");
	const dispatcher = new Agent({
		connect: {
			lookup: (_h, _o, cb) =>
				cb(null, [{ address: pin.address, family: pin.family }]),
		},
	});
	return [u, { ...init, dispatcher } as unknown as RequestInit];
}

/** One hop: resolve, validate every answer, connect to the pinned address. */
async function pinnedFetch(
	u: URL,
	init: RequestInit,
	options: SafeFetchOptions,
): Promise<Response> {
	const insecure = options.allowInsecure === true;
	const doFetch = options.fetch ?? globalThis.fetch;
	const host = bareHost(u);
	let target = u;
	let current = init;

	if (!isIP(host)) {
		let found: LookupAddress[];
		try {
			found = await (options.lookup ?? ((h) => dnsLookup(h, { all: true })))(
				host,
			);
		} catch (e) {
			throw new EgressBlocked(
				`could not resolve '${host}': ${String(e).slice(0, 120)}`,
			);
		}
		const [pin] = found;
		if (!pin) throw new EgressBlocked(`'${host}' resolved to no addresses`);
		for (const a of found) {
			if (!isPublicAddress(a.address, a.family, insecure))
				throw new EgressBlocked(
					`'${host}' resolves to ${a.address}, which is not publicly routable`,
				);
		}
		[target, current] = await pinnedInit(host, pin, u, init);
	}
	return doFetch(target, { ...current, redirect: "manual" });
}

/**
 * `fetch` for URLs you did not choose. Same signature and semantics as `fetch`,
 * minus what makes SSRF easy: every hop is validated, resolved and pinned.
 * Throws `EgressBlocked` when a URL must not be dereferenced; network failures
 * throw whatever `fetch` throws.
 */
export async function safeFetch(
	raw: string,
	init: RequestInit = {},
	options: SafeFetchOptions = {},
): Promise<Response> {
	const maxRedirects = options.maxRedirects ?? 3;
	let target = assertPublicUrl(raw, options);
	let current = init;

	for (let hop = 0; ; hop++) {
		const resp = await pinnedFetch(target, current, options);
		const location = resp.headers.get("location");
		if (resp.status < 300 || resp.status > 399 || !location) return resp;
		if (hop >= maxRedirects) throw new EgressBlocked("too many redirects");

		const next = assertPublicUrl(new URL(location, target).href, options);
		const headers = new Headers(current.headers);
		// Credentials are scoped to the origin they were issued for.
		if (next.origin !== target.origin) headers.delete("authorization");
		// 301/302 on a non-GET/HEAD, and 303 always, become GET without a body:
		// what `redirect: "follow"` would have done.
		const drop =
			resp.status === 303 ||
			((resp.status === 301 || resp.status === 302) &&
				(current.method ?? "GET").toUpperCase() !== "HEAD");
		if (drop) {
			const { body: _body, ...rest } = current;
			current = { ...rest, headers, method: "GET" };
		} else current = { ...current, headers };
		target = next;
	}
}

/** `safeFetch` and `assertPublicUrl` with `options` bound. */
export function createSafeFetch(options: SafeFetchOptions = {}) {
	return {
		fetch: (raw: string, init?: RequestInit) => safeFetch(raw, init, options),
		assertPublicUrl: (raw: string) => assertPublicUrl(raw, options),
	};
}
