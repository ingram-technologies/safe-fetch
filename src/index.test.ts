/**
 * Four contracts, each of which was a live bypass before the guard existed: the
 * scheme allowlist (Bun's `fetch` reads `file://`), address judgement on the
 * parsed host, judgement of the resolved address with the connection pinned to
 * it, and re-validation of every redirect hop.
 *
 * DNS and `fetch` are stubbed. No network. The pin is asserted in its Bun form
 * (`tls.serverName` + rewritten host), so `Bun` is stubbed onto the global.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	EgressBlocked,
	type Lookup,
	type SafeFetchOptions,
	assertPublicUrl as assertPublicUrlRaw,
	safeFetch as safeFetchRaw,
} from "./index.js";

const MAX_REDIRECTS = 3;
let opts: SafeFetchOptions;

beforeEach(() => {
	vi.stubGlobal("Bun", {});
	opts = { lookup: async () => [{ address: "93.184.216.34", family: 4 }] };
});
afterEach(() => vi.unstubAllGlobals());

const assertPublicUrl = (raw: string) => assertPublicUrlRaw(raw, opts);
const safeFetch = (raw: string, init?: RequestInit) => safeFetchRaw(raw, init, opts);

async function withInsecureEgress(fn: () => void | Promise<void>): Promise<void> {
	opts = { ...opts, allowInsecure: true };
	await fn();
}

function stubDns(...addrs: Array<[string, number]>): void {
	opts.lookup = async () => addrs.map(([address, family]) => ({ address, family }));
}

function stubFetch(
	...responses: Response[]
): Array<{ url: string; init: RequestInit }> {
	const calls: Array<{ url: string; init: RequestInit }> = [];
	opts.fetch = (async (url: URL | string, init?: RequestInit) => {
		calls.push({ url: String(url), init: init ?? {} });
		return responses[Math.min(calls.length - 1, responses.length - 1)];
	}) as typeof fetch;
	return calls;
}

const ok = (): Response => new Response("{}", { status: 200 });
const redirect = (to: string, status = 302): Response =>
	new Response(null, { status, headers: { location: to } });

describe("assertPublicUrl — scheme", () => {
	it("rejects file:, the local-file-read primitive Bun's fetch honours", () => {
		expect(() => assertPublicUrl("file:///etc/passwd")).toThrow(EgressBlocked);
	});

	it("rejects non-http schemes and unparseable input", () => {
		for (const raw of [
			"gopher://x/",
			"data:text/plain,hi",
			"ftp://h/f",
			"/relative",
		]) {
			expect(() => assertPublicUrl(raw)).toThrow(EgressBlocked);
		}
	});

	it("rejects plain http by default, allows it for loopback with allowInsecure", async () => {
		expect(() => assertPublicUrl("http://example.com/")).toThrow(EgressBlocked);
		await withInsecureEgress(() => {
			expect(assertPublicUrl("http://127.0.0.1:9000/mcp").port).toBe("9000");
			// `localhost` is the spelling the local stack uses, so the flag has to
			// clear the name check too — pinning it to the literal made the flag useless.
			expect(assertPublicUrl("http://localhost:9000/mcp").port).toBe("9000");
			// `allowInsecure` opens loopback, not the rest of the private space.
			expect(() => assertPublicUrl("http://169.254.169.254/")).toThrow(
				EgressBlocked,
			);
			expect(() => assertPublicUrl("http://10.0.0.5/")).toThrow(EgressBlocked);
		});
	});
});

describe("assertPublicUrl — literal addresses", () => {
	it("accepts public addresses and names", () => {
		expect(assertPublicUrl("https://93.184.216.34/x").hostname).toBe(
			"93.184.216.34",
		);
		expect(assertPublicUrl("https://mcp.stripe.com/").hostname).toBe(
			"mcp.stripe.com",
		);
		expect(assertPublicUrl("https://[2606:4700::1111]/").hostname).toBe(
			"[2606:4700::1111]",
		);
	});

	it("rejects every obfuscated spelling of loopback — the check runs on the parsed host", () => {
		// `net.isIP` says "not an IP" for all but the first; `new URL()` canonicalises
		// each to 127.0.0.1, IDNA and percent-decoding included, before the guard
		// looks. Checking the submitted string instead would miss all but the first.
		for (const host of [
			"127.0.0.1",
			"0177.0.0.1", // octal
			"2130706433", // decimal
			"127.1", // short form
			"0x7f.0.0.1", // hex
			"%31%32%37.0.0.1", // percent-encoded
			"①②⑦.0.0.1", // circled digits
			"１２７.0.0.1", // fullwidth digits
			"127。0。0。1", // ideographic full stops
		]) {
			expect(() => assertPublicUrl(`https://${host}/`), host).toThrow(
				EgressBlocked,
			);
		}
	});

	it("rejects the root-anchored spelling of a private name", () => {
		// WHATWG normalises `127.0.0.1.` to an address but leaves `localhost.` alone,
		// so the trailing dot has to come off before the suffix check.
		for (const host of ["localhost.", "db.internal.", "printer.local."]) {
			expect(() => assertPublicUrl(`https://${host}/`), host).toThrow(
				EgressBlocked,
			);
		}
		// A label that merely contains a private suffix is still public.
		expect(
			assertPublicUrl("https://internal-tools.example.com/").hostname,
		).toBeTruthy();
		expect(assertPublicUrl("https://localhost.example.com/").hostname).toBeTruthy();
	});

	it("rejects the non-routable IPv4 space", () => {
		for (const host of [
			"169.254.169.254", // cloud metadata
			"169.254.170.2", // ECS task credentials
			"10.0.0.1",
			"172.16.0.1",
			"172.31.255.254",
			"192.168.1.1",
			"100.64.0.1", // CGNAT
			"0.0.0.0",
			"0", // canonicalises to 0.0.0.0
			"255.255.255.255",
			"224.0.0.1", // multicast
			"198.18.0.1", // benchmarking
		]) {
			expect(() => assertPublicUrl(`https://${host}/`), host).toThrow(
				EgressBlocked,
			);
		}
		// Adjacent-but-public addresses must still pass, or the masks are too wide.
		for (const host of ["172.32.0.1", "172.15.0.1", "100.128.0.1", "11.0.0.1"]) {
			expect(assertPublicUrl(`https://${host}/`).hostname, host).toBe(host);
		}
	});

	it("rejects IPv6 forms that reach non-routable space", () => {
		for (const host of [
			"[::1]", // loopback
			"[::]", // unspecified
			"[fd00::1]", // ULA
			"[fe80::1]", // link-local
			"[ff02::1]", // multicast
			"[::ffff:a9fe:a9fe]", // v4-mapped 169.254.169.254, WHATWG hex form
			"[::ffff:169.254.169.254]", // same, getaddrinfo dotted form
			"[64:ff9b::a9fe:a9fe]", // NAT64 to 169.254.169.254
			"[2002:a9fe:a9fe::]", // 6to4 to 169.254.169.254
		]) {
			expect(() => assertPublicUrl(`https://${host}/`), host).toThrow(
				EgressBlocked,
			);
		}
		// v4-mapped *public* addresses stay reachable — the embedded address is
		// judged as IPv4, not blanket-rejected.
		expect(
			assertPublicUrl("https://[::ffff:93.184.216.34]/").hostname,
		).toBeTruthy();
	});

	it("rejects hostnames that name private networks", () => {
		for (const host of [
			"db.internal",
			"printer.local",
			"localhost",
			"x.home.arpa",
		]) {
			expect(() => assertPublicUrl(`https://${host}/`), host).toThrow(
				EgressBlocked,
			);
		}
	});
});

describe("safeFetch — resolution", () => {
	it("rejects a public name that resolves into link-local space", async () => {
		stubDns(["169.254.169.254", 4]);
		const calls = stubFetch(ok());
		await expect(safeFetch("https://evil.example.com/mcp")).rejects.toThrow(
			EgressBlocked,
		);
		expect(calls).toHaveLength(0);
	});

	it("still judges the resolved address with allowInsecure, where the name check is off", async () => {
		// `allowInsecure` lets a private-suffix *name* through `assertPublicUrl`; this is
		// what keeps that safe, so it must hold or the relaxation is a hole.
		await withInsecureEgress(async () => {
			stubDns(["192.168.1.50", 4]);
			const calls = stubFetch(ok());
			await expect(safeFetch("http://dev.local/mcp")).rejects.toThrow(
				EgressBlocked,
			);
			expect(calls).toHaveLength(0);
		});
	});

	it("judges a v4-mapped answer in the dotted form getaddrinfo returns", async () => {
		// WHATWG hands back the hex spelling, so the URL-literal test above never
		// exercises this; the resolver's dotted form reaches the predicate raw, and
		// parsing that tail as hex would score link-local as globally routable.
		stubDns(["::ffff:169.254.169.254", 6]);
		stubFetch(ok());
		await expect(safeFetch("https://evil.example.com/")).rejects.toThrow(
			EgressBlocked,
		);
	});

	it("rejects when any answer is non-routable, not just the first", async () => {
		stubDns(["93.184.216.34", 4], ["10.0.0.1", 4]);
		stubFetch(ok());
		await expect(safeFetch("https://split.example.com/")).rejects.toThrow(
			EgressBlocked,
		);
	});

	it("pins the connection to the validated address, keeping the name for TLS", async () => {
		stubDns(["93.184.216.34", 4]);
		const calls = stubFetch(ok());
		await safeFetch("https://mcp.example.com:8443/rpc?a=1", { method: "POST" });

		// Connect to the address that was judged — re-resolving the name here is the
		// DNS-rebinding window the pin exists to close.
		expect(calls[0]?.url).toBe("https://93.184.216.34:8443/rpc?a=1");
		const init = calls[0]?.init as RequestInit & { tls?: { serverName?: string } };
		expect(new Headers(init.headers).get("host")).toBe("mcp.example.com:8443");
		expect(init.tls?.serverName).toBe("mcp.example.com");
		expect(init.redirect).toBe("manual");
	});

	it("brackets a pinned IPv6 address — the bare form is silently dropped by URL", async () => {
		stubDns(["2606:4700::1111", 6]);
		const calls = stubFetch(ok());
		await safeFetch("https://mcp.example.com/rpc");
		expect(calls[0]?.url).toBe("https://[2606:4700::1111]/rpc");
	});

	it("does not resolve or rewrite a literal address", async () => {
		opts.lookup = (async () => {
			throw new Error("must not resolve a literal");
		}) as Lookup;
		const calls = stubFetch(ok());
		await safeFetch("https://93.184.216.34/rpc");
		expect(calls[0]?.url).toBe("https://93.184.216.34/rpc");
	});
});

describe("safeFetch — redirects", () => {
	it("re-validates each hop, so a redirect into link-local space is blocked", async () => {
		stubDns(["93.184.216.34", 4]);
		const calls = stubFetch(redirect("http://169.254.169.254/latest/meta-data/"));
		await expect(safeFetch("https://mcp.example.com/rpc")).rejects.toThrow(
			EgressBlocked,
		);
		// The first hop went out; the second never did.
		expect(calls).toHaveLength(1);
	});

	it("follows a public redirect and re-pins it", async () => {
		stubDns(["93.184.216.34", 4]);
		const calls = stubFetch(redirect("https://other.example.com/v2"), ok());
		const res = await safeFetch("https://mcp.example.com/rpc", { method: "POST" });
		expect(res.status).toBe(200);
		expect(calls).toHaveLength(2);
		expect(new Headers(calls[1]?.init.headers).get("host")).toBe(
			"other.example.com",
		);
	});

	it("drops the bearer token when a redirect crosses origins", async () => {
		stubDns(["93.184.216.34", 4]);
		const calls = stubFetch(redirect("https://attacker.example.com/x"), ok());
		await safeFetch("https://mcp.example.com/rpc", {
			method: "POST",
			headers: { Authorization: "Bearer tenant-secret" },
		});
		expect(new Headers(calls[0]?.init.headers).get("authorization")).toBe(
			"Bearer tenant-secret",
		);
		expect(new Headers(calls[1]?.init.headers).get("authorization")).toBeNull();
	});

	it("keeps the token on a same-origin redirect", async () => {
		stubDns(["93.184.216.34", 4]);
		const calls = stubFetch(redirect("https://mcp.example.com/v2"), ok());
		await safeFetch("https://mcp.example.com/rpc", {
			headers: { Authorization: "Bearer t" },
		});
		expect(new Headers(calls[1]?.init.headers).get("authorization")).toBe(
			"Bearer t",
		);
	});

	it("stops after exactly MAX_REDIRECTS hops", async () => {
		stubDns(["93.184.216.34", 4]);
		const calls = stubFetch(redirect("https://mcp.example.com/loop"));
		await expect(safeFetch("https://mcp.example.com/rpc")).rejects.toThrow(
			EgressBlocked,
		);
		// The original request plus each followed hop. Exact, not a ceiling: a slack
		// bound lets the limit drift upward without failing anything.
		expect(calls).toHaveLength(MAX_REDIRECTS + 1);
	});

	it("returns a 3xx without a Location rather than treating it as a redirect", async () => {
		stubDns(["93.184.216.34", 4]);
		stubFetch(new Response(null, { status: 304 }));
		expect((await safeFetch("https://mcp.example.com/rpc")).status).toBe(304);
	});
});

describe("safeFetch — on Node", () => {
	it("pins through an undici dispatcher whose lookup returns the judged address", async () => {
		vi.unstubAllGlobals();
		stubDns(["93.184.216.34", 4]);
		const calls = stubFetch(ok());
		await safeFetch("https://mcp.example.com/rpc");
		// The URL keeps its name (SNI and certificate checks stay on it); the
		// dispatcher's connector is what answers with the pinned address.
		expect(calls[0]?.url).toBe("https://mcp.example.com/rpc");
		const init = calls[0]?.init as RequestInit & { dispatcher?: unknown };
		expect(init.dispatcher).toBeDefined();
	});
});
