# @ingram-tech/safe-fetch

`fetch` for URLs you did not choose.

A server that dereferences user-supplied URLs — webhook sinks, MCP servers,
OAuth endpoints, "import from URL" — is a request-forgery primitive: the user
picks the host, your process makes the request from inside your network.
`safeFetch` is `fetch` with that taken away. Bun and Node 20+.

```sh
npm install @ingram-tech/safe-fetch
```

```ts
import { safeFetch, EgressBlocked } from "@ingram-tech/safe-fetch";

const res = await safeFetch(webhookUrl, {
	method: "POST",
	headers: { Authorization: `Bearer ${token}` },
	body: JSON.stringify(event),
});
```

Same signature and semantics as `fetch`. When a URL must not be dereferenced it
throws `EgressBlocked`; network failures throw whatever `fetch` throws.

## What it does

1. **Judges the parsed URL, not the string.** `0177.0.0.1`, `2130706433`,
   `127.1`, `0x7f.0.0.1` and `①②⑦.0.0.1` all canonicalise to `127.0.0.1` in
   `new URL()`, so the parser does the de-obfuscation a string check gets wrong.
2. **Allows only `https:`.** Bun's `fetch` honours `file:` URLs, so an
   unrestricted scheme is a local file read.
3. **Judges the resolved address, and connects to the address it judged.** A
   hostname that resolves to `169.254.169.254` passes any name-based check, so
   resolution is mandatory. Validating a name and then handing the name to
   `fetch` re-resolves it, and that gap is the DNS-rebinding window. The name is
   resolved once, every answer is checked, and the connection is pinned to that
   address with SNI and certificate verification kept on the original name.
4. **Re-validates every redirect hop.** An external endpoint can 302 into
   link-local space past a check that only saw the configured URL. Redirects
   are followed by hand, the whole guard runs on each `Location`, and the
   `Authorization` header is dropped when a redirect changes origin.

The address predicate is an allowlist — is this globally routable? — rather
than a denylist of private ranges. Loopback, RFC 1918, CGNAT, link-local,
multicast, ULA, and the IPv6 forms that embed an IPv4 address (v4-mapped,
NAT64, 6to4) are all refused. Names under `.internal`, `.local`, `.localhost`
and `.home.arpa` are refused without resolving.

## Validating at write time

`assertPublicUrl` runs the synchronous part of the guard — scheme, and the
address when the host is already a literal — so a form can reject a bad URL
when it is saved instead of storing it and failing later.

```ts
import { assertPublicUrl } from "@ingram-tech/safe-fetch";

assertPublicUrl("https://hooks.example.com/in"); // → URL
assertPublicUrl("https://169.254.169.254/"); // throws EgressBlocked
```

Passing is necessary, never sufficient: a hostname is only judged once
`safeFetch` resolves it.

## Options

```ts
import { createSafeFetch } from "@ingram-tech/safe-fetch";

const guard = createSafeFetch({
	allowInsecure: process.env.NODE_ENV === "development",
	maxRedirects: 3,
});

await guard.fetch(url, init);
guard.assertPublicUrl(url);
```

| Option          | Default          |                                                                                                       |
| --------------- | ---------------- | ----------------------------------------------------------------------------------------------------- |
| `allowInsecure` | `false`          | Allow `http:` and loopback targets, so a server under test on `localhost` is reachable. Never in production. |
| `maxRedirects`  | `3`              | Redirect hops followed before `EgressBlocked("too many redirects")`.                                  |
| `lookup`        | `dns.lookup`     | Replace DNS resolution. Tests use it to stay offline.                                                 |
| `fetch`         | `globalThis.fetch` | The underlying `fetch`.                                                                             |

The same options are accepted as a third argument to `safeFetch` and a second
argument to `assertPublicUrl`.

## Runtimes

On Bun the connection is pinned with `tls.serverName`, which Bun's `fetch`
reads for SNI and certificate checks. On Node the pin goes through an
[undici](https://github.com/nodejs/undici) `Agent` whose connector answers with
the judged address, so `undici` is an optional peer dependency there:

```sh
npm install undici
```

Deno and Workers are not supported: neither exposes a way to pin the
connection, and a guard that re-resolves is not a guard.

## License

MIT
