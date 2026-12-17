# edge-probe

A tiny HTTP server for checking how an edge proxy rewrites cookies.

- `/` answers with five separate `Set-Cookie` headers, some with a `Domain` attribute. A request with `Expect: 100-continue` gets the server's own `100 Continue` before its body is read.
- `/ws` upgrades to a websocket (its `101` carries a `Set-Cookie`) and echoes text frames.
- `/sse` streams three server-sent events a second apart, with a `Set-Cookie`.
- `/ws?push=N[&frame=B]` (#451): after the `101`, sends N MiB (1–2048) of random bytes in binary frames of B bytes (1–65,535; default 65,535), then a close frame, and finishes the close cleanly.
- `/blob?mb=N` (#451): an HTTP `200` with `Content-Length` N MiB of the same bytes.
- `/upload?mb=N` (#451): POSTs N MiB (1–2048) of the same bytes to `$UPLOAD_URL` (an https URL; none built in), then answers how many bytes it sent, the status and the time. The pod's own internet traffic, at a moment the caller picks.

Standard library only; listens on `$PORT` (default 8080).

Optional outbound checks, logged at start and every 30 s (targets from env, none built in): `CHECK_URLS` (status of each URL), `CHECK_BODY` (body of each URL, e.g. an address echo), `CHECK_COOKIES` (each URL's `Set-Cookie` headers), `CHECK_WS` (a websocket URL: its status line, cookies and an echo), `CHECK_CLOSED` (`host:port` pairs expected not to connect).

Also `/data?size=N&unit=KB|MB|GB` (N units of bytes) and `?wait=20s` on any path (answer after that long), as `traefik/whoami` offers.
