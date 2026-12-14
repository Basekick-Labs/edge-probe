# edge-probe

A tiny HTTP server for checking how an edge proxy rewrites cookies.

- `/` answers with five separate `Set-Cookie` headers, some with a `Domain` attribute.
- `/ws` upgrades to a websocket (its `101` carries a `Set-Cookie`) and echoes text frames.
- `/sse` streams three server-sent events a second apart, with a `Set-Cookie`.

Standard library only; listens on `$PORT` (default 8080).
