# #563's edge probe: cookies a-e as separate headers on /, a 101 carrying
# w on /ws (then a frame echo), and three server-sent events a second apart
# on /sse (carrying s). Stdlib only; listens on $PORT.
import base64, hashlib, os, socket, threading, time
from urllib.parse import parse_qs, urlsplit

# #451's bulk paths: a fixed 1 MiB block of random bytes, repeated. Random
# bytes, and the edge has no compression middleware (and the client asks
# for no encoding): nothing on the way shrinks them.
MIB = 1 << 20
BLOCK = os.urandom(MIB)
FRAME = 65535  # a binary frame's payload: a 4-byte header each (126 + 16-bit length)

def mib(path, key):
    try:
        n = int(parse_qs(urlsplit(path).query).get(key, ["0"])[0])
    except ValueError:
        return 0
    return n if 0 < n <= 2048 else 0

def chunks(total, size=FRAME):
    """total bytes of BLOCK, repeated, in pieces of at most size."""
    sent = 0
    while sent < total:
        off = sent % MIB
        n = min(size, total - sent, MIB - off)
        yield BLOCK[off:off + n]
        sent += n

COOKIES = [
    "a=1; Domain=basekick.dev",
    "b=1; Domain=stl.basekick.dev",
    "c=1; Path=/; Secure; HttpOnly",
    "d=1; Domain=example.com",
    "e=1; domain=BASEKICK.DEV.",
]

def handle(c):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = c.recv(4096)
            if not d:
                return
            buf += d
        head, rest = buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        path = lines[0].split(" ")[1]
        hdr = {l.split(":", 1)[0].strip().lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
        # Expect: 100-continue: answer 100 itself (as Go, nginx and others do),
        # then read the body, then answer as usual.
        if hdr.get("expect", "").lower() == "100-continue":
            c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
        n = int(hdr.get("content-length", "0") or "0")
        while len(rest) < n:
            d = c.recv(65536)
            if not d:
                return
            rest += d
        if n:
            rest = rest[n:]
        from urllib.parse import urlsplit, parse_qs
        u = urlsplit(path)
        qs = {k: v[0] for k, v in parse_qs(u.query).items()}
        if "wait" in qs:  # /?wait=20s: answer after that long (an edge limiter test)
            time.sleep(min(float(qs["wait"].rstrip("s") or 0), 120))
        if u.path == "/data":  # /data?size=N&unit=KB|MB|GB: N units of bytes
            unit = {"KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30}.get(qs.get("unit", "MB").upper(), 1 << 20)
            total = int(float(qs.get("size", "1")) * unit)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % total)
            chunk = b"x" * (1 << 20)
            while total > 0:
                n = min(total, len(chunk))
                c.sendall(chunk[:n])
                total -= n
            return
        if path.startswith("/ws") and hdr.get("upgrade", "").lower() == "websocket":
            acc = base64.b64encode(hashlib.sha1((hdr.get("sec-websocket-key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc +
                      b"\r\nSet-Cookie: w=1; Domain=basekick.dev\r\n\r\n")
            push = mib(path, "push")
            if push:
                # #451: N MiB down in binary frames (frame=<bytes>, 1–65535;
                # default 65535), then a close frame; then the close is
                # finished cleanly (our side shut, the peer's read to its
                # end), so the edge sees the handler return and nothing is
                # cut by a reset.
                try:
                    size = int(parse_qs(urlsplit(path).query).get("frame", [str(FRAME)])[0])
                except ValueError:
                    size = FRAME
                size = size if 0 < size <= FRAME else FRAME
                t0, frames = time.time(), 0
                for piece in chunks(push * MIB, size):
                    n = len(piece)
                    hdr = bytes([0x82, n]) if n < 126 else bytes([0x82, 126]) + n.to_bytes(2, "big")
                    c.sendall(hdr + piece)
                    frames += 1
                c.sendall(bytes([0x88, 2]) + (1000).to_bytes(2, "big"))
                c.shutdown(socket.SHUT_WR)
                c.settimeout(5)
                try:
                    while c.recv(65536):
                        pass
                except OSError:
                    pass
                print("ws push", push, "MiB", frames, "frames", size, "bytes each", "%.1fs" % (time.time() - t0), flush=True)
                return
            data = rest
            while True:
                while len(data) < 6:
                    d = c.recv(4096)
                    if not d:
                        return
                    data += d
                n = data[1] & 0x7F
                while len(data) < 6 + n:
                    data += c.recv(4096)
                mask, payload = data[2:6], data[6:6 + n]
                msg = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                c.sendall(bytes([0x81, len(msg)]) + msg)
                data = data[6 + n:]
        elif path.startswith("/blob"):
            # #451's control: N MiB in one plain response the edge meters.
            n = mib(path, "mb") * MIB
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % n)
            for piece in chunks(n):
                c.sendall(piece)
            print("blob", n, "bytes", flush=True)
        elif path.startswith("/upload"):
            # #451 (B)'s probe: on this request, POST N MiB of the same bytes
            # straight to $UPLOAD_URL (an https URL from env; none built
            # in), then answer what it sent. The pod's own internet traffic,
            # timed by whoever calls this.
            import http.client
            target, n = os.environ.get("UPLOAD_URL", ""), mib(path, "mb") * MIB
            if not target.startswith("https://") or not n:
                body = b"set UPLOAD_URL (https) and ask /upload?mb=N, N 1-2048\n"
                c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
                return
            t = urlsplit(target)
            t0 = time.time()
            try:
                h = http.client.HTTPSConnection(t.hostname, t.port or 443, timeout=300)
                h.putrequest("POST", (t.path or "/") + ("?" + t.query if t.query else ""))
                h.putheader("Content-Type", "application/octet-stream")
                h.putheader("Content-Length", str(n))
                h.endheaders()
                for piece in chunks(n, MIB):
                    h.send(piece)
                r = h.getresponse()
                r.read()
                result = "sent %d bytes to %s: %d in %.1fs\n" % (n, t.hostname, r.status, time.time() - t0)
                h.close()
            except Exception as e:
                result = "upload failed after %.1fs: %s\n" % (time.time() - t0, repr(e)[:200])
            print("upload", result.strip(), flush=True)
            body = result.encode()
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
        elif path.startswith("/sse"):
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nSet-Cookie: s=1; Domain=basekick.dev\r\nTransfer-Encoding: chunked\r\n\r\n")
            for i in range(3):
                ev = ("data: %d\n\n" % i).encode()
                c.sendall(b"%x\r\n%s\r\n" % (len(ev), ev))
                time.sleep(1)
            c.sendall(b"0\r\n\r\n")
        else:
            body = b"edge-probe #563\n"
            c.sendall(b"HTTP/1.1 200 OK\r\n" + b"".join(b"Set-Cookie: " + v.encode() + b"\r\n" for v in COOKIES) +
                      b"Content-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
    finally:
        c.close()

# Outbound checks from inside the pod, logged at start and every 30 s while
# the app runs, from env (nothing here names an address):
#   CHECK_URLS   comma-separated https URLs: logs each one's status
#   CHECK_BODY   comma-separated URLs whose body is logged (e.g. an
#                address echo, to see the pod's egress address)
#   CHECK_CLOSED comma-separated host:port pairs that must not connect
def checks():
    import urllib.request, urllib.error
    while True:
        for u in filter(None, os.environ.get("CHECK_URLS", "").split(",")):
            try:
                r = urllib.request.urlopen(u, timeout=10); print("check url", u, r.status, flush=True)
            except urllib.error.HTTPError as e:
                body = e.read(300).decode("utf-8", "replace").replace("\n", " ")
                print("check url", u, e.code, body[:200], flush=True)
            except Exception as e:
                print("check url", u, "error", repr(e)[:200], flush=True)
        for u in filter(None, os.environ.get("CHECK_BODY", "").split(",")):
            try:
                print("check body", u, urllib.request.urlopen(u, timeout=10).read(200).decode().strip(), flush=True)
            except Exception as e:
                print("check body", u, "error", repr(e)[:200], flush=True)
        for u in filter(None, os.environ.get("CHECK_COOKIES", "").split(",")):
            try:
                r = urllib.request.urlopen(u, timeout=10)
                print("check cookies", u, r.status, r.headers.get_all("Set-Cookie"), flush=True)
            except Exception as e:
                print("check cookies", u, "error", repr(e)[:200], flush=True)
        for u in filter(None, os.environ.get("CHECK_WS", "").split(",")):
            try:
                import ssl, base64 as b64
                h = u.split("//", 1)[1].split("/", 1)[0]
                p = "/" + u.split("//", 1)[1].split("/", 1)[1] if "/" in u.split("//", 1)[1] else "/"
                ws = ssl.create_default_context().wrap_socket(socket.create_connection((h, 443), timeout=10), server_hostname=h)
                ws.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (p, h, b64.b64encode(os.urandom(16)).decode())).encode())
                buf = b""
                while b"\r\n\r\n" not in buf:
                    d = ws.recv(4096)
                    if not d:
                        break
                    buf += d
                head, rest = buf.split(b"\r\n\r\n", 1)
                lines = head.decode("latin-1").split("\r\n")
                msg, mask = b"ping-from-pod", os.urandom(4)
                ws.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + bytes(x ^ mask[i % 4] for i, x in enumerate(msg)))
                while len(rest) < 2 + len(msg):
                    rest += ws.recv(4096)
                print("check ws", u, lines[0], [l for l in lines if l.lower().startswith("set-cookie")], "echo", rest[2:2 + rest[1]].decode(), flush=True)
                ws.close()
            except Exception as e:
                print("check ws", u, "error", repr(e)[:200], flush=True)
        for hp in filter(None, os.environ.get("CHECK_CLOSED", "").split(",")):
            h, p = hp.rsplit(":", 1)
            try:
                socket.create_connection((h, int(p)), timeout=5).close(); print("check closed", hp, "OPEN", flush=True)
            except Exception as e:
                print("check closed", hp, "closed", type(e).__name__, flush=True)
        time.sleep(30)

if any(os.environ.get(k) for k in ("CHECK_URLS", "CHECK_BODY", "CHECK_CLOSED", "CHECK_COOKIES", "CHECK_WS")):
    threading.Thread(target=checks, daemon=True).start()

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(os.environ.get("PORT", "8080"))))
s.listen(128)
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
