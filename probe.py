# #563's edge probe: cookies a-e as separate headers on /, a 101 carrying
# w on /ws (then a frame echo), and three server-sent events a second apart
# on /sse (carrying s). Stdlib only; listens on $PORT.
import base64, hashlib, os, socket, threading, time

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
        if path.startswith("/ws") and hdr.get("upgrade", "").lower() == "websocket":
            acc = base64.b64encode(hashlib.sha1((hdr.get("sec-websocket-key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc +
                      b"\r\nSet-Cookie: w=1; Domain=basekick.dev\r\n\r\n")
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
        for hp in filter(None, os.environ.get("CHECK_CLOSED", "").split(",")):
            h, p = hp.rsplit(":", 1)
            try:
                socket.create_connection((h, int(p)), timeout=5).close(); print("check closed", hp, "OPEN", flush=True)
            except Exception as e:
                print("check closed", hp, "closed", type(e).__name__, flush=True)
        time.sleep(30)

if any(os.environ.get(k) for k in ("CHECK_URLS", "CHECK_BODY", "CHECK_CLOSED")):
    threading.Thread(target=checks, daemon=True).start()

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(os.environ.get("PORT", "8080"))))
s.listen(128)
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
