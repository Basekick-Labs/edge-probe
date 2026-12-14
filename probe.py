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

s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(os.environ.get("PORT", "8080"))))
s.listen(128)
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
