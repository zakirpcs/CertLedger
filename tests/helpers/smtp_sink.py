"""Tiny SMTP server for the email tests: STARTTLS, AUTH PLAIN/LOGIN, saves each
message to OUT_DIR as N.eml. Accepts only USER/PASS. Standard library only.

    python smtp_sink.py <port> <out_dir> <cert.pem> <key.pem> <user> <password>
"""
import base64, itertools, pathlib, socketserver, ssl, sys

PORT, OUT, CERT, KEY, USER, PASSWORD = int(sys.argv[1]), pathlib.Path(sys.argv[2]), *sys.argv[3:7]
OUT.mkdir(parents=True, exist_ok=True)
counter = itertools.count(1)
ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
ctx.load_cert_chain(CERT, KEY)


class Handler(socketserver.StreamRequestHandler):
    def send(self, line):
        self.wfile.write((line + "\r\n").encode()); self.wfile.flush()

    def readline(self):
        return self.rfile.readline(65536).decode("utf-8", "replace").rstrip("\r\n")

    def handle(self):
        tls = authed = False
        mail_from, rcpts = None, []
        self.send("220 sink ESMTP")
        while True:
            line = self.readline()
            if not line and self.rfile.closed:
                return
            cmd = line.split(" ", 1)[0].upper()
            arg = line[len(cmd) + 1:]
            if cmd in ("EHLO", "HELO"):
                caps = ["250-sink"] + (["250-AUTH PLAIN LOGIN"] if tls else ["250-STARTTLS"]) + ["250 8BITMIME"]
                for c in caps:
                    self.send(c)
            elif cmd == "STARTTLS" and not tls:
                self.send("220 go ahead")
                self.request = ctx.wrap_socket(self.request, server_side=True)
                self.rfile = self.request.makefile("rb"); self.wfile = self.request.makefile("wb")
                tls = True
            elif cmd == "AUTH":
                parts = arg.split()
                if parts[0].upper() == "PLAIN":
                    blob = parts[1] if len(parts) > 1 else (self.send("334 ") or self.readline())
                    _, u, p = base64.b64decode(blob).decode().split("\0")
                else:
                    self.send("334 VXNlcm5hbWU6"); u = base64.b64decode(self.readline()).decode()
                    self.send("334 UGFzc3dvcmQ6"); p = base64.b64decode(self.readline()).decode()
                if (u, p) == (USER, PASSWORD):
                    authed = True; self.send("235 ok")
                else:
                    self.send("535 5.7.8 bad credentials")
            elif cmd == "MAIL":
                if not authed:
                    self.send("530 5.7.0 authentication required"); continue
                mail_from, rcpts = arg, []; self.send("250 ok")
            elif cmd == "RCPT":
                rcpts.append(arg); self.send("250 ok")
            elif cmd == "DATA":
                self.send("354 end with .")
                lines = []
                while (l := self.readline()) != ".":
                    lines.append(l[1:] if l.startswith("..") else l)
                n = next(counter)
                (OUT / f"{n:03d}.eml").write_text(f"X-Envelope-To: {' '.join(rcpts)}\r\n" + "\r\n".join(lines) + "\r\n")
                self.send(f"250 queued as {n}")
            elif cmd == "RSET":
                mail_from, rcpts = None, []; self.send("250 ok")
            elif cmd == "NOOP":
                self.send("250 ok")
            elif cmd == "QUIT":
                self.send("221 bye"); return
            else:
                self.send("502 not implemented")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


Server(("0.0.0.0", PORT), Handler).serve_forever()
