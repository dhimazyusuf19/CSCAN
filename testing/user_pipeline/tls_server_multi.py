#!/usr/bin/env python3
# Server TLS 1.3 parametrik: python3 tls_server_multi.py <port> <cert> <key>
import socket, ssl, sys
port, crt, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(crt, key)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(5)
print(f"TLS 1.3 siap di 127.0.0.1:{port}", flush=True)
while True:
    try:
        conn, _ = srv.accept()
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(2)
                try: tls.recv(1024)
                except Exception: pass
        except Exception: pass
        finally:
            try: conn.close()
            except Exception: pass
    except Exception: pass
