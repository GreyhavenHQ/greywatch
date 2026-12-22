"""Local HTTPS upstream for the disposable Linux endpoint integration test."""
import http.server
import ssl
import subprocess

subprocess.run([
    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-keyout", "/cert/key.pem", "-out", "/cert/cert.pem", "-subj", "/CN=origin",
    "-addext", "subjectAltName=DNS:origin",
], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"linux-ee-origin\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

server = http.server.ThreadingHTTPServer(("0.0.0.0", 9443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/cert/cert.pem", "/cert/key.pem")
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
