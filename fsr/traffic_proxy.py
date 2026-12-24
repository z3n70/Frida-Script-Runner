"""Recording HTTP/HTTPS interception proxy with an on-device-installable CA.

Mobile devices are pointed at this proxy (``adb shell settings put global
http_proxy`` or Wi-Fi proxy); the proxy records every request/response into the
``traffic`` table of ``fsr.pentest_graph`` and emits live ``pentest_event``
events. HTTPS is intercepted by minting a per-host leaf certificate signed by a
local CA stored in ``config/pentest_ca/``.

Standard library only (``ssl``, ``socket``, ``socketserver``, ``http.client``);
certificate minting uses ``cryptography`` when importable and falls back to the
``openssl`` CLI. Listens on 127.0.0.1 by default — never expose it publicly.
"""
import gzip
import http.client
import ipaddress
import os
import socket
import socketserver
import ssl
import threading
import time
import urllib.parse
import zlib

from fsr import pentest_graph as graph
from fsr.state import BASE_DIR, log_to_fsr_logs, socketio

CA_DIR = os.path.join(BASE_DIR, "config", "pentest_ca")
CA_KEY = os.path.join(CA_DIR, "ca.key")
CA_CERT = os.path.join(CA_DIR, "ca.crt")
LEAF_DIR = os.path.join(CA_DIR, "leaves")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8888
_MAX_CAPTURE_CAPTURE = 65536

_LOCK = threading.RLock()
_CA = {"ready": False, "error": ""}
_LEAVES = {}  # host -> ssl.SSLContext


# ------------------------------------------------------------------ CA / certs

def _ensure_dirs():
    os.makedirs(CA_DIR, exist_ok=True)
    os.makedirs(LEAF_DIR, exist_ok=True)


def _openssl(*args, input_bytes=None):
    import subprocess

    return subprocess.run(
        ["openssl", *args], input=input_bytes, capture_output=True, timeout=60
    )


def _write_private(path, data):
    with open(path, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def _generate_ca_cryptography():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime as _dt

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Frida Script Runner"),
            x509.NameAttribute(NameOID.COMMON_NAME, "FSR Pentest Proxy CA"),
        ]
    )
    now = _dt.datetime.now(_dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    _write_private(CA_KEY, key_pem)
    with open(CA_CERT, "wb") as f:
        f.write(cert_pem)


def _generate_ca_openssl():
    r = _openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", CA_KEY, "-out", CA_CERT, "-days", "3650",
        "-subj", "/O=Frida Script Runner/CN=FSR Pentest Proxy CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    if r.returncode != 0:
        raise RuntimeError((r.stderr or b"").decode("utf-8", "replace")[:300] or "openssl failed")
    try:
        os.chmod(CA_KEY, 0o600)
    except Exception:
        pass


def _generate_leaf_cryptography(host):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    import datetime as _dt

    with open(CA_KEY, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(CA_CERT, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = _dt.datetime.now(_dt.timezone.utc)
    try:
        san = [x509.IPAddress(ipaddress.ip_address(host))]
    except ValueError:
        san = [x509.DNSName(host)]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )


def _generate_leaf_openssl(host, cert_path, key_path):
    safe = host.replace(":", "_")
    csr = os.path.join(LEAF_DIR, f"{safe}.csr")
    ext = os.path.join(LEAF_DIR, f"{safe}.ext")
    san = f"IP:{host}" if _is_ip(host) else f"DNS:{host}"
    with open(ext, "w", encoding="utf-8") as f:
        f.write(
            f"subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
        )
    r = _openssl(
        "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key_path,
        "-out", csr, "-subj", f"/CN={host[:64]}",
    )
    if r.returncode != 0:
        raise RuntimeError((r.stderr or b"").decode("utf-8", "replace")[:300])
    r = _openssl(
        "x509", "-req", "-in", csr, "-CA", CA_CERT, "-CAkey", CA_KEY, "-CAcreateserial",
        "-out", cert_path, "-days", "365", "-extfile", ext,
    )
    for p in (csr, ext):
        try:
            os.remove(p)
        except Exception:
            pass
    if r.returncode != 0:
        raise RuntimeError((r.stderr or b"").decode("utf-8", "replace")[:300])


def ensure_ca():
    """Create the local CA on first use. Returns {ready, error, cert_path}."""
    with _LOCK:
        if os.path.exists(CA_KEY) and os.path.exists(CA_CERT):
            _CA["ready"] = True
            _CA["error"] = ""
            return dict(_CA)
        _ensure_dirs()
        try:
            _generate_ca_cryptography()
        except Exception as exc:
            try:
                _generate_ca_openssl()
            except Exception as exc2:
                _CA["ready"] = False
                _CA["error"] = f"cryptography: {exc}; openssl: {exc2}"
                return dict(_CA)
        _CA["ready"] = True
        _CA["error"] = ""
        try:
            os.chmod(CA_CERT, 0o644)
        except Exception:
            pass
        return dict(_CA)


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def ca_info():
    info = ensure_ca()
    info["cert_path"] = CA_CERT if os.path.exists(CA_CERT) else ""
    info["fingerprint"] = ""
    if info["ready"]:
        try:
            import hashlib

            with open(CA_CERT, "rb") as f:
                der = ssl.PEM_cert_to_DER_cert(f.read().decode("ascii"))
            digest = hashlib.sha256(der).hexdigest().upper()
            info["fingerprint"] = ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))
        except Exception:
            pass
        try:
            with open(CA_CERT, "r", encoding="ascii") as f:
                info["pem"] = f.read()
        except Exception:
            info["pem"] = ""
    return info


def leaf_context(host):
    """Return an SSLContext presenting a CA-signed leaf for ``host``."""
    host = (host or "").strip().lower()
    if not host:
        raise ValueError("host is required")
    with _LOCK:
        ctx = _LEAVES.get(host)
        if ctx is not None:
            return ctx
        ensure_ca()
        _ensure_dirs()
        safe = host.replace(":", "_").replace("/", "_")
        cert_path = os.path.join(LEAF_DIR, f"{safe}.crt")
        key_path = os.path.join(LEAF_DIR, f"{safe}.key")
        if not (os.path.exists(cert_path) and os.path.exists(key_path)):
            try:
                cert_pem, key_pem = _generate_leaf_cryptography(host)
                with open(cert_path, "wb") as f:
                    f.write(cert_pem)
                _write_private(key_path, key_pem)
            except Exception:
                _generate_leaf_openssl(host, cert_path, key_path)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path, key_path)
        _LEAVES[host] = ctx
        return ctx


def clear_leaf_cache():
    with _LOCK:
        _LEAVES.clear()


# ------------------------------------------------------------------ scope helpers

def scope_matches(host, patterns):
    """True when host matches any scope pattern (``*.example.com``, exact, or IP)."""
    host = (host or "").lower().strip(".")
    if not patterns:
        return True
    for raw in patterns:
        p = str(raw or "").strip().lower().strip(".")
        if not p:
            continue
        if p.startswith("*."):
            suffix = p[1:]  # ".example.com"
            if host.endswith(suffix) or host == p[2:]:
                return True
        elif host == p or host.endswith("." + p):
            return True
    return False


# ------------------------------------------------------------------ HTTP parsing

def _recv_until(sock, marker=b"\r\n\r\n", initial=b"", limit=1 << 16):
    buf = bytearray(initial)
    while marker not in buf:
        chunk = sock.recv(8192)
        if not chunk:
            return bytes(buf), b""
        buf.extend(chunk)
        if len(buf) > limit and marker not in buf:
            raise ValueError("header section too large")
    head, rest = bytes(buf).split(marker, 1)
    return head, rest


def _read_exact(sock, n, initial=b""):
    buf = bytearray(initial)
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf[:n]), bytes(buf[n:])


def _parse_head(head):
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    first = lines[0] if lines else ""
    headers = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return first, headers


def _header_get(headers, name, default=""):
    low = name.lower()
    for k, v in headers:
        if k.lower() == low:
            return v
    return default


def _read_body(sock, headers, rest):
    te = _header_get(headers, "Transfer-Encoding").lower()
    if "chunked" in te:
        return _read_chunked(sock, rest)
    cl = _header_get(headers, "Content-Length", "")
    if cl.isdigit():
        body, extra = _read_exact(sock, int(cl), rest)
        return body
    # no body framing on requests: anything already buffered belongs to body
    return rest


def _read_chunked(sock, rest):
    buf = bytearray(rest)
    out = bytearray()
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(8192)
            if not chunk:
                return bytes(out)
            buf.extend(chunk)
        line, remainder = bytes(buf).split(b"\r\n", 1)
        size = int(line.split(b";")[0].strip() or b"0", 16)
        buf = bytearray(remainder)
        if size == 0:
            # trailing CRLF (trailers ignored)
            while b"\r\n" not in buf:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(out)
        while len(buf) < size + 2:
            chunk = sock.recv(max(8192, size - len(buf) + 2))
            if not chunk:
                break
            buf.extend(chunk)
        out.extend(buf[:size])
        buf = bytearray(buf[size + 2:])
        if len(out) > 8 * 1024 * 1024:
            break


def _decode_body(raw, headers):
    """Best-effort text view of a body (gzip/deflate decoded) for storage/display."""
    if not raw:
        return ""
    enc = _header_get(headers, "Content-Encoding").lower()
    try:
        if "gzip" in enc:
            return gzip.decompress(raw).decode("utf-8", "replace")
        if "deflate" in enc:
            return zlib.decompress(raw).decode("utf-8", "replace")
    except Exception:
        pass
    return raw.decode("utf-8", "replace")


# ------------------------------------------------------------------ proxy server

class RecordingProxy:
    """Threaded HTTP proxy with HTTPS MITM and traffic recording."""

    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT):
        self.host = host
        self.port = int(port)
        self._server = None
        self._thread = None
        self._task_id = ""
        self._scope = []
        self._only_scope = False
        self._running = False
        self._stats = {"requests": 0, "https": 0, "http": 0, "errors": 0, "dropped": 0, "started_at": 0}

    # -- lifecycle
    def start(self):
        if self._running:
            return True
        handler = _make_handler(self)
        socketserver.ThreadingTCPServer.allow_reuse_address = True
        self._server = _ThreadedServer((self.host, self.port), handler, self)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.3}, daemon=True)
        self._thread.start()
        self._running = True
        self._stats["started_at"] = time.time()
        log_to_fsr_logs(f"[PENTEST-PROXY] listening on {self.host}:{self.port}")
        return True

    def stop(self):
        srv = self._server
        self._running = False
        self._server = None
        if srv:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        log_to_fsr_logs("[PENTEST-PROXY] stopped")
        return True

    def running(self):
        return bool(self._running and self._server)

    def set_context(self, task_id="", scope=None, only_scope=False):
        self._task_id = task_id or ""
        self._scope = list(scope or [])
        self._only_scope = bool(only_scope)

    def status(self):
        return {
            "running": self.running(),
            "host": self.host,
            "port": self.port,
            "task_id": self._task_id,
            "scope": self._scope,
            "only_scope": self._only_scope,
            "stats": dict(self._stats),
            "ca": {k: v for k, v in ca_info().items() if k != "pem"},
        }

    # -- recording
    def record(self, method, scheme, host, port, path, query, req_headers, req_body,
               status, resp_headers, resp_body, duration_ms, size=0):
        self._stats["requests"] += 1
        if scheme == "https":
            self._stats["https"] += 1
        else:
            self._stats["http"] += 1
        in_scope = scope_matches(host, self._scope)
        if self._only_scope and not in_scope:
            self._stats["dropped"] += 1
            return None
        rec = {
            "task_id": self._task_id,
            "method": method,
            "scheme": scheme,
            "host": host,
            "port": port,
            "path": path or "/",
            "query": query or "",
            "req_headers": req_headers,
            "req_body": req_body,
            "status": status,
            "resp_headers": resp_headers,
            "resp_body": resp_body,
            "size": size,
            "source": "proxy",
            "scope_match": in_scope,
            "started_at": time.time() - (duration_ms / 1000.0),
            "duration_ms": int(duration_ms),
        }
        try:
            rec_id = graph.add_traffic(rec)
        except Exception as exc:
            self._stats["errors"] += 1
            log_to_fsr_logs(f"[PENTEST-PROXY] record failed: {exc}")
            return None
        payload = {
            "id": rec_id,
            "task_id": self._task_id,
            "method": rec["method"],
            "scheme": rec["scheme"],
            "host": rec["host"],
            "port": rec["port"],
            "path": rec["path"].split("?")[0],
            "query": rec["query"],
            "status": rec["status"],
            "size": rec["size"],
            "duration_ms": rec["duration_ms"],
            "in_scope": in_scope,
        }
        try:
            socketio.emit("pentest_event", {"type": "traffic", "traffic": payload})
        except Exception:
            pass
        return rec_id


class _ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler, proxy):
        self.proxy = proxy
        super().__init__(addr, handler)


class _ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        proxy = self.server.proxy
        conn = self.request
        conn.settimeout(20)
        try:
            head, rest = _recv_until(conn)
            if not head:
                return
            first, headers = _parse_head(head)
            parts = first.split(" ")
            if len(parts) < 3:
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            if method == "CONNECT":
                self._handle_connect(proxy, conn, target)
                return
            self._handle_plain(proxy, conn, method, target, headers, rest)
        except (socket.timeout, ConnectionResetError, BrokenPipeError, ValueError):
            return
        except Exception as exc:
            proxy._stats["errors"] += 1
            log_to_fsr_logs(f"[PENTEST-PROXY] handler error: {exc}")
        finally:
            try:
                conn.close()
            except Exception:
                pass

    # -- plain HTTP through the proxy
    def _handle_plain(self, proxy, conn, method, target, headers, rest):
        parsed = urllib.parse.urlsplit(target)
        if not parsed.hostname:
            # origin-form request: cannot route it
            self._send_simple(conn, 400, "Bad Request", b"Proxy requires absolute-form URL")
            return
        scheme = parsed.scheme or "http"
        host = parsed.hostname
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        body = _read_body(conn, headers, rest)
        started = time.time()
        status, resp_headers, resp_body, err = _forward(
            method, scheme, host, port, parsed.path or "/", parsed.query, headers, body
        )
        duration = (time.time() - started) * 1000.0
        if err:
            self._send_simple(conn, 502, "Bad Gateway", err.encode("utf-8", "replace"))
            proxy._stats["errors"] += 1
            return
        self._relay_response(conn, status, resp_headers, resp_body)
        req_headers = _headers_to_dict(headers)
        try:
            proxy.record(
                method, scheme, host, port, path, parsed.query, req_headers,
                _decode_body(body, headers)[:_MAX_CAPTURE_CAPTURE],
                status, _headers_to_dict(resp_headers),
                _decode_body(resp_body, resp_headers)[:_MAX_CAPTURE_CAPTURE],
                duration, size=len(resp_body),
            )
        except Exception as exc:
            log_to_fsr_logs(f"[PENTEST-PROXY] record error: {exc}")

    # -- HTTPS MITM tunnel
    def _handle_connect(self, proxy, conn, target):
        if ":" in target:
            host, port_s = target.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                port = 443
        else:
            host, port = target, 443
        host = host.strip("[]").lower()
        try:
            ctx = leaf_context(host)
        except Exception as exc:
            proxy._stats["errors"] += 1
            self._send_simple(conn, 502, "Bad Gateway", f"CA error: {exc}".encode("utf-8", "replace"))
            return
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: FSR-Pentest-Proxy\r\n\r\n")
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
        except Exception:
            return
        tls.settimeout(20)
        try:
            pending = b""
            for _ in range(200):
                try:
                    head, rest = _recv_until(tls, initial=pending)
                except (socket.timeout, ssl.SSLError, OSError):
                    break
                if not head:
                    break
                pending = b""
                first, headers = _parse_head(head)
                parts = first.split(" ")
                if len(parts) < 3:
                    break
                method, path_q, _version = parts[0].upper(), parts[1], parts[2]
                body = _read_body(tls, headers, rest)
                started = time.time()
                status, resp_headers, resp_body, err = _forward(
                    method, "https", host, port, *path_q.split("?", 1) if "?" in path_q else (path_q, ""), headers, body
                )
                if err:
                    self._send_simple(tls, 502, "Bad Gateway", err.encode("utf-8", "replace"), close=True)
                    proxy._stats["errors"] += 1
                    break
                keep = _header_get(headers, "Connection").lower() != "close"
                self._relay_response(tls, status, resp_headers, resp_body, force_close=True)
                duration = (time.time() - started) * 1000.0
                q = path_q.split("?", 1)
                try:
                    proxy.record(
                        method, "https", host, port, q[0], q[1] if len(q) > 1 else "",
                        _headers_to_dict(headers), _decode_body(body, headers)[:_MAX_CAPTURE_CAPTURE],
                        status, _headers_to_dict(resp_headers),
                        _decode_body(resp_body, resp_headers)[:_MAX_CAPTURE_CAPTURE],
                        duration, size=len(resp_body),
                    )
                except Exception as exc:
                    log_to_fsr_logs(f"[PENTEST-PROXY] record error: {exc}")
                if not keep:
                    break
            # one request per tunnel: the client reconnects and issues a fresh CONNECT
        finally:
            try:
                tls.close()
            except Exception:
                pass

    def _relay_response(self, sock, status, headers, body, force_close=True):
        reason = _reason_phrase(status)
        out_headers = []
        for k, v in headers:
            kl = k.lower()
            if kl in ("connection", "keep-alive", "proxy-authenticate", "transfer-encoding", "content-length"):
                continue
            out_headers.append((k, v))
        out_headers.append(("Content-Length", str(len(body))))
        out_headers.append(("Connection", "close" if force_close else "keep-alive"))
        head = f"HTTP/1.1 {status} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in out_headers) + "\r\n"
        try:
            sock.sendall(head.encode("iso-8859-1", "replace") + body)
        except Exception:
            pass

    def _send_simple(self, sock, status, reason, body, close=True):
        head = (
            f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\nConnection: {'close' if close else 'keep-alive'}\r\n\r\n"
        )
        try:
            sock.sendall(head.encode("ascii") + body)
        except Exception:
            pass


def _make_handler(proxy):
    return _ProxyHandler


def _headers_to_dict(headers):
    d = {}
    for k, v in headers:
        if k in d:
            d[k] = f"{d[k]}, {v}"
        else:
            d[k] = v
    return d


def _reason_phrase(status):
    import http

    try:
        return http.HTTPStatus(int(status)).phrase
    except Exception:
        return "OK"


def _forward(method, scheme, host, port, path, query, headers, body):
    """Send one request upstream. Returns (status, resp_headers, resp_body, error)."""
    target = path or "/"
    if query:
        target += "?" + query
    req_headers = {}
    for k, v in headers:
        kl = k.lower()
        if kl in ("proxy-connection", "connection", "keep-alive", "proxy-authorization",
                  "transfer-encoding", "content-length", "accept-encoding", "host"):
            continue
        req_headers[k] = v
    req_headers["Host"] = f"{host}:{port}" if port not in (80, 443) else host
    req_headers["Connection"] = "close"
    req_headers["Accept-Encoding"] = "identity"
    if body:
        req_headers["Content-Length"] = str(len(body))
    try:
        if scheme == "https":
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(host, port, timeout=20, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=20)
        try:
            conn.request(method, target, body=body if body else None, headers=req_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = list(resp.getheaders())
            return resp.status, resp_headers, resp_body, ""
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception as exc:
        return 0, [], b"", f"{type(exc).__name__}: {exc}"


# ------------------------------------------------------------------ singleton

_PROXY = RecordingProxy()
_PROXY_LOCK = threading.RLock()


def get_proxy():
    return _PROXY


def start_proxy(host=None, port=None, task_id=None, scope=None, only_scope=False):
    global _PROXY
    with _PROXY_LOCK:
        want_host = (host or _PROXY.host or DEFAULT_HOST).strip()
        if want_host not in ("127.0.0.1", "localhost", "0.0.0.0", "::1"):
            # arbitrary bind addresses are allowed, the UI only defaults to loopback
            pass
        try:
            want_port = int(port or _PROXY.port or DEFAULT_PORT)
        except ValueError:
            raise ValueError("port must be a number")
        if not (1 <= want_port <= 65535):
            raise ValueError("port must be between 1 and 65535")
        if _PROXY.running() and (_PROXY.host != want_host or _PROXY.port != want_port):
            _PROXY.stop()
        if not _PROXY.running():
            _PROXY = RecordingProxy(want_host, want_port)
            try:
                _PROXY.start()
            except OSError as exc:
                raise ValueError(f"Cannot listen on {want_host}:{want_port}: {exc}")
        if task_id is not None:
            task = graph.get_task(task_id) if task_id else None
            meta = (task or {}).get("metadata") or {}
            wanted_scope = scope if scope is not None else (meta.get("scope") or [])
            _PROXY.set_context(task_id or "", wanted_scope, only_scope or bool(meta.get("only_scope")))
        elif scope is not None:
            _PROXY.set_context(_PROXY._task_id, scope, only_scope)
        return _PROXY.status()


def stop_proxy():
    with _PROXY_LOCK:
        _PROXY.stop()
        return _PROXY.status()


def proxy_status():
    return _PROXY.status()


def bind_task(task_id):
    """Associate new traffic with a task (scope taken from task metadata)."""
    task = graph.get_task(task_id) if task_id else None
    meta = (task or {}).get("metadata") or {}
    _PROXY.set_context(task_id or "", meta.get("scope") or [], bool(meta.get("only_scope")))
    return _PROXY.status()
