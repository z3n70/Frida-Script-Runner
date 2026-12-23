"""Minimal MCP (Model Context Protocol) client: stdio and streamable HTTP.

No third-party MCP SDK is required: both transports speak newline-delimited or
JSON/SSE-encoded JSON-RPC 2.0, implemented here with the standard library and
`requests`.
"""
import json
import os
import queue
import subprocess
import threading
import time

import requests

PROTOCOL_VERSION = "2024-11-05"
CLIENT_INFO = {"name": "frida-script-runner", "version": "2.0"}


class McpError(Exception):
    """Transport or JSON-RPC failure against an MCP server."""


class _BaseClient:
    def __init__(self, timeout=30.0):
        self.timeout = float(timeout or 30.0)
        self._next_id = 0
        self.server_info = {}

    def _id(self):
        self._next_id += 1
        return self._next_id

    # -- transport primitives (implemented by subclasses) --
    def _send(self, message):
        raise NotImplementedError

    def _receive(self, msg_id, deadline):
        raise NotImplementedError

    def close(self):
        pass

    # -- protocol --
    def request(self, method, params=None):
        msg_id = self._id()
        payload = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        msg = self._receive(msg_id, time.time() + self.timeout)
        if msg is None:
            raise McpError(f"{method}: timed out after {int(self.timeout)}s")
        if msg.get("error"):
            err = msg["error"]
            detail = err.get("message") if isinstance(err, dict) else str(err)
            raise McpError(f"{method}: {detail}")
        return msg.get("result")

    def notify(self, method, params=None):
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def initialize(self):
        result = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            },
        )
        self.server_info = (result or {}).get("serverInfo") or {}
        self.notify("notifications/initialized", {})
        return result or {}

    def list_tools(self):
        tools = []
        cursor = None
        for _ in range(50):  # hard cap on pagination
            params = {"cursor": cursor} if cursor else {}
            result = self.request("tools/list", params) or {}
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return tools

    def call_tool(self, name, arguments=None, timeout=None):
        previous = self.timeout
        if timeout:
            self.timeout = float(timeout)
        try:
            return self.request("tools/call", {"name": name, "arguments": arguments or {}})
        finally:
            self.timeout = previous


class StdioClient(_BaseClient):
    """Spawn a local MCP server and talk JSON-RPC over stdin/stdout."""

    def __init__(self, command, args=None, env=None, cwd=None, timeout=30.0):
        super().__init__(timeout=timeout)
        self.command = command
        self.args = list(args or [])
        self.env = dict(env or {})
        self.cwd = cwd or None
        self.proc = None
        self._messages = queue.Queue()
        self._noise = []
        self._reader = None

    def start(self):
        env = dict(os.environ)
        env.update({str(k): str(v) for k, v in self.env.items()})
        try:
            self.proc = subprocess.Popen(
                [self.command, *self.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=env,
                cwd=self.cwd if self.cwd and os.path.isdir(self.cwd) else None,
            )
        except FileNotFoundError:
            raise McpError(f"command not found: {self.command}")
        except Exception as exc:
            raise McpError(f"failed to start {self.command}: {exc}")
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()
        return self

    def _read_stdout(self):
        try:
            for line in self.proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    self._messages.put(json.loads(line))
                except Exception:
                    # servers sometimes log to stdout; keep it for error messages
                    if len(self._noise) < 40:
                        self._noise.append(line[:300])
        except Exception:
            pass

    def _send(self, message):
        if not self.proc or self.proc.poll() is not None:
            raise McpError("server process is not running")
        try:
            self.proc.stdin.write(json.dumps(message) + "\n")
            self.proc.stdin.flush()
        except Exception as exc:
            raise McpError(f"write failed: {exc}")

    def _drain_stderr(self, limit=600):
        try:
            if self.proc and self.proc.stderr:
                self.proc.poll()
                return (self.proc.stderr.read() or "")[:limit]
        except Exception:
            pass
        return ""

    def _receive(self, msg_id, deadline):
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                return None
            try:
                msg = self._messages.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                if self.proc and self.proc.poll() is not None:
                    # process died; surface whatever is left plus noise for context
                    try:
                        msg = self._messages.get_nowait()
                    except queue.Empty:
                        detail = " | ".join(self._noise[-5:]) or self._drain_stderr()
                        raise McpError(f"server exited with code {self.proc.returncode}: {detail}")
                else:
                    continue
            if msg.get("id") == msg_id:
                return msg
            # notification or unrelated response: ignore and keep waiting

    def close(self):
        try:
            if self.proc:
                try:
                    if self.proc.stdin and not self.proc.stdin.closed:
                        self.proc.stdin.close()
                except Exception:
                    pass
                if self.proc.poll() is None:
                    try:
                        self.proc.terminate()
                        self.proc.wait(timeout=2)
                    except Exception:
                        self.proc.kill()
                try:
                    self.proc.stdout.close()
                except Exception:
                    pass
                try:
                    self.proc.stderr.close()
                except Exception:
                    pass
        except Exception:
            pass
        self.proc = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()


def _parse_sse(text, msg_id):
    """Pick the JSON-RPC response for msg_id from a text/event-stream body."""
    fallback = None
    data_lines = []
    events = []
    for line in (text or "").splitlines():
        if line.startswith("data:"):
            data_lines.append(line[5:].strip())
        elif line.strip() == "" and data_lines:
            events.append("\n".join(data_lines))
            data_lines = []
    if data_lines:
        events.append("\n".join(data_lines))
    for payload in events:
        try:
            msg = json.loads(payload)
        except Exception:
            continue
        if isinstance(msg, dict) and msg.get("id") == msg_id:
            return msg
        if isinstance(msg, dict) and fallback is None:
            fallback = msg
    return fallback


class HttpClient(_BaseClient):
    """Streamable HTTP MCP transport (JSON or SSE response, session id header)."""

    def __init__(self, url, headers=None, timeout=30.0):
        super().__init__(timeout=timeout)
        self.url = url
        self.headers = dict(headers or {})
        self.session_id = None

    def _headers(self):
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        h.update(self.headers)
        if self.session_id:
            h["mcp-session-id"] = self.session_id
        return h

    def _send(self, message):
        if not self.url:
            raise McpError("url is required for http transport")
        try:
            resp = requests.post(
                self.url, json=message, headers=self._headers(), timeout=self.timeout
            )
        except requests.RequestException as exc:
            raise McpError(f"HTTP request failed: {exc}")
        sid = resp.headers.get("mcp-session-id") or resp.headers.get("Mcp-Session-Id")
        if sid:
            self.session_id = sid
        if resp.status_code >= 400:
            raise McpError(f"HTTP {resp.status_code}: {(resp.text or '')[:300]}")
        if "id" not in message:
            # notification: servers reply 202 with no body
            return None
        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "text/event-stream" in ctype:
            msg = _parse_sse(resp.text, message["id"])
        else:
            try:
                body = resp.json() if (resp.text or "").strip() else {}
            except Exception:
                body = _parse_sse(resp.text, message["id"])
            msg = body
        if not isinstance(msg, dict):
            snippet = " ".join((resp.text or "").split())[:160]
            raise McpError(
                f"endpoint did not return JSON-RPC (HTTP {resp.status_code}, "
                f"Content-Type: {ctype or 'unknown'}): {snippet or 'empty body'}"
            )
        self._last = msg
        return None

    def _receive(self, msg_id, deadline):
        msg = getattr(self, "_last", None)
        self._last = None
        return msg


def make_client(server):
    """Build an unstarted client from a stored server config."""
    transport = (server.get("transport") or "stdio").lower()
    timeout = float(server.get("timeout") or 30)
    if transport == "http":
        return HttpClient(server.get("url"), headers=server.get("headers") or {}, timeout=timeout)
    return StdioClient(
        server.get("command"),
        args=server.get("args") or [],
        env=server.get("env") or {},
        cwd=server.get("cwd") or None,
        timeout=timeout,
    )


def probe_server(server, timeout=None):
    """Start the client, initialize, and return {server_info, tools}."""
    client = make_client(server)
    if timeout:
        client.timeout = float(timeout)
    try:
        if isinstance(client, StdioClient):
            client.start()
        client.initialize()
        tools = client.list_tools() if server.get("list_tools", True) else []
        return {"server_info": client.server_info, "tools": tools}
    finally:
        client.close()


def call_tool(server, tool_name, arguments=None, timeout=None):
    """Call one tool on a server and return the raw JSON-RPC result."""
    client = make_client(server)
    if timeout:
        client.timeout = float(timeout)
    try:
        if isinstance(client, StdioClient):
            client.start()
        client.initialize()
        return client.call_tool(tool_name, arguments or {}, timeout=timeout)
    finally:
        client.close()


def result_text(result, limit=6000):
    """Flatten an MCP tools/call result into text for logs / agent observations."""
    if not isinstance(result, dict):
        return str(result)[:limit]
    parts = []
    for item in result.get("content") or []:
        if isinstance(item, dict):
            if item.get("type") == "text" and item.get("text"):
                parts.append(item["text"])
            elif item.get("type") == "resource" and item.get("resource", {}).get("text"):
                parts.append(item["resource"]["text"])
            else:
                parts.append(json.dumps(item, default=str))
    if not parts and result.get("structuredContent") is not None:
        parts.append(json.dumps(result["structuredContent"], default=str))
    text = "\n".join(parts) if parts else json.dumps(result, default=str)
    return text[:limit]
