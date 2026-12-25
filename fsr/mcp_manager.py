"""MCP server manager: config store, runtime client pool, and agent bridge.

Servers are stored in ``config/mcp_servers.json`` (secrets stay server-side).
Two transports are supported: ``stdio`` (spawn a local command) and ``http``
(streamable HTTP JSON-RPC endpoint). Built-in presets cover tools that are
commonly used with FSR (REA, Ghidra, JADX, Burp, Codebase Memory, ...); custom
servers and imports from other MCP clients (OpenCode, Claude Desktop/Code,
Cursor) can be added from the MCP Servers page.
"""
import copy
import json
import os
import re
import shlex
import sys
import threading
import time

from fsr import mcp_client, toolchain
from fsr.state import BASE_DIR

CONFIG_DIR = os.path.join(BASE_DIR, "config")
CONFIG_PATH = os.path.join(CONFIG_DIR, "mcp_servers.json")

_TRANSPORTS = ("stdio", "http")
_SECRET_KEY_RE = re.compile(r"(KEY|TOKEN|SECRET|PASS|AUTH|COOKIE|CREDENTIAL)", re.I)
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")
_MAX_TOOLS = 500

_LOCK = threading.RLock()
_CLIENT_LOCKS = {}
_CLIENTS = {}


# --------------------------------------------------------------------------- defaults

def _first_existing(*paths):
    for p in paths:
        if p and os.path.exists(p):
            return p
    return ""


_NODE24, _REA_SCRIPT = toolchain.find_rea()
_REA_READY = bool(_NODE24 and _REA_SCRIPT)
_ANDROID_MCP = toolchain.find_android_mcp()
_CHROME_DEVTOOLS = toolchain.find_chrome_devtools()
_CHROME_BIN = toolchain.find_chrome_binary()
_CRAFT_CLI = toolchain.find_craft_cli()
_LIGHTPANDA = toolchain.find_lightpanda()
_UVX = toolchain.find_uvx()
_CODEBASE_MEMORY = _first_existing(
    os.path.expanduser("~/.local/bin/codebase-memory-mcp"),
    "/usr/local/bin/codebase-memory-mcp",
)

_BUILTIN_PATH_ENV = {
    "PATH": os.pathsep.join(list(toolchain.path_prefixes()) + [os.environ.get("PATH", "")])
}


def _which(name):
    from shutil import which

    return which(name) or ""


def _stdio_builtin(command, args, enabled, timeout=60, env=None):
    return {
        "transport": "stdio",
        "command": command,
        "args": list(args),
        "env": dict(env or _BUILTIN_PATH_ENV),
        "cwd": "",
        "url": "",
        "headers": {},
        "timeout": timeout,
        "enabled": bool(enabled),
    }


def _chrome_devtools_args():
    args = ["--headless", "--isolated", "--no-page-id-routing"]
    if _CHROME_BIN:
        args += ["--executablePath", _CHROME_BIN]
    if os.environ.get("FSR_CHROME_NO_SANDBOX") == "1" or (
        sys.platform.startswith("linux")
        and (
            os.path.exists("/.dockerenv")
            or os.environ.get("FSR_CHROME_SANDBOX") != "1"
        )
    ):
        # Linux/CI/containers often cannot use the user-namespace sandbox;
        # set FSR_CHROME_SANDBOX=1 on a desktop Linux to keep the sandbox.
        args += ["--chrome-arg=--no-sandbox", "--chrome-arg=--disable-dev-shm-usage"]
    if not _CHROME_DEVTOOLS:
        args = ["-y", "chrome-devtools-mcp@latest"] + args
    return args


BUILTIN_SERVERS = {
    "rea": {
        "name": "REA",
        "category": "Reverse Engineering",
        "description": (
            "Reverse Engineer Anything MCP server: inspect artifacts/binaries, decode Android resources, "
            "decompile, xrefs, native analysis. Provider-free commands work out of the box; deep analysis "
            "needs a configured provider (Ghidra/Hopper/IDA)."
        ),
        **_stdio_builtin(
            _NODE24 or "npx",
            [_REA_SCRIPT, "mcp"] if _REA_READY else ["-y", "rea-agents@latest", "mcp"],
            _REA_READY,
            timeout=60,
        ),
    },
    "android-mcp": {
        "name": "Android MCP",
        "category": "Device / Runtime",
        "description": (
            "Android device automation MCP server (CursorTouch/Android-MCP): screen snapshot with "
            "element refs, tap/click/type/swipe/press, wait-for-element. Uses ADB only; no on-device app."
        ),
        **_stdio_builtin(
            _ANDROID_MCP or _UVX or "uvx",
            [] if _ANDROID_MCP else ["--python", "3.13", "android-mcp"],
            bool(_ANDROID_MCP or _UVX),
            timeout=60,
        ),
    },
    "chrome-devtools": {
        "name": "Chrome DevTools MCP",
        "category": "Browser",
        "description": (
            "Chrome DevTools MCP (ChromeDevTools/chrome-devtools-mcp): drive headless Chrome, inspect "
            "DOM/console/network, evaluate JS and capture screens for WebView / web-target triage."
        ),
        **_stdio_builtin(
            _CHROME_DEVTOOLS or "npx",
            _chrome_devtools_args(),
            bool(_CHROME_DEVTOOLS),
            timeout=90,
        ),
    },
    "craft-anything": {
        "name": "Craft Anything MCP",
        "category": "Reverse Engineering",
        "description": (
            "Craft Anything (storytold/craft-anything) deep-mode MCP: built-in Android/DEX/APK, native, "
            ".NET/Java and web RE tools with an evidence ledger (320+ tools). No external AI required."
        ),
        **_stdio_builtin(
            _CRAFT_CLI or "craft-anything-cli",
            ["mcp", "--deep", "--all-tools"],
            bool(_CRAFT_CLI),
            timeout=120,
        ),
    },
    "lightpanda": {
        "name": "Lightpanda MCP",
        "category": "Browser",
        "description": (
            "Lightpanda native MCP server (lightpanda-io/browser): lightweight headless browser with "
            "CDP/MCP tools for fast page tree, links, scripts and structured data extraction."
        ),
        **_stdio_builtin(
            _LIGHTPANDA or "lightpanda",
            ["mcp"],
            bool(_LIGHTPANDA),
            timeout=90,
        ),
    },
    "burp": {
        "name": "Burp Suite MCP",
        "category": "Web / Proxy",
        "description": (
            "Burp Suite MCP extension: send HTTP/1.1 & HTTP/2 requests, create Repeater tabs, send to "
            "Intruder, encode/decode. Start the MCP extension in Burp (default http://127.0.0.1:9876/mcp)."
        ),
        "transport": "http",
        "command": "",
        "args": [],
        "env": {},
        "cwd": "",
        "url": "http://127.0.0.1:9876/mcp",
        "headers": {},
        "timeout": 30,
        "enabled": False,
    },
    "ghidra": {
        "name": "Ghidra MCP",
        "category": "Reverse Engineering",
        "description": (
            "Ghidra MCP bridge endpoint (functions, strings, decompilation). Point the URL at your "
            "GhidraMCP server or switch to stdio bridge_mcp_ghidra.py."
        ),
        "transport": "http",
        "command": "",
        "args": [],
        "env": {},
        "cwd": "",
        "url": os.environ.get("GHIDRA_SERVER_URL", "http://127.0.0.1:8080/"),
        "headers": {},
        "timeout": 30,
        "enabled": False,
    },
    "jadx": {
        "name": "JADX MCP",
        "category": "Reverse Engineering",
        "description": (
            "JADX MCP server: decompile classes, search methods/strings in a running jadx-gui "
            "instance with the MCP plugin (default http://127.0.0.1:8650/mcp)."
        ),
        "transport": "http",
        "command": "",
        "args": [],
        "env": {},
        "cwd": "",
        "url": "http://127.0.0.1:8650/mcp",
        "headers": {},
        "timeout": 30,
        "enabled": False,
    },
    "codebase-memory": {
        "name": "Codebase Memory",
        "category": "Code / Knowledge Graph",
        "description": (
            "Codebase knowledge graph MCP: search symbols, trace call paths, query the graph, "
            "architecture overview and index coverage for local repositories."
        ),
        "transport": "stdio",
        "command": _CODEBASE_MEMORY or "codebase-memory-mcp",
        "args": [],
        "env": {},
        "cwd": "",
        "url": "",
        "headers": {},
        "timeout": 45,
        "enabled": bool(_CODEBASE_MEMORY),
    },
    "google-drive": {
        "name": "Google Drive",
        "category": "Cloud / Docs",
        "description": "Google Drive MCP server (npx @piotr-agier/google-drive-mcp): search, read and manage Drive files.",
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@piotr-agier/google-drive-mcp"],
        "env": {},
        "cwd": "",
        "url": "",
        "headers": {},
        "timeout": 60,
        "enabled": False,
    },
    "filesystem": {
        "name": "Filesystem",
        "category": "Local Files",
        "description": (
            "Reference MCP filesystem server scoped to a directory you choose (npx "
            "@modelcontextprotocol/server-filesystem). Edit args[1] to the allowed root path before enabling."
        ),
        "transport": "stdio",
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"],
        "env": {},
        "cwd": "",
        "url": "",
        "headers": {},
        "timeout": 60,
        "enabled": False,
    },
    "fetch": {
        "name": "Fetch",
        "category": "Web",
        "description": "Reference MCP fetch server (uvx mcp-server-fetch): fetch a URL and convert HTML to markdown.",
        "transport": "stdio",
        "command": "uvx",
        "args": ["mcp-server-fetch"],
        "env": {},
        "cwd": "",
        "url": "",
        "headers": {},
        "timeout": 45,
        "enabled": False,
    },
}


# --------------------------------------------------------------------------- helpers

def _is_secret_key(key):
    return bool(_SECRET_KEY_RE.search(str(key or "")))


def _mask_value(key, value):
    value = str(value or "")
    if not value:
        return ""
    if _is_secret_key(key):
        return "••••" + value[-4:] if len(value) >= 8 else "••••"
    return value


def _slugify(value):
    slug = re.sub(r"[^a-z0-9_-]+", "-", str(value or "").strip().lower()).strip("-_")
    slug = re.sub(r"-{2,}", "-", slug)
    return slug[:40]


def _merge_masked(new_map, old_map):
    """Merge a (possibly masked) map from the UI with the stored secret values."""
    old_map = old_map or {}
    result = {}
    for k, v in (new_map or {}).items():
        key = str(k).strip()
        if not key:
            continue
        val = str(v if v is not None else "")
        if val.startswith("••"):
            if key in old_map:
                result[key] = old_map[key]
        else:
            result[key] = val
    return result


def _default_record(server_id, builtin=True):
    spec = copy.deepcopy(BUILTIN_SERVERS[server_id])
    spec.update({
        "id": server_id,
        "source": "builtin",
        "builtin": True,
        "list_tools": True,
        "tools": [],
        "status": {},
    })
    return spec


def _normalize_args(args):
    if isinstance(args, str):
        return shlex.split(args)
    if isinstance(args, (list, tuple)):
        return [str(a) for a in args]
    return []


def _build_record(data, existing=None):
    """Validate + normalize a server payload; keeps stored secrets when masked."""
    existing = existing or {}
    name = (data.get("name") or existing.get("name") or "").strip()
    server_id = _slugify(data.get("id") or existing.get("id") or name)
    if not server_id or not _ID_RE.match(server_id):
        raise ValueError("A valid server id/name is required (letters, digits, - and _)")

    transport = (data.get("transport") or existing.get("transport") or "stdio").strip().lower()
    if transport not in _TRANSPORTS:
        raise ValueError("transport must be 'stdio' or 'http'")

    record = {
        "id": server_id,
        "name": name or server_id,
        "category": (data.get("category") or existing.get("category") or "Custom").strip(),
        "description": (data.get("description") or existing.get("description") or "").strip(),
        "transport": transport,
        "command": "",
        "args": [],
        "env": {},
        "cwd": "",
        "url": "",
        "headers": {},
        "timeout": 30,
        "enabled": bool(data.get("enabled", existing.get("enabled", False))),
        "source": existing.get("source") or data.get("source") or "custom",
        "builtin": bool(existing.get("builtin") or data.get("builtin")),
        "list_tools": bool(data.get("list_tools", existing.get("list_tools", True))),
        "tools": existing.get("tools") or [],
        "status": existing.get("status") or {},
    }

    try:
        timeout = int(data.get("timeout", existing.get("timeout", 30)))
    except (TypeError, ValueError):
        timeout = 30
    record["timeout"] = max(1, min(300, timeout))

    if transport == "stdio":
        command = (data.get("command") if "command" in data else existing.get("command")) or ""
        command = str(command).strip()
        if not command:
            raise ValueError("command is required for stdio transport")
        record["command"] = command
        record["args"] = _normalize_args(data.get("args") if "args" in data else existing.get("args"))
        if "env" in data or "env_keep" in data:
            old_env = existing.get("env") or {}
            new_env = _merge_masked(data.get("env") or {}, old_env)
            for keep_key in data.get("env_keep") or []:
                if keep_key in old_env:
                    new_env[keep_key] = old_env[keep_key]
            record["env"] = new_env
        else:
            record["env"] = existing.get("env") or {}
        cwd = (data.get("cwd") if "cwd" in data else existing.get("cwd")) or ""
        cwd = os.path.expanduser(str(cwd).strip())
        if cwd and not os.path.isdir(cwd):
            raise ValueError(f"cwd is not a directory: {cwd}")
        record["cwd"] = cwd
    else:
        url = (data.get("url") if "url" in data else existing.get("url")) or ""
        url = str(url).strip()
        if not re.match(r"^https?://", url):
            raise ValueError("http transport needs an http:// or https:// url")
        record["url"] = url
        if "headers" in data or "headers_keep" in data:
            old_headers = existing.get("headers") or {}
            new_headers = _merge_masked(data.get("headers") or {}, old_headers)
            for keep_key in data.get("headers_keep") or []:
                if keep_key in old_headers:
                    new_headers[keep_key] = old_headers[keep_key]
            record["headers"] = new_headers
        else:
            record["headers"] = existing.get("headers") or {}
    return record


def _public(record):
    """Return a browser-safe copy: secret env/header values are masked."""
    public = {
        "id": record["id"],
        "name": record.get("name") or record["id"],
        "category": record.get("category") or "Custom",
        "description": record.get("description") or "",
        "transport": record.get("transport") or "stdio",
        "command": record.get("command") or "",
        "args": list(record.get("args") or []),
        "env": {k: _mask_value(k, v) for k, v in (record.get("env") or {}).items()},
        "cwd": record.get("cwd") or "",
        "url": record.get("url") or "",
        "headers": {k: _mask_value(k, v) for k, v in (record.get("headers") or {}).items()},
        "timeout": record.get("timeout") or 30,
        "enabled": bool(record.get("enabled")),
        "source": record.get("source") or "custom",
        "builtin": bool(record.get("builtin")),
        "list_tools": bool(record.get("list_tools", True)),
        "tools": [
            {"name": t.get("name"), "description": t.get("description") or ""}
            for t in (record.get("tools") or [])[:_MAX_TOOLS]
        ],
        "tool_count": len(record.get("tools") or []),
        "status": record.get("status") or {},
    }
    return public


def _client_config(record):
    """Config subset that is safe to hand to a spawned / remote client."""
    transport = record.get("transport") or "stdio"
    cfg = {
        "transport": transport,
        "timeout": record.get("timeout") or 30,
        "list_tools": bool(record.get("list_tools", True)),
    }
    if transport == "http":
        cfg["url"] = record.get("url") or ""
        cfg["headers"] = record.get("headers") or {}
    else:
        cfg["command"] = record.get("command") or ""
        cfg["args"] = list(record.get("args") or [])
        cfg["env"] = record.get("env") or {}
        cfg["cwd"] = record.get("cwd") or None
    return cfg


# --------------------------------------------------------------------------- config store

def _load_file():
    if not os.path.exists(CONFIG_PATH):
        return None
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("servers"), dict):
            return data
    except Exception:
        pass
    return None


def _save_file(data):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, CONFIG_PATH)


def _seed_store():
    servers = {}
    for sid in BUILTIN_SERVERS:
        servers[sid] = _default_record(sid)
    return {"version": 1, "servers": servers}


def _store():
    """Load the stored servers, merged over built-in defaults (builtins always exist)."""
    data = _load_file()
    if data is None:
        data = _seed_store()
        _save_file(data)
        return data
    merged = _seed_store()
    for sid, rec in data["servers"].items():
        if not isinstance(rec, dict):
            continue
        if sid in BUILTIN_SERVERS:
            base = merged["servers"][sid]
            base.update(rec)
            base["id"] = sid
            base["builtin"] = True
            base["source"] = "builtin"
            # Auto-detected builtins must follow binary moves (nvm Node upgrade,
            # newly installed tools) without losing the user's enabled toggle/tools.
            default = BUILTIN_SERVERS[sid]
            refresh = bool(default.get("enabled")) and sid in (
                "rea", "android-mcp", "chrome-devtools", "craft-anything", "lightpanda"
            )
            if refresh and default.get("transport") == "stdio":
                # Keep user overrides, but repair a stale stored path (older Node
                # version, tool moved/reinstalled) with the freshly detected one.
                stored_cmd = base.get("command") or ""
                stored_args = list(base.get("args") or [])
                stale_cmd = os.path.isabs(stored_cmd) is False and stored_cmd not in ("", "npx", "uvx") and not _which(stored_cmd)
                stale_path = any(
                    isinstance(a, str) and os.path.isabs(a) and not os.path.exists(a)
                    for a in [stored_cmd] + stored_args
                )
                default_env = default.get("env") or {}
                same_default = stored_cmd == default.get("command")
                if stale_cmd or stale_path or same_default:
                    base["command"] = default["command"]
                    base["args"] = list(default.get("args") or [])
                    base_env = dict(base.get("env") or {})
                    for key, value in default_env.items():
                        base_env[key] = value
                    base["env"] = base_env
            merged["servers"][sid] = base
        else:
            rec.setdefault("id", sid)
            rec.setdefault("builtin", False)
            rec.setdefault("source", "custom")
            rec.setdefault("tools", [])
            rec.setdefault("status", {})
            merged["servers"][sid] = rec
    return merged


def _update(server_id, mutate):
    with _LOCK:
        store = _store()
        rec = store["servers"].get(server_id)
        if rec is None:
            return None
        result = mutate(rec)
        if result is not False:
            _save_file(store)
        return rec


def list_public_servers():
    with _LOCK:
        store = _store()
        ids = sorted(store["servers"], key=lambda s: (
            not store["servers"][s].get("enabled"),
            store["servers"][s].get("category") or "",
            (store["servers"][s].get("name") or s).lower(),
        ))
        return [_public(store["servers"][sid]) for sid in ids]


def get_server(server_id):
    with _LOCK:
        return copy.deepcopy(_store()["servers"].get(server_id))


def save_server(data):
    data = dict(data or {})
    server_id = _slugify(data.get("id") or data.get("name"))
    with _LOCK:
        store = _store()
        existing = store["servers"].get(server_id)
        record = _build_record(data, existing)
        server_id = record["id"]
        # preserve probe status when only cosmetic fields changed
        if existing and existing.get("status"):
            record["status"] = existing["status"]
        store["servers"][server_id] = record
        _save_file(store)
    close_client(server_id)
    return _public(record)


def delete_server(server_id):
    """Delete a custom server; built-ins are reset to their defaults instead."""
    with _LOCK:
        store = _store()
        if server_id not in store["servers"]:
            return {"deleted": False, "error": "Unknown server"}
        was_builtin = bool(store["servers"][server_id].get("builtin"))
        if was_builtin:
            store["servers"][server_id] = _default_record(server_id)
            _save_file(store)
        else:
            store["servers"].pop(server_id, None)
            _save_file(store)
    close_client(server_id)
    return {"deleted": True, "reset": was_builtin, "id": server_id}


def set_enabled(server_id, enabled):
    rec = _update(server_id, lambda r: r.__setitem__("enabled", bool(enabled)))
    if rec is None:
        return None
    if not enabled:
        close_client(server_id)
    return _public(rec)


def export_snippet(server_id):
    """Return ready-to-paste config snippets for OpenCode and Claude Desktop."""
    rec = get_server(server_id)
    if not rec:
        return None
    if rec.get("transport") == "http":
        entry_oc = {"type": "remote", "url": rec.get("url"), "enabled": bool(rec.get("enabled"))}
        entry_cd = {"url": rec.get("url")}
        if rec.get("headers"):
            entry_oc["headers"] = rec["headers"]
            entry_cd["headers"] = rec["headers"]
    else:
        cmd = [rec.get("command")] + list(rec.get("args") or [])
        entry_oc = {"type": "local", "command": cmd, "enabled": bool(rec.get("enabled"))}
        entry_cd = {"command": rec.get("command"), "args": list(rec.get("args") or [])}
        if rec.get("env"):
            entry_oc["environment"] = rec["env"]
            entry_cd["env"] = rec["env"]
        if rec.get("cwd"):
            entry_cd["cwd"] = rec["cwd"]
    return {
        "id": rec["id"],
        "opencode": {"mcp": {rec["id"]: entry_oc}},
        "claude_desktop": {"mcpServers": {rec["id"]: entry_cd}},
    }


# --------------------------------------------------------------------------- runtime pool

def _lock_for(server_id):
    with _LOCK:
        return _CLIENT_LOCKS.setdefault(server_id, threading.RLock())


def close_client(server_id):
    with _LOCK:
        client = _CLIENTS.pop(server_id, None)
    if client is not None:
        try:
            client.close()
        except Exception:
            pass
    return client is not None


def close_all_clients():
    with _LOCK:
        ids = list(_CLIENTS)
    for sid in ids:
        close_client(sid)


def _record_status(server_id, ok, info=None, tools=None, error=""):
    def mutate(rec):
        rec["status"] = {
            "ok": bool(ok),
            "at": time.time(),
            "error": (error or "")[:500],
            "server_info": info or rec.get("status", {}).get("server_info") or {},
            "tool_count": len(tools) if tools is not None else rec.get("status", {}).get("tool_count", len(rec.get("tools") or [])),
        }
        if tools is not None:
            rec["tools"] = [
                {"name": str(t.get("name") or ""), "description": (t.get("description") or "")[:600]}
                for t in tools[:_MAX_TOOLS] if t.get("name")
            ]
    _update(server_id, mutate)


def probe_server(server_id, timeout=None):
    """Connect for real, initialize, list tools, and persist the result."""
    rec = get_server(server_id)
    if not rec:
        return None
    client = mcp_client.make_client(_client_config(rec))
    if timeout:
        client.timeout = float(timeout)
    started = time.time()
    try:
        if isinstance(client, mcp_client.StdioClient):
            client.start()
        client.initialize()
        tools = client.list_tools() if rec.get("list_tools", True) else []
        info = client.server_info or {}
        _record_status(server_id, True, info=info, tools=tools)
        return {
            "success": True,
            "server_info": info,
            "tools": [
                {"name": t.get("name"), "description": (t.get("description") or "")[:600]}
                for t in tools[:_MAX_TOOLS]
            ],
            "elapsed_ms": int((time.time() - started) * 1000),
            "server": _public(get_server(server_id)),
        }
    except Exception as exc:
        err = str(exc) or exc.__class__.__name__
        _record_status(server_id, False, error=err)
        return {
            "success": False,
            "error": err[:500],
            "elapsed_ms": int((time.time() - started) * 1000),
            "server": _public(get_server(server_id)),
        }
    finally:
        try:
            client.close()
        except Exception:
            pass


def _get_client(server_id, fresh=False):
    """Return a connected, initialized pooled client for a server."""
    lock = _lock_for(server_id)
    lock.acquire()
    try:
        if not fresh:
            client = _CLIENTS.get(server_id)
            if client is not None:
                proc = getattr(client, "proc", None)
                if proc is None or proc.poll() is None:
                    return client
                _CLIENTS.pop(server_id, None)
                try:
                    client.close()
                except Exception:
                    pass
        rec = get_server(server_id)
        if not rec:
            raise mcp_client.McpError(f"Unknown MCP server: {server_id}")
        client = mcp_client.make_client(_client_config(rec))
        if isinstance(client, mcp_client.StdioClient):
            client.start()
        client.initialize()
        _CLIENTS[server_id] = client
        return client
    finally:
        lock.release()


def call_tool(server_id, tool_name, arguments=None, timeout=None, allow_disabled=False):
    """Call a tool on an enabled MCP server via the persistent client pool."""
    rec = get_server(server_id)
    if not rec:
        return {"success": False, "error": f"Unknown MCP server: {server_id}"}
    if not rec.get("enabled") and not allow_disabled:
        return {"success": False, "error": f"MCP server '{server_id}' is disabled"}
    if not tool_name:
        return {"success": False, "error": "tool name is required"}
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments) if arguments.strip() else {}
        except Exception:
            return {"success": False, "error": "arguments must be a JSON object"}
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return {"success": False, "error": "arguments must be a JSON object"}
    if timeout:
        try:
            timeout = max(1.0, min(600.0, float(timeout)))
        except (TypeError, ValueError):
            timeout = None

    started = time.time()
    last_error = None
    for attempt in (0, 1):  # retry once with a fresh client (stale stdio process / session)
        lock = _lock_for(server_id)
        with lock:
            client = None
            try:
                if attempt == 1:
                    stale = _CLIENTS.pop(server_id, None)
                    if stale is not None:
                        try:
                            stale.close()
                        except Exception:
                            pass
                client = _get_client(server_id, fresh=(attempt == 1))
                result = client.call_tool(tool_name, arguments, timeout=timeout)
                _record_status(server_id, True, info=client.server_info or None)
                return {
                    "success": True,
                    "result": result,
                    "text": mcp_client.result_text(result),
                    "is_error": bool(isinstance(result, dict) and result.get("isError")),
                    "elapsed_ms": int((time.time() - started) * 1000),
                }
            except Exception as exc:
                last_error = str(exc) or exc.__class__.__name__
                stale = _CLIENTS.pop(server_id, None) or client
                if stale is not None:
                    try:
                        stale.close()
                    except Exception:
                        pass
    _record_status(server_id, False, error=last_error)
    return {"success": False, "error": (last_error or "call failed")[:500], "elapsed_ms": int((time.time() - started) * 1000)}


# --------------------------------------------------------------------------- import / export

def _import_source_paths():
    home = os.path.expanduser("~")
    return [
        {"kind": "opencode", "label": "OpenCode", "path": os.path.join(home, ".config", "opencode", "opencode.json")},
        {"kind": "claude_desktop", "label": "Claude Desktop", "path": os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")},
        {"kind": "claude_desktop", "label": "Claude Desktop (Linux)", "path": os.path.join(home, ".config", "Claude", "claude_desktop_config.json")},
        {"kind": "claude_code", "label": "Claude Code", "path": os.path.join(home, ".claude.json")},
        {"kind": "cursor", "label": "Cursor", "path": os.path.join(home, ".cursor", "mcp.json")},
    ]


def _extract_raw_servers(kind, data):
    raw = {}
    if not isinstance(data, dict):
        return raw
    if kind == "opencode":
        mcp = data.get("mcp")
        if isinstance(mcp, dict):
            if isinstance(mcp.get("servers"), dict):
                raw.update({k: v for k, v in mcp["servers"].items() if isinstance(v, dict)})
            for k, v in mcp.items():
                if k != "servers" and isinstance(v, dict) and ("command" in v or "url" in v):
                    raw[k] = v
    else:
        if isinstance(data.get("mcpServers"), dict):
            raw.update({k: v for k, v in data["mcpServers"].items() if isinstance(v, dict)})
        if kind == "claude_code" and isinstance(data.get("projects"), dict):
            for proj in data["projects"].values():
                if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
                    for k, v in proj["mcpServers"].items():
                        if isinstance(v, dict) and k not in raw:
                            raw[k] = v
    return raw


def _convert_raw_entry(name, entry):
    """Map an OpenCode / Claude / Cursor server entry onto our record schema."""
    etype = str(entry.get("type") or "").strip().lower()
    headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl") or ""
    if url or etype in ("remote", "http", "sse", "streamable-http"):
        if not url:
            return None
        data = {
            "name": entry.get("name") or name,
            "id": _slugify(name),
            "transport": "http",
            "url": url,
            "headers": headers,
            "category": "Imported",
            "description": f"Imported from local MCP client config ({etype or 'remote'}).",
            "enabled": False,
            "source": "imported",
        }
        return data
    command = entry.get("command")
    args = []
    if isinstance(command, (list, tuple)):
        command, args = (command[0] if command else ""), list(command[1:])
    args = list(args) + _normalize_args(entry.get("args"))
    if not command:
        return None
    env = entry.get("env") or entry.get("environment") or {}
    if not isinstance(env, dict):
        env = {}
    data = {
        "name": entry.get("name") or name,
        "id": _slugify(name),
        "transport": "stdio",
        "command": command,
        "args": args,
        "env": {str(k): str(v) for k, v in env.items()},
        "cwd": entry.get("cwd") or "",
        "category": "Imported",
        "description": f"Imported from local MCP client config ({'local'}).",
        "enabled": False,
        "source": "imported",
    }
    return data


def detect_import_sources():
    results = []
    for src in _import_source_paths():
        exists = os.path.isfile(src["path"])
        count = 0
        if exists:
            try:
                with open(src["path"], "r", encoding="utf-8") as f:
                    data = json.load(f)
                count = len(_extract_raw_servers(src["kind"], data))
            except Exception:
                count = -1
        results.append({**src, "exists": exists, "server_count": count})
    return results


def import_local(paths=None):
    """Import servers from local MCP client config files (disabled until tested)."""
    imported, skipped = [], []
    wanted = set(paths) if paths else None
    with _LOCK:
        store = _store()
        for src in _import_source_paths():
            if wanted is not None and src["path"] not in wanted and src["label"] not in wanted:
                continue
            if not os.path.isfile(src["path"]):
                continue
            try:
                with open(src["path"], "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception as exc:
                skipped.append({"source": src["label"], "error": f"unreadable: {exc}"})
                continue
            for name, entry in _extract_raw_servers(src["kind"], data).items():
                converted = _convert_raw_entry(name, entry)
                if not converted:
                    skipped.append({"source": src["label"], "name": name, "reason": "unsupported entry"})
                    continue
                sid = converted["id"]
                if sid in store["servers"]:
                    skipped.append({"source": src["label"], "name": name, "id": sid, "reason": "already configured"})
                    continue
                try:
                    record = _build_record(converted)
                except Exception as exc:
                    skipped.append({"source": src["label"], "name": name, "reason": str(exc)})
                    continue
                store["servers"][sid] = record
                imported.append({"id": sid, "name": record["name"], "source": src["label"]})
        if imported:
            _save_file(store)
    return {"imported": imported, "skipped": skipped}


# --------------------------------------------------------------------------- agent bridge

def enabled_servers():
    with _LOCK:
        store = _store()
        return {sid: rec for sid, rec in store["servers"].items() if rec.get("enabled")}


def agent_list_tools(server=None, query="", limit=60):
    """Tools of enabled servers for the Pentest Agent tool loop."""
    query = (query or "").strip().lower()
    servers = enabled_servers()
    if server:
        servers = {k: v for k, v in servers.items() if k == server}
    out = {}
    for sid, rec in servers.items():
        tools = rec.get("tools") or []
        if not tools:
            probed = probe_server(sid, timeout=min(20, rec.get("timeout") or 20))
            if probed and probed.get("success"):
                tools = probed.get("tools") or []
            rec = get_server(sid) or rec
            tools = tools or rec.get("tools") or []
        if query:
            tools = [t for t in tools if query in (t.get("name") or "").lower() or query in (t.get("description") or "").lower()]
        out[sid] = {
            "name": rec.get("name") or sid,
            "transport": rec.get("transport"),
            "tool_count": len(tools),
            "tools": [
                {"name": t.get("name"), "description": (t.get("description") or "")[:160]}
                for t in tools[: max(1, min(200, int(limit or 60)))]
            ],
        }
    return out


def agent_call_tool(server, tool, arguments=None, timeout=None, text_limit=4000):
    res = call_tool(server, tool, arguments=arguments, timeout=timeout)
    if not res.get("success"):
        return {"success": False, "error": res.get("error", "MCP call failed")}
    text = res.get("text") or ""
    return {
        "success": True,
        "server": server,
        "tool": tool,
        "is_error": bool(res.get("is_error")),
        "output": text[:text_limit],
        "truncated": len(text) > text_limit,
    }
