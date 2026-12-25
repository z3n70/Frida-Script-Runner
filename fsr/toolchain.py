"""Cross-platform discovery for Node/REA and installed MCP helper binaries.

The original FSR code hardcoded Homebrew paths (``/opt/homebrew``). This module
finds the right binaries on Linux/macOS (nvm, ~/.local/bin, project ``tools/``)
and exposes a single PATH environment shared by REA, the RASP pipeline and the
MCP manager.
"""
import functools
import glob
import os
import re
import shutil
import subprocess

from fsr.state import BASE_DIR


def _version_tuple(text):
    nums = [int(n) for n in re.findall(r"\d+", text or "")[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


@functools.lru_cache(maxsize=32)
def _node_version(node_path):
    try:
        out = subprocess.run(
            [node_path, "--version"], capture_output=True, text=True, timeout=3
        )
        return _version_tuple((out.stdout or out.stderr or "").strip())
    except Exception:
        return (0, 0, 0)


def node_supported(version):
    """REA 7.x requires 22.x >= 22.23.4, 24.x >= 24.22.1 or >= 26.12.1."""
    major, minor, patch = version or (0, 0, 0)
    if major == 22:
        return (minor, patch) >= (23, 4)
    if major == 24:
        return (minor, patch) >= (22, 1)
    if major == 26:
        return (minor, patch) >= (12, 1)
    return major > 26


def _node_candidates():
    seen = set()
    nvm = glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin/node"))

    def nvm_key(path):
        return _version_tuple(os.path.basename(os.path.dirname(os.path.dirname(path))))

    for path in sorted(nvm, key=nvm_key, reverse=True):
        if path not in seen and os.path.isfile(path):
            seen.add(path)
            yield path
    for path in (
        shutil.which("node"),
        "/opt/homebrew/opt/node@24/bin/node",
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
    ):
        if path and path not in seen and os.path.isfile(path):
            seen.add(path)
            yield path


@functools.lru_cache(maxsize=1)
def find_node():
    """Return the best available Node binary, preferring a REA-supported one."""
    fallback = ""
    for cand in _node_candidates():
        if not fallback:
            fallback = cand
        if node_supported(_node_version(cand)):
            return cand
    return fallback


@functools.lru_cache(maxsize=1)
def find_rea():
    """Return ``(node_path, rea_mjs_path)`` for rea-agents, or ``("", "")``."""
    node = find_node()
    patterns = [
        os.path.expanduser("~/.nvm/versions/node/*/lib/node_modules/rea-agents/scripts/rea.mjs"),
        os.path.expanduser("~/.npm-global/lib/node_modules/rea-agents/scripts/rea.mjs"),
        "/opt/homebrew/lib/node_modules/rea-agents/scripts/rea.mjs",
        "/usr/local/lib/node_modules/rea-agents/scripts/rea.mjs",
        "/usr/lib/node_modules/rea-agents/scripts/rea.mjs",
        os.path.join(BASE_DIR, "tools", "rea", "scripts", "rea.mjs"),
    ]
    if node and "/.nvm/versions/node/" in node:
        base = node.split("/bin/node")[0]
        preferred = os.path.join(base, "lib/node_modules/rea-agents/scripts/rea.mjs")
        if os.path.isfile(preferred):
            return node, preferred
    for pattern in patterns:
        matches = [p for p in sorted(glob.glob(pattern)) if os.path.isfile(p)]
        if matches:
            return node, matches[-1]
    return "", ""


def find_command(name, extra=()):
    """Find an executable by explicit candidate paths first, then PATH."""
    for path in extra:
        expanded = os.path.expanduser(path)
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return expanded
    return shutil.which(name) or ""


@functools.lru_cache(maxsize=1)
def path_prefixes():
    """Directories prepended to PATH for spawned RE/MCP subprocesses."""
    dirs = []
    rea_node, _rea_script = find_rea()
    node = rea_node or find_node()
    if node:
        dirs.append(os.path.dirname(node))
    dirs.extend(
        [
            os.path.expanduser("~/.local/bin"),
            os.path.join(BASE_DIR, "tools", "craft-anything", "bin"),
            os.path.join(BASE_DIR, "tools", "lightpanda"),
        ]
    )
    out = []
    for directory in dirs:
        if directory and os.path.isdir(directory) and directory not in out:
            out.append(directory)
    return tuple(out)


def tool_env(base=None, extra=()):
    """Return an env dict with Node/uv/project tool dirs prepended to PATH."""
    env = dict(base if base is not None else os.environ)
    parts = []
    for directory in list(extra) + list(path_prefixes()):
        if directory and os.path.isdir(directory) and directory not in parts:
            parts.append(directory)
    env["PATH"] = os.pathsep.join(parts + [env.get("PATH", "")])
    return env


def find_android_mcp():
    return find_command("android-mcp", [os.path.expanduser("~/.local/bin/android-mcp")])


def find_uvx():
    return find_command("uvx", [os.path.expanduser("~/.local/bin/uvx")])


def find_chrome_devtools():
    node = find_node()
    candidates = []
    if node:
        candidates.append(os.path.join(os.path.dirname(node), "chrome-devtools-mcp"))
    candidates.extend(
        [
            os.path.expanduser("~/.nvm/versions/node/*/bin/chrome-devtools-mcp"),
            os.path.expanduser("~/.local/bin/chrome-devtools-mcp"),
            "/usr/local/bin/chrome-devtools-mcp",
        ]
    )
    extra = []
    for candidate in candidates:
        extra.extend(sorted(glob.glob(candidate), reverse=True))
    return find_command("chrome-devtools-mcp", extra)


def find_craft_cli():
    return find_command(
        "craft-anything-cli",
        [
            os.path.join(BASE_DIR, "tools", "craft-anything", "bin", "craft-anything-cli"),
            os.path.expanduser("~/.local/bin/craft-anything-cli"),
            "/usr/local/bin/craft-anything-cli",
        ],
    )


def find_lightpanda():
    return find_command(
        "lightpanda",
        [
            os.path.join(BASE_DIR, "tools", "lightpanda", "lightpanda"),
            os.path.expanduser("~/.local/bin/lightpanda"),
            "/usr/local/bin/lightpanda",
        ],
    )


def find_chrome_binary():
    """Locate a Chrome/Chromium binary for Chrome DevTools MCP (project-local included)."""
    env_path = os.environ.get("FSR_CHROME_PATH") or os.environ.get("CHROME_PATH")
    if env_path and os.path.isfile(env_path):
        return env_path
    local = sorted(
        glob.glob(os.path.join(BASE_DIR, "tools", "chrome", "chrome", "linux-*", "chrome-linux*", "chrome"))
        + glob.glob(
            os.path.join(
                BASE_DIR, "tools", "chrome", "chrome", "mac*", "chrome-mac*",
                "*Chrome for Testing.app", "Contents", "MacOS", "*",
            )
        )
        + glob.glob(
            os.path.join(BASE_DIR, "tools", "chrome", "chrome", "mac*", "chrome-mac*", "*.app", "Contents", "MacOS", "*")
        ),
        reverse=True,
    )
    for candidate in local:
        if os.path.isfile(candidate):
            return candidate
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    for path in (
        "/opt/google/chrome/chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
    ):
        if os.path.isfile(path):
            return path
    return ""
