"""RE Toolkit: manage and run external mobile RE/instrumentation tools inside FSR.

Tools are cloned into <BASE_DIR>/tools/<id> on demand. Python tools run as
subprocesses with streamed output; native tools are built/run through make/cmake.
"""
import os
import re
import shutil
import subprocess
import threading
import time
import uuid

from flask import jsonify, render_template, request

from fsr import toolchain
from fsr.state import BASE_DIR, app, log_to_fsr_logs, socketio

TOOLS_DIR = os.path.join(BASE_DIR, "tools")
os.makedirs(TOOLS_DIR, exist_ok=True)

TOOL_CATALOG = {
    "blutter": {
        "name": "Blutter",
        "repo": "https://github.com/worawit/blutter",
        "kind": "python",
        "icon": "filetype-js",
        "badge": "Flutter RE",
        "description": "Flutter/Dart AOT reverse engineering: dumps Dart objects, symbols, and a Frida script template from libapp.so.",
        "inputs": [
            {"name": "lib_dir", "label": "Flutter lib dir (arm64-v8a)", "type": "text", "placeholder": "/path/to/app/lib/arm64-v8a", "required": True},
            {"name": "out_dir", "label": "Output directory", "type": "text", "placeholder": "tmp/blutter_out", "required": True},
            {"name": "rebuild", "label": "Force rebuild (--rebuild)", "type": "bool"},
        ],
        "command": "python3 blutter.py {lib_dir} {out_dir} {rebuild}",
        "setup": ["pip3 install --user pyelftools requests"],
        "artifacts": ["pp.txt", "objs.txt", "blutter_frida.js", "asm"],
    },
    "dexunprotector": {
        "name": "DexUnprotector",
        "repo": "https://github.com/karjok/dexunprotector",
        "kind": "python",
        "icon": "file-earmark-binary",
        "badge": "Unpacker",
        "description": "Static-first DEX recovery for DexProtector-protected APKs: offline key derivation, DEX repair, optional jadx annotation.",
        "inputs": [
            {"name": "target", "label": "APK path or package name", "type": "text", "placeholder": "tmp/uploads/app.apk or com.example.app", "required": True},
            {"name": "out_dir", "label": "Output directory", "type": "text", "placeholder": "tmp/dexunprotector_out", "required": True},
            {"name": "header", "label": "Explicit header (optional, 88 hex)", "type": "text"},
            {"name": "derive", "label": "Strict offline derivation (--derive)", "type": "bool"},
            {"name": "jadx", "label": "Decompile & annotate with jadx (--jadx)", "type": "bool"},
        ],
        "command": "python3 -m dexunprotector {target} -o {out_dir} {header} {derive} {jadx}",
        "setup": ["python3 -m pip install --user capstone pycryptodome unicorn zstandard"],
        "artifacts": ["*.dex", "strings.tsv", "access.tsv"],
    },
    "arthook": {
        "name": "ArtHook",
        "repo": "https://github.com/aimardcr/ArtHook",
        "kind": "native",
        "icon": "braces",
        "badge": "ART Hooking",
        "description": "Self-contained ART method hooking library (Android 8-15). Build a static lib per ABI and inspect the SSL bypass example.",
        "inputs": [
            {"name": "abi", "label": "ABI", "type": "select", "options": ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"], "default": "arm64-v8a"},
            {"name": "build_dir", "label": "Build directory", "type": "text", "default": "build/{abi}"},
        ],
        "build": "cmake -B {build_dir} -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake -DANDROID_ABI={abi} -DANDROID_PLATFORM=android-26 -DCMAKE_BUILD_TYPE=Release && cmake --build {build_dir}",
        "artifacts": ["{build_dir}/libarthook.a", "examples/ssl_bypass"],
    },
    "kinjector": {
        "name": "KInjector",
        "repo": "https://github.com/aimardcr/KInjector",
        "kind": "native",
        "icon": "box-arrow-in-right",
        "badge": "Injector",
        "description": "Kernel-assisted, ptrace-free .so injector for Android (GKI 2.0, kernel 5.10+). Builds a kernel module and host CLI.",
        "inputs": [
            {"name": "abi", "label": "ABI", "type": "select", "options": ["arm64-v8a", "armeabi-v7a"], "default": "arm64-v8a"},
            {"name": "kernels", "label": "Kernel targets (space separated, optional)", "type": "text", "placeholder": "android14-6.1 android15-6.6"},
            {"name": "pid", "label": "Target PID (deploy/run)", "type": "text"},
            {"name": "so_path", "label": "Payload .so on device", "type": "text", "placeholder": "/data/local/tmp/payload.so"},
        ],
        "build": "make {abi_arg} {kernels_arg}",
        "deploy": "./scripts/deploy.sh",
        "run": "./scripts/run.sh -p {pid} -s {so_path}",
        "requires": "GKI 2.0 device (Android 12+, kernel 5.10+), rooted, docker + NDK for build",
    },
    "rea": {
        "name": "REA",
        "repo": "https://github.com/morluto/rea",
        "kind": "npm",
        "icon": "search",
        "badge": "RE Agent",
        "description": "Reverse Engineer Anything: CLI + MCP server for agent-driven RE (native binaries, Android/iOS apps, JS/Electron, firmware). Runs via npx with a Node 24 runtime.",
        "inputs": [
            {"name": "command", "label": "REA command", "type": "select",
             "options": ["--help", "providers", "capabilities", "decode-android-resources", "inspect-artifact", "analyze", "function", "decompile", "search", "xrefs", "doctor"],
             "default": "--help"},
            {"name": "target", "label": "Target path (file/dir, optional)", "type": "text", "placeholder": "/abs/path/app.apk or /abs/path/bin"},
            {"name": "extra", "label": "Extra args (optional)", "type": "text", "placeholder": "--provider ghidra --json"},
        ],
        "command": "npx -y rea-agents@latest {command} {target} {extra}",
        "setup": ["npx -y rea-agents@latest --version"],
        "artifacts": ["*.json"],
        "requires": "Node 22.23.4+/24.22.1+ and rea-agents. Deep native analysis needs Ghidra/Hopper/IDA; `rea config` sets providers.",
    },
}

_RUNS = {}
_RUNS_LOCK = threading.Lock()


# ---------------------------------------------------------------- helpers
def _tool_dir(tool_id):
    return os.path.join(TOOLS_DIR, tool_id)


def _is_cloned(tool_id):
    if TOOL_CATALOG[tool_id]["kind"] == "npm":
        return True  # resolved from npm on demand, nothing to clone
    d = _tool_dir(tool_id)
    return os.path.isdir(os.path.join(d, ".git")) or os.path.isfile(os.path.join(d, "README.md"))


def _tool_status(tool_id):
    spec = TOOL_CATALOG[tool_id]
    cloned = _is_cloned(tool_id)
    status = {
        "id": tool_id,
        "name": spec["name"],
        "repo": spec["repo"],
        "kind": spec["kind"],
        "icon": spec["icon"],
        "badge": spec["badge"],
        "description": spec["description"],
        "cloned": cloned,
        "path": ("npm: rea-agents" if spec["kind"] == "npm" else (_tool_dir(tool_id) if cloned else None)),
        "inputs": spec.get("inputs", []),
        "artifacts": spec.get("artifacts", []),
        "requires": spec.get("requires"),
        "actions": ["clone" if not cloned else "pull"],
    }
    if spec["kind"] in ("python", "npm"):
        status["actions"].append("run")
    else:
        status["actions"].append("build")
        if spec.get("deploy"):
            status["actions"].append("deploy")
        if spec.get("run"):
            status["actions"].append("run")
    return status


def _check_prereqs(tool_id):
    """Report which external binaries the tool needs are present."""
    if tool_id == "rea":
        node, script = toolchain.find_rea()
        return {"node": bool(node), "rea-agents": bool(script)}
    need = {
        "blutter": ["git", "python3", "cmake", "ninja"],
        "dexunprotector": ["git", "python3", "jadx", "adb"],
        "arthook": ["git", "cmake"],
        "kinjector": ["git", "make", "docker", "adb"],
    }.get(tool_id, [])
    return {b: bool(shutil.which(b)) for b in need}


def _rea_env():
    """Return PATH with the REA-supported Node/uv/project tool dirs prepended."""
    return toolchain.tool_env()


def _rea_paths():
    """Resolve the installed REA (node, script) pair for direct CLI runs."""
    return toolchain.find_rea()


def _emit(tool_id, run_id, stream, line):
    payload = {"tool": tool_id, "run_id": run_id, "stream": stream, "line": line}
    with _RUNS_LOCK:
        run = _RUNS.get(run_id)
        if run is not None:
            run["lines"].append(payload)
            if len(run["lines"]) > 2000:
                del run["lines"][:500]
    socketio.emit("re_tool_output", payload)


def _run_command(tool_id, run_id, command, cwd, env=None):
    with _RUNS_LOCK:
        _RUNS[run_id] = {"id": run_id, "tool": tool_id, "command": command, "status": "running",
                        "lines": [], "started": time.time(), "returncode": None}

    def worker():
        _emit(tool_id, run_id, "command", "$ " + command)
        log_to_fsr_logs(f"[RE-TOOL:{tool_id}] {command}")
        run_env = dict(os.environ)
        run_env.update(env or {})
        try:
            proc = subprocess.Popen(
                command, shell=True, cwd=cwd, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, universal_newlines=True, bufsize=1,
                env=run_env, executable="/bin/sh",
            )
        except Exception as exc:
            _emit(tool_id, run_id, "error", str(exc))
            with _RUNS_LOCK:
                _RUNS[run_id]["status"] = "error"
                _RUNS[run_id]["returncode"] = -1
            socketio.emit("re_tool_done", {"tool": tool_id, "run_id": run_id, "status": "error"})
            return

        with _RUNS_LOCK:
            _RUNS[run_id]["pid"] = proc.pid
        for line in proc.stdout:
            _emit(tool_id, run_id, "stdout", line.rstrip("\n"))
        proc.wait()
        status = "success" if proc.returncode == 0 else "failed"
        with _RUNS_LOCK:
            _RUNS[run_id]["status"] = status
            _RUNS[run_id]["returncode"] = proc.returncode
            _RUNS[run_id]["finished"] = time.time()
        _emit(tool_id, run_id, "system", f"Process exited with code {proc.returncode}")
        socketio.emit("re_tool_done", {"tool": tool_id, "run_id": run_id, "status": status, "returncode": proc.returncode})

    threading.Thread(target=worker, daemon=True).start()
    return run_id


def _render_command(template, values):
    """Fill the command template from submitted values, dropping empty flags."""
    out = template or ""
    for key, val in values.items():
        token = "{" + key + "}"
        if token in out:
            out = out.replace(token, _shell_quote(val) if val else "")
    out = re.sub(r"\{[a-z_]+\}", "", out)
    return re.sub(r"\s+", " ", out).strip()


def _shell_quote(value):
    value = str(value)
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _flag(flag, value):
    return f"{flag} " + _shell_quote(value) if value else ""


APK_LIBRARY_DIR = os.path.join(BASE_DIR, "tmp", "apk_library")


def _build_command(tool_id, action, values):
    """Render the shell command for a tool action, or None if unsupported."""
    spec = TOOL_CATALOG[tool_id]
    if tool_id == "rea":
        node, script = _rea_paths()
        if node and script:
            filled = dict(values)
            filled["command"] = values.get("command") or "--help"
            filled["target"] = values.get("target") or ""
            filled["extra"] = values.get("extra") or ""
            target = filled["target"]
            if target and not os.path.isabs(target) and os.path.exists(os.path.join(BASE_DIR, target)):
                filled["target"] = os.path.join(BASE_DIR, target)
            template = (
                f"{_shell_quote(node)} {_shell_quote(script)} "
                "{command} {target} {extra}"
            )
            return _render_command(template, filled)
    if action == "build":
        template = spec.get("build")
    elif action == "deploy":
        template = spec.get("deploy")
    elif action == "run" and spec["kind"] == "native":
        template = spec.get("run")
    else:
        template = spec.get("command")
    if not template:
        return None

    filled = dict(values)
    filled["abi_arg"] = _flag("ABI=", values.get("abi", "")) if action == "build" else ""
    filled["kernels_arg"] = _flag("KERNELS=", values.get("kernels", "")) if action == "build" else ""
    filled["rebuild"] = "--rebuild" if values.get("rebuild") else ""
    filled["derive"] = "--derive" if values.get("derive") else ""
    filled["jadx"] = "--jadx" if values.get("jadx") else ""
    filled["header"] = _flag("--header", values.get("header", ""))
    if values.get("build_dir"):
        filled["build_dir"] = values["build_dir"].replace("{abi}", values.get("abi", "arm64-v8a"))
    for key in ("target", "lib_dir", "out_dir", "apk_path"):
        val = values.get(key)
        if not val:
            continue
        # Tool subprocesses run with cwd=tools/<id>; resolve workspace-relative paths against BASE_DIR
        if not os.path.isabs(val):
            val = os.path.join(BASE_DIR, val)
        filled[key] = val
        if key.endswith("_dir") or os.path.splitext(val)[1] == "":
            os.makedirs(val, exist_ok=True)
    return _render_command(template, filled)


def start_tool_run(tool_id, action, values, wait_seconds=None):
    """Start a tool run; optionally wait and return console output (for agents)."""
    if tool_id not in TOOL_CATALOG:
        return {"error": f"Unknown tool: {tool_id}"}
    if not _is_cloned(tool_id):
        return {"error": f"{tool_id} is not cloned yet. Clone it from the RE Toolkit page."}

    command = _build_command(tool_id, action, values)
    if not command:
        return {"error": f"Action '{action}' not supported for {tool_id}"}

    env = {}
    if tool_id == "dexunprotector":
        env["PYTHONPATH"] = os.path.join(_tool_dir(tool_id), "src") + os.pathsep + os.environ.get("PYTHONPATH", "")
    elif tool_id == "rea":
        env = _rea_env()

    run_id = uuid.uuid4().hex[:10]
    cwd = BASE_DIR if TOOL_CATALOG[tool_id]["kind"] == "npm" else _tool_dir(tool_id)
    _run_command(tool_id, run_id, command, cwd=cwd, env=env)

    result = {"run_id": run_id, "tool": tool_id, "action": action, "command": command}
    if wait_seconds:
        deadline = time.time() + max(1, min(120, int(wait_seconds)))
        while time.time() < deadline:
            with _RUNS_LOCK:
                run = _RUNS.get(run_id)
                status = run["status"] if run else "unknown"
                if run and status != "running":
                    result["status"] = status
                    result["returncode"] = run.get("returncode")
                    result["output"] = [l["line"] for l in run["lines"][-60:]]
                    return result
            time.sleep(0.5)
        with _RUNS_LOCK:
            run = _RUNS.get(run_id)
            result["status"] = "running"
            result["output"] = [l["line"] for l in (run["lines"][-30:] if run else [])]
    return result


def pull_apk(package_name, dest_dir=None):
    """Pull base+split APKs of an installed package into the APK library."""
    from fsr.devices import run_adb_command, there_is_adb_and_devices
    package_name = (package_name or "").strip()
    if not package_name:
        return {"error": "package name is required"}
    info = there_is_adb_and_devices()
    devices = [d for d in info.get("available_devices", []) if "device_id" in d]
    if not devices:
        return {"error": "No Android device connected"}
    serial = devices[0]["device_id"]

    paths_out = run_adb_command(["adb", "-s", serial, "shell", "pm", "path", package_name]) or ""
    apk_paths = [line.replace("package:", "").strip() for line in paths_out.splitlines() if line.startswith("package:")]
    if not apk_paths:
        return {"error": f"Package not found or not readable: {package_name}"}

    dest_dir = dest_dir or os.path.join(APK_LIBRARY_DIR, package_name)
    os.makedirs(dest_dir, exist_ok=True)
    pulled = []
    for path in apk_paths:
        name = "base.apk" if path.endswith("/base.apk") else os.path.basename(path)
        out = os.path.join(dest_dir, name)
        run_adb_command(["adb", "-s", serial, "pull", path, out])
        if os.path.exists(out):
            pulled.append(out)
    if not pulled:
        return {"error": "Failed to pull APK (root may be required for the app directory)"}
    return {"success": True, "package": package_name, "apks": pulled, "dir": dest_dir, "base_apk": pulled[0]}


def extract_apk_libs(apk_path, abi="arm64-v8a"):
    """Unzip lib/<abi> from an APK and return the directory (for blutter)."""
    import zipfile
    if not apk_path or not os.path.exists(apk_path):
        return {"error": f"APK not found: {apk_path}"}
    out_dir = os.path.join(APK_LIBRARY_DIR, os.path.splitext(os.path.basename(apk_path))[0] + "_lib")
    extracted = 0
    with zipfile.ZipFile(apk_path) as zf:
        for member in zf.namelist():
            if member.startswith(f"lib/{abi}/") and member.endswith(".so"):
                zf.extract(member, out_dir)
                extracted += 1
    lib_dir = os.path.join(out_dir, "lib", abi)
    if not extracted:
        return {"error": f"No native libraries for {abi} in APK"}
    return {"success": True, "lib_dir": lib_dir, "files": extracted}


# ---------------------------------------------------------------- agent tools
def agent_tool_pull_apk(args):
    """Pull an installed package's APK into the library for other tools."""
    return pull_apk(args.get("package") or "")


def agent_tool_run_re_tool(args):
    """Run a RE Toolkit tool (blutter, dexunprotector, arthook, kinjector)."""
    tool_id = (args.get("tool") or "").strip()
    action = (args.get("action") or "run").strip()
    values = args.get("values") if isinstance(args.get("values"), dict) else {}
    wait = args.get("wait_seconds", 30)
    return start_tool_run(tool_id, action, values, wait_seconds=wait)


RE_AGENT_TOOLS = {
    "pull_target_apk": {
        "fn": agent_tool_pull_apk,
        "desc": 'Pull an installed Android package APK into the local APK library (needed by blutter/dexunprotector). Args: {"package": "com.example.app"}',
    },
    "run_re_tool": {
        "fn": agent_tool_run_re_tool,
        "desc": 'Run a RE Toolkit tool and return its console output. Tools: blutter {lib_dir,out_dir,rebuild}, dexunprotector {target,out_dir,header,derive,jadx}, arthook {abi,build_dir} action=build, kinjector {abi,kernels,pid,so_path} action=build|deploy|run, rea {command,target,extra} (command is a REA CLI subcommand such as decode-android-resources, inspect-artifact, analyze, decompile, search). Args: {"tool": "dexunprotector", "action": "run", "values": {...}, "wait_seconds": 30}',
    },
}


# ---------------------------------------------------------------- routes
@app.route("/re-tools")
def re_tools_page():
    return render_template("re-tools.html")


@app.route("/api/re-tools", methods=["GET"])
def api_re_tools_list():
    tools = [_tool_status(tid) for tid in TOOL_CATALOG]
    prereqs = {tid: _check_prereqs(tid) for tid in TOOL_CATALOG}
    return jsonify({"success": True, "tools": tools, "prereqs": prereqs, "root": TOOLS_DIR})


@app.route("/api/re-tools/<tool_id>/clone", methods=["POST"])
def api_re_tools_clone(tool_id):
    if tool_id not in TOOL_CATALOG:
        return jsonify({"success": False, "error": "Unknown tool"}), 404
    node, script = _rea_paths()
    if not node or not script:
        return jsonify({"success": False, "error": "REA is not installed (needs Node 22.23.4+/24.22.1+ and rea-agents)"}), 400
    run_id = uuid.uuid4().hex[:10]
    command = f"{_shell_quote(node)} {_shell_quote(script)} --version"
    run_env = _rea_env()
    _run_command(tool_id, run_id, command, cwd=BASE_DIR, env={"PATH": run_env.get("PATH", "")})
    return jsonify({"success": True, "run_id": run_id, "command": command + "  (rea-agents npm package)"})
    repo = TOOL_CATALOG[tool_id]["repo"]
    target = _tool_dir(tool_id)
    run_id = uuid.uuid4().hex[:10]
    if _is_cloned(tool_id):
        command = f"git -C {_shell_quote(target)} pull --ff-only"
    else:
        command = f"git clone --depth 1 {_shell_quote(repo)} {_shell_quote(target)}"
    _run_command(tool_id, run_id, command, cwd=BASE_DIR)
    return jsonify({"success": True, "run_id": run_id, "command": command})


@app.route("/api/re-tools/<tool_id>/run", methods=["POST"])
def api_re_tools_run(tool_id):
    if tool_id not in TOOL_CATALOG:
        return jsonify({"success": False, "error": "Unknown tool"}), 404
    spec = TOOL_CATALOG[tool_id]
    if not _is_cloned(tool_id):
        return jsonify({"success": False, "error": "Clone the repository first"}), 400
    data = request.get_json(silent=True) or {}
    values = data.get("values") or {}
    action = data.get("action") or ("run" if spec["kind"] == "python" else "build")

    result = start_tool_run(tool_id, action, values)
    if result.get("error"):
        return jsonify({"success": False, "error": result["error"]}), 400
    return jsonify({"success": True, "run_id": result["run_id"], "command": result["command"]})


@app.route("/api/re-tools/pull-apk", methods=["POST"])
def api_re_tools_pull_apk():
    """Pull an installed package APK into the local library for analysis tools."""
    data = request.get_json(silent=True) or {}
    result = pull_apk(data.get("package") or "")
    if result.get("error"):
        return jsonify({"success": False, **result}), 400
    return jsonify({"success": True, **result})


@app.route("/api/re-tools/extract-libs", methods=["POST"])
def api_re_tools_extract_libs():
    """Extract lib/<abi> from an APK for Blutter."""
    data = request.get_json(silent=True) or {}
    result = extract_apk_libs(data.get("apk_path") or "", data.get("abi") or "arm64-v8a")
    if result.get("error"):
        return jsonify({"success": False, **result}), 400
    return jsonify({"success": True, **result})


@app.route("/api/re-tools/<tool_id>/setup", methods=["POST"])
def api_re_tools_setup(tool_id):
    """Install pip dependencies for a python tool."""
    if tool_id not in TOOL_CATALOG or TOOL_CATALOG[tool_id]["kind"] != "python":
        return jsonify({"success": False, "error": "Not a python tool"}), 404
    specs = TOOL_CATALOG[tool_id].get("setup") or []
    if not specs:
        return jsonify({"success": False, "error": "Nothing to install"}), 400
    run_id = uuid.uuid4().hex[:10]
    _run_command(tool_id, run_id, " && ".join(specs), cwd=BASE_DIR)
    return jsonify({"success": True, "run_id": run_id, "command": " && ".join(specs)})


@app.route("/api/re-tools/runs/<run_id>", methods=["GET"])
def api_re_tools_run_status(run_id):
    with _RUNS_LOCK:
        run = _RUNS.get(run_id)
        if not run:
            return jsonify({"success": False, "error": "Run not found"}), 404
        return jsonify({"success": True, "run": {
            "id": run["id"], "tool": run["tool"], "command": run["command"],
            "status": run["status"], "returncode": run.get("returncode"),
            "lines": run["lines"][-400:],
        }})


@app.route("/api/re-tools/<tool_id>/artifacts", methods=["GET"])
def api_re_tools_artifacts(tool_id):
    """List output artifacts produced by a tool (bounded)."""
    if tool_id not in TOOL_CATALOG:
        return jsonify({"success": False, "error": "Unknown tool"}), 404
    rel_dir = request.args.get("dir") or ""
    base = os.path.abspath(os.path.join(BASE_DIR, rel_dir)) if rel_dir else _tool_dir(tool_id)
    if not base.startswith(os.path.abspath(BASE_DIR)) and not base.startswith(os.path.abspath(TOOLS_DIR)):
        return jsonify({"success": False, "error": "Path outside workspace"}), 400
    if not os.path.isdir(base):
        return jsonify({"success": True, "entries": [], "dir": base})
    entries = []
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
        rel = os.path.relpath(root, base)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        if depth > 3 or len(entries) > 300:
            dirs[:] = []
            continue
        for f in sorted(files):
            if len(entries) > 300:
                break
            p = os.path.join(root, f)
            try:
                st = os.stat(p)
            except OSError:
                continue
            entries.append({"path": os.path.relpath(p, base), "size": st.st_size, "mtime": st.st_mtime})
    entries.sort(key=lambda e: e["mtime"], reverse=True)
    return jsonify({"success": True, "entries": entries[:300], "dir": base})


@app.route("/api/re-tools/<tool_id>/file", methods=["GET"])
def api_re_tools_file(tool_id):
    """Read a text artifact inside the tool/workspace directory (bounded)."""
    if tool_id not in TOOL_CATALOG:
        return jsonify({"success": False, "error": "Unknown tool"}), 404
    rel = request.args.get("path") or ""
    base = request.args.get("dir") or _tool_dir(tool_id)
    path = os.path.abspath(os.path.join(BASE_DIR, base, rel))
    roots = [os.path.abspath(TOOLS_DIR), os.path.abspath(BASE_DIR)]
    if not any(path.startswith(r) for r in roots):
        return jsonify({"success": False, "error": "Path outside workspace"}), 400
    if not os.path.isfile(path):
        return jsonify({"success": False, "error": "File not found"}), 404
    if os.path.getsize(path) > 2 * 1024 * 1024:
        return jsonify({"success": False, "error": "File too large (>2MB)"}), 400
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError as exc:
        return jsonify({"success": False, "error": str(exc)}), 500
    return jsonify({"success": True, "path": path, "content": content[:200000]})
