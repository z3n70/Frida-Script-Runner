"""Live Logcat Viewer and App Storage Inspector (/data/data/<pkg> SharedPrefs & SQLite)."""
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
from flask import jsonify, render_template, request

from fsr import state
from fsr.state import app, socketio

_logcat_process = None
_logcat_lock = threading.Lock()

PKG_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
FILE_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def _adb_base_cmd():
    if state.selected_device_id:
        return ["adb", "-s", state.selected_device_id]
    return ["adb"]


def _valid_pkg(pkg):
    return bool(pkg and PKG_RE.match(pkg))


def _valid_filename(name):
    return bool(name and FILE_RE.match(name) and ".." not in name)


def _shell_read_as_app(pkg, rel_path, binary=False):
    """Read a file inside /data/data/<pkg>/<rel_path> via su or run-as."""
    full_path = f"/data/data/{pkg}/{rel_path}"
    attempts = [
        _adb_base_cmd() + ["exec-out", f"su -c 'cat {full_path}'"],
        _adb_base_cmd() + ["exec-out", f"su 0 cat {full_path}"],
        _adb_base_cmd() + ["exec-out", f"run-as {pkg} cat {rel_path}"],
    ]
    last_err = ""
    for cmd in attempts:
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=12)
            if proc.returncode == 0 and proc.stdout:
                return (proc.stdout if binary else proc.stdout.decode("utf-8", errors="replace")), None
            last_err = (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace").strip()
        except Exception as exc:
            last_err = str(exc)
    return None, last_err or "Unable to read file (device may require root or debuggable APK)"


def _shell_list_dir(pkg, subdir):
    """List files in /data/data/<pkg>/<subdir> via su or run-as."""
    full_dir = f"/data/data/{pkg}/{subdir}"
    attempts = [
        _adb_base_cmd() + ["shell", f"su -c 'ls -1 {full_dir}'"],
        _adb_base_cmd() + ["shell", f"su 0 ls -1 {full_dir}"],
        _adb_base_cmd() + ["shell", f"run-as {pkg} ls -1 {subdir}"],
    ]
    for cmd in attempts:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            out = (proc.stdout or "").strip()
            if proc.returncode == 0 and out and "No such file" not in out and "Permission denied" not in out and "not debuggable" not in out:
                files = [line.strip() for line in out.splitlines() if line.strip() and not line.startswith("ls:")]
                return files
        except Exception:
            continue
    return []


def _stop_logcat_internal():
    global _logcat_process
    with _logcat_lock:
        if _logcat_process and _logcat_process.poll() is None:
            try:
                _logcat_process.terminate()
                _logcat_process.wait(timeout=3)
            except Exception:
                try:
                    _logcat_process.kill()
                except Exception:
                    pass
        _logcat_process = None


def _stream_logcat_worker(cmd, package_filter):
    global _logcat_process
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            bufsize=1,
        )
        with _logcat_lock:
            _logcat_process = proc

        for line in proc.stdout:
            if not line:
                break
            clean = line.rstrip("\r\n")
            if package_filter and package_filter.lower() not in clean.lower():
                # Only filter by text when --pid wasn't available
                continue
            socketio.emit("logcat_line", {"line": clean})
    except Exception as exc:
        socketio.emit("logcat_line", {"line": f"[FSR-LOGCAT-ERROR] {exc}"})
    finally:
        socketio.emit("logcat_status", {"running": False})


@app.route("/inspector")
def inspector_page():
    return render_template("inspector.html")


@app.route("/api/inspector/logcat/start", methods=["POST"])
def api_inspector_logcat_start():
    data = request.get_json(silent=True) or {}
    pkg = (data.get("package") or "").strip()
    level = (data.get("level") or "V").upper()
    if level not in ("V", "D", "I", "W", "E"):
        level = "V"

    _stop_logcat_internal()

    if data.get("clear_buffer"):
        try:
            subprocess.run(_adb_base_cmd() + ["logcat", "-c"], capture_output=True, timeout=5)
        except Exception:
            pass

    cmd = _adb_base_cmd() + ["logcat", "-v", "time", f"*:{level}"]
    text_filter = ""

    if pkg and _valid_pkg(pkg):
        try:
            pid_res = subprocess.run(
                _adb_base_cmd() + ["shell", "pidof", pkg],
                capture_output=True,
                text=True,
                timeout=5,
            )
            pids = [p for p in (pid_res.stdout or "").strip().split() if p.isdigit()]
            if pids:
                cmd.extend(["--pid", pids[0]])
            else:
                text_filter = pkg
        except Exception:
            text_filter = pkg

    socketio.start_background_task(_stream_logcat_worker, cmd, text_filter)
    socketio.emit("logcat_status", {"running": True, "package": pkg, "level": level})
    return jsonify({"success": True, "command": " ".join(cmd), "package": pkg, "level": level})


@app.route("/api/inspector/logcat/stop", methods=["POST"])
def api_inspector_logcat_stop():
    _stop_logcat_internal()
    socketio.emit("logcat_status", {"running": False})
    return jsonify({"success": True})


@app.route("/api/inspector/storage/list", methods=["GET"])
def api_inspector_storage_list():
    pkg = (request.args.get("package") or "").strip()
    if not _valid_pkg(pkg):
        return jsonify({"success": False, "error": "Valid package name is required"}), 400

    prefs = [f for f in _shell_list_dir(pkg, "shared_prefs") if f.endswith(".xml")]
    dbs = [f for f in _shell_list_dir(pkg, "databases") if not f.endswith("-journal") and not f.endswith("-shm") and not f.endswith("-wal")]
    return jsonify({
        "success": True,
        "package": pkg,
        "shared_prefs": prefs,
        "databases": dbs,
    })


@app.route("/api/inspector/storage/prefs", methods=["GET"])
def api_inspector_storage_prefs():
    pkg = (request.args.get("package") or "").strip()
    fname = os.path.basename((request.args.get("file") or "").strip())
    if not _valid_pkg(pkg) or not _valid_filename(fname):
        return jsonify({"success": False, "error": "Invalid package or filename"}), 400

    content, err = _shell_read_as_app(pkg, f"shared_prefs/{fname}", binary=False)
    if content is None:
        return jsonify({"success": False, "error": err}), 400
    return jsonify({"success": True, "file": fname, "content": content})


@app.route("/api/inspector/storage/db", methods=["GET"])
def api_inspector_storage_db():
    pkg = (request.args.get("package") or "").strip()
    fname = os.path.basename((request.args.get("file") or "").strip())
    if not _valid_pkg(pkg) or not _valid_filename(fname):
        return jsonify({"success": False, "error": "Invalid package or filename"}), 400

    raw_bytes, err = _shell_read_as_app(pkg, f"databases/{fname}", binary=True)
    if raw_bytes is None:
        return jsonify({"success": False, "error": err}), 400

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            tf.write(raw_bytes)
            tmp_path = tf.name

        conn = sqlite3.connect(f"file:{tmp_path}?mode=ro", uri=True)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        table_names = [row[0] for row in cur.fetchall()]

        tables = []
        for tname in table_names:
            safe_t = tname.replace('"', '""')
            cur.execute(f'SELECT * FROM "{safe_t}" LIMIT 100')
            cols = [desc[0] for desc in (cur.description or [])]
            rows = [[str(v) if v is not None else "NULL" for v in r] for r in cur.fetchall()]
            tables.append({"name": tname, "columns": cols, "rows": rows, "row_count": len(rows)})
        conn.close()
        return jsonify({"success": True, "file": fname, "tables": tables})
    except Exception as exc:
        return jsonify({"success": False, "error": f"Failed to parse SQLite DB: {exc}"}), 400
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
