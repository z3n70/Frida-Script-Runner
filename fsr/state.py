"""Shared Flask application instance, SocketIO, paths, and runtime state."""
import os
import threading
from flask import Flask
from flask_socketio import SocketIO

from fsr_navigation import SIDEBAR_GROUPS

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(
    __name__,
    root_path=BASE_DIR,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)
app.jinja_env.globals["sidebar_groups"] = SIDEBAR_GROUPS
socketio = SocketIO(app)

# Shared mutable runtime state for the active Frida runner session
process = None
process_owner = None  # "runner" | "rasp" | "agent" - who owns the active process
frida_output_buffer = []
rasp_output_buffer = []  # isolated buffer for RASP runs (not shared with the UI)
pentest_output_buffer = []  # isolated buffer for the pentest bypass capture session
current_script_path = None
last_frida_command = None
process_input_lock = threading.Lock()
verbose = False
selected_device_id = None


def process_running():
    return bool(process and process.poll() is None)


def stop_process(owner=None, force=False):
    """Stop the Frida process only when it belongs to `owner` (None = any owner).

    Returns True when a process was actually stopped. Used by RASP and the
    Script Runner so neither can kill the other's session by accident.
    """
    global process, process_owner
    if not process or process.poll() is not None:
        process_owner = None
        return False
    if owner is not None and process_owner != owner:
        return False
    try:
        if force:
            process.kill()
        else:
            process.terminate()
    except Exception:
        return False
    process_owner = None
    return True


@app.before_request
def _guard_mutating_requests():
    """Block cross-origin state-changing requests (CSRF) and optional token gate."""
    from flask import jsonify, request

    # 1) cross-origin state-changing request guard (CSRF): browsers always send Origin
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        origin = request.headers.get("Origin")
        if origin:
            host = request.host
            same = origin != "null" and origin.split("://", 1)[-1].rstrip("/") == host
            if not same:
                return jsonify({"success": False, "error": "Cross-origin request blocked"}), 403

    # 2) optional shared-secret gate: set FSR_TOKEN to require X-FSR-Token on /api-style routes
    token = os.environ.get("FSR_TOKEN")
    if token:
        if request.path.startswith("/static") or request.path == "/":
            return None
        supplied = request.headers.get("X-FSR-Token") or request.args.get("token")
        if supplied != token:
            return jsonify({"success": False, "error": "Unauthorized"}), 401
    return None

SCRIPTS_DIRECTORY = os.path.join(BASE_DIR, "scripts")
GADGET_CACHE_DIR = os.path.join(BASE_DIR, "frida-gadget", "android")
UPLOAD_FOLDER = os.path.join("tmp", "uploads")
TEMP_SCRIPT_PATH = "temp_generated.js"

if os.path.exists("/.dockerenv"):
    CODEX_BRIDGE_URL = "http://host.docker.internal:8091"
else:
    CODEX_BRIDGE_URL = "http://localhost:8091"

os.makedirs("tmp", exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


class OsNotSupportedError(Exception):
    pass


def log_to_fsr_logs(message):
    """Send debug message to FSR Logs on web interface."""
    socketio.emit("fsr_log", {"data": message})


def get_ghidra_server_url():
    """Return configured Ghidra MCP server URL or default localhost endpoint."""
    return os.environ.get("GHIDRA_SERVER_URL", "http://127.0.0.1:8080/")
