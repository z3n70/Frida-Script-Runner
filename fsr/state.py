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
frida_output_buffer = []
current_script_path = None
last_frida_command = None
process_input_lock = threading.Lock()
verbose = False
selected_device_id = None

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
