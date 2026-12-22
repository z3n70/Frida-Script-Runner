"""Frida Script Runner modular application package."""
from fsr.state import app, socketio

# Register all route modules on the shared Flask app & SocketIO instance
from fsr import (  # noqa: E402, F401
    adb_gui_routes,
    ai_generator,
    app_tools,
    codeshare,
    frida_server,
    gadget,
    mobile_proxy_routes,
    runner,
    sslpindetect_routes,
)

__all__ = ["app", "socketio"]
