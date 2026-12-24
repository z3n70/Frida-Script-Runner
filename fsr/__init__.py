"""Frida Script Runner modular application package."""
from fsr.state import app, socketio

# Register all route modules on the shared Flask app & SocketIO instance
from fsr import (  # noqa: E402, F401
    adb_gui_routes,
    agent_routes,
    ai_generator,
    app_tools,
    codeshare,
    frida_server,
    gadget,
    inspector,
    llm_routes,
    mcp_routes,
    mobile_proxy_routes,
    pentest_routes,
    rasp_routes,
    re_tools_routes,
    runner,
    skills_routes,
    sslpindetect_routes,
)

__all__ = ["app", "socketio"]
