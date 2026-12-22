"""Pentest Agent page and REST API routes."""
from flask import Response, jsonify, render_template, request

from fsr.state import app
from fsr.agent_engine import (
    TOOL_SPECS,
    delete_agent_preset,
    export_session_markdown,
    get_agent_session,
    list_agent_presets,
    list_agent_sessions,
    save_agent_preset,
    start_agent_run,
    stop_agent_session,
)


@app.route("/agent")
def agent_page():
    return render_template("agent.html")


@app.route("/api/agent/presets", methods=["GET"])
def api_agent_presets():
    return jsonify({
        "success": True,
        "presets": list_agent_presets(),
        "tools": {k: v["desc"] for k, v in TOOL_SPECS.items()},
    })


@app.route("/api/agent/presets", methods=["POST"])
def api_agent_save_preset():
    data = request.get_json(silent=True) or {}
    try:
        saved = save_agent_preset(data)
        return jsonify({"success": True, "preset": saved})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/agent/presets/<preset_id>", methods=["DELETE"])
def api_agent_delete_preset(preset_id):
    deleted = delete_agent_preset(preset_id)
    return jsonify({"success": deleted})


@app.route("/api/agent/run", methods=["POST"])
def api_agent_run():
    data = request.get_json(silent=True) or {}
    goal = (data.get("goal") or "").strip()
    if not goal:
        return jsonify({"success": False, "error": "Goal prompt is required"}), 400

    session = start_agent_run(
        goal=goal,
        preset_id=data.get("preset_id") or "ssl_bypass",
        target_package=(data.get("package") or "").strip(),
        max_steps=data.get("max_steps"),
        provider=data.get("provider"),
        model=data.get("model"),
        skill_ids=data.get("skill_ids"),
    )
    return jsonify({"success": True, "session_id": session["id"]})


@app.route("/api/agent/stop", methods=["POST"])
def api_agent_stop():
    data = request.get_json(silent=True) or {}
    session_id = data.get("session_id")
    ok = stop_agent_session(session_id)
    return jsonify({"success": ok})


@app.route("/api/agent/sessions", methods=["GET"])
def api_agent_sessions():
    return jsonify({"success": True, "sessions": list_agent_sessions()})


@app.route("/api/agent/session/<session_id>", methods=["GET"])
def api_agent_session(session_id):
    sess = get_agent_session(session_id)
    if not sess:
        return jsonify({"success": False, "error": "Session not found"}), 404
    return jsonify({"success": True, "session": sess})


@app.route("/api/agent/session/<session_id>/export", methods=["GET"])
def api_agent_session_export(session_id):
    md = export_session_markdown(session_id)
    if md is None:
        return jsonify({"success": False, "error": "Session not found"}), 404
    return Response(
        md,
        mimetype="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="fsr-agent-{session_id}.md"'},
    )
