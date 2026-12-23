"""MCP Servers page and REST API: configure, test, import, and call MCP tools."""
from flask import jsonify, render_template, request

from fsr import mcp_manager as mgr
from fsr.state import app


@app.route("/mcp")
def mcp_page():
    return render_template("mcp.html")


@app.route("/api/mcp/servers", methods=["GET"])
def api_mcp_list():
    return jsonify({
        "success": True,
        "servers": mgr.list_public_servers(),
        "import_sources": mgr.detect_import_sources(),
    })


@app.route("/api/mcp/servers", methods=["POST"])
def api_mcp_save():
    data = request.get_json(silent=True) or {}
    try:
        saved = mgr.save_server(data)
        return jsonify({"success": True, "server": saved})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/mcp/servers/<server_id>", methods=["DELETE"])
def api_mcp_delete(server_id):
    result = mgr.delete_server(server_id)
    if not result.get("deleted"):
        return jsonify({"success": False, "error": result.get("error", "Unknown server")}), 404
    return jsonify({"success": True, **result})


@app.route("/api/mcp/servers/<server_id>/enable", methods=["POST"])
def api_mcp_enable(server_id):
    data = request.get_json(silent=True) or {}
    rec = mgr.set_enabled(server_id, bool(data.get("enabled")))
    if rec is None:
        return jsonify({"success": False, "error": "Unknown server"}), 404
    return jsonify({"success": True, "server": rec})


@app.route("/api/mcp/servers/<server_id>/probe", methods=["POST"])
def api_mcp_probe(server_id):
    data = request.get_json(silent=True) or {}
    timeout = data.get("timeout")
    result = mgr.probe_server(server_id, timeout=timeout)
    if result is None:
        return jsonify({"success": False, "error": "Unknown server"}), 404
    return jsonify(result), 200


@app.route("/api/mcp/servers/<server_id>/export", methods=["GET"])
def api_mcp_export(server_id):
    snippet = mgr.export_snippet(server_id)
    if not snippet:
        return jsonify({"success": False, "error": "Unknown server"}), 404
    return jsonify({"success": True, **snippet})


@app.route("/api/mcp/servers/<server_id>/call", methods=["POST"])
def api_mcp_call(server_id):
    data = request.get_json(silent=True) or {}
    result = mgr.call_tool(
        server_id,
        (data.get("tool") or "").strip(),
        arguments=data.get("arguments") or {},
        timeout=data.get("timeout"),
    )
    if not result.get("success"):
        status = 404 if "Unknown MCP server" in (result.get("error") or "") else 400
        return jsonify(result), status
    return jsonify(result)


@app.route("/api/mcp/import", methods=["POST"])
def api_mcp_import():
    data = request.get_json(silent=True) or {}
    result = mgr.import_local(paths=data.get("sources"))
    return jsonify({"success": True, **result})


@app.route("/api/mcp/close", methods=["POST"])
def api_mcp_close_all():
    mgr.close_all_clients()
    return jsonify({"success": True})
