"""Skills Manager page and REST API routes."""
from flask import jsonify, render_template, request

from fsr.skills import delete_skill, get_skill, list_skills, save_skill
from fsr.state import app


@app.route("/skills")
def skills_page():
    return render_template("skills.html")


@app.route("/api/skills", methods=["GET"])
def api_list_skills():
    return jsonify({"success": True, "skills": list_skills()})


@app.route("/api/skills/<skill_id>", methods=["GET"])
def api_get_skill(skill_id):
    sk = get_skill(skill_id)
    if not sk:
        return jsonify({"success": False, "error": "Skill not found"}), 404
    return jsonify({"success": True, "skill": sk})


@app.route("/api/skills", methods=["POST"])
def api_save_skill():
    data = request.get_json(silent=True) or {}
    try:
        saved = save_skill(data)
        return jsonify({"success": True, "skill": saved})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/skills/<skill_id>", methods=["DELETE"])
def api_delete_skill(skill_id):
    deleted = delete_skill(skill_id)
    return jsonify({"success": deleted})
