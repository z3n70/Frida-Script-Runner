"""LLM Studio page and multi-provider API routes."""
from flask import jsonify, render_template, request

from fsr.state import app
from fsr.llm_client import (
    get_public_llm_config,
    list_ollama_models,
    llm_chat,
    load_llm_config,
    save_llm_config,
)
from fsr.skills import format_skills_context


@app.route("/llm")
def llm_page():
    return render_template("llm.html")


@app.route("/api/llm/config", methods=["GET"])
def api_llm_get_config():
    return jsonify({"success": True, "config": get_public_llm_config()})


@app.route("/api/llm/config", methods=["POST"])
def api_llm_save_config():
    data = request.get_json(silent=True) or {}
    try:
        save_llm_config(data)
        return jsonify({"success": True, "config": get_public_llm_config()})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/llm/test", methods=["POST"])
def api_llm_test():
    data = request.get_json(silent=True) or {}
    provider = data.get("provider")
    model = data.get("model")
    result = llm_chat(
        messages=[{"role": "user", "content": "Reply with exactly: FSR LLM OK"}],
        system_prompt="You are a connection health check. Respond concisely.",
        provider=provider,
        model=model,
        max_tokens=64,
        temperature=0.0,
    )
    return jsonify(result), (200 if result.get("success") else 400)


@app.route("/api/llm/chat", methods=["POST"])
def api_llm_chat():
    data = request.get_json(silent=True) or {}
    messages = data.get("messages")
    if not messages or not isinstance(messages, list):
        prompt = (data.get("prompt") or "").strip()
        if not prompt:
            return jsonify({"success": False, "error": "messages or prompt is required"}), 400
        messages = [{"role": "user", "content": prompt}]

    sys_prompt = data.get("system_prompt")
    skill_ids = data.get("skill_ids") or []
    if skill_ids:
        base_prompt = load_llm_config().get("system_prompt", "") if sys_prompt is None else sys_prompt
        sys_prompt = base_prompt + format_skills_context(skill_ids)

    result = llm_chat(
        messages=messages,
        system_prompt=sys_prompt,
        provider=data.get("provider"),
        model=data.get("model"),
        temperature=data.get("temperature"),
        max_tokens=data.get("max_tokens"),
    )
    return jsonify(result), (200 if result.get("success") else 400)


@app.route("/api/llm/ollama-models", methods=["GET"])
def api_llm_ollama_models():
    base_url = request.args.get("base_url")
    return jsonify(list_ollama_models(base_url))
