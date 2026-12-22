"""Frida Codeshare search and snippet routes."""
import json
import os
from flask import abort, jsonify, request

from fsr.state import BASE_DIR, app

with open(os.path.join(BASE_DIR, "static", "data", "codeshare_data.json"), "r", encoding="utf-8") as _f:
    codeshare_snippets = json.load(_f)


@app.route("/codeshare/search")
def codeshare_search():
    query = request.args.get("keyword", "").lower()
    if not query:
        return jsonify([])

    keywords = query.split()
    results = []
    for s in codeshare_snippets:
        combined = f"{s['title']} {s['preview']}".lower()
        if all(k in combined for k in keywords):
            results.append({
                "id": s["id"],
                "title": s["title"],
                "preview": s["preview"],
                "source": s["url"],
                "script": s["code"]
            })
    return jsonify(results)

@app.route("/snippet/<int:snippet_id>")
def get_snippet(snippet_id):
    for s in codeshare_snippets:
        if s["id"] == snippet_id:
            return jsonify({"code": s["code"]})
    return abort(404)
