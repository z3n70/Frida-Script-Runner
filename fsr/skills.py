"""Portable SKILL.md library manager for Pentest Agent and LLM Studio."""
import os
import re
import shutil

from fsr.state import BASE_DIR

SKILLS_DIR = os.path.join(BASE_DIR, "skills")
os.makedirs(SKILLS_DIR, exist_ok=True)


def _slugify(value):
    slug = re.sub(r"[^a-z0-9-]+", "-", (value or "").strip().lower()).strip("-")
    return slug


def _parse_skill_md(raw_text, fallback_id):
    """Parse YAML frontmatter + markdown body from a SKILL.md file."""
    meta = {
        "id": fallback_id,
        "name": fallback_id.replace("-", " ").title(),
        "description": "",
        "category": "General",
        "platform": "Cross-Platform",
        "tags": [],
    }
    body = (raw_text or "").strip()

    if body.startswith("---"):
        parts = body.split("---", 2)
        if len(parts) == 3:
            fm_lines = parts[1].strip().splitlines()
            body = parts[2].strip()
            for line in fm_lines:
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                k = k.strip().lower()
                v = v.strip().strip('"').strip("'")
                if k == "tags":
                    meta["tags"] = [t.strip().lower() for t in v.split(",") if t.strip()]
                elif k in ("name", "description", "category", "platform"):
                    meta[k] = v

    meta["content"] = body
    return meta


def _serialize_skill_md(data):
    tags_val = data.get("tags") or []
    if isinstance(tags_val, str):
        tags_list = [t.strip() for t in tags_val.split(",") if t.strip()]
    else:
        tags_list = [str(t).strip() for t in tags_val if str(t).strip()]

    header = [
        "---",
        f"name: {(data.get('name') or data.get('id') or 'Untitled Skill').strip()}",
        f"description: {(data.get('description') or '').strip()}",
        f"category: {(data.get('category') or 'General').strip()}",
        f"platform: {(data.get('platform') or 'Cross-Platform').strip()}",
        f"tags: {', '.join(tags_list)}",
        "---",
        "",
    ]
    body = (data.get("content") or "").strip()
    return "\n".join(header) + body + "\n"


def list_skills():
    """Return metadata and content summary for all skills in skills/*/SKILL.md."""
    items = []
    if not os.path.isdir(SKILLS_DIR):
        return items
    for entry in sorted(os.listdir(SKILLS_DIR)):
        skill_file = os.path.join(SKILLS_DIR, entry, "SKILL.md")
        if not os.path.isfile(skill_file):
            continue
        try:
            with open(skill_file, "r", encoding="utf-8") as f:
                parsed = _parse_skill_md(f.read(), entry)
            parsed["path"] = os.path.relpath(skill_file, BASE_DIR)
            items.append(parsed)
        except Exception:
            continue
    return items


def get_skill(skill_id):
    safe_id = _slugify(skill_id)
    if not safe_id:
        return None
    skill_file = os.path.join(SKILLS_DIR, safe_id, "SKILL.md")
    if not os.path.isfile(skill_file):
        return None
    with open(skill_file, "r", encoding="utf-8") as f:
        parsed = _parse_skill_md(f.read(), safe_id)
    parsed["path"] = os.path.relpath(skill_file, BASE_DIR)
    return parsed


def save_skill(data):
    """Create or update a SKILL.md playbook inside skills/<id>/SKILL.md."""
    skill_id = _slugify(data.get("id") or data.get("name"))
    if not skill_id:
        raise ValueError("Skill name or id is required")
    if not (data.get("content") or "").strip():
        raise ValueError("Skill markdown content is required")

    target_dir = os.path.join(SKILLS_DIR, skill_id)
    os.makedirs(target_dir, exist_ok=True)
    target_file = os.path.join(target_dir, "SKILL.md")
    with open(target_file, "w", encoding="utf-8") as f:
        f.write(_serialize_skill_md({**data, "id": skill_id}))
    return get_skill(skill_id)


def delete_skill(skill_id):
    safe_id = _slugify(skill_id)
    if not safe_id:
        return False
    target_dir = os.path.join(SKILLS_DIR, safe_id)
    if os.path.isdir(target_dir):
        shutil.rmtree(target_dir)
        return True
    return False


def match_skills_for_goal(goal_text, limit=2):
    """Return top matching skill IDs based on tag/name/description keyword overlap."""
    text = (goal_text or "").lower()
    if not text:
        return []
    scored = []
    for sk in list_skills():
        score = 0
        for tag in sk.get("tags", []):
            if tag and tag in text:
                score += 3
        for word in re.findall(r"[a-z0-9]+", (sk.get("name") or "").lower()):
            if len(word) >= 3 and word in text:
                score += 1
        if score > 0:
            scored.append((score, sk["id"]))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [sid for _, sid in scored[:limit]]


def format_skills_context(skill_ids):
    """Render selected skills into a clean system-prompt section."""
    blocks = []
    for sid in skill_ids or []:
        sk = get_skill(sid)
        if not sk:
            continue
        blocks.append(f"### Skill: {sk['name']} ({sk['platform']})\n{sk['content']}")
    if not blocks:
        return ""
    return "\n\n## Active Pentest Skills\nFollow these playbooks when applicable:\n\n" + "\n\n---\n\n".join(blocks)
