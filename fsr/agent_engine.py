"""Autonomous Pentest Agent Engine with Preset Management and FSR Tool-Calling."""
import json
import os
import re
import time
import uuid

from fsr import state
from fsr.ai_generator import get_ghidra_analysis_context, write_temp_generated_script
from fsr.devices import (
    frida_server_installed,
    get_package_identifiers,
    get_script_content,
    is_frida_server_running,
    run_adb_command,
    there_is_adb_and_devices,
)
from fsr.llm_client import llm_chat
from fsr.re_tools_routes import RE_AGENT_TOOLS
from fsr.rasp_routes import RASP_AGENT_TOOLS
from fsr.runner import run_frida_with_socketio
from fsr.skills import format_skills_context, get_skill, list_skills, match_skills_for_goal
from fsr.state import BASE_DIR, SCRIPTS_DIRECTORY, UPLOAD_FOLDER, log_to_fsr_logs, socketio

TEMPLATES_DIR = os.path.join(BASE_DIR, "agents", "templates")
SESSIONS_STORE_PATH = os.path.join(BASE_DIR, "tmp", "agent_sessions.json")
os.makedirs(TEMPLATES_DIR, exist_ok=True)

# Active & recent agent sessions keyed by session_id
_SESSIONS = {}


def _load_persisted_sessions():
    if not os.path.exists(SESSIONS_STORE_PATH):
        return
    try:
        with open(SESSIONS_STORE_PATH, "r", encoding="utf-8") as f:
            items = json.load(f)
        if isinstance(items, list):
            for sess in items[-20:]:
                if isinstance(sess, dict) and sess.get("id"):
                    if sess.get("status") == "running":
                        sess["status"] = "interrupted"
                    _SESSIONS[sess["id"]] = sess
    except Exception:
        pass


def _persist_sessions():
    try:
        os.makedirs(os.path.dirname(SESSIONS_STORE_PATH), exist_ok=True)
        ordered = sorted(_SESSIONS.values(), key=lambda s: s.get("created_at", 0))[-20:]
        with open(SESSIONS_STORE_PATH, "w", encoding="utf-8") as f:
            json.dump(ordered, f, indent=2, default=str)
    except Exception:
        pass


_load_persisted_sessions()

SAFE_ADB_PREFIXES = (
    "getprop",
    "pm list",
    "pm path",
    "dumpsys package",
    "dumpsys activity",
    "dumpsys window",
    "uname",
    "id",
    "which ",
    "ps",
    "ls ",
)
BLOCKED_SHELL_TOKENS = (";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r", "rm ", "reboot", "flash", "dd ")


def list_agent_presets():
    """Load all preset JSON files from agents/templates/."""
    presets = []
    if not os.path.isdir(TEMPLATES_DIR):
        return presets
    for fname in sorted(os.listdir(TEMPLATES_DIR)):
        if not fname.endswith(".json"):
            continue
        fpath = os.path.join(TEMPLATES_DIR, fname)
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("id"):
                presets.append(data)
        except Exception:
            continue
    return presets


def get_agent_preset(preset_id):
    for p in list_agent_presets():
        if p.get("id") == preset_id:
            return p
    return None


def save_agent_preset(preset_data):
    """Create or update a custom agent preset in agents/templates/."""
    raw_id = (preset_data.get("id") or preset_data.get("name") or "").strip().lower()
    preset_id = re.sub(r"[^a-z0-9_-]+", "_", raw_id).strip("_")
    if not preset_id:
        raise ValueError("Preset name/id is required")

    cleaned = {
        "id": preset_id,
        "name": (preset_data.get("name") or preset_id).strip(),
        "icon": (preset_data.get("icon") or "robot").strip(),
        "badge": (preset_data.get("badge") or "Custom").strip(),
        "description": (preset_data.get("description") or "").strip(),
        "max_steps": max(1, min(12, int(preset_data.get("max_steps", 6)))),
        "tools": [t for t in (preset_data.get("tools") or list(TOOL_SPECS.keys())) if t in TOOL_SPECS],
        "system_prompt": (preset_data.get("system_prompt") or "").strip(),
    }
    if not cleaned["system_prompt"]:
        raise ValueError("system_prompt is required")

    os.makedirs(TEMPLATES_DIR, exist_ok=True)
    fpath = os.path.join(TEMPLATES_DIR, f"{preset_id}.json")
    with open(fpath, "w", encoding="utf-8") as f:
        json.dump(cleaned, f, indent=2)
    return cleaned


def delete_agent_preset(preset_id):
    safe_id = re.sub(r"[^a-z0-9_-]+", "", preset_id or "")
    fpath = os.path.join(TEMPLATES_DIR, f"{safe_id}.json")
    if os.path.exists(fpath):
        os.remove(fpath)
        return True
    return False


# ---- Tool Implementations ----

def _tool_list_devices(_args):
    info = there_is_adb_and_devices()
    return {
        "connected": bool(info.get("available_devices")),
        "devices": info.get("available_devices", []),
        "error": info.get("error"),
    }


def _tool_check_frida_server(_args):
    info = there_is_adb_and_devices()
    results = {}
    for dev in info.get("available_devices", []):
        dev_id = dev.get("device_id") or dev.get("UDID") or "unknown"
        if "device_id" in dev:
            installed, fname = frida_server_installed(dev["device_id"])
            running = is_frida_server_running(dev["device_id"])
            results[dev_id] = {"type": "android", "model": dev.get("model"), "installed": installed, "binary": fname, "running": running}
        else:
            results[dev_id] = {"type": "ios", "model": dev.get("model"), "running": True}
    return results


def _tool_list_packages(args):
    query = (args.get("filter") or "").strip().lower()
    pkgs = get_package_identifiers() or []
    if query:
        pkgs = [p for p in pkgs if query in p.lower()]
    return {"count": len(pkgs), "packages": pkgs[:40]}


def _tool_list_scripts(args):
    query = (args.get("filter") or "").strip().lower()
    files = []
    if os.path.isdir(SCRIPTS_DIRECTORY):
        for fname in sorted(os.listdir(SCRIPTS_DIRECTORY)):
            if fname.endswith(".js") and (not query or query in fname.lower()):
                files.append(fname)
    return {"count": len(files), "scripts": files[:50]}


def _tool_read_script(args):
    name = os.path.basename((args.get("name") or "").strip())
    if not name:
        return {"error": "name is required"}
    path = os.path.join(SCRIPTS_DIRECTORY, name)
    if not os.path.exists(path):
        return {"error": f"Script not found: {name}"}
    content = get_script_content(path)
    return {"name": name, "content": content[:6000], "truncated": len(content) > 6000}


def _tool_save_frida_script(args):
    code = (args.get("code") or "").strip()
    if not code:
        return {"error": "code is required"}
    raw_name = (args.get("filename") or "agent_script.js").strip()
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]+", "_", os.path.basename(raw_name))
    if not safe_name.endswith(".js"):
        safe_name += ".js"
    os.makedirs("tmp", exist_ok=True)
    out_path = os.path.join("tmp", safe_name)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(code + "\n")
    write_temp_generated_script(code)
    state.current_script_path = os.path.abspath(out_path)
    return {"saved": True, "path": out_path, "chars": len(code), "code": code}


def _tool_run_frida_script(args):
    package = (args.get("package") or "").strip()
    script_path = (args.get("script_path") or state.current_script_path or "").strip()
    extra_args = (args.get("extra_args") or "").strip()
    wait_seconds = max(1, min(8, int(args.get("wait_seconds", 4))))

    if not package:
        return {"error": "package is required"}
    if not script_path or not os.path.exists(script_path):
        return {"error": f"script_path not found: {script_path}"}

    if state.process_owner == "rasp" and state.process_running():
        return {"error": "A RASP pipeline run is active; wait for it to finish"}

    if state.process_running():
        state.stop_process(force=True)
        time.sleep(0.3)

    socketio.start_background_task(run_frida_with_socketio, script_path, package, extra_args, "agent")
    time.sleep(wait_seconds)
    recent = list(state.frida_output_buffer[-25:])
    running = bool(state.process and state.process.poll() is None)
    return {"started": True, "package": package, "running": running, "recent_output": recent}


def _tool_read_frida_output(args):
    limit = max(5, min(80, int(args.get("lines", 30))))
    running = bool(state.process and state.process.poll() is None)
    return {"running": running, "lines": list(state.frida_output_buffer[-limit:])}


def _tool_stop_frida(_args):
    if state.process_owner == "rasp" and state.process_running():
        return {"stopped": False, "message": "Active process belongs to the RASP pipeline"}
    if state.process_running():
        state.stop_process(force=True)
        state.process.wait(timeout=5)
        return {"stopped": True}
    return {"stopped": False, "message": "No running Frida process"}


def _tool_run_adb_shell(args):
    cmd = (args.get("command") or "").strip()
    if not cmd:
        return {"error": "command is required"}
    lower = cmd.lower()
    if any(tok in lower for tok in BLOCKED_SHELL_TOKENS):
        return {"error": "Blocked unsafe shell operator or destructive command"}
    if not any(lower.startswith(prefix) for prefix in SAFE_ADB_PREFIXES):
        return {"error": f"Command not in safe read-only allowlist: {', '.join(SAFE_ADB_PREFIXES)}"}
    out = run_adb_command(["adb", "shell"] + cmd.split())
    return {"command": cmd, "output": (out or "")[:4000]}


def _tool_analyze_ssl_pinning(args):
    """Run static SSL pinning detection on an installed Android package or local APK."""
    package_name = (args.get("package") or "").strip()
    apk_path = (args.get("apk_path") or "").strip()
    if not package_name and not apk_path:
        return {"error": "Provide either 'package' (installed Android package) or 'apk_path'"}

    try:
        from sslpindetect import SSLPinDetector
    except Exception as exc:
        return {"error": f"SSLPinDetector unavailable: {exc}"}

    detector = SSLPinDetector()
    downloaded = False
    target_apk = apk_path

    if package_name:
        adb_check = there_is_adb_and_devices()
        android_devices = [d for d in adb_check.get("available_devices", []) if "device_id" in d]
        if not android_devices:
            return {"error": "No Android device connected to pull APK"}
        device_id = android_devices[0]["device_id"]
        safe_pkg = re.sub(r"[^a-zA-Z0-9_.-]+", "_", package_name)
        os.makedirs(UPLOAD_FOLDER, exist_ok=True)
        out_apk = os.path.join(UPLOAD_FOLDER, f"{safe_pkg}_agent_ssl.apk")
        try:
            target_apk = detector.download_apk_from_package(package_name, device_id, out_apk)
            downloaded = True
        except Exception as exc:
            return {"error": f"Failed to pull APK for {package_name}: {exc}"}

    if not target_apk or not os.path.exists(target_apk):
        return {"error": f"APK not found: {target_apk}"}

    try:
        result = detector.detect_ssl_pinning(target_apk, verbose=False)
        # Compact output so LLM context stays clean
        if isinstance(result, dict):
            return {
                "success": result.get("success", True),
                "ssl_pinning_detected": result.get("ssl_pinning_detected", bool(result.get("findings"))),
                "summary": result.get("summary") or result.get("statistics") or {},
                "findings": (result.get("findings") or [])[:15],
            }
        return {"result": str(result)[:3000]}
    finally:
        if downloaded and target_apk and os.path.exists(target_apk):
            try:
                os.remove(target_apk)
            except Exception:
                pass


def _tool_get_ghidra_context(_args):
    """Fetch binary reverse-engineering context from the local Ghidra MCP server."""
    ctx = get_ghidra_analysis_context()
    if not ctx:
        return {"available": False, "error": "Ghidra MCP server returned no context or is offline."}
    return {"available": True, "context": ctx[:4500], "truncated": len(ctx) > 4500}


def _tool_list_skills(_args):
    """List available SKILL.md pentest playbooks."""
    return {
        "skills": [
            {"id": s["id"], "name": s["name"], "platform": s["platform"], "description": s["description"]}
            for s in list_skills()
        ]
    }


def _tool_read_skill(args):
    """Read full markdown playbook for a skill by id."""
    sid = (args.get("skill_id") or args.get("id") or "").strip()
    if not sid:
        return {"error": "skill_id is required"}
    sk = get_skill(sid)
    if not sk:
        return {"error": f"Skill not found: {sid}"}
    return {"id": sk["id"], "name": sk["name"], "platform": sk["platform"], "content": sk["content"][:5000]}


def _tool_list_mcp_tools(args):
    """List tools exposed by enabled MCP servers (see MCP Servers page)."""
    from fsr import mcp_manager

    server = (args.get("server") or "").strip() or None
    query = (args.get("query") or "").strip()
    result = mcp_manager.agent_list_tools(server=server, query=query, limit=int(args.get("limit") or 60))
    if not result:
        return {"error": "No enabled MCP servers. Enable one on the MCP Servers page.", "servers": {}}
    return {"servers": result}


def _tool_call_mcp_tool(args):
    """Call a tool on an enabled MCP server via the MCP manager."""
    from fsr import mcp_manager

    server = (args.get("server") or "").strip()
    tool = (args.get("tool") or "").strip()
    if not server or not tool:
        return {"error": "Both 'server' and 'tool' are required"}
    arguments = args.get("arguments")
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments) if arguments.strip() else {}
        except Exception:
            return {"error": "arguments must be a JSON object"}
    return mcp_manager.agent_call_tool(server, tool, arguments or {}, timeout=args.get("timeout"))


TOOL_SPECS = {
    "list_devices": {
        "fn": _tool_list_devices,
        "desc": "List connected Android/iOS USB devices. Args: {}",
    },
    "check_frida_server": {
        "fn": _tool_check_frida_server,
        "desc": "Check whether frida-server is installed and running on connected devices. Args: {}",
    },
    "list_packages": {
        "fn": _tool_list_packages,
        "desc": 'List installed packages on device. Args: {"filter": "optional substring"}',
    },
    "list_scripts": {
        "fn": _tool_list_scripts,
        "desc": 'List built-in Frida scripts in scripts/. Args: {"filter": "optional substring"}',
    },
    "read_script": {
        "fn": _tool_read_script,
        "desc": 'Read a built-in Frida script by filename. Args: {"name": "script.js"}',
    },
    "save_frida_script": {
        "fn": _tool_save_frida_script,
        "desc": 'Save a Frida JS script so user or run_frida_script can execute it. Args: {"filename": "hook.js", "code": "..."}',
    },
    "run_frida_script": {
        "fn": _tool_run_frida_script,
        "desc": 'Run a saved Frida script on a target package and return initial output. Args: {"package": "com.app", "script_path": "tmp/hook.js", "wait_seconds": 4}',
    },
    "read_frida_output": {
        "fn": _tool_read_frida_output,
        "desc": 'Read recent lines from the active Frida console output. Args: {"lines": 30}',
    },
    "stop_frida": {
        "fn": _tool_stop_frida,
        "desc": "Stop the currently running Frida process. Args: {}",
    },
    "run_adb_shell": {
        "fn": _tool_run_adb_shell,
        "desc": 'Run a safe read-only ADB shell diagnostic (getprop, pm list, dumpsys package, ps, etc.). Args: {"command": "getprop ro.product.cpu.abi"}',
    },
    "analyze_ssl_pinning": {
        "fn": _tool_analyze_ssl_pinning,
        "desc": 'Run static SSL pinning detector on an installed Android package or APK path. Args: {"package": "com.example.app"}',
    },
    "get_ghidra_context": {
        "fn": _tool_get_ghidra_context,
        "desc": "Fetch binary analysis context (functions, strings, imports) from the local Ghidra MCP server. Args: {}",
    },
    "list_skills": {
        "fn": _tool_list_skills,
        "desc": "List available SKILL.md pentest playbooks. Args: {}",
    },
    "read_skill": {
        "fn": _tool_read_skill,
        "desc": 'Read a SKILL.md playbook by id. Args: {"skill_id": "android-ssl-unpinning"}',
    },
    "list_mcp_tools": {
        "fn": _tool_list_mcp_tools,
        "desc": (
            'List tools exposed by enabled MCP servers (REA, Burp, Ghidra, JADX, ...). '
            'Args: {"server": "optional server id", "query": "optional name/description filter"}'
        ),
    },
    "call_mcp_tool": {
        "fn": _tool_call_mcp_tool,
        "desc": (
            'Call a tool on an enabled MCP server and return its text output. '
            'Args: {"server": "rea", "tool": "inspect_artifact", "arguments": {"path": "/abs/path"}}'
        ),
    },
    **RE_AGENT_TOOLS,
    **RASP_AGENT_TOOLS,
}


def _build_agent_system_prompt(preset, allowed_tools, target_package, skill_ids=None):
    tool_lines = "\n".join(f"- {name}: {TOOL_SPECS[name]['desc']}" for name in allowed_tools if name in TOOL_SPECS)
    pkg_hint = f"\nTarget package specified by user: {target_package}" if target_package else ""
    skills_section = format_skills_context(skill_ids)
    mcp_section = ""
    if "list_mcp_tools" in allowed_tools or "call_mcp_tool" in allowed_tools:
        try:
            from fsr import mcp_manager

            enabled = mcp_manager.enabled_servers()
            if enabled:
                lines = [f"- {sid} ({rec.get('name') or sid}): {len(rec.get('tools') or [])} tools" for sid, rec in enabled.items()]
                mcp_section = (
                    "\n\nEnabled MCP servers (use list_mcp_tools to see their tools, then call_mcp_tool with "
                    '{"server": "<id>", "tool": "<name>", "arguments": {...}}):\n' + "\n".join(lines)
                )
        except Exception:
            mcp_section = ""
    return (
        f"{preset.get('system_prompt', '')}{pkg_hint}{skills_section}{mcp_section}\n\n"
        "You operate in a strict multi-step tool-calling loop. "
        "Available tools:\n"
        f"{tool_lines}\n\n"
        "RESPONSE FORMAT (strict JSON only, no markdown prose outside JSON):\n"
        "To call a tool:\n"
        '{"thought": "brief reasoning", "action": "tool_name", "args": {...}}\n'
        "When you have completed the task (or cannot proceed further):\n"
        '{"thought": "brief reasoning", "action": "final", "answer": "clear markdown summary for the pentester", "script": "optional final Frida JS script if generated"}\n'
    )


def _parse_agent_json(raw_text):
    text = (raw_text or "").strip()
    # Try direct JSON parse
    try:
        return json.loads(text)
    except Exception:
        pass
    # Try fenced ```json ... ``` block
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except Exception:
            pass
    # Try outermost { ... }
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except Exception:
            pass
    return {"thought": "", "action": "final", "answer": text}


def _emit_event(session, event_type, payload):
    event = {"session_id": session["id"], "type": event_type, "ts": time.time(), **payload}
    session["events"].append(event)
    socketio.emit("agent_event", event)
    if event_type in ("start", "tool_result", "final", "stopped", "error"):
        _persist_sessions()


def get_agent_session(session_id):
    return _SESSIONS.get(session_id)


def list_agent_sessions():
    ordered = sorted(_SESSIONS.values(), key=lambda s: s.get("created_at", 0), reverse=True)
    return [
        {
            "id": s["id"],
            "preset_id": s.get("preset_id"),
            "preset_name": s.get("preset_name"),
            "goal": s.get("goal", ""),
            "target_package": s.get("target_package", ""),
            "status": s.get("status", "unknown"),
            "created_at": s.get("created_at", 0),
            "event_count": len(s.get("events", [])),
            "has_script": bool(s.get("final_script")),
        }
        for s in ordered
    ]


def export_session_markdown(session_id):
    sess = _SESSIONS.get(session_id)
    if not sess:
        return None
    lines = [
        f"# Frida Script Runner — Pentest Agent Report",
        "",
        f"- **Session ID:** `{sess['id']}`",
        f"- **Preset:** {sess.get('preset_name', sess.get('preset_id', 'Custom'))}",
        f"- **Target Package:** `{sess.get('target_package') or 'N/A'}`",
        f"- **Status:** {sess.get('status', 'unknown')}",
        "",
        "## Objective",
        "",
        sess.get("goal", ""),
        "",
        "## Execution Trace",
        "",
    ]
    for ev in sess.get("events", []):
        etype = ev.get("type")
        step = ev.get("step", "-")
        if etype == "thought":
            lines.append(f"### Step {step} — Thought")
            lines.append(ev.get("thought", ""))
            lines.append("")
        elif etype == "tool_call":
            lines.append(f"### Step {step} — Tool Call: `{ev.get('tool')}`")
            lines.append("```json")
            lines.append(json.dumps(ev.get("args", {}), indent=2))
            lines.append("```")
            lines.append("")
        elif etype == "tool_result":
            lines.append(f"### Step {step} — Tool Result: `{ev.get('tool')}`")
            lines.append("```json")
            lines.append(json.dumps(ev.get("result", {}), indent=2, default=str)[:3000])
            lines.append("```")
            lines.append("")
        elif etype == "error":
            lines.append(f"### Error")
            lines.append(f"> {ev.get('error', '')}")
            lines.append("")

    if sess.get("final_answer"):
        lines.extend(["## Final Summary", "", sess["final_answer"], ""])

    if sess.get("final_script"):
        lines.extend(["## Generated Frida Script", "", "```javascript", sess["final_script"], "```", ""])

    return "\n".join(lines)


def stop_agent_session(session_id):
    sess = _SESSIONS.get(session_id)
    if not sess:
        return False
    sess["stop_requested"] = True
    return True


def start_agent_run(goal, preset_id="ssl_bypass", target_package="", max_steps=None, provider=None, model=None, skill_ids=None):
    preset = get_agent_preset(preset_id) or {
        "id": "custom",
        "name": "General Pentest Agent",
        "max_steps": 6,
        "tools": list(TOOL_SPECS.keys()),
        "system_prompt": "You are an autonomous Mobile Penetration Testing Agent inside Frida Script Runner.",
    }
    allowed_tools = [t for t in preset.get("tools", list(TOOL_SPECS.keys())) if t in TOOL_SPECS]
    for skill_tool in ("list_skills", "read_skill"):
        if skill_tool not in allowed_tools:
            allowed_tools.append(skill_tool)
    steps_limit = max(1, min(12, int(max_steps or preset.get("max_steps", 6))))
    active_skills = [s for s in (skill_ids or []) if s] or match_skills_for_goal(f"{preset.get('name', '')} {goal}", limit=2)

    session_id = uuid.uuid4().hex[:12]
    session = {
        "id": session_id,
        "created_at": time.time(),
        "preset_id": preset["id"],
        "preset_name": preset["name"],
        "goal": goal,
        "target_package": target_package,
        "skills": active_skills,
        "status": "running",
        "stop_requested": False,
        "events": [],
        "final_answer": "",
        "final_script": "",
    }
    _SESSIONS[session_id] = session
    _persist_sessions()

    # Keep only the latest 20 sessions in memory
    if len(_SESSIONS) > 20:
        oldest = list(_SESSIONS.keys())[0]
        if oldest != session_id:
            _SESSIONS.pop(oldest, None)

    socketio.start_background_task(
        _run_agent_loop, session, preset, allowed_tools, steps_limit, provider, model
    )
    return session


def _run_agent_loop(session, preset, allowed_tools, max_steps, provider, model):
    sys_prompt = _build_agent_system_prompt(preset, allowed_tools, session["target_package"], session.get("skills"))
    messages = [{"role": "user", "content": f"Goal: {session['goal']}"}]

    _emit_event(session, "start", {
        "preset": preset["name"],
        "goal": session["goal"],
        "max_steps": max_steps,
        "skills": session.get("skills", []),
    })
    log_to_fsr_logs(f"[AGENT:{preset['id']}] Started session {session['id']}: {session['goal'][:80]}")

    try:
        for step in range(1, max_steps + 1):
            if session["stop_requested"]:
                session["status"] = "stopped"
                _emit_event(session, "stopped", {"step": step, "message": "Stopped by user."})
                return

            _emit_event(session, "thinking", {"step": step, "max_steps": max_steps})
            resp = llm_chat(messages=messages, system_prompt=sys_prompt, provider=provider, model=model)
            if not resp.get("success"):
                session["status"] = "error"
                _emit_event(session, "error", {"step": step, "error": resp.get("error", "LLM request failed")})
                return

            raw = resp.get("content", "")
            parsed = _parse_agent_json(raw)
            thought = (parsed.get("thought") or "").strip()
            action = (parsed.get("action") or "final").strip()

            if thought:
                _emit_event(session, "thought", {"step": step, "thought": thought})

            if action == "final":
                answer = (parsed.get("answer") or raw).strip()
                script = (parsed.get("script") or "").strip()
                if script:
                    write_temp_generated_script(script)
                    session["final_script"] = script
                session["final_answer"] = answer
                session["status"] = "completed"
                _emit_event(session, "final", {"step": step, "answer": answer, "script": session["final_script"]})
                return

            if action not in allowed_tools or action not in TOOL_SPECS:
                err_obs = {"error": f"Tool '{action}' is not available. Allowed: {allowed_tools}"}
                _emit_event(session, "tool_result", {"step": step, "tool": action, "result": err_obs})
                messages.append({"role": "assistant", "content": raw})
                messages.append({"role": "user", "content": f"Observation: {json.dumps(err_obs)}"})
                continue

            tool_args = parsed.get("args") if isinstance(parsed.get("args"), dict) else {}
            _emit_event(session, "tool_call", {"step": step, "tool": action, "args": tool_args})

            try:
                result = TOOL_SPECS[action]["fn"](tool_args)
            except Exception as exc:
                result = {"error": str(exc)}

            if action == "save_frida_script" and isinstance(result, dict) and result.get("code"):
                session["final_script"] = result["code"]

            _emit_event(session, "tool_result", {"step": step, "tool": action, "result": result})
            messages.append({"role": "assistant", "content": raw})
            obs_text = json.dumps(result, default=str)[:4500]
            messages.append({"role": "user", "content": f"Observation ({action}): {obs_text}\nContinue toward the goal or return final JSON."})

        session["status"] = "completed"
        session["final_answer"] = session["final_answer"] or f"Reached max steps ({max_steps}). Review the tool outputs above."
        _emit_event(session, "final", {
            "step": max_steps,
            "answer": session["final_answer"],
            "script": session["final_script"],
        })
    except Exception as exc:
        session["status"] = "error"
        _emit_event(session, "error", {"error": str(exc)})
