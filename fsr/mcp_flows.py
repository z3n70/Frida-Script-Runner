"""MCP-assisted RE / RASP / SSL-pinning automation helpers.

This module bridges the built-in MCP servers into the RASP pipeline:

- Craft Anything (deep mode) adds an independent Android/APK + native string
  analysis engine that maps evidence onto FSR RASP/SSL layers.
- Lightpanda inspects optional web targets (hybrid apps / WebViews) for
  endpoints and page metadata.
- Android MCP drives UI triggers (click text/resource-id, type, press) so the
  target app actually exercises its RASP / SSL-pinning checks while the bypass
  bundle is loaded.
"""
import json
import os
import re
import subprocess
import time

from fsr import mcp_manager, toolchain
from fsr.state import BASE_DIR, log_to_fsr_logs

MCP_ENGINE_IDS = (
    "rea",
    "ghidra",
    "android-mcp",
    "craft-anything",
    "chrome-devtools",
    "lightpanda",
)


# --------------------------------------------------------------------------- status

def _enabled_map():
    try:
        return {
            sid: bool((rec or {}).get("enabled"))
            for sid, rec in mcp_manager.enabled_servers().items()
        }
    except Exception:
        return {}


def engine_status():
    """Availability info for the RASP / SSL workbench badges."""
    node, rea_script = toolchain.find_rea()
    enabled = _enabled_map()
    return {
        "rea_mcp": bool(node and rea_script),
        "android_mcp": bool(toolchain.find_android_mcp() or toolchain.find_uvx()),
        "craft_anything": bool(toolchain.find_craft_cli()),
        "chrome_devtools": bool(toolchain.find_chrome_devtools()),
        "lightpanda": bool(toolchain.find_lightpanda()),
        "enabled": {sid: enabled.get(sid, False) for sid in MCP_ENGINE_IDS},
    }


def mcp_ready(server_id):
    """True when the named MCP server is configured and enabled."""
    try:
        rec = mcp_manager.get_server(server_id)
    except Exception:
        return False
    return bool(rec and rec.get("enabled"))


def call_tool(server_id, tool, arguments=None, timeout=None, allow_disabled=False):
    """Thin wrapper around mcp_manager.call_tool with a small text payload."""
    result = mcp_manager.call_tool(
        server_id, tool, arguments=arguments or {}, timeout=timeout,
        allow_disabled=allow_disabled,
    )
    if not result.get("success"):
        return {"success": False, "error": result.get("error", "MCP call failed")}
    return {
        "success": True,
        "text": result.get("text") or "",
        "is_error": bool(result.get("is_error")),
        "elapsed_ms": result.get("elapsed_ms"),
    }


# --------------------------------------------------------------------------- Craft Anything CLI

def _run_craft_cli(args, timeout=180):
    cli = toolchain.find_craft_cli()
    if not cli:
        return False, None, "Craft Anything CLI is not installed"
    cmd = [cli, "--deep", "--format", "json", *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=BASE_DIR,
            env=toolchain.tool_env(),
        )
    except subprocess.TimeoutExpired:
        return False, None, f"craft-anything timed out after {timeout}s"
    except Exception as exc:
        return False, None, str(exc)
    out = (proc.stdout or "").strip()
    if proc.returncode != 0:
        err = (proc.stderr or out or "craft-anything failed").strip()
        return False, None, err[:800]
    try:
        return True, json.loads(out), ""
    except Exception:
        try:
            return True, json.loads(out.splitlines()[-1]), ""
        except Exception:
            return True, {"raw": out[:4000]}, ""


def _collect_text(value, out, limit=4000):
    if len(out) >= limit:
        return out
    if isinstance(value, str):
        text = value.strip()
        if text:
            out.append(text[:300])
    elif isinstance(value, dict):
        for item in value.values():
            _collect_text(item, out, limit)
    elif isinstance(value, list):
        for item in value:
            _collect_text(item, out, limit)
    return out


def _indicator_matches(strings, indicators):
    """Map observed strings onto RASP_INDICATORS regexes -> {layer: {...}}."""
    layers = {}
    for layer, inds in (indicators or {}).items():
        for name, pattern in inds.items():
            try:
                rx = re.compile(pattern)
            except Exception:
                continue
            for text in strings:
                if not rx.search(text):
                    continue
                entry = layers.setdefault(layer, {"indicators": set(), "evidence": []})
                entry["indicators"].add(name)
                snippet = text[:220]
                if len(entry["evidence"]) < 5 and snippet not in entry["evidence"]:
                    entry["evidence"].append(snippet)
    for entry in layers.values():
        entry["indicators"] = sorted(entry["indicators"])
    return layers


def craft_package_analysis(apk_path, timeout=180):
    """Run Craft Anything ``android-package-show`` on the APK and map evidence."""
    result = {
        "engine": "craft-anything",
        "available": bool(toolchain.find_craft_cli()),
        "ok": False,
        "layers": {},
        "notes": [],
    }
    if not result["available"]:
        result["notes"].append("Craft Anything CLI not installed")
        return result
    if not apk_path or not os.path.exists(apk_path):
        result["notes"].append("APK path not available")
        return result
    ok, data, err = _run_craft_cli(
        ["android-package-show", "--path", apk_path], timeout=timeout
    )
    if not ok:
        result["error"] = err
        return result
    result["ok"] = True
    result["data"] = data if isinstance(data, dict) else {}
    texts = _collect_text(data, [], limit=3000)
    # Extra built-in parsers: string resources + DEX class search (no native libs needed)
    extra_notes = []
    try:
        ok_res, res_data, res_err = _run_craft_cli(
            ["android-resources-read", "--path", apk_path, "--with-strings", "true", "--limit", "400"],
            timeout=min(timeout, 90),
        )
        if ok_res and isinstance(res_data, dict):
            _collect_text(res_data, texts, limit=3800)
            extra_notes.append("resources read")
        elif res_err:
            extra_notes.append("resources skipped")
    except Exception:
        pass

    class_layers = {}
    query_map = {
        "root": "Root / Tamper",
        "frida": "Hooking / Instrumentation",
        "xposed": "Hooking / Instrumentation",
        "ssl": "SSL Pinning",
        "pin": "SSL Pinning",
        "tamper": "Integrity / Signature",
        "integrity": "Integrity / Signature",
        "emulator": "Emulator",
    }
    classes_found = {}
    for query, layer in query_map.items():
        try:
            ok_cls, cls_data, _err = _run_craft_cli(
                ["android-classes-find", "--path", apk_path, "--query", query, "--limit", "60"],
                timeout=min(timeout, 60),
            )
        except Exception:
            ok_cls, cls_data = False, None
        if not ok_cls or not isinstance(cls_data, dict):
            continue
        matches = _collect_text(cls_data, [], limit=400)
        # keep only class-like names, bounded
        names = []
        for m in matches:
            if len(m) < 200 and ("." in m or "/" in m) and " " not in m:
                names.append(m)
        names = sorted(set(names))[:20]
        if not names:
            continue
        classes_found[query] = names
        entry = class_layers.setdefault(layer, {"indicators": set(), "evidence": []})
        entry["indicators"].add(f"class search: {query}")
        for name in names[:8]:
            if len(entry["evidence"]) < 8:
                entry["evidence"].append(f"{query}: {name}")
    if classes_found:
        extra_notes.append("classes searched: " + ", ".join(sorted(classes_found)))
    result["class_matches"] = classes_found
    try:
        from fsr.rasp_routes import RASP_INDICATORS

        layers = _indicator_matches(texts, RASP_INDICATORS)
        for layer, entry in class_layers.items():
            cur = layers.setdefault(layer, {"indicators": set(), "evidence": []})
            cur["indicators"] = set(cur.get("indicators") or []) | set(entry.get("indicators") or [])
            cur["evidence"] = list(cur.get("evidence") or []) + list(entry.get("evidence") or [])
        for entry in layers.values():
            entry["indicators"] = sorted(entry["indicators"])
            entry["evidence"] = entry["evidence"][:8]
        result["layers"] = layers
    except Exception as exc:
        result["notes"].append(f"indicator mapping failed: {exc}")
    if extra_notes:
        result["notes"].extend(extra_notes)
    keywords = re.compile(
        r"ssl|pinn|cert|trust|root|frida|xposed|magisk|emulat|qemu|debug|tamper|integrity|attest|proxy",
        re.I,
    )
    result["evidence"] = [t for t in texts if keywords.search(t)][:20]
    result["package"] = _find_key(result.get("data") or {}, ("package", "application_id", "applicationId"))
    return result


def _find_key(obj, names):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in names and isinstance(value, (str, int, float)):
                return value
        for value in obj.values():
            found = _find_key(value, names)
            if found not in (None, ""):
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_key(item, names)
            if found not in (None, ""):
                return found
    return None


def craft_native_analysis(libs, timeout=180):
    """Run Craft Anything triage + native string search over native libraries."""
    result = {
        "engine": "craft-anything",
        "available": bool(toolchain.find_craft_cli()),
        "libraries": [],
        "notes": [],
    }
    if not result["available"]:
        result["notes"].append("Craft Anything CLI not installed")
        return result
    if not libs:
        result["notes"].append("No native libraries")
        return result

    pattern = (
        r"ssl|pinn|cert|trust|root|frida|xposed|magisk|emulat|qemu|debug|tamper|"
        r"integrity|attest|proxy|okhttp|conscrypt"
    )
    for lib in libs:
        info = {"library": os.path.basename(lib), "strings": [], "identified": None, "error": None}
        ok, data, err = _run_craft_cli(["triage", lib], timeout=min(timeout, 90))
        if ok and isinstance(data, dict):
            res = data.get("result") or {}
            info["identified"] = {
                "format": res.get("format"),
                "kind": res.get("kind"),
                "architecture": res.get("architecture"),
            }
        else:
            info["error"] = err or "triage failed"
        ok, data, err = _run_craft_cli(
            ["native-strings-find", lib, "--mode", "regex", "--pattern", pattern, "--limit", "200"],
            timeout=min(timeout, 120),
        )
        if ok and isinstance(data, dict):
            res = data.get("result") or {}
            matches = res.get("matches") or []
            strings = []
            for match in matches:
                if isinstance(match, dict):
                    val = match.get("value") or match.get("text") or match.get("string") or ""
                else:
                    val = str(match)
                if val:
                    strings.append(str(val)[:220])
            info["strings"] = sorted(set(strings))[:80]
        else:
            if not info["error"]:
                info["error"] = err or "string search failed"
        result["libraries"].append(info)

    all_strings = [s for lib in result["libraries"] for s in (lib.get("strings") or [])]
    try:
        from fsr.rasp_routes import RASP_INDICATORS

        result["layers"] = _indicator_matches(all_strings, RASP_INDICATORS)
    except Exception as exc:
        result["notes"].append(f"indicator mapping failed: {exc}")
    return result


# --------------------------------------------------------------------------- web targets

def lightpanda_probe(urls, timeout=25):
    """Fetch page metadata/links for optional web targets via Lightpanda MCP."""
    if not urls:
        return {"available": False, "pages": [], "notes": ["No web targets supplied"]}
    if not mcp_ready("lightpanda"):
        return {"available": False, "pages": [], "notes": ["Lightpanda MCP is not enabled"]}

    pages = []
    for url in list(urls)[:3]:
        url = str(url or "").strip()
        if not url:
            continue
        entry = {"url": url, "ok": False}
        try:
            goto = call_tool(
                "lightpanda", "goto",
                {"url": url, "timeout": int(max(5, min(timeout, 30)) * 1000)},
                timeout=max(10, timeout + 15),
            )
            entry["goto"] = (goto.get("text") or goto.get("error") or "")[:500]
            if goto.get("success") and not goto.get("is_error"):
                entry["ok"] = True
                structured = call_tool("lightpanda", "structuredData", {}, timeout=timeout)
                if structured.get("success"):
                    entry["structured"] = structured.get("text", "")[:1500]
                links = call_tool("lightpanda", "links", {"limit": 25}, timeout=timeout)
                if links.get("success"):
                    entry["links"] = links.get("text", "")[:2500]
        except Exception as exc:
            entry["error"] = str(exc)[:300]
        pages.append(entry)
    return {"available": True, "pages": pages, "notes": []}


# --------------------------------------------------------------------------- Android MCP triggers

def android_trigger_actions(trigger, timeout=8.0):
    """Execute a trigger (or ``{"steps": [...]}``) via Android MCP.

    Returns ``None`` when Android MCP is not enabled so callers can fall back to
    the existing ADB ``input`` trigger path.
    """
    if not mcp_ready("android-mcp") or not isinstance(trigger, dict):
        return None

    if isinstance(trigger.get("steps"), list):
        steps = [s for s in trigger["steps"] if isinstance(s, dict)]
    else:
        steps = [trigger]

    results = []
    for step in steps:
        action = (step.get("action") or "").strip().lower()
        try:
            delay = float(step.get("delay") or 0)
        except Exception:
            delay = 0.0
        if delay > 0:
            time.sleep(min(delay, 5.0))

        if step.get("use_mcp") is False:
            results.append({"action": action, "skipped": "use_mcp=false"})
            continue
        if action in ("snapshot", "ui_dump"):
            tool, args = "Snapshot", {}
        elif action in ("click_text", "click_selector"):
            selector = str(step.get("text") or step.get("selector") or "")
            if not selector:
                results.append({"action": action, "error": "text is required"})
                continue
            tool, args = "ClickBySelector", {"text": selector}
        elif action == "click_resource_id":
            rid = str(step.get("resourceId") or step.get("resource_id") or "")
            if not rid:
                results.append({"action": action, "error": "resourceId is required"})
                continue
            tool, args = "ClickBySelector", {"resourceId": rid}
        elif action == "click_description":
            desc = str(step.get("description") or "")
            if not desc:
                results.append({"action": action, "error": "description is required"})
                continue
            tool, args = "ClickBySelector", {"description": desc}
        elif action in ("click", "tap_xy"):
            tool, args = "Click", {"x": int(step.get("x") or 0), "y": int(step.get("y") or 0)}
        elif action == "press":
            button = str(step.get("button") or step.get("key") or "enter")
            tool, args = "Press", {"button": button}
        elif action == "type":
            text = str(step.get("text") or "")
            if not text:
                results.append({"action": action, "error": "text is required"})
                continue
            args = {"text": text}
            if step.get("x") is not None and step.get("y") is not None:
                args.update({"x": int(step["x"]), "y": int(step["y"])})
            if step.get("clear"):
                args["clear"] = True
            tool = "Type"
        elif action == "wait_for_text":
            text = str(step.get("text") or "")
            if not text:
                results.append({"action": action, "error": "text is required"})
                continue
            tool, args = "WaitForElement", {"text": text, "timeout": float(step.get("timeout") or 10)}
        else:
            results.append({"action": action, "skipped": "not mapped to android-mcp"})
            continue

        res = call_tool("android-mcp", tool, args, timeout=timeout)
        results.append({
            "action": action,
            "tool": tool,
            "ok": bool(res.get("success") and not res.get("is_error")),
            "output": (res.get("text") or res.get("error") or "")[:600],
        })
    return results


# --------------------------------------------------------------------------- pipeline enrichment

def enrich_analysis(analysis, web_targets=None, timeout=180, use_mcp=True):
    """Add MCP-assisted evidence to a RASP analysis dict (Craft + Lightpanda)."""
    info = {"used": False, "engines": [], "notes": [], "layers": {}, "at": time.time()}
    if not use_mcp:
        info["notes"].append("MCP enrichment disabled")
        analysis["mcp"] = info
        return info

    layers = {}
    deep = analysis.get("deep") if isinstance(analysis.get("deep"), dict) else {}
    deep_engines = list(deep.get("engines") or [])
    deep_craft = "craft-anything" in deep_engines
    if deep_craft:
        # Deep pass already parsed package/app-graph/class/method/NSC evidence.
        info["used"] = True
        for eng in deep_engines:
            if eng in ("rea", "craft-anything", "ghidra") and eng not in info["engines"]:
                info["engines"].append(eng)
        layers = _merge_layers(layers, deep.get("layers") or {})
        info["notes"].append("Craft/REA deep evidence reused (no duplicate package pass)")
    elif toolchain.find_craft_cli():
        craft = craft_package_analysis(analysis.get("apk_path"), timeout=timeout)
        info["craft_anything"] = craft
        if craft.get("ok"):
            info["used"] = True
            info["engines"].append("craft-anything")
            layers = _merge_layers(layers, craft.get("layers"))
        else:
            info["notes"].append(craft.get("error") or "Craft Anything analysis unavailable")
    else:
        info["notes"].append("Craft Anything CLI not installed")

    if web_targets:
        if mcp_ready("lightpanda"):
            lp = lightpanda_probe(web_targets, timeout=min(30, max(5, timeout)))
            info["lightpanda"] = lp
            if lp.get("available"):
                info["used"] = True
                info["engines"].append("lightpanda")
        else:
            info["notes"].append("Lightpanda MCP not enabled; skipped web targets")

    info["layers"] = layers
    analysis["mcp"] = info
    log_to_fsr_logs(
        f"[MCP] enrich analysis {analysis.get('id')}: used={info['used']} engines={','.join(info['engines']) or 'none'}"
    )
    return info


def _merge_layers(target, incoming):
    for layer, data in (incoming or {}).items():
        entry = target.setdefault(layer, {"indicators": set(), "evidence": []})
        if isinstance(entry.get("indicators"), list):
            entry["indicators"] = set(entry["indicators"])
        for ind in data.get("indicators") or []:
            entry["indicators"].add(ind)
        for ev in data.get("evidence") or []:
            if len(entry["evidence"]) < 8 and ev not in entry["evidence"]:
                entry["evidence"].append(ev)
    for entry in target.values():
        entry["indicators"] = sorted(entry["indicators"])
    return target
