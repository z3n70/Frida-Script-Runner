"""RASP Bypass console: 5-stage workflow.

1. pick app        -> pull / upload APK, decode with apktool (kept for later stages)
2. detect layers   -> per-indicator smali scan with concrete class locations
3. analyze         -> REA (rea-agents CLI) / Ghidra MCP / native .so keyword scan
4. build bypass    -> combine per-layer scripts into one crash-safe bundle
5. match + AI      -> coverage matrix, LLM verdict per layer, gap hooks, run on device

Stage state lives in ``_ANALYSES`` keyed by analysis_id; decoded smali trees stay
on disk in ``tmp/rasp_analyses/<id>/decoded`` so later stages can rescan.
"""
import glob
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid

from flask import jsonify, render_template, request
from werkzeug.utils import secure_filename

from fsr.devices import there_is_adb_and_devices
from fsr.llm_client import is_llm_configured, llm_chat
from fsr.state import (
    BASE_DIR,
    SCRIPTS_DIRECTORY,
    UPLOAD_FOLDER,
    app,
    log_to_fsr_logs,
    socketio,
)

# ---------------------------------------------------------------- constants
RASP_DIR = os.path.join(BASE_DIR, "tmp", "rasp_analyses")
TMP_DIR = os.path.join(BASE_DIR, "tmp")
os.makedirs(RASP_DIR, exist_ok=True)

NODE24_BIN = "/opt/homebrew/opt/node@24/bin"
REA_ENTRY = "/opt/homebrew/lib/node_modules/rea-agents/scripts/rea.mjs"

# indicator -> regex used to find the call site in smali
RASP_INDICATORS = {
    "Root / Tamper": {
        "su binary paths": r'"/su"|"/system/bin/su"|"/system/xbin/su"|/system/app/Superuser\.apk|/system/xbin/daemonsu|/sbin/su|/system/sd/xbin/su',
        "test-keys": r"test-keys",
        "RootBeer": r"RootBeer|isRootedWithBusyBoxCheck|detectRootManagementApps|checkForBinary|checkSuExists",
        "superuser packages": r"com\.noshufou\.android\.su|eu\.chainfire\.supersu|com\.koushikdutta\.superuser|com\.topjohnwu\.magisk|de\.robv\.android\.xposed",
        "build tags": r"Landroid/os/Build;->TAGS|ro\.debuggable|ro\.secure|ro\.build\.tags",
        "busybox": r'"busybox"|which\(.*"su"\)|Runtime;->exec\(.*su',
    },
    "Hooking / Instrumentation": {
        "frida artifacts": r'"frida"|frida-server|frida_gadget|"27042"|"27043"|"gum-js-loop"|"gmain"|linjector|"re\.frida',
        "maps scan": r"/proc/self/maps|/proc/self/task|/proc/self/status|/proc/net/tcp",
        "TracerPid": r'"TracerPid"|TracerPid:',
        "ptrace": r"ptrace|isBeingTraced|Landroid/os/Debug;->isDebuggerConnected",
        "Xposed/Substrate": r"de\.robv\.android\.xposed|XposedBridge|com\.saurik\.substrate|LSPosed|EdXposed|XposedHelpers",
        "stack class-name scan": r"Thread;->getStackTrace|XposedHelpers;->findClass|getStackTrace\(\)\[Ljava",
    },
    "Debugger": {
        "isDebuggerConnected": r"isDebuggerConnected",
        "waitingForDebugger": r"waitingForDebugger",
        "android.os.Debug": r"Landroid/os/Debug;",
    },
    "Emulator": {
        "goldfish/qemu props": r'''"goldfish"|"ranchu"|ro\.kernel\.qemu|ro\.hardware|"qemu\.sf"''',
        "emulator files": r'''/dev/qemu_pipe|/dev/socket/qemud|libc_malloc_debug_qemu\.so|"genymotion"|/dev/goldfish|"vbox86p"''',
        "build fingerprint": r'Landroid/os/Build;->FINGERPRINT|Landroid/os/Build;->MODEL|Landroid/os/Build;->MANUFACTURER|"generic/sdk/generic"|"google_sdk"',
        "telephony/imu": r'Landroid/telephony/TelephonyManager;->getDeviceId|Landroid/telephony/TelephonyManager;->getSubscriberId|"sensors\.default"',
    },
    "Integrity / Signature": {
        "signature check": r"GET_SIGNATURES|GET_SIGNING_CERTIFICATES|getSignature|signatures:\[Landroid/content/pm/Signature;|Landroid/content/pm/Signature;|PackageManager;->checkSignatures",
        "installer check": r"getInstallerPackageName|INSTALLER_PACKAGE_NAME",
        "SafetyNet / Play Integrity": r"SafetyNet|attestation|integrity_token|PlayIntegrity|IntegrityManager|getIntegrityToken",
        "dex/hash check": r"Ljava/security/MessageDigest;->|getClassLoader\(\)|DexClassLoader|CRC32",
        "apk path check": r"getPackageCodePath|getSourceDir|Landroid/content/pm/ApplicationInfo;->sourceDir|applicationInfo\.sourceDir",
    },
}

# third-party libraries that contain these APIs legitimately (not RASP)
FALSE_POSITIVE_PREFIXES = (
    "smali/androidx/",
    "smali/android/support/",
    "smali/com/google/android/material/",
    "smali/com/google/android/gms/",
    "smali/org/jetbrains/",
    "smali/kotlin/",
    "smali/kotlinx/",
    "smali/com/squareup/",
    "smali/okhttp3/",
    "smali/okio/",
    "smali/com/bumptech/",
    "smali/com/airbnb/",
    "smali/io/reactivex/",
    "smali/com/facebook/",
    "smali/org/apache/",
    "smali/retrofit2/",
)

LAYER_SCRIPT_MAP = {
    "Root / Tamper": ["root_bypass.js", "rootber.js", "root_beer.js", "root-bypass.js", "root.js", "root-ssl.js", "root-bypass-ssl.js"],
    "Hooking / Instrumentation": ["rasp-bypass.js", "frida-rot.js"],
    "Debugger": ["rasp-bypass.js"],
    "Emulator": ["anti-emulator.js", "emulator-bypass.js", "emulator-framgia-bypass.js"],
    "Integrity / Signature": ["rasp-bypass.js"],
}

# which layer an indicator conceptually belongs to inside rasp-bypass.js
UNIVERSAL_SCRIPT = "rasp-bypass.js"

NATIVE_ABIS = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]

_ANALYSES = {}
_LOCK = threading.Lock()


# ---------------------------------------------------------------- helpers
def _analysis_dir(analysis_id):
    return os.path.join(RASP_DIR, analysis_id)


def _get_analysis(analysis_id):
    with _LOCK:
        cached = _ANALYSES.get(analysis_id)
    if cached is not None:
        return cached
    # fall back to the on-disk record so analyses survive a server restart
    path = os.path.join(_analysis_dir(analysis_id), "analysis.json")
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            with _LOCK:
                _ANALYSES[analysis_id] = data
            return data
        except Exception:
            return None
    return None


def _save_analysis(a):
    with _LOCK:
        _ANALYSES[a["id"]] = a
    try:
        path = os.path.join(_analysis_dir(a["id"]), "analysis.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(a, f, indent=2, default=str)
    except Exception as exc:
        log_to_fsr_logs(f"[RASP] failed to persist analysis {a.get('id')}: {exc}")


def _decode_dir(analysis_id):
    return os.path.join(_analysis_dir(analysis_id), "decoded")


def _artifact_dir(analysis_id):
    d = os.path.join(_analysis_dir(analysis_id), "artifacts")
    os.makedirs(d, exist_ok=True)
    return d


def _available(names):
    return [n for n in names if os.path.exists(os.path.join(SCRIPTS_DIRECTORY, n))]


def _run_id():
    return uuid.uuid4().hex[:10]


def _shell_quote(value):
    value = str(value)
    return "'" + value.replace("'", "'\\''") + "'"


def _device_serial():
    info = there_is_adb_and_devices()
    devices = [d for d in info.get("available_devices", []) if "device_id" in d]
    return devices[0]["device_id"] if devices else None


# ---------------------------------------------------------------- stage 1: pick app
def _pull_apk(package_name, serial):
    from sslpindetect import SSLPinDetector

    safe_pkg = re.sub(r"[^a-zA-Z0-9_.-]", "_", package_name)
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    target = os.path.join(BASE_DIR, UPLOAD_FOLDER, f"{safe_pkg}_rasp.apk")
    detector = SSLPinDetector()
    return detector.download_apk_from_package(package_name, serial, target)


def _decode_apk(apk_path, out_dir, verbose=False):
    from sslpindetect import SSLPinDetector

    detector = SSLPinDetector()
    if not detector.apktool_path:
        raise RuntimeError("Apktool not found. Install apktool or add it to PATH.")
    os.makedirs(out_dir, exist_ok=True)
    detector.decompile_apk(apk_path, out_dir, use_no_res=True, verbose=verbose)
    return out_dir


# ---------------------------------------------------------------- stage 2: detect layers
def _scan_smali(decoded_dir, max_files_per_indicator=5):
    """Return {layer: {count, indicators, files, evidence:[{indicator,file,class,line,snippet}]}}."""
    compiled = {
        layer: [(name, re.compile(pat)) for name, pat in inds.items()]
        for layer, inds in RASP_INDICATORS.items()
    }
    findings = {}

    for root, _dirs, files in os.walk(decoded_dir):
        for fname in files:
            if not fname.endswith(".smali"):
                continue
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, decoded_dir)
            if rel.startswith(FALSE_POSITIVE_PREFIXES):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except OSError:
                continue
            smali_class = rel[:-len(".smali")].replace(os.sep, ".")
            java_class = smali_class.replace("/", ".")
            for layer, inds in compiled.items():
                for name, rx in inds:
                    hit_line = None
                    snippet = None
                    for idx, line in enumerate(lines):
                        if rx.search(line):
                            hit_line = idx + 1
                            snippet = line.strip()[:200]
                            break
                    if hit_line is None:
                        continue
                    entry = findings.setdefault(
                        layer, {"count": 0, "indicators": set(), "files": [], "evidence": []}
                    )
                    entry["count"] += 1
                    entry["indicators"].add(name)
                    if rel not in entry["files"]:
                        entry["files"].append(rel)
                    if len(entry["evidence"]) < max_files_per_indicator * len(inds):
                        entry["evidence"].append(
                            {
                                "indicator": name,
                                "file": rel,
                                "class": java_class,
                                "line": hit_line,
                                "snippet": snippet,
                            }
                        )

    for layer, entry in findings.items():
        entry["indicators"] = sorted(entry["indicators"])
        entry["files"] = entry["files"][:20]
        entry["score"] = _layer_score(layer, entry)
    return findings


# minimum evidence before a layer is reported as active
LAYER_MIN_SCORE = 2
# strong indicators: one hit is already conclusive
STRONG_INDICATORS = {
    "RootBeer", "superuser packages", "test-keys", "su binary paths",
    "frida artifacts", "TracerPid", "Xposed/Substrate", "ptrace",
    "isDebuggerConnected", "waitingForDebugger",
    "goldfish/qemu props", "emulator files",
    "SafetyNet / Play Integrity", "installer check",
}


def _layer_score(layer, entry):
    indicators = entry.get("indicators") or []
    files = len(entry.get("files") or [])
    score = 0
    for ind in indicators:
        score += 2 if ind in STRONG_INDICATORS else 1
    score += min(files // 2, 2)
    if layer == "Integrity / Signature" and indicators == ["signature check"] and files <= 2:
        score = max(score, 1)
    return score


def _classify(findings):
    """Split findings into active layers vs weak signals."""
    active, weak = [], []
    for layer, entry in findings.items():
        (active if entry.get("score", 0) >= LAYER_MIN_SCORE else weak).append(layer)
    return sorted(active), sorted(weak)


def _extract_native_libs(analysis_id, apk_path, abi=None):
    """Unzip lib/<abi>/*.so for analysis; returns list of extracted paths."""
    import zipfile

    if not apk_path or not os.path.exists(apk_path):
        return []
    dest = os.path.join(_artifact_dir(analysis_id), "libs")
    extracted = []
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for member in zf.namelist():
                if not member.startswith("lib/") or not member.endswith(".so"):
                    continue
                parts = member.split("/")
                if len(parts) != 3:
                    continue
                if abi and parts[1] != abi:
                    continue
                if parts[1] not in NATIVE_ABIS:
                    continue
                zf.extract(member, dest)
                extracted.append(os.path.join(dest, *parts))
    except Exception as exc:
        log_to_fsr_logs(f"[RASP] native lib extraction failed: {exc}")
    return extracted


# ---------------------------------------------------------------- stage 3: analysis engines
def _native_keyword_scan(libs):
    """Cheap, provider-free scan: printable strings in each .so matched to indicators."""
    layers = {}
    for lib in libs:
        try:
            with open(lib, "rb") as f:
                blob = f.read()
        except OSError:
            continue
        strings = re.findall(rb"[\x20-\x7e]{4,}", blob)
        decoded = [s.decode("ascii", "ignore") for s in strings]
        for layer, inds in RASP_INDICATORS.items():
            for name, pat in inds.items():
                rx = re.compile(pat)
                hits = [s for s in decoded if rx.search(s)]
                if not hits:
                    continue
                entry = layers.setdefault(layer, {"indicators": set(), "libraries": [], "evidence": []})
                entry["indicators"].add(name)
                libname = os.path.basename(lib)
                if libname not in entry["libraries"]:
                    entry["libraries"].append(libname)
                if len(entry["evidence"]) < 12:
                    entry["evidence"].append(
                        {"indicator": name, "library": libname, "strings": sorted(set(hits))[:5]}
                    )
    for entry in layers.values():
        entry["indicators"] = sorted(entry["indicators"])
    return layers


def _rea_bin():
    node = os.path.join(NODE24_BIN, "node")
    return node if os.path.exists(node) and os.path.exists(REA_ENTRY) else None


def _rea_available():
    return _rea_bin() is not None


def _rea_call(args, timeout=180):
    """Run a rea CLI command, return (ok, parsed_json_or_raw, stderr)."""
    node = _rea_bin()
    if not node:
        return False, None, "REA not installed (needs node@24 + rea-agents)"
    env = dict(os.environ)
    env["PATH"] = NODE24_BIN + os.pathsep + env.get("PATH", "")
    cmd = [node, REA_ENTRY, *args]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, cwd=BASE_DIR, env=env
        )
    except subprocess.TimeoutExpired:
        return False, None, f"REA timed out after {timeout}s"
    out = (proc.stdout or "").strip()
    if proc.returncode != 0:
        msg = out or (proc.stderr or "").strip()
        try:
            parsed = json.loads(out)
            msg = parsed.get("message") or parsed.get("error") or msg
        except Exception:
            pass
        return False, None, msg[:1500]
    try:
        return True, json.loads(out), ""
    except Exception:
        return True, out, ""


def _rea_native_analysis(libs):
    """REA stage: provider-free artifact identification + strings evidence per library."""
    result = {"engine": "rea", "available": _rea_available(), "libraries": [], "notes": []}
    if not result["available"]:
        result["notes"].append("REA not available on this host")
        return result
    if not libs:
        result["notes"].append("No native libraries in the APK")
        return result

    for lib in libs:
        info = {"library": os.path.basename(lib), "strings": [], "identified": None, "error": None}
        ok, data, err = _rea_call(["inspect-artifact", lib, "--json", "--filter-output", "normalized_result"], timeout=120)
        if ok and isinstance(data, dict):
            nr = data.get("normalized_result") or {}
            subj = nr.get("subject") or {}
            info["identified"] = {
                "format": subj.get("root_format"),
                "sha256": subj.get("root_sha256"),
            }
        else:
            info["error"] = err or "identify failed"

        ok, data, err = _rea_call(
            ["inspect-file-strings", lib, "--json", "--min-length", "5", "--filter-output", "normalized_result"],
            timeout=180,
        )
        if ok and isinstance(data, dict):
            vals = [s.get("value", "") for s in (data.get("normalized_result") or {}).get("strings", [])]
            # keep only RASP-relevant strings, bounded
            hits = set()
            for layer, inds in RASP_INDICATORS.items():
                for _name, pat in inds.items():
                    rx = re.compile(pat)
                    for v in vals:
                        if rx.search(v):
                            hits.add(v)
            info["strings"] = sorted(hits)[:60]
        else:
            if not info["error"]:
                info["error"] = err or "string extraction failed"
        result["libraries"].append(info)

    if any(l["strings"] for l in result["libraries"]):
        result["layers"] = _native_keyword_scan(libs)
    return result


def _ghidra_available():
    url = os.environ.get("GHIDRA_SERVER_URL", "http://127.0.0.1:8080/")
    try:
        import requests

        return requests.get(url, timeout=3).ok
    except Exception:
        return False


def _ghidra_native_analysis(libs):
    """Ghidra MCP stage: list strings / functions from the live Ghidra bridge."""
    import requests
    from urllib.parse import urljoin

    base = os.environ.get("GHIDRA_SERVER_URL", "http://127.0.0.1:8080/")
    result = {"engine": "ghidra", "available": _ghidra_available(), "strings": [], "functions": [], "notes": []}
    if not result["available"]:
        result["notes"].append(f"Ghidra MCP not reachable at {base}")
        return result

    try:
        resp = requests.get(urljoin(base, "list_strings"), params={"limit": 200}, timeout=15)
        if resp.ok:
            for line in resp.text.splitlines():
                low = line.lower()
                if any(
                    kw in low
                    for kw in ("root", "frida", "xposed", "su\"", "debug", "emulator", "qemu", "integrity", "signature", "tamper", "ptrace")
                ):
                    result["strings"].append(line.strip()[:200])
    except Exception as exc:
        result["notes"].append(f"list_strings failed: {exc}")

    try:
        resp = requests.get(urljoin(base, "list_functions"), timeout=15)
        if resp.ok:
            names = [l.strip() for l in resp.text.splitlines() if l.strip()]
            interesting = [
                n for n in names
                if re.search(r"root|check|detect|integrity|signature|debug|emul|frida|tamper", n, re.I)
            ]
            result["functions"] = interesting[:40]
    except Exception as exc:
        result["notes"].append(f"list_functions failed: {exc}")

    if result["strings"] or result["functions"]:
        # map Ghidra evidence onto RASP layers
        blob = " ".join(result["strings"] + result["functions"])
        mapped = {}
        for layer, inds in RASP_INDICATORS.items():
            for name, pat in inds.items():
                if re.search(pat, blob, re.I):
                    e = mapped.setdefault(layer, {"indicators": set(), "evidence": []})
                    e["indicators"].add(name)
        for layer, e in mapped.items():
            e["indicators"] = sorted(e["indicators"])
        result["layers"] = mapped
    return result


# ---------------------------------------------------------------- stage 4: build bypass
def _build_bypass(analysis, selected_scripts):
    """Concatenate scripts into one crash-safe bundle, each in its own scope."""
    chosen = []
    for name in selected_scripts:
        if name in chosen:
            continue
        path = os.path.join(SCRIPTS_DIRECTORY, name)
        if os.path.exists(path):
            chosen.append(name)
    if not chosen:
        return {"success": False, "error": "No scripts selected"}

    header = [
        "/*",
        " * FSR RASP bypass bundle",
        f" * analysis : {analysis['id']}",
        f" * target   : {analysis.get('target') or 'unknown'}",
        f" * layers   : {', '.join(analysis.get('layers') or ['none detected'])}",
        f" * scripts  : {', '.join(chosen)}",
        " */",
        "'use strict';",
        "(function () {",
        "  function load(name, fn) {",
        "    try { fn(); } catch (e) { console.log('[RASP-BUNDLE] ' + name + ' failed: ' + (e && e.message ? e.message : e)); }",
        "  }",
        "",
    ]
    body = []
    for idx, name in enumerate(chosen):
        with open(os.path.join(SCRIPTS_DIRECTORY, name), "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        # scripts that already wrap in Java.perform / use strict must be isolated
        body.append(f"  // ---- {name} ----")
        body.append(f"  load({json.dumps(name)}, function () {{")
        for line in content.splitlines():
            body.append("    " + line)
        body.append("  });")
        body.append("")
    footer = ["  console.log('[RASP-BUNDLE] loaded " + str(len(chosen)) + " bypass script(s)');", "})();", ""]

    bundle = "\n".join(header + body + footer)
    out_name = f"rasp_bundle_{analysis['id']}.js"
    out_path = os.path.join(_artifact_dir(analysis["id"]), out_name)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(bundle)
    return {
        "success": True,
        "scripts": chosen,
        "bundle_path": out_path,
        "bundle_name": out_name,
        "size": len(bundle),
    }


def _coverage(analysis, chosen):
    """Per detected layer: covered / partial / missing, and the evidence count."""
    layers = analysis.get("layers") or []
    coverage = []
    for layer in layers:
        mapped = [s for s in LAYER_SCRIPT_MAP.get(layer, []) if s in chosen]
        has_universal = UNIVERSAL_SCRIPT in chosen
        if mapped:
            status = "covered"
            via = mapped
        elif has_universal:
            status = "partial"
            via = [UNIVERSAL_SCRIPT]
        else:
            status = "missing"
            via = []
        findings = (analysis.get("findings") or {}).get(layer) or {}
        coverage.append(
            {
                "layer": layer,
                "status": status,
                "scripts": via,
                "hits": findings.get("count", 0),
                "indicators": findings.get("indicators", []),
            }
        )
    return coverage


# ---------------------------------------------------------------- stage 5: AI match
AI_SYSTEM_PROMPT = (
    "You are a mobile application security engineer. You review a RASP (Runtime Application "
    "Self-Protection) triage report and the Frida bypass scripts that will be loaded, then say "
    "concretely whether each detected layer is actually handled. Be strict: name the exact API or "
    "path the app checks and the hook that must intercept it. Output STRICT JSON only."
)


def _ai_match(analysis, chosen, coverage, engine_notes):
    if not is_llm_configured():
        return {
            "success": False,
            "error": "No LLM configured. Set a provider in LLM Studio.",
        }

    findings = analysis.get("findings") or {}
    slim_findings = {
        layer: {
            "hits": info.get("count", 0),
            "indicators": info.get("indicators", []),
            "evidence": (info.get("evidence") or [])[:6],
        }
        for layer, info in findings.items()
    }
    script_bodies = []
    for name in chosen:
        path = os.path.join(SCRIPTS_DIRECTORY, name)
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            body = f.read()
        script_bodies.append(f"### {name}\n```javascript\n{body[:6000]}\n```")

    prompt = (
        "## Target\n"
        f"{analysis.get('target') or 'unknown'} (APK: {analysis.get('apk_path')})\n\n"
        "## Detected RASP layers with evidence\n"
        f"```json\n{json.dumps(slim_findings, indent=2)[:12000]}\n```\n\n"
        "## Native analysis summary\n"
        f"```json\n{json.dumps(engine_notes, indent=2)[:4000]}\n```\n\n"
        "## Bypass scripts that will be loaded\n"
        + "\n\n".join(script_bodies)
        + "\n\n"
        "## Task\n"
        "Return JSON with this exact shape:\n"
        "{\n"
        '  "verdict": "complete" | "partial" | "insufficient",\n'
        '  "summary": "2-4 sentences",\n'
        '  "layers": [{"layer": "...", "status": "covered|partial|missing", '
        '"why": "...", "gap": "what is still checked or null"}],\n'
        '  "missing_hooks": [{"target": "fully.qualified.Class.method or libc symbol", '
        '"reason": "...", "frida_snippet": "JavaScript"}],\n'
        '  "recommended_order": ["script.js", "..."]\n'
        "}\n"
        "frida_snippet must be a standalone statement fragment (no Java.perform wrapper). "
        "If everything is already handled, return an empty missing_hooks array."
    )

    resp = llm_chat(
        messages=[{"role": "user", "content": prompt}],
        system_prompt=AI_SYSTEM_PROMPT,
        temperature=0.1,
        max_tokens=3000,
    )
    if not resp.get("success"):
        return {"success": False, "error": resp.get("error") or "LLM call failed"}

    content = (resp.get("content") or "").strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", content, re.S)
    raw_json = fence.group(1) if fence else content
    parsed = None
    try:
        parsed = json.loads(raw_json)
    except Exception:
        start, end = raw_json.find("{"), raw_json.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(raw_json[start : end + 1])
            except Exception:
                parsed = None
    if not isinstance(parsed, dict):
        return {
            "success": False,
            "error": "LLM did not return parseable JSON",
            "raw": content[:3000],
        }

    parsed["success"] = True
    parsed["provider"] = resp.get("provider")
    parsed["model"] = resp.get("model")

    # attach the deterministic coverage so the UI can show both
    by_layer = {c["layer"]: c for c in coverage}
    for item in parsed.get("layers") or []:
        layer = item.get("layer")
        if layer in by_layer:
            item["detected_hits"] = by_layer[layer]["hits"]
            item["scripts"] = by_layer[layer]["scripts"]
            item["matrix_status"] = by_layer[layer]["status"]
    return parsed


def _materialize_gap_hooks(analysis, ai_result):
    """Turn AI missing_hooks into a loadable script appended to the bundle."""
    hooks = [h for h in (ai_result.get("missing_hooks") or []) if h.get("frida_snippet")]
    if not hooks:
        return None
    lines = [
        "/* FSR RASP gap hooks - generated by AI match */",
        "Java.perform(function () {",
        "  function safe(fn, label) {",
        "    try { fn(); } catch (e) { console.log('[RASP-GAP] skip ' + label + ': ' + e.message); }",
        "  }",
    ]
    for h in hooks:
        lines.append(f"  // {h.get('target')}: {h.get('reason', '')}")
        lines.append("  safe(function () {")
        for line in (h.get("frida_snippet") or "").splitlines():
            lines.append("    " + line)
        lines.append(f"  }}, {json.dumps(h.get('target') or 'gap')});")
    lines.append("  console.log('[RASP-GAP] applied " + str(len(hooks)) + " AI gap hook(s)');")
    lines.append("});")
    content = "\n".join(lines) + "\n"
    name = f"rasp_gap_{analysis['id']}.js"
    path = os.path.join(_artifact_dir(analysis["id"]), name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return {"name": name, "path": path, "content": content, "count": len(hooks)}


# ---------------------------------------------------------------- routes
@app.route("/rasp")
def rasp_page():
    scripts = {}
    for layer, names in LAYER_SCRIPT_MAP.items():
        found = _available(names)
        if found:
            scripts[layer] = found
    return render_template(
        "rasp.html",
        script_groups=scripts,
        indicator_groups=RASP_INDICATORS,
        abis=NATIVE_ABIS,
        engines={"rea": _rea_available(), "ghidra": _ghidra_available()},
    )


@app.route("/rasp/packages", methods=["GET"])
def rasp_packages():
    try:
        from adb_gui import get_packages

        serial = _device_serial()
        if not serial:
            return jsonify({"success": False, "error": "No Android device connected", "packages": []}), 400
        result = get_packages(serial)
        return jsonify(
            {
                "success": result.get("success", False),
                "packages": result.get("packages", []),
                "error": result.get("error"),
            }
        )
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc), "packages": []}), 500


@app.route("/rasp/analyze", methods=["POST"])
def rasp_analyze():
    """Stage 1+2: acquire the APK, decode it, detect RASP layers with evidence."""
    try:
        package_name = (request.form.get("package_name") or "").strip()
        verbose = request.form.get("verbose", "false").lower() == "true"
        abi = (request.form.get("abi") or "arm64-v8a").strip()
        analysis_id = _run_id()
        adir = _analysis_dir(analysis_id)
        decoded = _decode_dir(analysis_id)
        apk_path = None
        downloaded = False

        if package_name:
            serial = _device_serial()
            if not serial:
                return jsonify({"success": False, "error": "No Android device connected"}), 400
            log_to_fsr_logs(f"[RASP] Pulling {package_name} from {serial}")
            apk_path = _pull_apk(package_name, serial)
            downloaded = True
        else:
            if "apkFile" not in request.files or not request.files["apkFile"].filename:
                return jsonify({"success": False, "error": "Upload an APK or select an installed package"}), 400
            f = request.files["apkFile"]
            if not f.filename.endswith(".apk"):
                return jsonify({"success": False, "error": "Only .apk files are supported"}), 400
            os.makedirs(os.path.join(BASE_DIR, UPLOAD_FOLDER), exist_ok=True)
            apk_path = os.path.join(BASE_DIR, UPLOAD_FOLDER, secure_filename(f.filename))
            f.save(apk_path)

        log_to_fsr_logs(f"[RASP] Decoding {apk_path}")
        _decode_apk(apk_path, decoded, verbose=verbose)

        # keep a copy inside the analysis dir so later stages don't depend on the upload
        apk_copy = os.path.join(adir, os.path.basename(apk_path))
        try:
            shutil.copy2(apk_path, apk_copy)
        except Exception:
            apk_copy = apk_path
        if downloaded and os.path.exists(apk_path) and apk_copy != apk_path:
            os.remove(apk_path)

        findings = _scan_smali(decoded)
        active, weak = _classify(findings)
        layers = active
        libs = _extract_native_libs(analysis_id, apk_copy, abi=abi)

        analysis = {
            "id": analysis_id,
            "target": package_name or os.path.basename(apk_path),
            "apk_path": apk_copy,
            "abi": abi,
            "decoded_dir": decoded,
            "findings": findings,
            "layers": layers,
            "weak_layers": weak,
            "native_libs": [os.path.basename(l) for l in libs],
            "created_at": time.time(),
        }
        _save_analysis(analysis)

        return jsonify(
            {
                "success": True,
                "analysis_id": analysis_id,
                "target": analysis["target"],
                "apk_path": os.path.basename(apk_copy),
                "findings": findings,
                "detected_layers": layers,
                "weak_layers": weak,
                "native_libs": analysis["native_libs"],
                "decoded_classes": _count_smali(decoded),
                "engines": {"rea": _rea_available(), "ghidra": _ghidra_available()},
            }
        )
    except Exception as exc:
        log_to_fsr_logs(f"[RASP] analyze failed: {exc}")
        return jsonify({"success": False, "error": str(exc)}), 500


def _count_smali(decoded_dir):
    total = 0
    for _root, _dirs, files in os.walk(decoded_dir):
        total += sum(1 for f in files if f.endswith(".smali"))
    return total


@app.route("/rasp/analyze/<analysis_id>/native", methods=["POST"])
def rasp_native_analysis(analysis_id):
    """Stage 3: run the selected analysis engine against native libraries."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis. Run the scan again."}), 404

    payload = request.get_json(silent=True) or {}
    engine = (payload.get("engine") or "native").strip()
    abi = (payload.get("abi") or analysis.get("abi") or "arm64-v8a").strip()

    libs = _extract_native_libs(analysis_id, analysis.get("apk_path"), abi=abi)
    if not libs:
        return jsonify({"success": True, "engine": engine, "available": True, "notes": [f"No native libs for {abi}"], "layers": {}})

    if engine == "rea":
        result = _rea_native_analysis(libs)
    elif engine == "ghidra":
        result = _ghidra_native_analysis(libs)
    elif engine == "both":
        rea_res = _rea_native_analysis(libs)
        ghidra_res = _ghidra_native_analysis(libs)
        merged = _merge_engine_layers(rea_res.get("layers"), ghidra_res.get("layers"))
        result = {
            "engine": "both",
            "available": rea_res.get("available") or ghidra_res.get("available"),
            "layers": merged,
            "rea": rea_res,
            "ghidra": ghidra_res,
            "notes": (rea_res.get("notes") or []) + (ghidra_res.get("notes") or []),
        }
    else:
        result = {
            "engine": "native",
            "available": True,
            "layers": _native_keyword_scan(libs),
            "libraries": [os.path.basename(l) for l in libs],
            "notes": ["Offline string scan - no disassembler provider required"],
        }

    result["success"] = True
    result["abi"] = abi
    result["libraries"] = result.get("libraries") or [os.path.basename(l) for l in libs]
    analysis["native_analysis"] = {
        "engine": engine,
        "result": result,
        "at": time.time(),
    }
    # native evidence can reveal layers the smali scan missed
    merged = _merge_engine_layers(analysis.get("findings"), result.get("layers"))
    result["combined_layers"] = merged
    new_layers = sorted(set(merged) - set(analysis.get("layers") or []))
    if new_layers:
        analysis["layers"] = sorted(set(analysis.get("layers") or []) | set(merged))
        result["new_layers"] = new_layers
        log_to_fsr_logs(f"[RASP] native analysis added layers: {', '.join(new_layers)}")
    _save_analysis(analysis)
    return jsonify(result)


def _merge_engine_layers(*layer_maps):
    merged = {}
    for maps in layer_maps:
        for layer, data in (maps or {}).items():
            entry = merged.setdefault(layer, {"indicators": set(), "sources": []})
            for ind in data.get("indicators") or []:
                entry["indicators"].add(ind)
            for src in ("rea", "ghidra"):
                if src not in entry["sources"]:
                    entry["sources"].append(src)
    for layer, entry in merged.items():
        entry["indicators"] = sorted(entry["indicators"])
    return merged


@app.route("/rasp/analyze/<analysis_id>/bypass", methods=["POST"])
def rasp_build_bypass(analysis_id):
    """Stage 4: combine the selected bypass scripts and compute coverage."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404

    payload = request.get_json(silent=True) or {}
    scripts = payload.get("scripts") or []
    built = _build_bypass(analysis, scripts)
    if not built.get("success"):
        return jsonify(built), 400

    coverage = _coverage(analysis, built["scripts"])
    analysis["bypass"] = {
        "scripts": built["scripts"],
        "bundle_path": built["bundle_path"],
        "bundle_name": built["bundle_name"],
        "coverage": coverage,
        "at": time.time(),
    }
    _save_analysis(analysis)
    return jsonify({"success": True, **built, "coverage": coverage})


@app.route("/rasp/analyze/<analysis_id>/match", methods=["POST"])
def rasp_ai_match(analysis_id):
    """Stage 5: AI cross-check between detected layers and the loaded hooks."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404

    payload = request.get_json(silent=True) or {}
    scripts = payload.get("scripts")
    if not scripts:
        scripts = (analysis.get("bypass") or {}).get("scripts") or []
    coverage = _coverage(analysis, scripts)

    engine_notes = {
        "native_analysis": (analysis.get("native_analysis") or {}).get("engine"),
        "native_layers": ((analysis.get("native_analysis") or {}).get("result") or {}).get("layers") or {},
        "native_libs": analysis.get("native_libs") or [],
    }
    ai = _ai_match(analysis, scripts, coverage, engine_notes)
    if not ai.get("success"):
        return jsonify({"success": False, "error": ai.get("error"), "raw": ai.get("raw"), "coverage": coverage}), 502

    gaps = _materialize_gap_hooks(analysis, ai)
    analysis["match"] = {"ai": ai, "gaps": gaps and gaps["name"], "at": time.time()}
    _save_analysis(analysis)

    return jsonify(
        {
            "success": True,
            "coverage": coverage,
            "ai": ai,
            "gap_script": gaps,
            "scripts": scripts,
        }
    )


@app.route("/rasp/analyze/<analysis_id>/run", methods=["POST"])
def rasp_run(analysis_id):
    """Run the built bundle (plus AI gap hooks) against the target on device."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404

    payload = request.get_json(silent=True) or {}
    package = (payload.get("package") or "").strip()
    include_gaps = bool(payload.get("include_gaps", True))
    if not package:
        return jsonify({"success": False, "error": "package is required"}), 400

    bypass = analysis.get("bypass") or {}
    bundle_path = bypass.get("bundle_path")
    if not bundle_path or not os.path.exists(bundle_path):
        return jsonify({"success": False, "error": "Build the bypass bundle first"}), 400

    content = open(bundle_path, "r", encoding="utf-8", errors="ignore").read()
    gap_name = (analysis.get("match") or {}).get("gaps")
    if include_gaps and gap_name:
        gap_path = os.path.join(_artifact_dir(analysis_id), gap_name)
        if os.path.exists(gap_path):
            content += "\n\n" + open(gap_path, "r", encoding="utf-8", errors="ignore").read()

    import hashlib
    from fsr import runner, state

    name = "rasp_run_" + hashlib.sha256(content.encode()).hexdigest()[:16] + ".js"
    run_path = os.path.join(TMP_DIR, name)
    with open(run_path, "w", encoding="utf-8") as f:
        f.write(content)

    if state.process and state.process.poll() is None:
        state.process.terminate()

    socketio.start_background_task(runner.run_frida_with_socketio, run_path, package, "")
    return jsonify(
        {
            "success": True,
            "package": package,
            "script": name,
            "included_gaps": bool(include_gaps and gap_name),
            "message": "Frida started - watch the Script Runner console",
        }
    )


@app.route("/rasp/analyze/<analysis_id>/file", methods=["GET"])
def rasp_file(analysis_id):
    """Read a generated artifact (bundle / gap script) for preview or hand-off."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404
    which = request.args.get("which") or "bundle"
    if which == "gap":
        gap_name = (analysis.get("match") or {}).get("gaps")
        path = os.path.join(_artifact_dir(analysis_id), gap_name) if gap_name else None
    else:
        path = (analysis.get("bypass") or {}).get("bundle_path")
    if not path or not os.path.exists(path):
        return jsonify({"success": False, "error": "Artifact not generated yet"}), 404
    content = open(path, "r", encoding="utf-8", errors="ignore").read()
    return jsonify({"success": True, "path": path, "name": os.path.basename(path), "content": content})
