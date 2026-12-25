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
from fsr import rasp_dynamic, toolchain
from fsr.mcp_flows import (
    _indicator_matches,
    android_trigger_actions,
    craft_native_analysis,
    craft_package_analysis,
    enrich_analysis,
    engine_status as mcp_engine_status,
    mcp_ready,
)
from fsr.state import (
    BASE_DIR,
    SCRIPTS_DIRECTORY,
    UPLOAD_FOLDER,
    app,
    get_ghidra_server_url,
    log_to_fsr_logs,
    socketio,
)

# ---------------------------------------------------------------- constants
RASP_DIR = os.path.join(BASE_DIR, "tmp", "rasp_analyses")
TMP_DIR = os.path.join(BASE_DIR, "tmp")
os.makedirs(RASP_DIR, exist_ok=True)

NODE24_BIN = os.path.dirname(toolchain.find_node()) if toolchain.find_node() else ""
REA_ENTRY = toolchain.find_rea()[1]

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
    "SSL Pinning": {
        "OkHttp CertificatePinner": r"Lokhttp3/CertificatePinner;|CertificatePinner\$Builder|CertificatePinner;->check",
        "TrustKit": r"Lcom/datatheorem/trustkit/TrustKit;|TrustKit\.getInstance|pinningValidator",
        "Conscrypt / Android TLS": r"Lorg/conscrypt/TrustManagerImpl;|TrustManagerImpl;->verifyChain",
        "Network Security Config": r"network_security_config|pin-set|pinDigests|trustAnchors",
        "TrustManager / HostnameVerifier": r"Ljavax/net/ssl/X509TrustManager;|checkServerTrusted|setHostnameVerifier|HostnameVerifier;|SSLContext;->init",
        "Flutter / native TLS": r"ssl_crypto_x509_session_verify_cert_chain|libflutter\.so|SSL_CTX_set_custom_verify",
    },
}

# third-party libraries that contain these APIs legitimately (not RASP)
FALSE_POSITIVE_PREFIXES = (
    "smali/androidx/",
    "smali/android/support/",
    "smali/com/google/android/material/",
    "smali/com/google/android/gms/",
    "smali/com/google/firebase/",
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
    # rasp-bypass.js is the crash-safe universal script (root/RootBeer aware) and is
    # always the canonical pick; legacy scripts remain available as manual fallbacks.
    "Root / Tamper": ["rasp-bypass.js", "root_bypass.js", "rootber.js", "root_beer.js", "root-bypass.js", "root.js", "root-ssl.js", "root-bypass-ssl.js"],
    "Hooking / Instrumentation": ["rasp-bypass.js", "frida-rot.js"],
    "Debugger": ["rasp-bypass.js"],
    "Emulator": ["rasp-bypass.js", "anti-emulator.js", "emulator-bypass.js", "emulator-framgia-bypass.js"],
    "Integrity / Signature": ["rasp-bypass.js"],
    "SSL Pinning": [
        "ssl-pinning-bypass.js",
        "universal-android-ssl.js",
        "android-pin-bypass.js",
        "android-repinning.js",
        "bypasssslnew.js",
        "okhttp3.js",
        "okhttp4.js",
    ],
}

from fsr.rasp_dynamic import (
    SUPPORTED_LAYERS,
    build_hook_plan as build_dynamic_hook_plan,
    generate as generate_dynamic_js,
)

# which layer an indicator conceptually belongs to inside rasp-bypass.js
UNIVERSAL_SCRIPT = "rasp-bypass.js"

NATIVE_ABIS = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]

_ANALYSES = {}
_LOCK = threading.Lock()
_RUN_LOCK = threading.RLock()  # one device run / pipeline at a time


# ---------------------------------------------------------------- helpers
def _valid_analysis_id(analysis_id):
    """Only generated ids are addressable; blocks path traversal in every route."""
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{4,40}", analysis_id or "")) and ".." not in analysis_id


def _analysis_dir(analysis_id):
    return os.path.join(RASP_DIR, analysis_id)


def _get_analysis(analysis_id):
    if not _valid_analysis_id(analysis_id):
        return None
    with _LOCK:
        cached = _ANALYSES.get(analysis_id)
    if cached is not None:
        # never resurrect an analysis that was pruned/deleted from disk
        if os.path.exists(os.path.join(_analysis_dir(analysis_id), "analysis.json")):
            return cached
        with _LOCK:
            _ANALYSES.pop(analysis_id, None)
        return None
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
        directory = _analysis_dir(a["id"])
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "analysis.json")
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


def _device_serial_for(package_name):
    """Serial of a connected device that actually has the package installed."""
    if not package_name:
        return _device_serial()
    info = there_is_adb_and_devices()
    devices = [d for d in info.get("available_devices", []) if "device_id" in d]
    if not devices:
        return None
    for dev in devices:
        try:
            out = subprocess.run(
                ["adb", "-s", dev["device_id"], "shell", "pm", "path", package_name],
                capture_output=True, text=True, timeout=10,
            )
        except Exception:
            continue
        if "package:" in (out.stdout or ""):
            return dev["device_id"]
    return devices[0]["device_id"]


AAPT_CANDIDATES = (
    os.path.expanduser("~/Library/Android/sdk/build-tools"),
    "/opt/homebrew/share/android-commandlinetools/build-tools",
    "/usr/local/share/android-commandlinetools/build-tools",
    os.path.expanduser("~/Android/Sdk/build-tools"),
)


def _find_aapt2():
    """Locate aapt2, preferring the newest build-tools (PATH copies are often absent)."""
    import glob as _glob

    for root in AAPT_CANDIDATES:
        found = sorted(_glob.glob(os.path.join(root, "*", "aapt2")))
        if found:
            return found[-1]
    for name in ("aapt2", "aapt"):
        for p in os.environ.get("PATH", "").split(os.pathsep):
            candidate = os.path.join(p, name)
            if os.path.isfile(candidate):
                return candidate
    return None


def _package_from_apk(apk_path):
    """Read the real application id from the APK (aapt2 badging, then apktool.yml)."""
    aapt2 = _find_aapt2()
    if aapt2 and apk_path and os.path.exists(apk_path):
        try:
            out = subprocess.run(
                [aapt2, "dump", "badging", apk_path],
                capture_output=True, text=True, timeout=30,
            )
            m = re.search(r"package: name='([^']+)'", out.stdout or "")
            if m:
                return m.group(1)
        except Exception:
            pass
    return None


def _preflight(package_name=None):
    """Device/frida readiness so the pipeline fails early with a real reason."""
    checks = {
        "device": None,
        "frida_server_installed": False,
        "frida_server_running": False,
        "package_installed": None,
        "ready": False,
        "errors": [],
    }
    serial = _device_serial_for(package_name)
    if not serial:
        checks["errors"].append("No Android device connected")
        return checks
    checks["device"] = serial
    from fsr.devices import frida_server_installed, is_frida_server_running

    try:
        checks["frida_server_installed"] = bool(frida_server_installed(serial))
    except Exception as exc:
        checks["errors"].append(f"frida-server check failed: {exc}")
    try:
        checks["frida_server_running"] = bool(is_frida_server_running(serial))
    except Exception:
        pass
    if package_name:
        try:
            out = subprocess.run(
                ["adb", "-s", serial, "shell", "pm", "path", package_name],
                capture_output=True, text=True, timeout=10,
            )
            checks["package_installed"] = "package:" in (out.stdout or "")
        except Exception:
            pass
        if not checks["package_installed"]:
            checks["errors"].append(f"{package_name} is not installed on {serial}")
    if not checks["frida_server_installed"]:
        checks["errors"].append("frida-server is not installed on the device")
    elif not checks["frida_server_running"]:
        checks["errors"].append("frida-server is installed but not running")
    checks["ready"] = not checks["errors"]
    return checks


def _hook_plan_preview(analysis, mode="default"):
    plan = build_dynamic_hook_plan(analysis, mode=mode)
    return {
        "layers": plan.get("layers") or [],
        "mode": plan.get("mode") or mode,
        "modules": plan.get("modules") or [],
        "indicators": plan.get("indicators") or {},
        "script": f"dynamic_{analysis.get('id')}.js",
    }


def _recommended_scripts(layers):
    """Layer -> static fallback script (dynamic plan is exposed via hook_plan)."""
    recommended = {}
    for layer in layers or []:
        found = _available(LAYER_SCRIPT_MAP.get(layer, []))
        if found:
            recommended[layer] = [found[0]]
    return recommended


def _pick_scripts(analysis):
    """One script per detected layer, preferring the shortest working set."""
    recommended = _recommended_scripts(analysis.get("layers"))
    chosen = []
    for _layer, names in recommended.items():
        # first entry in LAYER_SCRIPT_MAP order is the canonical bypass for the layer
        if names and names[0] not in chosen:
            chosen.append(names[0])
    if not chosen and not _available([UNIVERSAL_SCRIPT]):
        return []
    return chosen


# ---------------------------------------------------------------- dynamic hooks
DYNAMIC_SCRIPT = "dynamic"


def _write_dynamic_script(analysis, mode="default"):
    """Generate a per-analysis hook script from findings/native/MCP evidence."""
    import hashlib

    plan, content = rasp_dynamic.generate(analysis, mode=mode)
    if not content or not content.strip():
        return None
    plan["script_name"] = f"dynamic_{analysis['id']}.js"
    plan["script_path"] = os.path.join(_artifact_dir(analysis["id"]), plan["script_name"])
    plan["at"] = time.time()
    plan["mode"] = mode
    plan["sha256"] = hashlib.sha256(content.encode()).hexdigest()[:16]
    analysis["dynamic"] = plan
    with open(plan["script_path"], "w", encoding="utf-8") as fh:
        fh.write(content)
    return plan


def _dynamic_ready(analysis):
    dyn = analysis.get("dynamic") or {}
    return bool(dyn.get("script_path") and os.path.exists(dyn["script_path"]) and dyn.get("modules") is not None)


def _pick_scripts(analysis):
    """Choose the dynamic hook script when it can cover the detected layers.

    Fallback to the static mapping only if dynamic generation produced no hooks
    (for example a layer with no generator module) or there are no RASP layers.
    """
    layers = analysis.get("layers") or []
    plan = _write_dynamic_script(analysis, mode="default")
    if plan and plan.get("modules"):
        chosen = [DYNAMIC_SCRIPT]
        # layers that no dynamic module covers still need their static script
        covered = set()
        for mod in plan["modules"]:
            covered.update(mod.get("layers") or [])
        uncovered = [l for l in layers if l not in covered]
        if uncovered:
            recommended = _recommended_scripts(uncovered)
            for names in recommended.values():
                if names and names[0] not in chosen:
                    chosen.append(names[0])
        return chosen
    recommended = _recommended_scripts(layers)
    chosen = []
    for _layer, names in recommended.items():
        if names and names[0] not in chosen:
            chosen.append(names[0])
    if not chosen and _available([UNIVERSAL_SCRIPT]):
        chosen.append(UNIVERSAL_SCRIPT)
    return chosen


# ---------------------------------------------------------------- stage 1: pick app
def _save_upload(file_storage):
    """Store an uploaded APK under a unique name so concurrent uploads never collide."""
    os.makedirs(os.path.join(BASE_DIR, UPLOAD_FOLDER), exist_ok=True)
    safe = secure_filename(file_storage.filename or "upload.apk") or "upload.apk"
    unique = f"{uuid.uuid4().hex[:12]}_{safe}"
    path = os.path.join(BASE_DIR, UPLOAD_FOLDER, unique)
    file_storage.save(path)
    return path


def _is_upload_path(path):
    try:
        return os.path.realpath(path).startswith(os.path.realpath(os.path.join(BASE_DIR, UPLOAD_FOLDER)) + os.sep)
    except Exception:
        return False


def _pull_apk_set(package_name, serial):
    """Pull base + split APKs for analysis; returns local paths with base first."""
    from fsr import dex_protect

    safe_pkg = re.sub(r"[^a-zA-Z0-9_.-]", "_", package_name)
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    dest = os.path.join(BASE_DIR, UPLOAD_FOLDER, f"{safe_pkg}_rasp_splits")
    try:
        paths = dex_protect.pull_package_apks(package_name, serial, dest_dir=dest)
        if paths:
            return paths
    except Exception as exc:
        log_to_fsr_logs(f"[RASP] split pull failed ({exc}); falling back to base APK")
    target = os.path.join(BASE_DIR, UPLOAD_FOLDER, f"{safe_pkg}_rasp.apk")
    path = None
    try:
        from sslpindetect import SSLPinDetector

        detector = SSLPinDetector()
        path = detector.download_apk_from_package(package_name, serial, target)
    except Exception as exc:
        log_to_fsr_logs(f"[RASP] base APK pull failed: {exc}")
    return [path] if path else []


def _pull_apk(package_name, serial):
    paths = _pull_apk_set(package_name, serial)
    if not paths:
        raise RuntimeError("could not pull APK for " + package_name)
    return paths[0]


def _stage_apk_set(apk_paths, adir):
    """Copy base + split APKs into the analysis dir; returns (base_copy, splits)."""
    apk_paths = [p for p in (apk_paths or []) if p and os.path.exists(p)]
    if not apk_paths:
        return None, []
    base_src = apk_paths[0]
    apk_copy = os.path.join(adir, os.path.basename(base_src))
    try:
        if os.path.abspath(base_src) != os.path.abspath(apk_copy):
            shutil.copy2(base_src, apk_copy)
    except Exception:
        apk_copy = base_src
    split_copies = []
    for src in apk_paths[1:]:
        dst = os.path.join(adir, os.path.basename(src))
        try:
            if os.path.abspath(src) != os.path.abspath(dst):
                if not (os.path.exists(dst) and os.path.getsize(dst) == os.path.getsize(src)):
                    shutil.copy2(src, dst)
            else:
                dst = src
        except Exception:
            dst = src
        if dst != apk_copy and dst not in split_copies:
            split_copies.append(dst)
    return apk_copy, split_copies


def _cleanup_pulled_sources(apk_paths, base_copy, split_copies):
    keep = set(split_copies or [])
    for src in apk_paths or []:
        if not src or not os.path.exists(src):
            continue
        if src == base_copy or src in keep:
            continue
        if _is_upload_path(src):
            try:
                os.remove(src)
            except OSError:
                pass


def _decode_apk(apk_path, out_dir, verbose=False):
    from sslpindetect import SSLPinDetector

    detector = SSLPinDetector()
    os.makedirs(out_dir, exist_ok=True)
    if not detector.apktool_path:
        # Deep REA/Craft analysis still works directly on the APK/DEX, so
        # apktool is optional (enables smali + decoded resource evidence).
        log_to_fsr_logs("[RASP] apktool not found; continuing with APK-level analysis")
        return out_dir
    try:
        detector.decompile_apk(apk_path, out_dir, use_no_res=True, verbose=verbose)
    except Exception as exc:
        log_to_fsr_logs(f"[RASP] apktool decode failed: {exc}; continuing with APK-level analysis")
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
    "OkHttp CertificatePinner", "TrustKit", "Network Security Config", "Flutter / native TLS",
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


def _extract_native_libs(analysis_id, apk_path, abi=None, extra_apks=None):
    """Unzip lib/<abi>/*.so for analysis; returns list of extracted paths."""
    import zipfile

    apk_paths = []
    for p in [apk_path] + list(extra_apks or []):
        if p and os.path.exists(p) and p not in apk_paths:
            apk_paths.append(p)
    if not apk_paths:
        return []
    dest = os.path.join(_artifact_dir(analysis_id), "libs")
    extracted = []
    for source in apk_paths:
        try:
            with zipfile.ZipFile(source) as zf:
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
                    target = os.path.join(dest, *parts)
                    if not os.path.exists(target):
                        zf.extract(member, dest)
                    if target not in extracted:
                        extracted.append(target)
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
    node, script = toolchain.find_rea()
    return node if node and script else None


def _rea_available():
    return _rea_bin() is not None


def _rea_call(args, timeout=180):
    """Run a rea CLI command, return (ok, parsed_json_or_raw, stderr)."""
    node, script = toolchain.find_rea()
    if not node or not script:
        return False, None, "REA not installed (needs Node 22/24+ and rea-agents)"
    env = toolchain.tool_env()
    cmd = [node, script, *args]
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
    url = get_ghidra_server_url()
    try:
        import requests

        return requests.get(url, timeout=3).ok
    except Exception:
        return False


def _ghidra_native_analysis(libs):
    """Ghidra MCP stage: list strings / functions from the live Ghidra bridge."""
    import requests
    from urllib.parse import urljoin

    base = get_ghidra_server_url()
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
def _validate_js_syntax(code, label="bundle"):
    """Run node --check on generated JS so a broken bundle never reaches the device."""
    node = _rea_bin() or toolchain.find_node()
    if not node:
        return True, "node unavailable - skipped syntax check"
    try:
        proc = subprocess.run(
            [node, "--check"],
            input=code,
            capture_output=True,
            text=True,
            timeout=30,
            cwd=BASE_DIR,
        )
    except subprocess.TimeoutExpired:
        return False, "node --check timed out"
    if proc.returncode == 0:
        return True, ""
    err = (proc.stderr or "").strip() or (proc.stdout or "").strip()
    return False, f"JS syntax check failed ({label}): {err[:500]}"


def _safe_script_path(name):
    """Resolve a script name inside scripts/ only; rejects ../ traversal and absolute paths."""
    if not name or not isinstance(name, str):
        return None
    if os.path.isabs(name) or "/" in name or "\\" in name or name in (".", ".."):
        return None
    base = os.path.realpath(SCRIPTS_DIRECTORY)
    candidate = os.path.realpath(os.path.join(base, name))
    if os.path.dirname(candidate) != base:
        return None
    if not candidate.endswith(".js") or not os.path.isfile(candidate):
        return None
    return candidate


def _safe_bundle_script_path(analysis, name):
    """Resolve a script name: either a scripts/*.js file or the generated dynamic script."""
    if name == DYNAMIC_SCRIPT:
        dyn = analysis.get("dynamic") or {}
        path = dyn.get("script_path")
        if path and os.path.isfile(path):
            return path
        plan = _write_dynamic_script(analysis, mode=dyn.get("mode") or "default")
        if plan and os.path.isfile(plan["script_path"]):
            return plan["script_path"]
        return None
    return _safe_script_path(name)


def _build_bypass(analysis, selected_scripts, dynamic_mode="default"):
    """Concatenate scripts into one crash-safe bundle, each in its own scope."""
    if not os.path.exists(os.path.join(_analysis_dir(analysis["id"]), "analysis.json")):
        return {"success": False, "error": "Analysis was deleted; run the scan again"}
    dyn = analysis.get("dynamic") or {}
    need_dynamic = DYNAMIC_SCRIPT in (selected_scripts or [])
    if need_dynamic and dynamic_mode and dynamic_mode != "off":
        if not (dyn.get("script_path") and os.path.exists(dyn["script_path"]) and dyn.get("mode") == dynamic_mode):
            plan = _write_dynamic_script(analysis, mode=dynamic_mode)
            if plan is None:
                log_to_fsr_logs("[RASP] dynamic script could not be generated")
        else:
            # refresh hooks when layers/evidence changed since generation
            plan = _write_dynamic_script(analysis, mode=dynamic_mode)
            if plan is None:
                log_to_fsr_logs("[RASP] dynamic script could not be generated")
    chosen = []
    paths = {}
    for name in selected_scripts or []:
        if name in chosen:
            continue
        path = _safe_bundle_script_path(analysis, name)
        if path:
            chosen.append(name)
            paths[name] = path
    if not chosen:
        return {"success": False, "error": "No valid scripts selected"}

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
        "  var _queue = [];",
        "",
    ]
    body = []
    for idx, name in enumerate(chosen):
        with open(paths[name], "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        # Scripts are queued, not called back-to-back: legacy scripts call Java.perform
        # synchronously at load time, which races the ART runtime during spawn and
        # crashes frida-agent (SIGSEGV in <pre-initialized>). Drain them one at a time.
        body.append(f"  // ---- {name} ----")
        body.append(f"  _queue.push([{json.dumps(name)}, function () {{")
        for line in content.splitlines():
            body.append("    " + line)
        body.append("  }]);")
        body.append("")
    footer = [
        "  function _drain() {",
        "    var item = _queue.shift();",
        "    if (!item) { console.log('[RASP-BUNDLE] loaded " + str(len(chosen)) + " bypass script(s)'); return; }",
        "    load(item[0], item[1]);",
        "    setTimeout(_drain, 120);",
        "  }",
        "  setImmediate(_drain);",
        "})();",
        "",
    ]

    bundle = "\n".join(header + body + footer)
    out_name = f"rasp_bundle_{analysis['id']}.js"
    out_path = os.path.join(_artifact_dir(analysis["id"]), out_name)
    ok, js_error = _validate_js_syntax(bundle, out_name)
    if not ok:
        log_to_fsr_logs(f"[RASP] bundle failed JS check: {js_error}")
        return {"success": False, "error": js_error}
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
    plan = analysis.get("dynamic") or {}
    dyn_layers = set()
    if DYNAMIC_SCRIPT in chosen:
        for mod in plan.get("modules") or []:
            dyn_layers.update(mod.get("layers") or [])
    chosen_rest = [s for s in chosen if s != DYNAMIC_SCRIPT]
    for layer in layers:
        mapped = [s for s in LAYER_SCRIPT_MAP.get(layer, []) if s in chosen_rest]
        has_universal = UNIVERSAL_SCRIPT in chosen_rest
        via = []
        if layer in dyn_layers:
            via.append(DYNAMIC_SCRIPT)
            via.extend(mapped)
            status = "covered"
        elif mapped:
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
                "modules": [
                    m.get("id") for m in (plan.get("modules") or []) if layer in (m.get("layers") or [])
                ] if layer in dyn_layers else [],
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


def _extract_json_object(content):
    """Pull a JSON object out of a model reply (bare, fenced, or embedded)."""
    content = (content or "").strip()
    if not content:
        return None
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", content, re.S)
    raw = fence.group(1) if fence else content
    try:
        parsed = json.loads(raw)
    except Exception:
        start, end = raw.find("{"), raw.rfind("}")
        parsed = None
        if start != -1 and end > start:
            try:
                parsed = json.loads(raw[start : end + 1])
            except Exception:
                parsed = None
    return parsed if isinstance(parsed, dict) else None


# consecutive total failures -> stop hammering the gateway for a while
_AI_BREAKER = {"fails": 0, "open_until": 0.0}
AI_BREAKER_THRESHOLD = 3
AI_BREAKER_COOLDOWN = 600.0


def _ai_breaker_open():
    return time.time() < _AI_BREAKER["open_until"]


def _ai_breaker_note(success):
    if success:
        _AI_BREAKER["fails"] = 0
        _AI_BREAKER["open_until"] = 0.0
        return
    _AI_BREAKER["fails"] += 1
    if _AI_BREAKER["fails"] >= AI_BREAKER_THRESHOLD:
        _AI_BREAKER["open_until"] = time.time() + AI_BREAKER_COOLDOWN
        log_to_fsr_logs(
            f"[RASP] AI breaker open for {int(AI_BREAKER_COOLDOWN)}s "
            f"after {_AI_BREAKER['fails']} failed matches"
        )


def _ai_cache_key(analysis, chosen):
    import hashlib

    raw = json.dumps(
        {
            "target": analysis.get("target"),
            "layers": sorted(analysis.get("layers") or []),
            "findings": {
                k: (v or {}).get("indicators")
                for k, v in (analysis.get("findings") or {}).items()
            },
            "scripts": sorted(chosen or []),
        },
        sort_keys=True,
    )
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _ai_cache_get(analysis, key):
    path = os.path.join(_artifact_dir(analysis["id"]), "match_cache", f"{key}.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            cached = json.load(f)
        if time.time() - cached.get("at", 0) > 6 * 3600:
            return None
        return cached.get("ai")
    except Exception:
        return None


def _ai_cache_put(analysis, key, ai):
    path = os.path.join(_artifact_dir(analysis["id"]), "match_cache", f"{key}.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"at": time.time(), "ai": ai}, f, indent=2, default=str)
    except Exception:
        pass


def _ai_chat_with_retry(prompt, max_tokens=2500, attempts=4):
    """Gateways intermittently return an empty or non-JSON body (~30% here); retry.

    Returns ``(parsed_or_none, last_response, last_raw_content)``. Providers that
    fail for auth/config reasons are dropped after the first error so we do not
    keep burning attempts on a dead endpoint.
    """
    if _ai_breaker_open():
        remaining = int(_AI_BREAKER["open_until"] - time.time())
        return None, {"success": False, "error": f"AI breaker open, retry in {remaining}s"}, ""
    compact = re.sub(r"Loaded bypass scripts.*?\n", "", prompt, flags=re.S)
    last = {"success": False, "error": "empty response"}
    last_raw = ""
    dead = set()
    for idx in range(attempts):
        variant = prompt if idx % 2 == 0 else compact
        provider = None if idx < attempts - 2 else "openrouter"
        if provider in dead:
            provider = None
        resp = llm_chat(
            messages=[{"role": "user", "content": variant}],
            system_prompt=AI_SYSTEM_PROMPT,
            temperature=0.1 if idx % 2 == 0 else 0.3,
            max_tokens=max_tokens,
            provider=provider,
            timeout=25,
        )
        content = (resp.get("content") or "").strip()
        if resp.get("success") and content:
            parsed = _extract_json_object(content)
            if parsed is not None:
                _ai_breaker_note(True)
                return parsed, resp, content
            last, last_raw = resp, content
            log_to_fsr_logs(f"[RASP] AI match attempt {idx + 1}: reply was not valid JSON")
        else:
            last = resp
            err = resp.get("error") or "no content"
            if provider and re.search(r"401|403|API key|not configured", err, re.I):
                dead.add(provider)
                log_to_fsr_logs(f"[RASP] AI provider {provider} unusable: {err[:120]}")
            log_to_fsr_logs(f"[RASP] AI match attempt {idx + 1} empty: {err[:120]}")
        time.sleep(min(1.0 + idx * 0.4, 3.0))
    _ai_breaker_note(False)
    return None, last, last_raw


def _ai_match(analysis, chosen, coverage, engine_notes):
    if not is_llm_configured():
        return {
            "success": False,
            "error": "No LLM configured. Set a provider in LLM Studio.",
        }

    findings = analysis.get("findings") or {}
    # compact markdown beats a trailing JSON blob: the gateway drops those responses
    lines = ["Detected RASP layers (smali scan):"]
    for layer, info in findings.items():
        inds = ", ".join(info.get("indicators") or [])
        lines.append(f"- {layer} | {info.get('count', 0)} hits | indicators: {inds}")
        ev = (info.get("evidence") or [])[:3]
        if ev:
            lines.append("  evidence: " + ", ".join(f"{e.get('class')}:{e.get('line')}" for e in ev))
    if engine_notes.get("native_layers"):
        lines.append("Native analysis layers: " + ", ".join(sorted(engine_notes["native_layers"])))
    if analysis.get("native_libs"):
        lines.append("Native libraries: " + ", ".join(analysis["native_libs"]))
    mcp_info = analysis.get("mcp") or {}
    mcp_lines = []
    craft = mcp_info.get("craft_anything") or {}
    if craft.get("ok"):
        craft_snips = (craft.get("evidence") or [])[:6]
        if craft_snips:
            mcp_lines.append("Craft Anything APK evidence: " + " | ".join(str(s)[:180] for s in craft_snips))
    for layer, data in (mcp_info.get("layers") or {}).items():
        ev = (data.get("evidence") or [])[:2]
        if ev:
            mcp_lines.append(f"Craft Anything layer {layer}: " + " | ".join(str(s)[:160] for s in ev))
    lp = mcp_info.get("lightpanda") or {}
    for page in (lp.get("pages") or [])[:2]:
        if page.get("ok"):
            mcp_lines.append(f"Lightpanda {page.get('url')}: links/structured data captured")
    if mcp_lines:
        lines.append("MCP / RE evidence:")
        lines.extend("- " + l for l in mcp_lines)
    findings_md = "\n".join(lines)

    # summarize each script by its hook targets instead of shipping the whole body
    script_summaries = []
    for name in chosen:
        if name == DYNAMIC_SCRIPT:
            path = (analysis.get("dynamic") or {}).get("script_path")
            if not path:
                plan = _write_dynamic_script(analysis, mode="default")
                path = plan["script_path"] if plan else None
        else:
            path = os.path.join(SCRIPTS_DIRECTORY, name)
        if not path or not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            body = f.read()
        targets = sorted(set(re.findall(r"['\"]([\w.$]+(?:/[\w.$]+)+)['\"]", body)))[:25]
        apis = sorted(set(re.findall(r"(\w+)\s*:\s*function|\.(\w+)\s*=\s*function", body)))
        apis = [a or b for a, b in apis if (a or b)]
        script_summaries.append(
            {
                "script": name,
                "dynamic_modules": [
                    m.get("id") for m in ((analysis.get("dynamic") or {}).get("modules") or [])
                    if m.get("layers") and (
                        analysis.get("dynamic") or {}
                    ).get("script_name") == name
                ] if name == DYNAMIC_SCRIPT else [],
                "lines": body.count("\n") + 1,
                "classes": targets[:15],
                "methods_overridden": apis[:15],
                "native_exports": sorted(set(re.findall(r"Module\.findExportByName\(\s*\"([^\"]+)\"", body)))[:10],
            }
        )

    prompt = (
        "Output STRICT JSON ONLY (no prose, no code fence) with keys: verdict "
        "(complete|partial|insufficient), summary (2-4 sentences), layers [{layer, status "
        "(covered|partial|missing), why, gap}], missing_hooks [{target, reason, frida_snippet}], "
        "recommended_order [script.js].\n"
        "Decide per detected RASP layer whether the loaded Frida hooks really neutralize it. "
        "Be strict: name the exact API/path the app checks and the hook that must intercept it. "
        "frida_snippet is a bare statement fragment, no Java.perform wrapper. "
        "If nothing is missing, missing_hooks is [].\n\n"
        f"Target: {analysis.get('target') or 'unknown'} (APK {analysis.get('apk_path')})\n"
        f"{findings_md}\n"
        f"Loaded bypass scripts (hook inventory): {json.dumps(script_summaries)}\n\n"
        "Valid verdict values are exactly: complete, partial, insufficient. "
        "Respond with the JSON object now."
    )

    parsed, resp, content = _ai_chat_with_retry(prompt, max_tokens=2500)
    if parsed is None:
        if content:
            return {
                "success": False,
                "error": "LLM did not return parseable JSON",
                "raw": content[:3000],
            }
        return {
            "success": False,
            "error": (resp.get("error") or "LLM returned an empty response (gateway/model issue)"),
            "raw": "",
        }

    parsed["success"] = True
    parsed["provider"] = resp.get("provider")
    parsed["model"] = resp.get("model")

    # the model sometimes invents verdict labels; normalize to the UI contract
    verdict = str(parsed.get("verdict") or "").strip().lower()
    if verdict not in ("complete", "partial", "insufficient"):
        statuses = {str(l.get("status") or "").lower() for l in parsed.get("layers") or []}
        if parsed.get("missing_hooks"):
            verdict = "partial" if "covered" in statuses else "insufficient"
        elif "missing" in statuses:
            verdict = "insufficient"
        elif "partial" in statuses:
            verdict = "partial"
        else:
            verdict = "complete"
        parsed["verdict_raw"] = parsed.get("verdict")
    parsed["verdict"] = verdict

    # attach the deterministic coverage so the UI can show both
    by_layer = {c["layer"]: c for c in coverage}
    for item in parsed.get("layers") or []:
        layer = item.get("layer")
        if layer in by_layer:
            item["detected_hits"] = by_layer[layer]["hits"]
            item["scripts"] = by_layer[layer]["scripts"]
            item["matrix_status"] = by_layer[layer]["status"]
    return parsed


def _matrix_verdict(coverage):
    """Deterministic per-layer answer used when the LLM is unavailable or flaky."""
    layers = []
    for c in coverage:
        status = c["status"]
        if status == "covered":
            why = f"{', '.join(c['scripts'])} maps to this layer's indicators ({', '.join(c['indicators'][:4])})"
        elif status == "partial":
            why = "Only the universal script is loaded; layer-specific indicators may still fire"
        else:
            why = "No loaded script targets this layer"
        layers.append(
            {
                "layer": c["layer"],
                "status": status,
                "why": why,
                "gap": None if status == "covered" else "layer has no dedicated hook",
                "scripts": c["scripts"],
                "detected_hits": c["hits"],
                "matrix_status": status,
            }
        )
    if any(l["status"] == "missing" for l in layers):
        verdict = "insufficient"
    elif any(l["status"] == "partial" for l in layers):
        verdict = "partial"
    else:
        verdict = "complete"
    return {
        "success": True,
        "degraded": True,
        "verdict": verdict,
        "summary": (
            "AI match tidak tersedia (LLM gagal merespons). Verdict ini berasal dari matriks "
            "cakupan deterministik: script per layer dibandingkan dengan layer yang terdeteksi."
        ),
        "layers": layers,
        "missing_hooks": [],
        "recommended_order": [s for c in coverage for s in c["scripts"]],
        "provider": "matrix",
        "model": "deterministic",
    }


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
    ok, js_error = _validate_js_syntax(content, name)
    if not ok:
        log_to_fsr_logs(f"[RASP] gap hook failed JS check: {js_error}")
        return None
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
    mcp_status = mcp_engine_status()
    return render_template(
        "rasp.html",
        script_groups=scripts,
        indicator_groups=RASP_INDICATORS,
        abis=NATIVE_ABIS,
        engines={
            "rea": _rea_available(),
            "ghidra": _ghidra_available(),
            "craft": mcp_status.get("craft_anything"),
            "android_mcp": mcp_status.get("android_mcp"),
            "chrome_devtools": mcp_status.get("chrome_devtools"),
            "lightpanda": mcp_status.get("lightpanda"),
        },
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
        apk_paths = []
        downloaded = False

        if package_name:
            serial = _device_serial_for(package_name)
            if not serial:
                return jsonify({"success": False, "error": "No Android device connected"}), 400
            log_to_fsr_logs(f"[RASP] Pulling {package_name} from {serial}")
            apk_paths = _pull_apk_set(package_name, serial)
            if not apk_paths:
                return jsonify({"success": False, "error": "Failed to pull APK from device"}), 400
            apk_path = apk_paths[0]
            downloaded = True
        else:
            if "apkFile" not in request.files or not request.files["apkFile"].filename:
                return jsonify({"success": False, "error": "Upload an APK or select an installed package"}), 400
            f = request.files["apkFile"]
            if not f.filename.endswith(".apk"):
                return jsonify({"success": False, "error": "Only .apk files are supported"}), 400
            apk_path = _save_upload(f)
            apk_paths = [apk_path]
            # the upload name is not the app id: run needs the real package to attach
            package_name = _package_from_apk(apk_path) or ""

        log_to_fsr_logs(f"[RASP] Decoding {apk_path}")
        _decode_apk(apk_path, decoded, verbose=verbose)

        # keep base + split copies inside the analysis dir for later stages
        apk_copy, split_copies = _stage_apk_set(apk_paths, adir)
        if (downloaded or _is_upload_path(apk_path)) and os.path.exists(apk_path) and apk_copy != apk_path:
            os.remove(apk_path)
        _cleanup_pulled_sources(apk_paths, apk_copy, split_copies)

        findings = _scan_smali(decoded)
        active, weak = _classify(findings)
        layers = active
        libs = _extract_native_libs(
            analysis_id, apk_copy, abi=abi, extra_apks=split_copies
        )

        analysis = {
            "id": analysis_id,
            "target": package_name or os.path.basename(apk_path),
            "package": package_name or None,
            "apk_path": apk_copy,
            "apk_paths": [apk_copy] + split_copies,
            "split_apks": split_copies,
            "abi": abi,
            "decoded_dir": decoded,
            "findings": findings,
            "layers": layers,
            "weak_layers": weak,
            "native_libs": [os.path.basename(l) for l in libs],
            "created_at": time.time(),
        }
        mcp_info = None
        use_mcp = request.form.get("use_mcp", "false").lower() in ("true", "1", "yes")
        if use_mcp:
            from fsr import rasp_deep

            deep = rasp_deep.deep_analyze(analysis, engine="deep", abi=abi)
            _merge_deep_layers(analysis, deep)
            mcp_info = enrich_analysis(analysis, timeout=120, use_mcp=True)
            _merge_mcp_layers(analysis, mcp_info)
            findings = analysis.get("findings") or findings
            layers = analysis.get("layers") or layers
            weak = analysis.get("weak_layers") or weak
            analysis["findings"] = findings
            analysis["layers"] = layers
            analysis["weak_layers"] = weak
        plan = _write_dynamic_script(analysis, mode="default")
        _save_analysis(analysis)
        ssl_findings = findings.get("SSL Pinning") or {}

        return jsonify(
            {
                "success": True,
                "analysis_id": analysis_id,
                "target": analysis["target"],
                "package": analysis["package"],
                "apk_path": os.path.basename(apk_copy),
                "findings": findings,
                "detected_layers": layers,
                "weak_layers": weak,
                "recommended_scripts": _recommended_scripts(layers),
                "hook_plan": plan,
                "native_libs": analysis["native_libs"],
                "decoded_classes": _count_smali(decoded),
                "ssl_pinning": {
                    "detected": "SSL Pinning" in (layers or []),
                    "count": ssl_findings.get("count", 0),
                    "indicators": ssl_findings.get("indicators", []),
                    "pins": ((analysis.get("deep") or {}).get("ssl") or {}).get("pins") or [],
                    "pinned_domains": ((analysis.get("deep") or {}).get("ssl") or {}).get("pinned_domains") or [],
                },
                "deep": _deep_public(analysis) if use_mcp else None,
                "mcp": None if mcp_info is None else {
                    "used": bool(mcp_info.get("used")),
                    "engines": mcp_info.get("engines") or [],
                    "layers": sorted((mcp_info.get("layers") or {}).keys()),
                },
                "engines": {"rea": _rea_available(), "ghidra": _ghidra_available(), **mcp_engine_status()},
                "preflight": _preflight(package_name or None),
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


# ---------------------------------------------------------------- autonomous pipeline
def _apk_abis(apk_path, extra_apks=None):
    """Return ABIs that actually contain .so files inside the APK (set)."""
    import zipfile

    apk_paths = []
    for p in [apk_path] + list(extra_apks or []):
        if p and os.path.exists(p) and p not in apk_paths:
            apk_paths.append(p)
    if not apk_paths:
        return []
    abis = set()
    for source in apk_paths:
        try:
            with zipfile.ZipFile(source) as zf:
                for member in zf.namelist():
                    parts = member.split("/")
                    if len(parts) >= 3 and parts[0] == "lib" and member.endswith(".so"):
                        abis.add(parts[1])
        except Exception:
            continue
    ordered = [a for a in NATIVE_ABIS if a in abis]
    ordered.extend(sorted(abis - set(NATIVE_ABIS)))
    return ordered


def _collect_strings(obj, out=None, limit=4000):
    if out is None:
        out = []
    if len(out) >= limit:
        return out
    if isinstance(obj, str):
        text = obj.strip()
        if text:
            out.append(text[:300])
    elif isinstance(obj, dict):
        for value in obj.values():
            _collect_strings(value, out, limit)
    elif isinstance(obj, list):
        for item in obj:
            _collect_strings(item, out, limit)
    return out


def _decoded_text_lines(analysis, limit_chars=400000):
    """Collect decoded manifest/resources text already extracted in stage 2."""
    decoded = analysis.get("decoded_dir") or ""
    if not decoded or not os.path.isdir(decoded):
        return []
    chunks = []
    total = 0
    candidates = [os.path.join(decoded, "AndroidManifest.xml")]
    res_dir = os.path.join(decoded, "res")
    if os.path.isdir(res_dir):
        for root, _dirs, files in os.walk(res_dir):
            for fname in files:
                if fname == "strings.xml" or fname.endswith(".xml"):
                    candidates.append(os.path.join(root, fname))
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read(200000)
        except OSError:
            continue
        chunks.append(text)
        total += len(text)
        if total >= limit_chars:
            break
    return chunks


def _rea_apk_analysis(analysis):
    """REA APK-level analysis for APKs without native libraries (DEX/manifest evidence)."""
    result = {"engine": "rea", "available": _rea_available(), "libraries": [], "notes": []}
    if not result["available"]:
        result["notes"].append("REA not available on this host (needs Node + rea-agents)")
        return result
    apk = analysis.get("apk_path")
    if not apk or not os.path.exists(apk):
        result["notes"].append("APK path not available")
        return result

    info = {
        "path": os.path.basename(apk),
        "entries": 0,
        "dex_files": 0,
        "native_abis": [],
        "has_manifest": False,
        "signing_schemes": [],
    }
    texts = []
    paths = set()
    ok, data, err = _rea_call(
        ["inspect-artifact", apk, "--json", "--filter-output", "normalized_result"], timeout=120
    )
    if ok and isinstance(data, dict):
        subject = (data.get("normalized_result") or {}).get("subject") or {}
        info["format"] = subject.get("root_format")

        def walk(obj):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if key in ("logical_path", "path", "name") and isinstance(value, str) and value:
                        paths.add(value)
                    walk(value)
            elif isinstance(obj, list):
                for item in obj:
                    walk(item)

        walk(data)
        info["entries"] = len(paths)
        info["dex_files"] = sum(1 for p in paths if p.endswith(".dex"))
        info["has_manifest"] = any(p.endswith("AndroidManifest.xml") for p in paths)
        info["native_abis"] = sorted(
            {m.group(1) for p in paths for m in [re.match(r"lib/([^/]+)/", p)] if m}
        )
        for p in paths:
            low = p.lower()
            if low.endswith("libflutter.so"):
                texts.append("libflutter.so Flutter native TLS")
            if low.endswith("network_security_config.xml"):
                texts.append("network_security_config pin-set")
        texts.extend(_collect_strings(data, limit=1200))
        result["notes"].append(
            f"REA APK inspect: {info['entries']} entries, {info['dex_files']} dex, "
            f"native ABIs: {', '.join(info['native_abis']) or 'none'}"
        )
    else:
        result["notes"].append(f"REA inspect-artifact failed: {err or 'unknown error'}")

    ok, data, err = _rea_call(["inspect-apk-signature", apk, "--json"], timeout=60)
    if ok and isinstance(data, dict):
        nr = data.get("normalized_result") or {}
        schemes = nr.get("schemes") or nr.get("signing_schemes") or []
        if isinstance(schemes, list):
            info["signing_schemes"] = [str(s) for s in schemes[:6]]
        texts.extend(_collect_strings(data, limit=400))
        result["notes"].append("REA APK signature inspected")
    elif err:
        result["notes"].append(f"REA signature inspect unavailable: {err[:180]}")

    manifest_lines = _decoded_text_lines(analysis)
    if manifest_lines:
        texts.extend(manifest_lines)
        result["notes"].append("REA APK-level scan: decoded manifest/resources included")
    if os.environ.get("REA_JADX_MCP_JAR"):
        result["notes"].append("REA JADX provider detected (inspect-android-package available)")

    result["apk_analysis"] = info
    try:
        result["layers"] = _indicator_matches(texts, RASP_INDICATORS)
    except Exception as exc:
        result["notes"].append(f"indicator mapping failed: {exc}")
    return result


def _craft_apk_summary(analysis):
    """Craft Anything APK-level analysis (manifest/resources/DEX metadata + evidence)."""
    apk = analysis.get("apk_path")
    if not apk or not os.path.exists(apk):
        return None
    raw = craft_package_analysis(apk, timeout=120)
    return {
        "engine": "craft-anything",
        "available": raw.get("available", False),
        "ok": bool(raw.get("ok")),
        "package": raw.get("package"),
        "layers": raw.get("layers") or {},
        "evidence": (raw.get("evidence") or [])[:12],
        "notes": raw.get("notes") or [],
        "error": raw.get("error"),
    }


def _merge_analysis_layers(*layer_maps):
    merged = _merge_engine_layers(*layer_maps)
    return merged


def _rea_full_analysis(analysis, libs):
    native = _rea_native_analysis(libs) if libs else {
        "engine": "rea", "available": _rea_available(), "libraries": [], "notes": []
    }
    apk_res = _rea_apk_analysis(analysis)
    merged_layers = _merge_engine_layers(native.get("layers"), apk_res.get("layers"))
    native["layers"] = merged_layers
    native["apk_analysis"] = apk_res.get("apk_analysis")
    native["notes"] = (native.get("notes") or []) + (apk_res.get("notes") or [])
    native["available"] = bool(native.get("available") or apk_res.get("available"))
    return native


def _craft_full_analysis(analysis, libs):
    result = {"engine": "craft-anything", "available": bool(toolchain.find_craft_cli()),
              "libraries": [], "notes": []}
    layers = {}
    if libs:
        native = craft_native_analysis(libs)
        result["libraries"] = native.get("libraries") or []
        result["notes"].extend(native.get("notes") or [])
        layers = native.get("layers") or {}
    apk_summary = _craft_apk_summary(analysis)
    if apk_summary:
        merged = _merge_engine_layers(layers, apk_summary.get("layers"))
        for layer, entry in merged.items():
            # keep evidence from both sources for UI/console
            pass
        layers = merged
        result["apk_analysis"] = apk_summary
        result["notes"].extend(apk_summary.get("notes") or [])
        if apk_summary.get("error"):
            result["notes"].append(f"Craft APK analysis error: {str(apk_summary['error'])[:300]}")
        elif apk_summary.get("ok"):
            result["notes"].append(
                "Craft Anything APK analysis: package=" + str(apk_summary.get("package") or "unknown")
            )
        result["available"] = bool(result["available"] or apk_summary.get("available"))
    result["layers"] = layers
    return result


def _do_native(analysis, engine="native", abi=None):
    """Shared native + APK-level analysis step (route + pipeline).

    REA / Craft also run at APK level when the APK has no ``.so`` for the
    requested ABI (manifest/resources/DEX evidence), so analysis never stops at
    "No native libs".
    """
    requested_abi = (abi or analysis.get("abi") or "arm64-v8a").strip()
    abi = requested_abi
    apk_path = analysis.get("apk_path")
    apk_paths = list(analysis.get("apk_paths") or [])
    extra_apks = [p for p in apk_paths if p and p != apk_path]
    available_abis = _apk_abis(apk_path, extra_apks=extra_apks)
    libs = _extract_native_libs(analysis["id"], apk_path, abi=abi, extra_apks=extra_apks)
    notes = []
    if not libs and available_abis:
        for candidate in available_abis:
            if candidate == abi:
                continue
            libs = _extract_native_libs(
                analysis["id"], apk_path, abi=candidate, extra_apks=extra_apks
            )
            if libs:
                abi = candidate
                notes.append(
                    f"No native libs for {requested_abi}; using {candidate} "
                    f"(available ABIs: {', '.join(available_abis)})"
                )
                break
    if not libs:
        notes.append(
            f"No native libs for {requested_abi} "
            f"(available ABIs: {', '.join(available_abis) or 'none'})"
        )

    if engine == "rea":
        result = _rea_full_analysis(analysis, libs)
        result["notes"] = notes + (result.get("notes") or [])
    elif engine == "ghidra":
        if libs:
            result = _ghidra_native_analysis(libs)
        else:
            result = {
                "engine": "ghidra",
                "available": _ghidra_available(),
                "layers": {},
                "libraries": [],
                "notes": ["Ghidra native analysis needs native .so libraries"],
            }
        result["notes"] = notes + (result.get("notes") or [])
    elif engine in ("craft", "craft-anything"):
        result = _craft_full_analysis(analysis, libs)
        result["notes"] = notes + (result.get("notes") or [])
    elif engine in ("rea+craft", "smart"):
        from fsr import rasp_deep

        rea_res = _rea_full_analysis(analysis, libs)
        craft_res = _craft_full_analysis(analysis, libs)
        deep = rasp_deep.deep_analyze(analysis, engine="deep", abi=abi)
        analysis["deep"] = deep
        deep_layers = {
            layer: {"indicators": entry.get("indicators") or []}
            for layer, entry in (deep.get("layers") or {}).items()
        }
        merged = _merge_engine_layers(
            rea_res.get("layers"), craft_res.get("layers"), deep_layers
        )
        result = {
            "engine": engine,
            "available": rea_res.get("available") or craft_res.get("available"),
            "layers": merged,
            "rea": rea_res,
            "craft_anything": craft_res,
            "deep": rasp_deep.deep_public(deep),
            "notes": notes + (rea_res.get("notes") or []) + (craft_res.get("notes") or []) + (deep.get("notes") or []),
        }
    elif engine == "both":
        rea_res = _rea_full_analysis(analysis, libs)
        ghidra_res = _ghidra_native_analysis(libs) if libs else {
            "engine": "ghidra", "available": _ghidra_available(), "layers": {},
            "libraries": [], "notes": ["Ghidra native analysis needs native .so libraries"],
        }
        merged = _merge_engine_layers(rea_res.get("layers"), ghidra_res.get("layers"))
        result = {
            "engine": "both",
            "available": rea_res.get("available") or ghidra_res.get("available"),
            "layers": merged,
            "rea": rea_res,
            "ghidra": ghidra_res,
            "notes": notes + (rea_res.get("notes") or []) + (ghidra_res.get("notes") or []),
        }
    elif engine == "deep":
        from fsr import rasp_deep

        deep = rasp_deep.deep_analyze(analysis, engine="deep", abi=abi)
        deep_layers = {
            layer: {"indicators": entry.get("indicators") or []}
            for layer, entry in (deep.get("layers") or {}).items()
        }
        analysis["deep"] = deep
        result = {
            "engine": "deep",
            "available": bool(deep.get("engines")),
            "layers": deep_layers,
            "libraries": [os.path.basename(l) for l in libs],
            "deep": rasp_deep.deep_public(deep),
            "notes": notes + [
                f"Deep analysis: engines={', '.join(deep.get('engines') or []) or 'none'}, "
                f"targets={len(deep.get('targets') or [])}"
            ] + (deep.get("notes") or []),
        }
        if deep.get("error"):
            result["notes"].append(f"Deep analysis error: {deep['error']}")
    elif engine in ("all", "mcp"):
        from fsr import rasp_deep

        rea_res = _rea_full_analysis(analysis, libs)
        ghidra_res = _ghidra_native_analysis(libs) if libs else {
            "engine": "ghidra", "available": _ghidra_available(), "layers": {},
            "libraries": [], "notes": ["Ghidra native analysis needs native .so libraries"],
        }
        craft_res = _craft_full_analysis(analysis, libs)
        deep = rasp_deep.deep_analyze(analysis, engine="deep", abi=abi)
        analysis["deep"] = deep
        deep_layers = {
            layer: {"indicators": entry.get("indicators") or []}
            for layer, entry in (deep.get("layers") or {}).items()
        }
        merged = _merge_engine_layers(
            rea_res.get("layers"), ghidra_res.get("layers"), craft_res.get("layers"), deep_layers
        )
        result = {
            "engine": engine,
            "available": (
                rea_res.get("available")
                or ghidra_res.get("available")
                or craft_res.get("available")
            ),
            "layers": merged,
            "rea": rea_res,
            "ghidra": ghidra_res,
            "craft_anything": craft_res,
            "deep": rasp_deep.deep_public(deep),
            "notes": (
                notes
                + (rea_res.get("notes") or [])
                + (ghidra_res.get("notes") or [])
                + (craft_res.get("notes") or [])
                + (deep.get("notes") or [])
            ),
        }
    else:
        result = {
            "engine": "native",
            "available": True,
            "layers": _native_keyword_scan(libs) if libs else {},
            "libraries": [os.path.basename(l) for l in libs],
            "notes": notes + (
                ["Offline string scan - no disassembler provider required"]
                if libs else ["Offline native scan skipped: no native libraries"]
            ),
        }

    result["success"] = True
    result["abi"] = abi
    result["requested_abi"] = requested_abi
    result["libraries"] = result.get("libraries") or [os.path.basename(l) for l in libs]
    deep_full = analysis.get("deep")
    old_layers = set(analysis.get("layers") or [])
    deep_added = []
    if isinstance(deep_full, dict) and deep_full.get("layers"):
        deep_added = _merge_deep_layers(analysis, deep_full)
    analysis["native_analysis"] = {"engine": engine, "result": result, "at": time.time()}
    merged = _merge_engine_layers(analysis.get("findings"), result.get("layers"))
    result["combined_layers"] = merged
    weak_set = set(analysis.get("weak_layers") or [])
    new_layers = sorted(
        ((set(merged) | set(deep_added)) - old_layers) - weak_set
    )
    if new_layers:
        analysis["layers"] = sorted(set(analysis.get("layers") or []) | set(new_layers))
        result["new_layers"] = new_layers
        log_to_fsr_logs(f"[RASP] native analysis added layers: {', '.join(new_layers)}")
    _save_analysis(analysis)
    return result


def _deep_public(analysis):
    from fsr import rasp_deep

    return rasp_deep.deep_public(analysis.get("deep"))


def _merge_deep_layers(analysis, deep):
    """Fold deep REA/Craft/Ghidra/artifact evidence into findings + layers."""
    if not isinstance(deep, dict):
        return []
    layers = deep.get("layers") or {}
    findings = analysis.setdefault("findings", {})
    for layer, data in layers.items():
        entry = findings.setdefault(layer, {"count": 0, "indicators": set(), "files": [], "evidence": []})
        if isinstance(entry.get("indicators"), list):
            entry["indicators"] = set(entry["indicators"])
        for ind in data.get("indicators") or []:
            entry["indicators"].add(ind)
        entry["indicators"] = sorted(entry["indicators"])
        entry["count"] = max(entry.get("count", 0), len(entry.get("indicators") or []))
        entry.setdefault("deep_evidence", [])
        for ev in data.get("evidence") or []:
            if len(entry["deep_evidence"]) < 12 and ev not in entry["deep_evidence"]:
                entry["deep_evidence"].append(ev)
        entry.setdefault("mcp_evidence", [])
        for ev in data.get("evidence") or []:
            if len(entry["mcp_evidence"]) < 8 and ev not in entry["mcp_evidence"]:
                entry["mcp_evidence"].append(ev)
        entry.setdefault("evidence", [])
        entry.setdefault("files", [])
        entry["score"] = max(entry.get("score", 0), _layer_score(layer, entry))
    active, weak = _classify(findings)
    old_layers = set(analysis.get("layers") or [])
    analysis["layers"] = active
    analysis["weak_layers"] = weak
    analysis["deep"] = deep
    return sorted(set(active) - old_layers)


def _merge_mcp_layers(analysis, mcp_info):
    """Fold Craft/Web evidence from enrich_analysis into the analysis layers."""
    layers = mcp_info.get("layers") or {}
    if not layers:
        return []
    findings = analysis.setdefault("findings", {})
    for layer, data in layers.items():
        entry = findings.setdefault(layer, {"count": 0, "indicators": set(), "files": [], "evidence": []})
        if isinstance(entry.get("indicators"), list):
            entry["indicators"] = set(entry["indicators"])
        for ind in data.get("indicators") or []:
            entry["indicators"].add(ind)
        entry["indicators"] = sorted(entry["indicators"])
        entry["count"] = max(entry.get("count", 0), len(entry.get("indicators") or []))
        entry.setdefault("mcp_evidence", [])
        for ev in data.get("evidence") or []:
            if len(entry["mcp_evidence"]) < 8 and ev not in entry["mcp_evidence"]:
                entry["mcp_evidence"].append(ev)
        entry.setdefault("evidence", [])
        entry.setdefault("files", [])
        entry["score"] = max(entry.get("score", 0), _layer_score(layer, entry))
    active, weak = _classify(findings)
    old_layers = set(analysis.get("layers") or [])
    analysis["layers"] = active
    analysis["weak_layers"] = weak
    return sorted(set(active) - old_layers)


def _do_build(analysis, scripts, dynamic_mode="default"):
    built = _build_bypass(analysis, scripts, dynamic_mode=dynamic_mode)
    if not built.get("success"):
        return built
    coverage = _coverage(analysis, built["scripts"])
    analysis["bypass"] = {
        "scripts": built["scripts"],
        "bundle_path": built["bundle_path"],
        "bundle_name": built["bundle_name"],
        "coverage": coverage,
        "dynamic_mode": dynamic_mode,
        "dynamic": analysis.get("dynamic") or {},
        "at": time.time(),
    }
    _save_analysis(analysis)
    return {**built, "coverage": coverage}


def _self_verify(analysis, first_run, package, attempts=2, wait_seconds=6, trigger=None):
    """Autonomous repair when a run fails gate verification.

    Order of remedies: dynamic hook plan, minimal safe dynamic plan, reversed
    order, single-script isolation, then a fresh AI match with gap hooks.
    """
    report = (first_run or {}).get("report") or {}
    if _gate_verdict(analysis, first_run, package).get("passed"):
        return first_run, []
    steps = []
    scripts = list((analysis.get("bypass") or {}).get("scripts") or [])

    rank = {"crashed": 0, "failed": 1, "degraded": 2, "ok": 3}
    best_run, best_verdict = first_run, report.get("verdict", "failed")

    def consider(run, detail):
        nonlocal best_run, best_verdict
        rep = (run or {}).get("report") or {}
        v = rep.get("verdict", "failed")
        gate = _gate_verdict(analysis, run, package)
        detail["verdict"] = v
        detail["gate_passed"] = bool(gate.get("passed"))
        detail["reason"] = gate.get("reason")
        steps.append(detail)
        if rank.get(v, 0) > rank.get(best_verdict, 0) or (
            v == best_verdict and gate.get("passed") and not _gate_verdict(analysis, best_run, package).get("passed")
        ):
            best_run, best_verdict = run, v
        return bool(gate.get("passed"))

    # 0a) static bundle failed/crashed -> switch to the dynamic hook plan
    dyn = analysis.get("dynamic") or {}
    has_dynamic = DYNAMIC_SCRIPT in scripts or (
        dyn.get("script_name") and dyn.get("script_name") in scripts
    )
    if not has_dynamic and analysis.get("layers"):
        cand = [DYNAMIC_SCRIPT]
        built = _do_build(analysis, cand, dynamic_mode="default")
        if built.get("success"):
            run = _execute_bundle(analysis, package, include_gaps=True, wait_seconds=wait_seconds,
                                  post_check=True, trigger=trigger)
            if consider(run, {
                "remedy": "dynamic_hook_plan",
                "scripts": cand,
                "modules": [m.get("id") for m in (analysis.get("dynamic") or {}).get("modules") or []],
            }):
                run["self_verify"] = steps
                return run, steps
        scripts = list((analysis.get("bypass") or {}).get("scripts") or [])
        dyn = analysis.get("dynamic") or {}

    # 0b) minimal dynamic bundle: baseline hooks only (drops optional hooks)
    original_mode = dyn.get("mode") or "default"
    if original_mode != "minimal" and (DYNAMIC_SCRIPT in scripts or not scripts):
        minimal_scripts = [DYNAMIC_SCRIPT]
        built = _do_build(analysis, minimal_scripts, dynamic_mode="minimal")
        if built.get("success"):
            run = _execute_bundle(analysis, package, include_gaps=True, wait_seconds=wait_seconds,
                                  post_check=True, trigger=trigger)
            if consider(run, {
                "remedy": "dynamic_minimal",
                "scripts": minimal_scripts,
                "modules": [m.get("id") for m in (analysis.get("dynamic") or {}).get("modules") or []],
            }):
                run["self_verify"] = steps
                return run, steps
        # restore the default dynamic bundle for any further attempts
        _do_build(analysis, scripts or _pick_scripts(analysis), dynamic_mode="default")

    # 1) reversed order (cheap, no LLM)
    if report.get("verdict") == "crashed" and len(scripts) > 1:
        reversed_scripts = list(reversed(scripts))
        built = _do_build(analysis, reversed_scripts)
        if built.get("success"):
            run = _execute_bundle(analysis, package, include_gaps=True, wait_seconds=wait_seconds,
                                  post_check=True, trigger=trigger)
            if consider(run, {"remedy": "reverse_script_order", "order": reversed_scripts}):
                run["self_verify"] = steps
                return run, steps

    # 2) one script at a time: isolate the script that crashes
    if report.get("verdict") == "crashed" and len(scripts) > 1:
        for name in scripts:
            built = _do_build(analysis, [name])
            if not built.get("success"):
                continue
            run = _execute_bundle(analysis, package, include_gaps=True, wait_seconds=wait_seconds,
                                  post_check=True, trigger=trigger)
            if consider(run, {"remedy": "single_script", "scripts": [name]}):
                run["self_verify"] = steps
                return run, steps

    # 3) last resort: new AI match with fresh gap hooks
    if not (analysis.get("match") or {}).get("gaps"):
        best_run["self_verify"] = steps
        return best_run, steps
    for i in range(attempts):
        analysis["match"] = {k: v for k, v in (analysis.get("match") or {}).items() if k != "ai"}
        re_match = _do_match(analysis, (analysis.get("bypass") or {}).get("scripts") or [])
        detail = {
            "remedy": "rematch",
            "ai_verdict": (re_match.get("ai") or {}).get("verdict"),
            "degraded": bool(re_match.get("degraded")),
            "gap": (re_match.get("gap_script") or {}).get("name"),
        }
        run = _execute_bundle(analysis, package, include_gaps=True, wait_seconds=wait_seconds,
                              post_check=True, trigger=trigger)
        if consider(run, detail):
            run["self_verify"] = steps
            return run, steps
    best_run["self_verify"] = steps
    return best_run, steps


def _run_pipeline(package=None, apk_path=None, engine="native", abi="arm64-v8a", scripts=None, do_run=True, wait_seconds=6, trigger=None, include_ssl=True, use_mcp=True, web_targets=None, dynamic_mode="default"):
    """End-to-end RASP+SSL triage: acquire -> detect -> analyze -> bypass -> match -> run."""
    with _RUN_LOCK:
        return _run_pipeline_locked(
            package, apk_path, engine, abi, scripts, do_run, wait_seconds,
            trigger=trigger, include_ssl=include_ssl, use_mcp=use_mcp,
            web_targets=web_targets, dynamic_mode=dynamic_mode,
        )


def _run_pipeline_locked(package=None, apk_path=None, engine="native", abi="arm64-v8a", scripts=None, do_run=True, wait_seconds=6, trigger=None, include_ssl=True, use_mcp=True, web_targets=None, dynamic_mode="default"):
    """Pipeline body; caller holds `_RUN_LOCK`."""
    steps = []

    def step(name, status, **extra):
        entry = {"step": name, "status": status, "at": time.time()}
        entry.update(extra)
        steps.append(entry)
        log_to_fsr_logs(f"[RASP] pipeline {name}: {status}")
        return entry

    # 1+2 acquire + detect
    analysis_id = _run_id()
    adir = _analysis_dir(analysis_id)
    decoded = _decode_dir(analysis_id)
    downloaded = False
    apk_paths = []
    try:
        if package:
            serial = _device_serial_for(package)
            if not serial:
                return {"success": False, "error": "No Android device connected", "steps": steps}
            apk_paths = _pull_apk_set(package, serial)
            if not apk_paths:
                return {"success": False, "error": "Failed to pull APK from device", "steps": steps}
            apk_path = apk_paths[0]
            downloaded = True
        elif apk_path:
            apk_paths = [apk_path]
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": "APK not available", "steps": steps}
        _decode_apk(apk_path, decoded)
    except Exception as exc:
        step("detect", "failed", error=str(exc))
        return {"success": False, "error": str(exc), "steps": steps}

    apk_copy, split_copies = _stage_apk_set(apk_paths, adir)
    if (downloaded or _is_upload_path(apk_path)) and os.path.exists(apk_path) and apk_copy != apk_path:
        os.remove(apk_path)
    _cleanup_pulled_sources(apk_paths, apk_copy, split_copies)

    if not package:
        package = _package_from_apk(apk_copy) or ""

    findings = _scan_smali(decoded)
    active, weak = _classify(findings)
    if not include_ssl:
        active = [l for l in active if l != "SSL Pinning"]
        weak = [l for l in weak if l != "SSL Pinning"]
    libs = _extract_native_libs(
        analysis_id, apk_copy, abi=abi, extra_apks=split_copies
    )
    analysis = {
        "id": analysis_id,
        "target": package or os.path.basename(apk_copy),
        "package": package or None,
        "apk_path": apk_copy,
        "apk_paths": [apk_copy] + split_copies,
        "split_apks": split_copies,
        "abi": abi,
        "decoded_dir": decoded,
        "findings": findings,
        "layers": active,
        "weak_layers": weak,
        "native_libs": [os.path.basename(l) for l in libs],
        "created_at": time.time(),
        "pipeline": True,
        "steps": steps,
    }
    _save_analysis(analysis)
    step("detect", "ok", layers=active, weak_layers=weak, classes=_count_smali(decoded))

    # 3 analyze (REA / Ghidra / Craft) - REA & Craft also run APK-level when no .so
    engine_key = (engine or "native").strip().lower()
    can_analyze_apk = engine_key in (
        "rea", "craft", "craft-anything", "rea+craft", "smart", "all", "mcp", "both", "deep"
    )
    if libs or can_analyze_apk:
        native = _do_native(analysis, engine=engine, abi=abi)
        deep_res = native.get("deep")
        if deep_res:
            _merge_deep_layers(analysis, analysis.get("deep") or {})
        step(
            "analyze",
            "ok",
            engine=engine,
            abi=native.get("abi"),
            libraries=len(native.get("libraries") or []),
            layers=list((native.get("layers") or {}).keys()),
            new=native.get("new_layers"),
        )
    else:
        step("analyze", "skipped", reason="no native libraries")

    # 3b MCP enrichment (Craft Anything APK evidence + optional Lightpanda web targets)
    mcp_info = enrich_analysis(analysis, web_targets=web_targets, timeout=120, use_mcp=use_mcp)
    added_mcp = _merge_mcp_layers(analysis, mcp_info) if use_mcp else []
    step(
        "mcp",
        "ok" if mcp_info.get("used") else "skipped",
        engines=mcp_info.get("engines") or [],
        layers=added_mcp,
        notes=mcp_info.get("notes") or [],
    )
    _save_analysis(analysis)

    if not include_ssl:
        analysis["layers"] = [l for l in (analysis.get("layers") or []) if l != "SSL Pinning"]

    # 4 build
    chosen = list(scripts or _pick_scripts(analysis))
    built = _do_build(analysis, chosen, dynamic_mode=dynamic_mode)
    if not built.get("success"):
        step("bypass", "failed", error=built.get("error"))
        return {"success": False, "analysis_id": analysis_id, "error": built.get("error"), "steps": steps}
    step(
        "bypass",
        "ok",
        scripts=built.get("scripts"),
        coverage=built.get("coverage"),
        dynamic_modules=[m.get("id") for m in (analysis.get("dynamic") or {}).get("modules") or []],
    )

    # 5 match
    matched = _do_match(analysis, built.get("scripts"))
    step(
        "match",
        "degraded" if matched.get("degraded") else "ok",
        verdict=(matched.get("ai") or {}).get("verdict"),
        gap=(matched.get("gap_script") or {}).get("name"),
    )

    _, weak = _classify(analysis.get("findings") or {})
    if not include_ssl:
        weak = [l for l in weak if l != "SSL Pinning"]
    ssl_findings = (analysis.get("findings") or {}).get("SSL Pinning") or {}
    ssl_scripts = [
        name for name in (built.get("scripts") or [])
        if name in LAYER_SCRIPT_MAP.get("SSL Pinning", [])
    ]
    if any("SSL Pinning" in (m.get("layers") or []) for m in ((analysis.get("dynamic") or {}).get("modules") or [])):
        ssl_scripts = ["dynamic"] + ssl_scripts
    result = {
        "success": True,
        "analysis_id": analysis_id,
        "package": package,
        "layers": analysis.get("layers"),
        "weak_layers": weak,
        "scripts": built.get("scripts"),
        "hook_plan": {
            "mode": (analysis.get("dynamic") or {}).get("mode") or "default",
            "modules": (analysis.get("dynamic") or {}).get("modules") or [],
            "script": (analysis.get("dynamic") or {}).get("script_name"),
        },
        "coverage": matched.get("coverage"),
        "ai": matched.get("ai"),
        "degraded": bool(matched.get("degraded")),
        "gap_script": (matched.get("gap_script") or {}).get("name"),
        "mcp": {
            "used": bool(mcp_info.get("used")),
            "engines": mcp_info.get("engines") or [],
            "layers": sorted((mcp_info.get("layers") or {}).keys()),
            "notes": mcp_info.get("notes") or [],
        },
        "ssl_pinning": {
            "detected": "SSL Pinning" in (analysis.get("layers") or []),
            "scripts": ssl_scripts,
            "count": ssl_findings.get("count", 0),
            "indicators": ssl_findings.get("indicators", []),
            "pins": ((analysis.get("deep") or {}).get("ssl") or {}).get("pins") or [],
            "pinned_domains": ((analysis.get("deep") or {}).get("ssl") or {}).get("pinned_domains") or [],
        },
        "deep": _deep_public(analysis),
        "steps": steps,
    }

    if not do_run:
        analysis["steps"] = steps
        result["gate"] = _gate_verdict(analysis, {}, package)
        _save_analysis(analysis)
        result["run"] = None
        return result

    pre = _preflight(package)
    result["preflight"] = pre
    if not pre["ready"]:
        step("run", "blocked", errors=pre["errors"])
        analysis["steps"] = steps
        gate = _gate_verdict(analysis, {}, package)
        gate["reason"] = "preflight blocked: " + "; ".join(pre["errors"])
        analysis["gate"] = gate
        _save_analysis(analysis)
        result["gate"] = gate
        result["run"] = {"success": False, "error": "; ".join(pre["errors"]), "preflight": pre}
        return result

    run = _execute_bundle(analysis, package, include_gaps=True, wait_seconds=wait_seconds, post_check=True, trigger=trigger)
    step("run", (run.get("report") or {}).get("verdict", "unknown"), included_gaps=run.get("included_gaps"))
    pending_gate = _gate_verdict(analysis, run, package)
    if not pending_gate.get("passed"):
        run, verify_steps = _self_verify(analysis, run, package, wait_seconds=wait_seconds, trigger=trigger)
        if verify_steps:
            step("self_verify", (run.get("report") or {}).get("verdict", "unknown"), attempts=len(verify_steps))
    gate = _gate_verdict(analysis, run, package)
    passed = bool(gate.get("passed"))
    gate["traffic_capture"] = {"ready": passed, "auto_start": passed}
    analysis["gate"] = gate
    if run and isinstance(run, dict):
        run["gate"] = gate
    step("gate", gate.get("status", "failed"), passed=gate.get("passed"), hooks=gate.get("hooks"),
         hits=gate.get("hits"), evidence=gate.get("evidence_level"))
    result["gate"] = gate
    result["passed"] = bool(gate.get("passed"))
    result["run"] = run
    result["steps"] = steps
    analysis["steps"] = steps
    _save_analysis(analysis)
    return result


@app.route("/rasp/auto", methods=["POST"])
def rasp_auto():
    """One-shot autonomous run. JSON body: package/apk upload, engine, abi, scripts, do_run."""
    return _handle_rasp_auto(force_ssl=False)


@app.route("/rasp/auto-ssl", methods=["POST"])
def rasp_auto_ssl():
    """One-shot RASP + auto SSL-pinning bypass (auto includes SSL Pinning layer + scripts)."""
    return _handle_rasp_auto(force_ssl=True)


def _handle_rasp_auto(force_ssl=False):
    try:
        payload = request.get_json(silent=True) or {}
        package = (payload.get("package") or request.form.get("package_name") or "").strip()
        engine = (payload.get("engine") or request.form.get("engine") or "native").strip()
        abi = (payload.get("abi") or request.form.get("abi") or "arm64-v8a").strip()
        scripts = payload.get("scripts")
        do_run_raw = payload.get("do_run", request.form.get("do_run", True))
        do_run = str(do_run_raw).lower() not in ("false", "0", "no")
        wait_seconds = int(payload.get("wait_seconds", request.form.get("wait_seconds", 6)))
        dynamic_mode = (payload.get("dynamic_mode") or request.form.get("dynamic_mode") or "default").strip()
        if dynamic_mode not in ("default", "minimal"):
            dynamic_mode = "default"
        trigger = payload.get("trigger") if isinstance(payload.get("trigger"), dict) else None
        if trigger is None and request.form.get("trigger"):
            try:
                parsed_trigger = json.loads(request.form.get("trigger"))
                if isinstance(parsed_trigger, dict):
                    trigger = parsed_trigger
            except Exception:
                trigger = None
        include_ssl_raw = payload.get("include_ssl", request.form.get("include_ssl", True))
        include_ssl = force_ssl or str(include_ssl_raw).lower() not in ("false", "0", "no")
        use_mcp_raw = payload.get("use_mcp", request.form.get("use_mcp", True))
        use_mcp = str(use_mcp_raw).lower() not in ("false", "0", "no")
        web_targets = payload.get("web_targets")
        if web_targets is None and request.form.get("web_targets"):
            try:
                web_targets = json.loads(request.form.get("web_targets"))
            except Exception:
                web_targets = None
        if isinstance(web_targets, str):
            web_targets = [web_targets]
        if not isinstance(web_targets, list):
            web_targets = None
        apk_path = None

        if "apkFile" in request.files and request.files["apkFile"].filename:
            f = request.files["apkFile"]
            if not f.filename.endswith(".apk"):
                return jsonify({"success": False, "error": "Only .apk files are supported"}), 400
            apk_path = _save_upload(f)
        elif not package:
            return jsonify({"success": False, "error": "Provide a package name or an APK upload"}), 400

        result = _run_pipeline(
            package=package or None,
            apk_path=apk_path,
            engine=engine,
            abi=abi,
            scripts=scripts,
            do_run=do_run,
            wait_seconds=wait_seconds,
            trigger=trigger,
            include_ssl=include_ssl,
            use_mcp=use_mcp,
            web_targets=web_targets,
            dynamic_mode=dynamic_mode,
        )
        # Optional automatic proxy + live traffic capture right after a passed gate.
        if (
            result.get("success")
            and result.get("passed")
            and payload.get("auto_capture", request.form.get("auto_capture", "true"))
            not in (False, "false", "0", "no", "False")
        ):
            try:
                aid = result.get("analysis_id")
                analysis = _get_analysis(aid) if aid else None
                if analysis is not None:
                    capture = _start_live_capture(
                        analysis, package,
                        include_gaps=True,
                        wait_seconds=min(8, max(2, wait_seconds)),
                        auto_start=False,
                        scope=payload.get("scope"),
                    )
                    result["capture"] = capture
                    result["live_capture"] = bool(capture.get("success"))
                    result["capture_task_id"] = (capture.get("task") or {}).get("id")
                    analysis["last_capture"] = {
                        "success": bool(capture.get("success")),
                        "task_id": (capture.get("task") or {}).get("id"),
                        "error": capture.get("error"),
                        "at": time.time(),
                    }
                    _save_analysis(analysis)
            except Exception as exc:
                log_to_fsr_logs(f"[RASP] pipeline auto capture failed: {exc}")
                result["capture"] = {"success": False, "error": str(exc)}
        status = 200 if result.get("success") else 500
        return jsonify(result), status
    except Exception as exc:
        log_to_fsr_logs(f"[RASP] pipeline failed: {exc}")
        return jsonify({"success": False, "error": str(exc)}), 500


@app.route("/rasp/analyses", methods=["GET"])
def rasp_analyses():
    """List persisted analyses so the UI can resume after a reload."""
    return jsonify({"success": True, "analyses": _list_analyses()})


def _list_analyses():
    items = []
    for name in os.listdir(RASP_DIR) if os.path.isdir(RASP_DIR) else []:
        path = os.path.join(RASP_DIR, name, "analysis.json")
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            continue
        gate = data.get("gate") if isinstance(data.get("gate"), dict) else None
        if not gate:
            gate = ((data.get("last_run") or {}).get("gate")
                    if isinstance((data.get("last_run") or {}).get("gate"), dict) else {})
        session = data.get("capture_session") if isinstance(data.get("capture_session"), dict) else {}
        items.append(
            {
                "id": data.get("id") or name,
                "target": data.get("target"),
                "package": data.get("package"),
                "device": data.get("device"),
                "layers": data.get("layers") or [],
                "weak_layers": data.get("weak_layers") or [],
                "created_at": data.get("created_at"),
                "has_bundle": bool((data.get("bypass") or {}).get("bundle_path")),
                "verdict": ((data.get("match") or {}).get("ai") or {}).get("verdict"),
                "gap": (data.get("match") or {}).get("gaps"),
                "last_run": (data.get("last_run") or {}).get("report"),
                "pipeline": bool(data.get("pipeline")),
                "steps": [(s.get("step"), s.get("status")) for s in (data.get("steps") or [])],
                # gate/capture summary: lets the Live Capture page render from disk only
                # (no /api/frida/* or /frida-server-status probe needed)
                "gate": {
                    key: gate.get(key) for key in (
                        "passed", "status", "reason", "evidence_level", "hooks", "hits",
                        "layers_expected", "layers_missing", "analysis_id",
                    )
                } if gate else None,
                "capture": {
                    "session": bool(session),
                    "script": session.get("script"),
                    "task_id": session.get("task_id"),
                    "stopped_at": session.get("stopped_at"),
                },
                "last_capture": data.get("last_capture") if isinstance(data.get("last_capture"), dict) else None,
                "dexprotector": data.get("dexprotector") or ((data.get("deep") or {}).get("dexprotector")),
            }
        )
    items.sort(key=lambda i: i.get("created_at") or 0, reverse=True)
    return items[:40]


@app.route("/rasp/analyses/<analysis_id>", methods=["GET"])
def rasp_analysis_state(analysis_id):
    """Full stored state for one analysis (resume in the UI)."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404
    return jsonify(
        {
            "success": True,
            "analysis": analysis,
            "recommended_scripts": _recommended_scripts(analysis.get("layers")),
            "deep": _deep_public(analysis),
            "preflight": _preflight(analysis.get("package") or analysis.get("target")),
        }
    )


def _analysis_size(analysis_id):
    total = 0
    root = os.path.join(RASP_DIR, analysis_id)
    for base, _dirs, files in os.walk(root):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(base, f))
            except Exception:
                pass
    return total


@app.route("/rasp/analyses/<analysis_id>", methods=["DELETE"])
def rasp_analysis_delete(analysis_id):
    """Delete a stored analysis (decoded smali, artifacts, APK copy)."""
    if "/" in analysis_id or "\\" in analysis_id or not _valid_analysis_id(analysis_id):
        return jsonify({"success": False, "error": "Invalid analysis id"}), 400
    path = os.path.join(RASP_DIR, analysis_id)
    if not os.path.isdir(path):
        return jsonify({"success": False, "error": "Unknown analysis"}), 404
    with _LOCK:
        _ANALYSES.pop(analysis_id, None)
    freed = _analysis_size(analysis_id)
    shutil.rmtree(path, ignore_errors=True)
    log_to_fsr_logs(f"[RASP] deleted analysis {analysis_id} ({freed // (1024 * 1024)} MB)")
    return jsonify({"success": True, "id": analysis_id, "freed_bytes": freed})


@app.route("/rasp/analyses/prune", methods=["POST"])
def rasp_analyses_prune():
    """Keep the newest N analyses, delete the rest. JSON: {keep: 5, max_age_hours: 72}."""
    payload = request.get_json(silent=True) or {}
    keep = max(1, int(payload.get("keep", 5)))
    max_age = float(payload.get("max_age_hours", 72)) * 3600
    items = _list_analyses()
    now = time.time()
    removed = []
    freed = 0
    for i, item in enumerate(items):
        aid = item["id"]
        if not _valid_analysis_id(aid) or aid in (".", ".."):
            continue
        too_old = max_age > 0 and (now - (item.get("created_at") or 0)) > max_age
        if i < keep and not too_old:
            continue
        size = _analysis_size(aid)
        shutil.rmtree(os.path.join(RASP_DIR, aid), ignore_errors=True)
        with _LOCK:
            _ANALYSES.pop(aid, None)
        removed.append(aid)
        freed += size
    # orphan directories (partial runs / older versions) have no analysis.json and
    # are invisible to _list_analyses, so sweep them by age as well
    known = {item["id"] for item in items}
    for name in os.listdir(RASP_DIR) if os.path.isdir(RASP_DIR) else []:
        p = os.path.join(RASP_DIR, name)
        if name in known or not os.path.isdir(p) or not _valid_analysis_id(name):
            continue
        try:
            age = now - os.path.getmtime(p)
        except Exception:
            continue
        if age > 3600:  # leave fresh in-progress dirs alone
            size = _analysis_size(name)
            shutil.rmtree(p, ignore_errors=True)
            with _LOCK:
                _ANALYSES.pop(name, None)
            removed.append(name)
            freed += size
    _prune_run_files(max_age=0)
    log_to_fsr_logs(f"[RASP] pruned {len(removed)} analyses, freed {freed // (1024 * 1024)} MB")
    return jsonify(
        {
            "success": True,
            "removed": removed,
            "freed_bytes": freed,
            "remaining": len(_list_analyses()),
            "run_files_cleaned": True,
        }
    )


@app.route("/rasp/analyze/<analysis_id>/native", methods=["POST"])
def rasp_native_analysis(analysis_id):
    """Stage 3: run the selected analysis engine against native libraries."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis. Run the scan again."}), 404
    payload = request.get_json(silent=True) or {}
    engine = (payload.get("engine") or "native").strip()
    abi = (payload.get("abi") or analysis.get("abi") or "arm64-v8a").strip()
    result = _do_native(analysis, engine=engine, abi=abi)
    if payload.get("use_mcp", True):
        if not result.get("deep"):
            from fsr import rasp_deep

            deep = rasp_deep.deep_analyze(analysis, engine=engine, abi=abi)
            added_deep = _merge_deep_layers(analysis, deep)
            result["deep"] = rasp_deep.deep_public(deep)
            result["new_layers"] = sorted(set(result.get("new_layers") or []) | set(added_deep))
        mcp_info = enrich_analysis(
            analysis,
            web_targets=payload.get("web_targets"),
            timeout=int(payload.get("timeout") or 120),
            use_mcp=True,
        )
        added = _merge_mcp_layers(analysis, mcp_info)
        _save_analysis(analysis)
        result["mcp"] = {
            "used": bool(mcp_info.get("used")),
            "engines": mcp_info.get("engines") or [],
            "layers": sorted((mcp_info.get("layers") or {}).keys()),
            "added_layers": added,
            "notes": mcp_info.get("notes") or [],
        }
        result["new_layers"] = sorted(set(result.get("new_layers") or []) | set(added))
    return jsonify(result)


def _merge_engine_layers(*layer_maps):
    merged = {}
    for maps in layer_maps:
        for layer, data in (maps or {}).items():
            entry = merged.setdefault(layer, {"indicators": set(), "sources": []})
            for ind in data.get("indicators") or []:
                entry["indicators"].add(ind)
            for src in ("rea", "ghidra", "craft"):
                if src not in entry["sources"]:
                    entry["sources"].append(src)
    for layer, entry in merged.items():
        entry["indicators"] = sorted(entry["indicators"])
    return merged


@app.route("/rasp/analyze/<analysis_id>/hook-plan", methods=["GET", "POST"])
def rasp_hook_plan(analysis_id):
    """Preview the dynamic hook plan/modules for an analysis without running."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404
    mode = (request.args.get("mode") or (request.get_json(silent=True) or {}).get("mode") or "default").strip()
    if mode not in ("default", "minimal"):
        mode = "default"
    return jsonify({"success": True, "hook_plan": _hook_plan_preview(analysis, mode=mode)})


@app.route("/rasp/analyze/<analysis_id>/bypass", methods=["POST"])
def rasp_build_bypass(analysis_id):
    """Stage 4: combine the selected bypass scripts and compute coverage."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404

    payload = request.get_json(silent=True) or {}
    scripts = payload.get("scripts") or []
    dynamic_mode = payload.get("dynamic_mode") or "default"
    if payload.get("dynamic", True) and DYNAMIC_SCRIPT not in scripts:
        scripts = [DYNAMIC_SCRIPT] + list(scripts)
    built = _do_build(analysis, scripts, dynamic_mode=dynamic_mode)
    if not built.get("success"):
        return jsonify(built), 400
    built["dynamic"] = analysis.get("dynamic") or None
    built["hook_plan"] = (analysis.get("dynamic") or {}).get("modules") or []
    return jsonify(built)


def _do_match(analysis, scripts):
    """Match logic shared by the /match route and the autonomous pipeline."""
    scripts = list(scripts or [])
    coverage = _coverage(analysis, scripts)
    cache_key = _ai_cache_key(analysis, scripts)
    cached = _ai_cache_get(analysis, cache_key)
    if cached:
        gaps = _materialize_gap_hooks(analysis, cached)
        analysis["match"] = {"ai": cached, "gaps": gaps and gaps["name"], "at": time.time()}
        _save_analysis(analysis)
        return {
            "success": True,
            "cached": True,
            "coverage": coverage,
            "ai": cached,
            "gap_script": gaps,
            "scripts": scripts,
        }

    engine_notes = {
        "native_analysis": (analysis.get("native_analysis") or {}).get("engine"),
        "native_layers": ((analysis.get("native_analysis") or {}).get("result") or {}).get("layers") or {},
        "native_libs": analysis.get("native_libs") or [],
    }
    ai = _ai_match(analysis, scripts, coverage, engine_notes)
    if not ai.get("success"):
        fallback = _matrix_verdict(coverage)
        analysis["match"] = {"ai": fallback, "degraded": True, "at": time.time()}
        _save_analysis(analysis)
        return {
            "success": True,
            "degraded": True,
            "error": ai.get("error"),
            "coverage": coverage,
            "ai": fallback,
            "gap_script": None,
            "scripts": scripts,
        }

    _ai_cache_put(analysis, cache_key, ai)
    gaps = _materialize_gap_hooks(analysis, ai)
    analysis["match"] = {"ai": ai, "gaps": gaps and gaps["name"], "at": time.time()}
    _save_analysis(analysis)
    return {
        "success": True,
        "coverage": coverage,
        "ai": ai,
        "gap_script": gaps,
        "scripts": scripts,
    }


@app.route("/rasp/analyze/<analysis_id>/match", methods=["POST"])
def rasp_ai_match(analysis_id):
    """Stage 5: AI cross-check between detected layers and the loaded hooks."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404

    payload = request.get_json(silent=True) or {}
    scripts = payload.get("scripts") or (analysis.get("bypass") or {}).get("scripts") or []
    return jsonify(_do_match(analysis, scripts))


RUNTIME_MARKERS = (
    "[RASP-BUNDLE]",
    "[RASP-GAP]",
    "failed:",
    "Error:",
    "ReferenceError",
    "TypeError",
    "Script died",
    "not found",
    "unable to",
)


def _parse_bypass_markers(lines):
    """Parse the [RASP-BYPASS] evidence contract emitted by rasp-bypass.js."""
    hook_lines, hit_lines, skip_lines = [], [], []
    seen_hooks, seen_hits = set(), set()
    layers_hooked, layers_hit = set(), set()
    summary = None
    for raw in lines or []:
        line = str(raw or "")
        if "[RASP-BYPASS]" not in line:
            continue
        m = re.search(r"\[RASP-BYPASS\] hook\s+(.+?)\s+::\s+(.+)$", line)
        if m:
            text = line[m.start():][:240]
            layers_hooked.add(m.group(1).strip())
            if text not in seen_hooks:
                seen_hooks.add(text)
                hook_lines.append(text)
            continue
        m = re.search(r"\[RASP-BYPASS\] hit\s+(.+?)\s+::\s+(.+)$", line)
        if m:
            text = line[m.start():][:240]
            layers_hit.add(m.group(1).strip())
            if text not in seen_hits:
                seen_hits.add(text)
                hit_lines.append(text)
            continue
        m = re.search(r"\[RASP-BYPASS\] skip\s+(.+?)\s+::\s+(.+)$", line)
        if m:
            skip_lines.append(line[m.start():][:240])
            continue
        m = re.search(r"\[RASP-BYPASS\] summary hooks=(\d+)\s+skips=(\d+)\s+hits=(\d+)(?:\s+layers=([^\s]*))?(?:\s+hitlayers=([^\s]*))?", line)
        if m:
            summary = {"hooks": int(m.group(1)), "skips": int(m.group(2)), "hits": int(m.group(3))}
            for l in (m.group(4) or "").split(","):
                if "=" in l:
                    layers_hooked.add(l.split("=", 1)[0].strip())
            for l in (m.group(5) or "").split(","):
                if "=" in l:
                    layers_hit.add(l.split("=", 1)[0].strip())
    # summary snapshots are emitted early; lines observed later may exceed the last snapshot
    hooks = max(summary["hooks"] if summary else 0, len(hook_lines))
    skips = max(summary["skips"] if summary else 0, len(skip_lines))
    hits = max(summary["hits"] if summary else 0, len(hit_lines))
    return {
        "present": bool(hook_lines or hit_lines or skip_lines or summary),
        "hook_lines": hook_lines[:40],
        "hit_lines": hit_lines[:40],
        "skip_lines": skip_lines[:20],
        "hooks": hooks,
        "hits": hits,
        "skips": skips,
        "layers_hooked": sorted(layers_hooked),
        "layers_hit": sorted(layers_hit),
        "summary": bool(summary),
    }

def _runtime_report(lines):
    """Classify a frida console capture so the pipeline knows whether hooks loaded."""
    text = "\n".join(lines or [])
    ok_markers = [l for l in (lines or []) if "[RASP-BUNDLE]" in l or "[RASP-GAP]" in l]
    crash = [l for l in (lines or []) if re.search(r"Process crashed|SIGSEGV|Fatal signal|SIGABRT|SIGILL|SIGBUS", l)]
    # [RASP-BYPASS] skip lines are expected optional-hook misses, not bundle failures
    scannable = [l for l in (lines or []) if "[RASP-BYPASS] skip" not in l]
    failed = [l for l in scannable if re.search(r"failed:|Script died|ReferenceError|TypeError|not found|unable to", l)]
    errors = crash + failed
    attached = bool(re.search(r"Spawned|Attaching|Resumed|Loaded|frida|Process", text, re.I))
    if crash:
        verdict = "crashed"
    elif ok_markers and not errors:
        verdict = "ok"
    elif ok_markers:
        verdict = "degraded"
    else:
        verdict = "failed"
    return {
        "loaded": bool(ok_markers),
        "crashed": bool(crash),
        "errors": errors[:12],
        "ok_lines": ok_markers[:12],
        "attached": attached,
        "verdict": verdict,
        "bypass": _parse_bypass_markers(lines),
    }

def _gate_verdict(analysis, run, package=None):
    """Turn a runtime capture into a verified gate decision for mobile pentest.

    passed == True only when the bundle loaded without crash/errors, at least one
    bypass hook is installed (when the script emits [RASP-BYPASS] markers), every
    detected RASP layer has hook/hit evidence, and the target stayed alive after
    launch. The gate is the single source of truth for continuing to traffic capture.
    """
    analysis = analysis or {}
    run = run or {}
    layers = list(analysis.get("layers") or [])
    lines = []
    for key in ("early_output", "recent_output", "output"):
        for l in run.get(key) or []:
            if l not in lines:
                lines.append(l)
    report = run.get("report") or (_runtime_report(lines) if lines else {})
    verdict = report.get("verdict") or "unknown"
    crashed = bool(report.get("crashed")) or verdict == "crashed"
    errors = list(report.get("errors") or [])[:12]
    bp = report.get("bypass") if isinstance(report.get("bypass"), dict) and report.get("bypass", {}).get("present") else None
    if bp is None:
        bp = _parse_bypass_markers(lines)
    if not bp.get("present") and run.get("bypass"):
        bp = run.get("bypass")
    hooks, hits, skips = int(bp.get("hooks") or 0), int(bp.get("hits") or 0), int(bp.get("skips") or 0)
    layers_hooked = set(bp.get("layers_hooked") or [])
    layers_hit = set(bp.get("layers_hit") or [])
    markers_present = bool(bp.get("present"))
    missing = [l for l in layers if markers_present and l not in layers_hooked and l not in layers_hit]

    post = run.get("post_launch") if isinstance(run.get("post_launch"), dict) else {}
    alive = post.get("alive") if "alive" in post else None
    crash_log = list(post.get("crash_lines") or [])[:8]

    reasons = []
    if not report:
        reasons.append("no runtime report")
    if crashed:
        reasons.append("app or Frida session crashed")
    elif verdict != "ok":
        reasons.append(f"runtime verdict is {verdict}")
    if errors:
        reasons.append("runtime errors: " + " | ".join(str(e)[:120] for e in errors[:3]))
    if markers_present and hooks < 1 and hits < 1:
        reasons.append("no bypass hook evidence ([RASP-BYPASS] hook/hit = 0)")
    if layers and not markers_present:
        reasons.append("bundle emitted no [RASP-BYPASS] evidence markers for detected layers")
    if missing:
        reasons.append("detected layer(s) without hook/hit evidence: " + ", ".join(missing))
    if crash_log:
        reasons.append("target crash lines in logcat: " + crash_log[0][:160])
    if alive is False:
        reasons.append("target process is not alive after bypass launch")
    passed = not reasons and verdict == "ok"

    if hits > 0:
        level = "runtime-hits"
    elif hooks > 0:
        level = "runtime-hooks"
    elif report.get("loaded"):
        level = "load-only"
    else:
        level = "none"
    if passed and hits > 0:
        reason = f"verified: {hooks} hook(s) installed, {hits} runtime check hit(s), 0 crash"
    elif passed:
        reason = f"armed: {hooks} hook(s) installed, no crash; no app check triggered yet"
    else:
        reason = "; ".join(reasons)

    pkg = package or analysis.get("package") or analysis.get("target")
    return {
        "passed": bool(passed),
        "status": "passed" if passed else "failed",
        "verdict": verdict,
        "evidence_level": level,
        "reason": reason,
        "analysis_id": analysis.get("id"),
        "package": pkg,
        "layers_expected": layers,
        "layers_hooked": sorted(layers_hooked),
        "layers_hit": sorted(layers_hit),
        "layers_missing": missing,
        "hooks": hooks,
        "hits": hits,
        "skips": skips,
        "proof": (bp.get("hit_lines") or [])[:16] + (bp.get("hook_lines") or [])[:8],
        "errors": (list(report.get("errors") or []) + crash_log)[:12],
        "post_launch": post or None,
        "next": "mobile_pentest" if passed else None,
        "traffic_capture": {"ready": bool(passed), "auto_start": bool(passed)},
        "at": time.time(),
    }


def _prune_run_files(max_age=300):
    """Drop stale rasp_run_*.js scratch copies (the runner reads them at spawn)."""
    now = time.time()
    try:
        names = os.listdir(TMP_DIR)
    except Exception:
        return 0
    removed = 0
    for n in names:
        if not (n.startswith("rasp_run_") and n.endswith(".js")):
            continue
        p = os.path.join(TMP_DIR, n)
        try:
            if now - os.path.getmtime(p) > max_age:
                os.remove(p)
                removed += 1
        except Exception:
            pass
    return removed


def _absorb_output(captured, buf):
    """Append new lines from the runner's sliding 100-line tail buffer.

    The runner keeps only the last 100 lines, so once the stream is longer than
    that, ``captured`` is no longer a prefix of ``buf``. Find the largest suffix
    of ``captured`` that matches a prefix of ``buf``; if the stream already
    rolled past it, resume right after the last captured line inside ``buf``.
    """
    if not buf:
        return
    top = min(len(captured), len(buf))
    overlap = 0
    for k in range(top, 0, -1):
        if captured[-k:] == buf[:k]:
            overlap = k
            break
    if overlap:
        captured.extend(buf[overlap:])
        return
    if not captured:
        captured.extend(buf)
        return
    last = captured[-1]
    for j in range(len(buf) - 1, -1, -1):
        if buf[j] == last:
            captured.extend(buf[j + 1:])
            return
    captured.extend(buf)


def _adb_shell_raw(serial, command, timeout=8):
    if not serial:
        return ""
    try:
        out = subprocess.run(["adb", "-s", serial, "shell", command], capture_output=True, text=True, timeout=timeout)
        return out.stdout or ""
    except Exception:
        return ""

def _run_trigger(serial, trigger):
    """Run an optional UI trigger while the bypassed app is alive (tap/swipe/key/text).

    When Android MCP is enabled, selector-based triggers (``click_text``,
    ``click_resource_id``, ``press``, ``type``, ``wait_for_text``, ``snapshot``)
    are dispatched to the Android MCP server (with an ADB fallback where one
    exists). ``tap``/``swipe``/``keyevent``/``text`` stay on the fast ADB path.
    """
    if not serial or not isinstance(trigger, dict):
        return None
    mcp_action = (trigger.get("action") or "").strip().lower()
    has_steps = isinstance(trigger.get("steps"), list)
    if mcp_ready("android-mcp") and (has_steps or mcp_action in (
        "click_text", "click_selector", "click_resource_id", "click_description",
        "press", "wait_for_text", "snapshot", "ui_dump", "type_mcp",
    )):
        mcp_result = android_trigger_actions(trigger)
        if mcp_result is not None:
            return {"via": "android-mcp", "results": mcp_result}

    if has_steps:
        out = []
        for step in trigger["steps"]:
            if isinstance(step, dict):
                out.append(_run_trigger(serial, step))
        return {"via": "adb", "results": out}

    try:
        delay = float(trigger.get("delay") or 0)
    except Exception:
        delay = 0.0
    if delay > 0:
        time.sleep(min(delay, 5.0))
    action = mcp_action
    if action == "tap":
        return _adb_shell_raw(serial, f"input tap {int(trigger.get('x') or 0)} {int(trigger.get('y') or 0)}")
    if action == "swipe":
        return _adb_shell_raw(
            serial,
            f"input swipe {int(trigger.get('x1') or 0)} {int(trigger.get('y1') or 0)} "
            f"{int(trigger.get('x2') or 0)} {int(trigger.get('y2') or 0)} {int(trigger.get('ms') or 300)}",
        )
    if action == "keyevent":
        key = re.sub(r"[^A-Za-z0-9_]", "", str(trigger.get("key") or ""))[:40]
        return _adb_shell_raw(serial, f"input keyevent {key}") if key else None
    if action == "text":
        text = str(trigger.get("text") or "")[:80].replace(" ", "%s")
        text = re.sub(r"[^A-Za-z0-9_.\-%s]", "", text)
        return _adb_shell_raw(serial, f"input text {text}") if text else None
    if action == "type_mcp":
        # explicit Android MCP typing fallback when MCP is enabled
        mcp_result = android_trigger_actions(trigger)
        if mcp_result is not None:
            return {"via": "android-mcp", "results": mcp_result}
    return None

def _post_launch_verify(serial, package):
    """Confirm the target process is still alive and look for crash lines in logcat."""
    out = {"checked": False, "alive": None, "pids": [], "crash_lines": [], "device": serial}
    if not serial or not package:
        return out
    out["checked"] = True
    pids_raw = _adb_shell_raw(serial, f"pidof {package}", timeout=6).strip()
    pids = [p for p in pids_raw.split() if p.isdigit()]
    out["pids"] = pids
    out["alive"] = bool(pids)
    log = _adb_shell_raw(serial, "logcat -d -t 250", timeout=10)
    crash_rx = re.compile(r"FATAL EXCEPTION|Fatal signal|SIGSEGV|SIGABRT|SIGILL|SIGBUS|has died", re.I)
    lines = log.splitlines()
    hits = []
    for i, line in enumerate(lines):
        if not crash_rx.search(line):
            continue
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if package and package not in line and package not in nxt:
            continue
        hits.append(line[:240])
        if nxt and package in nxt:
            hits.append(nxt[:240])
    out["crash_lines"] = hits[-8:]
    return out

def _execute_bundle(analysis, package, include_gaps=True, wait_seconds=6, post_check=False, trigger=None):
    """Write the bundle (+gap hooks) and run it, returning captured output."""
    bypass = analysis.get("bypass") or {}
    bundle_path = bypass.get("bundle_path")
    if not bundle_path or not os.path.exists(bundle_path):
        return {"success": False, "error": "Build the bypass bundle first"}

    content = open(bundle_path, "r", encoding="utf-8", errors="ignore").read()
    gap_name = (analysis.get("match") or {}).get("gaps")
    included = False
    if include_gaps and gap_name:
        gap_path = os.path.join(_artifact_dir(analysis["id"]), gap_name)
        if os.path.exists(gap_path):
            content += "\n\n" + open(gap_path, "r", encoding="utf-8", errors="ignore").read()
            included = True

    ok, js_error = _validate_js_syntax(content, "run bundle")
    if not ok:
        return {"success": False, "error": js_error}

    import hashlib
    from fsr import runner, state

    _prune_run_files()
    name = "rasp_run_" + hashlib.sha256(content.encode()).hexdigest()[:16] + ".js"
    run_path = os.path.join(TMP_DIR, name)
    with open(run_path, "w", encoding="utf-8") as f:
        f.write(content)

    post = {"checked": False, "alive": None, "pids": [], "crash_lines": []}
    with _RUN_LOCK:
        # never kill a session owned by the Script Runner / agent; only replace our own
        if state.process_running():
            if state.process_owner in (None, "rasp", "pentest"):
                state.stop_process(owner=state.process_owner, force=True)
                time.sleep(0.4)
            else:
                return {"success": False, "error": f"A {state.process_owner or 'UI'} Frida session is running; stop it first"}

        # pin the device for the duration of this run (restored afterwards)
        prev_device = getattr(state, "selected_device_id", None)
        serial = _device_serial_for(package)
        if serial:
            state.selected_device_id = serial
        try:
            state.rasp_output_buffer.clear()
            socketio.start_background_task(runner.run_frida_with_socketio, run_path, package, "", "rasp")
            # poll the private buffer so we can keep the FIRST lines too: a native crash
            # dump is longer than the runner's 100-line ring and the trigger line is early
            deadline = time.time() + max(1, min(20, int(wait_seconds)))
            captured = []
            trigger_at = time.time() + min(2.0, max(0.6, wait_seconds * 0.35))
            triggered = False
            trigger_result = None
            while time.time() < deadline:
                time.sleep(0.25)
                _absorb_output(captured, list(state.rasp_output_buffer or []))
                if trigger and not triggered and time.time() >= trigger_at:
                    triggered = True
                    try:
                        trigger_result = _run_trigger(serial, trigger)
                    except Exception as exc:
                        trigger_result = {"error": str(exc)}
                if captured and state.process is not None and state.process.poll() is not None:
                    break
            _absorb_output(captured, list(state.rasp_output_buffer or []))
            if post_check:
                post = _post_launch_verify(serial, package)
        finally:
            state.selected_device_id = prev_device
            # the run was captured; free the device so the Script Runner works again
            state.stop_process(owner="rasp", force=True)
    early = captured[:40]
    recent = captured[-60:]
    running = False  # the process is terminated after capture; device is free again
    report = _runtime_report(captured)
    analysis["last_run"] = {
        "package": package,
        "script": name,
        "run_path": run_path,
        "included_gaps": included,
        "running": running,
        "output": recent,
        "early_output": early,
        "report": report,
        "post_launch": post if post.get("checked") else None,
        "trigger": trigger_result,
        "at": time.time(),
    }
    analysis.setdefault("history", [])
    if len(analysis["history"]) >= 10:
        analysis["history"] = analysis["history"][-9:]
    analysis["history"].append({
        "script": name, "package": package, "verdict": report.get("verdict"),
        "hooks": (report.get("bypass") or {}).get("hooks"), "hits": (report.get("bypass") or {}).get("hits"),
        "post_alive": post.get("alive") if post.get("checked") else None, "at": time.time(),
    })
    _save_analysis(analysis)
    gate_run = {**analysis["last_run"], "report": report, "post_launch": post if post.get("checked") else None}
    return {
        "success": True,
        "package": package,
        "script": name,
        "included_gaps": included,
        "running": running,
        "recent_output": recent,
        "early_output": early,
        "report": report,
        "post_launch": post if post.get("checked") else None,
        "trigger": trigger_result,
        "gate": _gate_verdict(analysis, gate_run, package),
        "message": "RASP bundle executed; output captured and the device was released",
    }


def _start_live_capture(analysis, package=None, include_gaps=True, wait_seconds=4, auto_start=False, scope=None):
    """Start (or reuse) proxy + persistent bypass + traffic capture for a passed gate."""
    from fsr import state as fsr_state

    aid = analysis.get("id")
    sess = _BYPASS_SESSIONS.get(aid) or {}
    task_id = sess.get("task_id")
    if task_id and fsr_state.process_running() and fsr_state.process_owner == "pentest":
        from fsr import pentest_graph as graph
        task = graph.get_task(task_id)
        return {
            "success": True,
            "reused": True,
            "task": task,
            "session": {k: v for k, v in sess.items() if k not in ("output", "run_path")},
            "capture": {"proxy": sess.get("proxy") or {}, "ca": sess.get("ca") or {}},
        }
    from fsr import pentest_routes as pentest_routes

    data = {
        "analysis_id": analysis.get("id"),
        "package": package or analysis.get("package") or analysis.get("target") or "",
        "traffic": True,
        "rasp_bypass": True,
        "include_gaps": include_gaps,
        "wait_seconds": wait_seconds,
        "auto_start": bool(auto_start),
        "approval_mode": "auto",
    }
    if scope:
        data["scope"] = scope
    response = pentest_routes._pentest_from_rasp_impl(data)
    status = 200
    if isinstance(response, tuple):
        response, status = response[0], response[1]
    payload = response.get_json(silent=True) if hasattr(response, "get_json") else response
    if not isinstance(payload, dict):
        return {"success": False, "error": "capture bridge returned an invalid response"}
    if not payload.get("success"):
        payload.setdefault("status", status)
    return payload


@app.route("/rasp/analyze/<analysis_id>/capture", methods=["POST"])
def rasp_auto_capture(analysis_id):
    """Start live traffic capture (proxy + CA + persistent bypass) after a passed gate."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404
    payload = request.get_json(silent=True) or {}
    package = (payload.get("package") or analysis.get("package") or analysis.get("target") or "").strip()
    gate = analysis.get("gate") or {}
    if not gate.get("passed") and not payload.get("force"):
        return jsonify({
            "success": False,
            "error": "RASP bypass gate belum lulus: " + (gate.get("reason") or "jalankan bypass dan verifikasi dulu"),
            "gate": gate,
        }), 409
    res = _start_live_capture(
        analysis, package,
        include_gaps=bool(payload.get("include_gaps", True)),
        wait_seconds=int(payload.get("wait_seconds", 4)),
        auto_start=bool(payload.get("auto_start", False)),
        scope=payload.get("scope"),
    )
    return jsonify(res), (200 if res.get("success") else 422)


@app.route("/rasp/analyze/<analysis_id>/traffic", methods=["GET"])
def rasp_capture_traffic(analysis_id):
    """Return recorded traffic for the analysis' live capture session."""
    from fsr import pentest_graph as graph

    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404
    sess = _BYPASS_SESSIONS.get(analysis_id) or analysis.get("capture_session") or {}
    task_id = sess.get("task_id")
    if not task_id:
        return jsonify({"success": True, "task_id": None, "summary": {}, "traffic": []})
    summary = graph.traffic_summary(task_id)
    rows = graph.list_traffic(task_id=task_id, limit=int(request.args.get("limit", 80)))
    for r in rows:
        r.pop("req_body", None)
        r.pop("resp_body", None)
    return jsonify({
        "success": True,
        "task_id": task_id,
        "summary": summary,
        "traffic": rows,
        "session": {k: v for k, v in sess.items() if k not in ("output", "run_path")},
    })


@app.route("/rasp/analyze/<analysis_id>/dynamic-plan", methods=["GET"])
def rasp_dynamic_plan(analysis_id):
    """Return the last generated dynamic hook plan (useful for debugging)."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404
    return jsonify({"success": True, "dynamic": analysis.get("dynamic") or None,
                    "hook_plan": _hook_plan_preview(analysis)})


@app.route("/rasp/analyze/<analysis_id>/run", methods=["POST"])
def rasp_run(analysis_id):
    """Run the built bundle (plus AI gap hooks) against the target on device."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404

    payload = request.get_json(silent=True) or {}
    package = (payload.get("package") or analysis.get("package") or analysis.get("target") or "").strip()
    include_gaps = bool(payload.get("include_gaps", True))
    wait_seconds = int(payload.get("wait_seconds", 6))
    trigger = payload.get("trigger") if isinstance(payload.get("trigger"), dict) else None
    if not package:
        return jsonify({"success": False, "error": "package is required"}), 400

    pre = _preflight(package)
    if not pre["ready"]:
        return jsonify({"success": False, "error": "; ".join(pre["errors"]), "preflight": pre}), 400

    result = _execute_bundle(analysis, package, include_gaps=include_gaps, wait_seconds=wait_seconds,
                             post_check=True, trigger=trigger)
    if not result.get("success"):
        return jsonify(result), 400
    gate = result.get("gate") or _gate_verdict(analysis, result, package)
    gate["traffic_capture"] = {"ready": bool(gate.get("passed")), "auto_start": bool(gate.get("passed"))}
    analysis["gate"] = gate
    result["gate"] = gate
    result["passed"] = bool(gate.get("passed"))
    result["preflight"] = pre
    _save_analysis(analysis)
    if result["passed"] and payload.get("auto_capture", True):
        try:
            capture = _start_live_capture(
                analysis, package,
                include_gaps=include_gaps,
                wait_seconds=min(8, max(2, wait_seconds)),
                auto_start=False,
                scope=payload.get("scope"),
            )
            result["capture"] = capture
            gate["traffic_capture"] = {
                "ready": True,
                "auto_start": True,
                "task_id": (capture.get("task") or {}).get("id"),
                "proxy": (capture.get("capture") or {}).get("proxy"),
                "ca": (capture.get("capture") or {}).get("ca"),
                "live": bool(capture.get("success")),
                "error": capture.get("error"),
            }
            analysis["gate"] = gate
            analysis["last_capture"] = {
                "task_id": (capture.get("task") or {}).get("id"),
                "success": bool(capture.get("success")),
                "error": capture.get("error"),
                "at": time.time(),
            }
            _save_analysis(analysis)
        except Exception as exc:
            log_to_fsr_logs(f"[RASP] auto capture failed: {exc}")
            result["capture"] = {"success": False, "error": str(exc)}
    return jsonify(result)


@app.route("/rasp/analyze/<analysis_id>/file", methods=["GET"])
def rasp_file(analysis_id):
    """Read a generated artifact (bundle / gap script) for preview or hand-off."""
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return jsonify({"success": False, "error": "Unknown analysis"}), 404
    which = request.args.get("which") or "bundle"
    if which not in ("bundle", "gap", "dynamic"):
        return jsonify({"success": False, "error": "Invalid artifact selector"}), 400
    if which == "gap":
        gap_name = (analysis.get("match") or {}).get("gaps")
        path = os.path.join(_artifact_dir(analysis_id), gap_name) if gap_name else None
    elif which == "dynamic":
        path = (analysis.get("dynamic") or {}).get("script_path")
    else:
        path = (analysis.get("bypass") or {}).get("bundle_path")
    if not path or not os.path.exists(path):
        return jsonify({"success": False, "error": "Artifact not generated yet"}), 404
    content = open(path, "r", encoding="utf-8", errors="ignore").read()
    return jsonify({"success": True, "path": path, "name": os.path.basename(path), "content": content})


@app.route("/rasp/stop", methods=["POST"])
def rasp_stop():
    """Stop the currently running RASP frida process only (never a user/agent session)."""
    from fsr import state

    was_running = state.process_owner == "rasp" and state.process_running()
    if was_running:
        state.stop_process(owner="rasp", force=True)
    return jsonify({"success": True, "was_running": was_running})


# ---------------------------------------------------------------- live bypass + traffic capture

_BYPASS_SESSIONS = {}


def _bundle_for_persistent_run(analysis, include_gaps=True):
    """Same content as `_execute_bundle` (bundle + optional gap hooks), node-syntax-checked."""
    bypass = analysis.get("bypass") or {}
    bundle_path = bypass.get("bundle_path")
    if not bundle_path or not os.path.exists(bundle_path):
        return None, None, "Build the bypass bundle first"
    content = open(bundle_path, "r", encoding="utf-8", errors="ignore").read()
    gap_name = (analysis.get("match") or {}).get("gaps")
    included = False
    if include_gaps and gap_name:
        gap_path = os.path.join(_artifact_dir(analysis["id"]), gap_name)
        if os.path.exists(gap_path):
            content += "\n\n" + open(gap_path, "r", encoding="utf-8", errors="ignore").read()
            included = True
    ok, js_error = _validate_js_syntax(content, "persistent bundle")
    if not ok:
        return None, None, js_error
    import hashlib
    name = "rasp_live_" + hashlib.sha256(content.encode()).hexdigest()[:16] + ".js"
    run_path = os.path.join(TMP_DIR, name)
    with open(run_path, "w", encoding="utf-8") as f:
        f.write(content)
    return run_path, included, None


def _start_persistent_bypass(analysis, package, include_gaps=True, wait_seconds=4):
    """Keep the bypassed app alive for traffic capture; requires a passed gate."""
    gate = analysis.get("gate") or {}
    if not gate.get("passed"):
        return {"success": False, "error": "RASP bypass gate has not passed; cannot start capture session",
                "gate": gate}
    run_path, included, error = _bundle_for_persistent_run(analysis, include_gaps=include_gaps)
    if error:
        return {"success": False, "error": error}
    from fsr import runner, state

    if state.process_running():
        if state.process_owner in (None, "rasp", "pentest"):
            state.stop_process(owner=state.process_owner, force=True)
            time.sleep(0.3)
        else:
            return {"success": False, "error": f"A {state.process_owner} Frida session is running; stop it first"}
    serial = _device_serial_for(package)
    prev_device = getattr(state, "selected_device_id", None)
    if serial:
        state.selected_device_id = serial
    try:
        state.pentest_output_buffer.clear()
        socketio.start_background_task(runner.run_frida_with_socketio, run_path, package, "", "pentest")
        deadline = time.time() + max(1, min(12, int(wait_seconds)))
        captured = []
        while time.time() < deadline:
            time.sleep(0.25)
            _absorb_output(captured, list(state.pentest_output_buffer or []))
            if captured and state.process is not None and state.process.poll() is not None:
                break
        _absorb_output(captured, list(state.pentest_output_buffer or []))
        alive = bool(state.process and state.process.poll() is None)
    finally:
        state.selected_device_id = prev_device
    report = _runtime_report(captured)
    session = {
        "analysis_id": analysis.get("id"), "package": package, "script": os.path.basename(run_path),
        "run_path": run_path, "included_gaps": included, "started_at": time.time(),
        "alive": alive, "report": report, "output": captured[-60:],
        "device": serial, "traffic_proxy_routed": False, "task_id": None,
    }
    _BYPASS_SESSIONS[analysis["id"]] = session
    analysis["capture_session"] = {k: v for k, v in session.items() if k != "output"}
    analysis["gate"] = {**gate, "traffic_capture": {"ready": True, "auto_start": True,
                                                    "session": session["script"], "started_at": session["started_at"]}}
    _save_analysis(analysis)
    if not alive:
        return {"success": False, "error": "bypass session exited before traffic capture could start",
                "session": {k: v for k, v in session.items() if k != "output"}, "output": session["output"]}
    if report.get("verdict") == "crashed":
        return {"success": False, "error": "bypass session crashed the target",
                "session": {k: v for k, v in session.items() if k != "output"}, "output": session["output"]}
    return {"success": True, "session": {k: v for k, v in session.items() if k != "output"},
            "output": session["output"], "gate": analysis["gate"]}


def _start_traffic_capture(task, session, install_ca=True):
    """Start the recording proxy and route the device while the bypass session is alive.

    HTTPS is only readable when the FSR CA is trusted by the system store, so a
    missing CA is installed (root) before the proxy routes the device.
    """
    from fsr import pentest_tools as tools

    ca = {"needed": False, "installed": None, "error": None}
    if install_ca:
        status = tools.run_tool("ca_status", task, {}, worker="rasp", step=0)
        if status.get("installed") is not True and not status.get("error"):
            ca["needed"] = True
            inst = tools.run_tool("install_ca", task, {}, worker="rasp", step=0)
            ca["installed"] = bool(inst.get("installed"))
            ca["error"] = inst.get("error")
        else:
            ca["installed"] = status.get("installed")
    res = tools.run_tool("proxy_start", task, {"port": 8888}, worker="rasp", step=0)
    if res.get("error"):
        return {"success": False, "error": res["error"], "ca": ca}
    if session is not None:
        session["traffic_proxy_routed"] = True
        session["proxy"] = {k: res.get(k) for k in ("port", "host", "routing")}
        session["ca"] = ca
    return {"success": True, "ca": ca,
            "proxy": {k: res.get(k) for k in ("started", "port", "host", "routing", "ca_fingerprint")}}


# ---------------------------------------------------------------- agent tools
def agent_tool_rasp_pipeline(args):
    """Autonomous RASP triage for the Pentest Agent (scan -> bypass -> run)."""
    package = (args.get("package") or "").strip() or None
    if not package:
        return {"error": "package is required"}
    engine = (args.get("engine") or "native").strip()
    abi = (args.get("abi") or "arm64-v8a").strip()
    scripts = args.get("scripts") if isinstance(args.get("scripts"), list) else None
    do_run = bool(args.get("do_run", True))
    wait = max(3, min(20, int(args.get("wait_seconds", 6))))
    include_ssl = bool(args.get("include_ssl", True))
    use_mcp = bool(args.get("use_mcp", True))
    trigger = args.get("trigger") if isinstance(args.get("trigger"), dict) else None
    web_targets = args.get("web_targets") if isinstance(args.get("web_targets"), list) else None
    result = _run_pipeline(
        package=package,
        engine=engine,
        abi=abi,
        scripts=scripts,
        do_run=do_run,
        wait_seconds=wait,
        trigger=trigger,
        include_ssl=include_ssl,
        use_mcp=use_mcp,
        web_targets=web_targets,
    )
    # keep the agent payload small; the UI has the full record
    run = result.get("run") or {}
    if run.get("recent_output"):
        run = {**run, "recent_output": run["recent_output"][-25:]}
    result["run"] = run or None
    return result


def agent_tool_rasp_analysis(args):
    """Read a stored RASP analysis (resume) by id, or list the latest ones."""
    analysis_id = (args.get("analysis_id") or "").strip()
    if not analysis_id:
        return {"success": True, "analyses": _list_analyses()}
    analysis = _get_analysis(analysis_id)
    if not analysis:
        return {"error": f"Unknown analysis: {analysis_id}"}
    return {
        "success": True,
        "analysis_id": analysis_id,
        "target": analysis.get("target"),
        "package": analysis.get("package"),
        "layers": analysis.get("layers"),
        "weak_layers": analysis.get("weak_layers"),
        "findings": {
            k: {"count": (v or {}).get("count"), "indicators": (v or {}).get("indicators")}
            for k, v in (analysis.get("findings") or {}).items()
        },
        "bypass": {
            "scripts": (analysis.get("bypass") or {}).get("scripts"),
            "coverage": (analysis.get("bypass") or {}).get("coverage"),
        },
        "verdict": ((analysis.get("match") or {}).get("ai") or {}).get("verdict"),
        "gap": (analysis.get("match") or {}).get("gaps"),
        "last_run": (analysis.get("last_run") or {}).get("report"),
    }


def agent_tool_auto_ssl_bypass(args):
    """Autonomous RASP + SSL-pinning bypass (auto includes SSL layer + MCP evidence)."""
    merged = dict(args or {})
    merged["include_ssl"] = True
    merged.setdefault("use_mcp", True)
    merged.setdefault("engine", "rea")
    return agent_tool_rasp_pipeline(merged)


RASP_AGENT_TOOLS = {
    "run_rasp_pipeline": {
        "fn": agent_tool_rasp_pipeline,
        "desc": (
            "Autonomous RASP + SSL-pinning triage: pull APK, detect RASP/SSL-pinning layers in smali, "
            "analyze native .so (native|rea|ghidra|craft|both|all|smart), enrich with MCP evidence, "
            "build a crash-safe bypass bundle, AI-match the hooks against detected layers, "
            "then run it on the device (optionally driving UI via Android MCP trigger) and report output. "
            'Args: {"package": "com.example.app", "engine": "rea|ghidra|craft|both|all|smart", '
            '"abi": "arm64-v8a", "scripts": ["rasp-bypass.js"], "include_ssl": true, "use_mcp": true, '
            '"do_run": true, "wait_seconds": 6, "trigger": {"steps": [{"action": "click_text", "text": "Login"}]}, '
            '"web_targets": ["https://api.example.com"]}'
        ),
    },
    "auto_ssl_bypass": {
        "fn": agent_tool_auto_ssl_bypass,
        "desc": (
            "One-shot auto bypass for RASP + SSL Pinning. Forces include_ssl=true so SSL Pinning scripts "
            "(ssl-pinning-bypass.js/universal-android-ssl.js) are selected, adds MCP evidence, runs on device "
            'and verifies the gate. Args: {"package": "com.example.app", "engine": "rea", "use_mcp": true, '
            '"do_run": true, "trigger": {"steps": [...]}}'
        ),
    },
    "read_rasp_analysis": {
        "fn": agent_tool_rasp_analysis,
        "desc": (
            "List stored RASP analyses or read one by id (layers, findings, coverage, verdict, "
            'last run report). Args: {"analysis_id": "abc123" } or {} to list'
        ),
    },
}
