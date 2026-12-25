"""DexProtector detection + optional offline DEX unpacking.

Integration is marker-gated: ``dexunprotector`` is only executed when the APK
(or one of its split APKs) actually carries DexProtector markers:

- ``libdexprotector.so`` (any ABI path)
- ``assets/se.dat``, ``assets/classes.dex.dat``, ``assets/dp.arm-v7.so.dat``,
  ``assets/dp.mp3``, ``assets/dp_db.mp3``
- ``assets/assets.dat`` paired with a ``dexprotector`` marker in a public DEX

The unpacker recovers ``decrypted_*.dex`` plus resolved string/call-site maps
(``strings.tsv`` / ``access.tsv``). Deep analysis then feeds those DEX files
into REA/Craft so real RASP/SSL-pinning classes become visible instead of only
the encrypted stub.
"""
import csv
import glob
import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import zipfile

from fsr.state import BASE_DIR, log_to_fsr_logs

MARKER_ASSETS = {
    "assets/se.dat",
    "assets/classes.dex.dat",
    "assets/dp.arm-v7.so.dat",
    "assets/dp.mp3",
    "assets/dp_db.mp3",
}
_ASSETS_DAT = "assets/assets.dat"

# Strings that are worth feeding back into RASP/SSL indicator matching.
_RELEVANT_RE = re.compile(
    r"root|/su|busybox|magisk|superuser|supersu|rootbeer|frida|linjector|"
    r"27042|27043|gum-js-loop|gmain|proc/self|proc/net/tcp|tracerpid|ptrace|"
    r"isbeingtraced|xposed|substrate|lsposed|getstacktrace|findclass|"
    r"isdebuggerconnected|waitingfordebugger|android/os/debug|goldfish|ranchu|"
    r"qemu|ro\.hardware|genymotion|vbox86p|fingerprint|manufacturer|"
    r"getdeviceid|getsubscriberid|sensors\.default|generic/sdk|google_sdk|"
    r"get_signatures|get_signing_certificates|getsignature|signature|"
    r"checksignatures|getinstallerpackagename|installer_package_name|"
    r"safetynet|attestation|integrity_token|playintegrity|integritymanager|"
    r"messagedigest|getclassloader|dexclassloader|crc32|getpackagecodepath|"
    r"getsourcedir|sourcedir|certificatepinner|trustkit|trustmanagerimpl|"
    r"network_security_config|pin-set|pindigests|trustanchors|x509trustmanager|"
    r"checkservertrusted|sethostnameverifier|hostnameverifier|sslcontext|"
    r"ssl_crypto_x509|libflutter|ssl_ctx_set_custom_verify|test-keys|"
    r"ro\.debuggable|ro\.secure|ro\.build\.tags|android/os/build|"
    r"dexprotector|securitycheck|rootcheck|detect|tamper|emulator|"
    r"ssl|tls|pinning|password|secret|token|api[_-]?key",
    re.I,
)


# --------------------------------------------------------------------------- marker detection

def expand_apks(path_or_paths):
    """Normalize a path / list / directory into existing .apk file paths."""
    if isinstance(path_or_paths, (str, os.PathLike)):
        raw = [str(path_or_paths)]
    else:
        raw = [str(p) for p in (path_or_paths or []) if p]
    out = []
    seen = set()
    for item in raw:
        if os.path.isdir(item):
            for root, dirs, files in os.walk(item):
                dirs.sort()
                for name in sorted(files):
                    if name.lower().endswith(".apk"):
                        path = os.path.join(root, name)
                        real = os.path.realpath(path)
                        if real not in seen:
                            seen.add(real)
                            out.append(path)
        elif os.path.isfile(item) and item.lower().endswith(".apk"):
            real = os.path.realpath(item)
            if real not in seen:
                seen.add(real)
                out.append(item)
    return out


def _dex_has_marker(zf, names):
    for name in names:
        low = name.lower()
        if not low.endswith(".dex") or "/" in name:
            continue
        try:
            with zf.open(name) as fh:
                tail = b""
                while True:
                    chunk = fh.read(1 << 20)
                    if not chunk:
                        break
                    data = tail + chunk
                    if b"dexprotector" in data.lower():
                        return True
                    tail = data[-16:]
        except (OSError, KeyError, zipfile.BadZipFile):
            continue
    return False


def _markers_in_apk(apk_path):
    found = []
    try:
        with zipfile.ZipFile(apk_path) as zf:
            names = zf.namelist()
            low_names = {n.lower(): n for n in names}
            for low, orig in low_names.items():
                if os.path.basename(low) == "libdexprotector.so" or low in MARKER_ASSETS:
                    found.append(orig)
            if _ASSETS_DAT in low_names and _dex_has_marker(zf, names):
                found.append(low_names[_ASSETS_DAT])
    except (OSError, zipfile.BadZipFile):
        return []
    return found


def detect_markers(path_or_paths):
    """Return DexProtector marker entries found across the APK set."""
    markers = set()
    for apk_path in expand_apks(path_or_paths):
        markers.update(_markers_in_apk(apk_path))
    return sorted(markers)


# --------------------------------------------------------------------------- tool discovery

def find_tool():
    """Locate the ``dexunprotector`` CLI as an argv prefix, or None."""
    env_bin = (os.environ.get("FSR_DEXUNPROTECTOR_BIN")
               or os.environ.get("DEXUNPROTECTOR_BIN") or "").strip()
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return [env_bin]
    candidates = [
        os.path.join(BASE_DIR, "tools", "dexunprotector-venv", "bin", "dexunprotector"),
        os.path.join(BASE_DIR, "tools", "dexunprotector", ".venv", "bin", "dexunprotector"),
        os.path.join(BASE_DIR, "tools", "dexunprotector", "bin", "dexunprotector"),
        os.path.expanduser("~/.local/bin/dexunprotector"),
    ]
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return [path]
    which = shutil.which("dexunprotector")
    if which:
        return [which]
    try:
        if importlib.util.find_spec("dexunprotector") is not None:
            return [sys.executable, "-m", "dexunprotector"]
    except Exception:
        pass
    return None


# --------------------------------------------------------------------------- split APK pull

def pull_package_apks(package_name, serial=None, dest_dir=None, timeout=60):
    """Pull base + split APKs for an installed package; returns local paths (base first)."""
    adb = ["adb"] + (["-s", serial] if serial else [])
    try:
        res = subprocess.run(
            adb + ["shell", "pm", "path", package_name],
            capture_output=True, text=True, timeout=15,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("adb not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("adb pm path timed out") from exc
    remotes = []
    for line in (res.stdout or "").splitlines():
        line = line.strip()
        if line.startswith("package:"):
            remote = line.split(":", 1)[1].strip()
            if remote.endswith(".apk"):
                remotes.append(remote)
    if not remotes:
        raise RuntimeError((res.stderr or res.stdout or "package not found").strip()[:300])

    if dest_dir is None:
        dest_dir = os.path.join(BASE_DIR, "tmp", "uploads", f"{re.sub(r'[^A-Za-z0-9_.-]', '_', package_name)}_splits")
    os.makedirs(dest_dir, exist_ok=True)
    locals_ = []
    used = {}
    for idx, remote in enumerate(remotes):
        base = os.path.basename(remote.rstrip("/")) or f"split_{idx}.apk"
        if base in used:
            used[base] += 1
            base = f"{idx}_{base}"
        else:
            used[base] = 0
        target = os.path.join(dest_dir, base)
        try:
            if os.path.exists(target):
                os.remove(target)
        except OSError:
            pass
        ok = False
        try:
            pull = subprocess.run(
                adb + ["pull", remote, target],
                capture_output=True, text=True, timeout=timeout,
            )
            ok = pull.returncode == 0 and os.path.isfile(target) and os.path.getsize(target) > 0
        except Exception:
            ok = False
        if not ok:
            # Fallback for app dirs not readable by the shell user (root shell).
            try:
                cat = subprocess.run(
                    adb + ["exec-out", "su", "-c", f"cat {shlex.quote(remote)}"],
                    capture_output=True, timeout=timeout,
                )
                if cat.returncode == 0 and cat.stdout:
                    with open(target, "wb") as fh:
                        fh.write(cat.stdout)
                    ok = True
            except Exception:
                ok = False
        if ok:
            locals_.append(target)
    if not locals_:
        raise RuntimeError("could not pull any APK split for " + package_name)
    base_idx = next((i for i, p in enumerate(locals_) if p.endswith("base.apk")), 0)
    if base_idx != 0:
        locals_.insert(0, locals_.pop(base_idx))
    return locals_


# --------------------------------------------------------------------------- unpack

def _sanitize_id(value):
    return re.sub(r"[^A-Za-z0-9_-]", "_", str(value or "analysis"))[:48]


def default_out_dir(analysis):
    aid = _sanitize_id((analysis or {}).get("id"))
    return os.path.join(BASE_DIR, "tmp", "rasp_analyses", aid, "artifacts", "dexprotector")


def _parse_tsv(path, limit=20000):
    rows = []
    if not path or not os.path.isfile(path):
        return rows
    try:
        with open(path, "r", encoding="utf-8", errors="ignore", newline="") as fh:
            reader = csv.DictReader(fh, delimiter="\t")
            for idx, row in enumerate(reader):
                if idx >= limit:
                    break
                rows.append(row)
    except OSError:
        return rows
    return rows


def _find_output(out_dir, filename_pattern):
    hits = sorted(glob.glob(os.path.join(out_dir, filename_pattern)))
    if not hits:
        hits = sorted(glob.glob(os.path.join(out_dir, "**", filename_pattern), recursive=True))
    return hits


def _read_summary(out_dir, stdout, stderr, rc):
    decrypted = _find_output(out_dir, "decrypted_*.dex")
    public = _find_output(out_dir, "public_*.dex")
    # Fallback: any dex emitted by the tool when naming differs.
    if not decrypted and not public:
        decrypted = sorted(glob.glob(os.path.join(out_dir, "**", "*.dex"), recursive=True))
    tsv_hits = _find_output(out_dir, "strings.tsv")
    strings_tsv = tsv_hits[0] if tsv_hits else os.path.join(out_dir, "strings.tsv")
    access_hits = _find_output(out_dir, "access.tsv")
    access_tsv = access_hits[0] if access_hits else os.path.join(out_dir, "access.tsv")
    rows = _parse_tsv(strings_tsv)
    plaintexts = []
    seen = set()
    resolved_count = 0
    for row in rows:
        val = (row.get("plaintext") or "").strip()
        if not val:
            continue
        resolved_count += 1
        if val in seen:
            continue
        seen.add(val)
        if _RELEVANT_RE.search(val):
            plaintexts.append(val[:300])
            if len(plaintexts) >= 2000:
                break
    access_rows = _parse_tsv(access_tsv, limit=20000)
    key_source = None
    m = re.search(r"^\s*Key\s+(\S+)", stdout or "", re.M)
    if m:
        key_source = m.group(1).strip()
    errors = [ln.strip() for ln in (stdout or "").splitlines()
              if ln.strip().startswith("[-]")]
    if stderr:
        errors.extend([ln.strip() for ln in stderr.splitlines() if ln.strip()][:4])
    return {
        "decrypted_dex": decrypted,
        "public_dex": public,
        "strings_tsv": strings_tsv if os.path.isfile(strings_tsv) else None,
        "access_tsv": access_tsv if os.path.isfile(access_tsv) else None,
        "resolved_strings": plaintexts,
        "resolved_strings_total": resolved_count,
        "strings_samples": plaintexts[:24],
        "access_count": len(access_rows),
        "key_source": key_source,
        "errors": errors[:6],
        "returncode": rc,
    }


def public_summary(dp):
    """Trimmed, JSON-friendly DexProtector summary for UI / analysis.json."""
    if not isinstance(dp, dict):
        return {"detected": False, "ran": False, "markers": []}
    return {
        "detected": bool(dp.get("detected")),
        "markers": list(dp.get("markers") or [])[:12],
        "ran": bool(dp.get("ran")),
        "ok": bool(dp.get("ok")),
        "tool": dp.get("tool"),
        "key_source": dp.get("key_source"),
        "out_dir": dp.get("out_dir"),
        "decrypted_dex": [os.path.basename(p) for p in (dp.get("decrypted_dex") or [])][:20],
        "public_dex": [os.path.basename(p) for p in (dp.get("public_dex") or [])][:20],
        "resolved_strings_total": dp.get("resolved_strings_total") or 0,
        "strings_samples": list(dp.get("strings_samples") or [])[:12],
        "access_count": dp.get("access_count") or 0,
        "notes": list(dp.get("notes") or [])[:10],
        "error": dp.get("error"),
        "elapsed_ms": dp.get("elapsed_ms"),
        "returncode": dp.get("returncode"),
    }


def run_unpack(analysis, out_dir=None, timeout=None, allow_runtime=False):
    """Detect DexProtector markers and run ``dexunprotector`` only when present.

    Returns a dict with ``detected`` / ``ran`` / ``ok`` plus extracted DEX paths,
    resolved strings and notes. Never raises.
    """
    started = time.time()
    analysis = analysis or {}
    aid = analysis.get("id")
    apk_paths = []
    for p in analysis.get("apk_paths") or []:
        if p and p not in apk_paths:
            apk_paths.append(p)
    if analysis.get("apk_path") and analysis["apk_path"] not in apk_paths:
        apk_paths.insert(0, analysis["apk_path"])
    apk_paths = [p for p in apk_paths if os.path.isfile(p)]
    out = {
        "detected": False,
        "markers": [],
        "ran": False,
        "ok": False,
        "tool": None,
        "target": None,
        "out_dir": out_dir or default_out_dir(analysis),
        "decrypted_dex": [],
        "public_dex": [],
        "strings_tsv": None,
        "access_tsv": None,
        "resolved_strings": [],
        "resolved_strings_total": 0,
        "strings_samples": [],
        "access_count": 0,
        "key_source": None,
        "notes": [],
        "error": None,
        "returncode": None,
        "elapsed_ms": 0,
    }
    try:
        markers = detect_markers(apk_paths)
        out["markers"] = markers
        if not markers:
            out["notes"].append("no DexProtector markers; dexunprotector skipped")
            return out
        out["detected"] = True
        out["notes"].append("DexProtector markers: " + ", ".join(markers[:6]))
        tool = find_tool()
        if not tool:
            out["error"] = "dexunprotector not installed (run scripts/setup_dexunprotector.sh)"
            out["notes"].append(out["error"])
            return out
        out["tool"] = " ".join(tool)
        target = apk_paths[0] if len(apk_paths) == 1 else os.path.dirname(apk_paths[0]) or apk_paths[0]
        out["target"] = target
        out_dir = out["out_dir"]
        os.makedirs(out_dir, exist_ok=True)
        # Avoid mixing results from a previous unpack of another build.
        for dirpath, _dirs, files in os.walk(out_dir):
            for fname in files:
                if fname.endswith(".dex") or fname in ("strings.tsv", "access.tsv"):
                    try:
                        os.remove(os.path.join(dirpath, fname))
                    except OSError:
                        pass
        if timeout is None:
            timeout = int(os.environ.get("FSR_DEXUNPROTECTOR_TIMEOUT", "420"))
        cmd = list(tool) + [target, "-o", out_dir, "--quiet", "--no-banner"]
        runtime = bool(allow_runtime) or os.environ.get(
            "FSR_DEXUNPROTECTOR_RUNTIME", ""
        ).strip().lower() in ("1", "true", "yes", "on")
        if runtime:
            cmd.append("--runtime")
            serial = analysis.get("device_serial") or analysis.get("device")
            if serial:
                cmd.extend(["--serial", str(serial)])
        out["ran"] = True
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
                cwd=BASE_DIR, env=os.environ.copy(),
            )
        except subprocess.TimeoutExpired:
            out["error"] = f"dexunprotector timed out after {timeout}s"
            out["notes"].append(out["error"])
            return out
        except Exception as exc:
            out["error"] = f"dexunprotector failed to start: {exc}"
            out["notes"].append(out["error"])
            return out
        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        try:
            with open(os.path.join(out_dir, "dexunprotector.log"), "w", encoding="utf-8") as fh:
                fh.write(stdout + ("\n" + stderr if stderr else ""))
        except OSError:
            pass
        parsed = _read_summary(out_dir, stdout, stderr, proc.returncode)
        out.update(parsed)
        out["ok"] = bool(parsed["decrypted_dex"])
        if out["ok"]:
            out["notes"].append(
                f"DexProtector unpacked: {len(parsed['decrypted_dex'])} decrypted DEX, "
                f"{len(parsed['public_dex'])} public DEX, "
                f"{parsed['resolved_strings_total']} resolved strings"
                + (f" (key={parsed['key_source']})" if parsed["key_source"] else "")
            )
        else:
            err = (parsed["errors"] or [""])[0] or out["error"] or "no decrypted DEX written"
            out["error"] = err[:400]
            out["notes"].append(
                "DexProtector unpack did not recover decrypted DEX: " + out["error"]
            )
            if not parsed["public_dex"]:
                out["notes"].append(
                    "dexunprotector finished with no container DEX; public stub unavailable"
                )
        log_to_fsr_logs(
            f"[DEXPROTECTOR] analysis={aid} detected=yes ran=yes ok={out['ok']} "
            f"decrypted={len(out['decrypted_dex'])} strings={out['resolved_strings_total']}"
        )
    except Exception as exc:
        out["error"] = str(exc)[:400]
        out["notes"].append(f"DexProtector integration error: {out['error']}")
        log_to_fsr_logs(f"[DEXPROTECTOR] integration error: {exc}")
    finally:
        out["elapsed_ms"] = int((time.time() - started) * 1000)
    return out
