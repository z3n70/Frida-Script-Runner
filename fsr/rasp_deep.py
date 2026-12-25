"""Deep RASP + SSL-pinning analysis.

Runs a slower, accuracy-first pass over the APK and decoded artifacts:

- manifest + ``network_security_config`` parsing (Craft built-in binary XML
  parser or decoded resources) gives concrete pin sets, pinned domains and
  trust anchors.
- REA scans every ``classes*.dex`` string table (paged) and identifies Flutter
  builds, so obfuscated / packed apps still yield evidence without JADX.
- Craft Anything enumerates candidate security classes and inspects their
  methods (``android-class-show`` / ``android-method-show``) to confirm method
  names, return types and embedded check strings before they are added as
  Frida hook targets.
- decoded smali (when apktool is available) is parsed for
  ``X509TrustManager`` / ``HostnameVerifier`` / ``WebViewClient`` subclasses.
- Ghidra MCP imports are mapped to native TLS / RASP symbols.

The result is stored under ``analysis["deep"]`` and consumed by
``rasp_dynamic.build_hook_plan`` (confirmed targets + SSL layer evidence).
"""
import json
import os
import re
import shutil
import subprocess
import time
import zipfile

from fsr import dex_protect, toolchain
from fsr.mcp_flows import _indicator_matches, _run_craft_cli
from fsr.state import BASE_DIR, get_ghidra_server_url

# Methods we are willing to hook: scalar return types only, so overriding them
# cannot corrupt object/array-returning APIs.
SCALAR_RETURNS = ("Z", "I", "B", "S", "V")

_SECURITY_METHOD_RE = re.compile(
    r"(root|tamper|frida|hook|debug|emulat|qemu|integrity|sign|verify|check|secure|"
    r"jail|magisk|busybox|rootbeer|detect|attest|safetynet|pin|trust|cert|"
    r"hostname|ssl|tls|proxy|vpn|cleartext|rasp|guard|shield)",
    re.I,
)
# Stricter class-name token filter (word-boundary based to avoid "Mapping" -> pin).
# Only specific security class names qualify so UI/library classes like
# RootBottomInsetsApplier or DebugSettings are not mistaken for RASP code.
_CLASS_CANDIDATE_RE = re.compile(
    r"(?i)(?:^|[._$])(?:"
    r"root\w*|tamper\w*|frida\w*|xposed\w*|hook\w*|debug\w*|emulat\w*|"
    r"qemu\w*|magisk\w*|busybox\w*|rootbeer\w*|jail\w*|integrity\w*|"
    r"signature\w*|checksign\w*|attest\w*|safetynet\w*|playintegrity\w*|"
    r"pin\w*|trust\w*|cert\w*|hostname\w*|x509\w*|ssl\w*|tls\w*|"
    r"proxy\w*|vpn\w*|security\w*|networksecurity\w*|rasp\w*|guard\w*|shield\w*)"
    r"(?:[._$]|$)|SSLContext|SSLSocketFactory|CertificatePinner|TrustManager|"
    r"HostnameVerifier|TrustKit|RootBeer|SafetyNet|PlayIntegrity"
)
_CLASS_REJECT_RE = re.compile(
    r"(?i)(insets?|applier|layout|bottom|topbar|settings?|preferences|"
    r"activity|fragment|adapter|widget|drawable|animation|theme|dialog|"
    r"keyboard|navigation|toolbar|snackbar|spinner|view|screen|page|"
    r"menu|style|icon|image|text|button|list|item|holder|banner|card|"
    r"window|panel|bar)"
)
_EXCLUDED_PREFIXES = (
    "android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.",
    "com.google.", "com.android.", "org.json.", "org.xml.", "okhttp3.",
    "com.squareup.okhttp.", "com.squareup.okio.", "okio.", "retrofit2.",
    "com.facebook.", "com.bumptech.", "org.apache.", "io.reactivex.",
    "com.datatheorem.trustkit.", "org.conscrypt.", "com.android.org.conscrypt.",
    "com.scottyab.rootbeer.", "com.alibaba.", "com.applovin.", "com.iab.",
    "com.mbridge.", "com.tencent.", "com.adcolony.", "com.appsflyer.",
    "com.unity3d.", "com.ironsource.", "com.vungle.", "com.smaato.",
    "com.bytedance.", "com.pangle.", "com.appnext.", "com.swift.",
    "org.springframework.", "com.google.firebase.", "com.crashlytics.",
    "io.flutter.", "io.sentry.", "com.braze.", "com.onesignal.", "com.adjust.",
    # hook frameworks / SDK internals are indicator sources, never app hook targets
    "de.robv.android.xposed.", "com.saurik.substrate.", "org.lsposed.",
    "io.github.frida.", "re.frida.", "com.appsflyer.", "com.datadog.",
    "com.microsoft.", "com.ironsource.mediationsdk.", "com.vungle.ads.",
    "com.mbridge.msdk.", "com.iab.omid.", "com.appnext.", "com.smaato.",
    "com.bytedance.sdk.", "com.pangle.", "com.unity3d.ads.",
    "com.twitter.", "gatewayprotocol.",
)

# Package path segments that indicate a shaded/re-bundled HTTP/TLS library:
# their internal classes are handled by the dedicated SSL hook modules.
_EXCLUDED_SEGMENTS = (
    "okhttp3", "okhttp", "retrofit2", "conscrypt", "trustkit", "bouncycastle",
    "spongycastle", "rootbeer",
)

# Broad pre-filter so huge DEX string tables stay cheap to scan.
_DEX_KEYWORD_RE = re.compile(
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
    r"ro\.debuggable|ro\.secure|ro\.build\.tags|android/os/build",
    re.I,
)

_SMALI_HOT_RE = re.compile(
    r"X509TrustManager|HostnameVerifier|onReceivedSslError|CertificatePinner|"
    r"TrustKit|TrustManagerImpl|RootBeer|isRooted|checkServerTrusted|"
    r"checkClientTrusted|frida|Xposed|SafetyNet|PlayIntegrity|getInstallerPackageName|"
    r"checkSignatures|getSignature|isDebuggerConnected|waitingForDebugger|"
    r"network_security_config|pin-set|libflutter",
    re.I,
)

_CLASS_NAME_RE = _CLASS_CANDIDATE_RE

_CANDIDATE_QUERIES = (
    "root", "rootbeer", "superuser", "magisk", "busybox", "tamper",
    "frida", "xposed", "hook", "debug", "emulat", "qemu", "integrity",
    "signature", "attest", "safetynet", "ssl", "pin", "trust", "cert",
    "hostname", "security", "rasp", "guard", "shield", "proxy",
)

_KEYWORD_LAYER_HINTS = (
    ("SSL Pinning", ("ssl", "tls", "pin", "trust", "cert", "hostname", "okhttp", "conscrypt", "trustkit")),
    ("Root / Tamper", ("root", "magisk", "superuser", "supersu", "busybox", "su", "rootbeer", "jail", "tamper")),
    ("Hooking / Instrumentation", ("frida", "xposed", "substrate", "hook", "lsposed", "edxposed", "linjector")),
    ("Debugger", ("debug", "ptrace", "tracerpid")),
    ("Emulator", ("emulat", "qemu", "goldfish", "ranchu", "genymotion", "vbox")),
    ("Integrity / Signature", ("sign", "integrity", "attest", "safetynet", "installer", "hash", "crc32")),
)


def _indicators():
    from fsr.rasp_routes import RASP_INDICATORS

    return RASP_INDICATORS


class _Layers:
    """Small accumulator for {layer: {indicators, evidence, sources}}."""

    def __init__(self):
        self.data = {}

    def add(self, layer, indicator=None, evidence=None, source=None):
        if not layer:
            return
        entry = self.data.setdefault(
            layer, {"indicators": set(), "evidence": [], "sources": set()}
        )
        if indicator:
            entry["indicators"].add(str(indicator))
        if source:
            entry["sources"].add(str(source))
        if evidence:
            text = str(evidence)[:240]
            if text not in entry["evidence"] and len(entry["evidence"]) < 28:
                entry["evidence"].append(text)

    def merge_indicator_matches(self, matches, source=None, prefix=""):
        for layer, entry in (matches or {}).items():
            for ind in entry.get("indicators") or []:
                self.add(layer, ind, None, source)
            for ev in entry.get("evidence") or []:
                self.add(layer, None, (prefix + str(ev)) if prefix else ev, source)

    def as_dict(self):
        out = {}
        for layer, entry in self.data.items():
            out[layer] = {
                "indicators": sorted(entry["indicators"]),
                "evidence": entry["evidence"][:24],
                "sources": sorted(entry["sources"]),
            }
        return out


# --------------------------------------------------------------------------- helpers

def _read_text(path, limit=1_500_000):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def _parse_attrs(blob):
    attrs = {}
    for m in re.finditer(r'([\w:.-]+)\s*=\s*"([^"]*)"', blob or ""):
        attrs[m.group(1)] = m.group(2)
    return attrs


def parse_manifest_xml(text):
    """Extract the security-relevant manifest attributes from decoded XML."""
    info = {"package": None, "application": {}, "has_manifest": False}
    if not text or "<manifest" not in text:
        return info
    info["has_manifest"] = True
    pkg = re.search(r"<manifest\b([^>]*)>", text, re.S)
    if pkg:
        attrs = _parse_attrs(pkg.group(1))
        info["package"] = attrs.get("package")
    app = re.search(r"<application\b([^>]*)>", text, re.S)
    if app:
        attrs = _parse_attrs(app.group(1))
        info["application"] = {
            "name": attrs.get("android:name"),
            "debuggable": (attrs.get("android:debuggable") or "").lower() == "true",
            "network_security_config": attrs.get("android:networkSecurityConfig"),
            "uses_cleartext_traffic": (attrs.get("android:usesCleartextTraffic") or "").lower() == "true",
            "allow_backup": (attrs.get("android:allowBackup") or "").lower() == "true",
        }
    return info


def parse_network_security_config(xml_text):
    """Parse an Android ``network-security-config`` XML document."""
    out = {
        "has_pin_set": False,
        "pins": [],
        "domains": [],
        "trust_anchors": [],
        "cleartext": None,
        "debug_overrides": False,
        "raw": "",
    }
    if not xml_text or "<network-security-config" not in xml_text:
        return None
    out["raw"] = xml_text[:4000]
    # ElementTree handles attribute casing/formatting reliably.
    try:
        import xml.etree.ElementTree as ET

        root = ET.fromstring(xml_text)
        debug = root.find("debug-overrides")
        if debug is not None:
            out["debug_overrides"] = True
            for cert in debug.iter("certificates"):
                src = cert.attrib.get("src")
                if src and ("debug" in src.lower() or src.startswith("@")) and src not in out["trust_anchors"]:
                    out["trust_anchors"].append(src)
        for tag in ("base-config", "domain-config"):
            for cfg in root.findall(".//" + tag):
                ct = cfg.attrib.get("cleartextTrafficPermitted")
                if ct is not None and out["cleartext"] is None:
                    out["cleartext"] = ct.lower() == "true"
                domains = []
                for dom in cfg.findall("domain"):
                    value = (dom.text or "").strip()
                    if value:
                        domains.append(value)
                        if value not in out["domains"]:
                            out["domains"].append(value)
                if tag == "base-config":
                    for cert in cfg.findall(".//certificates"):
                        src = cert.attrib.get("src")
                        if src and src not in out["trust_anchors"]:
                            out["trust_anchors"].append(src)
                for ps in cfg.findall(".//pin-set"):
                    out["has_pin_set"] = True
                    for pin in ps.findall("pin"):
                        digest = pin.attrib.get("digest") or "SHA-256"
                        value = (pin.text or "").strip()
                        if value:
                            out["pins"].append(
                                {"digest": digest, "value": value, "domains": list(domains)}
                            )
    except Exception:
        # Regex fallback for malformed or namespace-decorated XML.
        for m in re.finditer(r"<domain[^>]*>([^<]+)</domain>", xml_text):
            value = m.group(1).strip()
            if value and value not in out["domains"]:
                out["domains"].append(value)
        for m in re.finditer(r'<pin\b[^>]*digest="([^"]*)"[^>]*>([^<]+)</pin>', xml_text):
            out["has_pin_set"] = True
            out["pins"].append({"digest": m.group(1), "value": m.group(2).strip(), "domains": list(out["domains"])})
        for m in re.finditer(r'<certificates\b[^>]*src="([^"]+)"', xml_text):
            if m.group(1) not in out["trust_anchors"]:
                out["trust_anchors"].append(m.group(1))
        ct = re.search(r'<base-config[^>]*cleartextTrafficPermitted="(true|false)"', xml_text)
        if ct:
            out["cleartext"] = ct.group(1) == "true"
        out["debug_overrides"] = "<debug-overrides" in xml_text
    return out


def _layer_hints_for_text(text):
    low = (text or "").lower()
    hits = []
    for layer, needles in _KEYWORD_LAYER_HINTS:
        if any(n in low for n in needles):
            hits.append(layer)
    return hits


def _indicator_for_name(layer, text):
    """Pick a canonical RASP indicator name for a matched class/method name."""
    low = (text or "").lower()
    if layer == "SSL Pinning":
        if "certificatepinner" in low or "okhttp" in low:
            return "OkHttp CertificatePinner"
        if "trustkit" in low:
            return "TrustKit"
        if "network_security" in low or "pin-set" in low:
            return "Network Security Config"
        if "libflutter" in low or "flutter" in low:
            return "Flutter / native TLS"
        return "TrustManager / HostnameVerifier"
    if layer == "Root / Tamper":
        if "rootbeer" in low:
            return "RootBeer"
        if "magisk" in low or "superuser" in low or "supersu" in low:
            return "superuser packages"
        if "busybox" in low:
            return "busybox"
        if "test-keys" in low or "build.tags" in low or "debuggable" in low:
            return "test-keys"
        return "su binary paths"
    if layer == "Hooking / Instrumentation":
        if "xposed" in low or "substrate" in low or "lsposed" in low:
            return "Xposed/Substrate"
        if "maps" in low or "proc/self" in low:
            return "maps scan"
        return "frida artifacts"
    if layer == "Debugger":
        if "tracerpid" in low:
            return "TracerPid"
        if "ptrace" in low:
            return "ptrace"
        return "isDebuggerConnected"
    if layer == "Emulator":
        if "fingerprint" in low or "manufacturer" in low or "model" in low:
            return "build fingerprint"
        return "goldfish/qemu props"
    if layer == "Integrity / Signature":
        if "safetynet" in low or "attest" in low or "integrity" in low:
            return "SafetyNet / Play Integrity"
        if "installer" in low:
            return "installer check"
        if "crc" in low or "messagedigest" in low or "getclassloader" in low or "dexclassloader" in low:
            return "dex/hash check"
        if "codepath" in low or "sourcedir" in low:
            return "apk path check"
        return "signature check"
    return None


def _layer_for_target(class_name, method_name):
    """Map a class/method to the most likely RASP layer."""
    low_cls = (class_name or "").lower()
    low_m = (method_name or "").lower()
    combined = low_cls + " " + low_m
    # SSL is the most specific bucket; methods like verify() otherwise look generic.
    if (
        "checkServerTrusted".lower() in low_m
        or "checkClientTrusted" in low_m
        or "onReceivedSslError" in low_m
        or "x509trustmanager" in combined
        or "hostnameverifier" in combined
        or "certificatepinner" in combined
        or "trustmanager" in combined
        or "trustkit" in combined
        or "sslcontext" in combined
        or "networksecurity" in combined
        or "network_security" in combined
        or "sslpinning" in combined
        or re.search(r"(^|[._])(ssl|tls|pin|trust|cert|hostname)", low_m)
        or re.search(r"(ssl|tls|pin|trust|cert|hostname)", low_cls)
    ):
        return "SSL Pinning"
    if "frida" in combined or "xposed" in combined or "substrate" in combined or "hook" in low_m:
        return "Hooking / Instrumentation"
    if "ptrace" in combined or "tracerpid" in combined or "debug" in low_cls or "isdebugger" in low_m or "waitingfordebugger" in low_m:
        return "Debugger"
    if "emulat" in combined or "qemu" in combined or "goldfish" in combined or "ranchu" in combined:
        return "Emulator"
    if "root" in combined or "magisk" in combined or "busybox" in combined or "su" in low_m or "tamper" in combined or "jail" in combined:
        return "Root / Tamper"
    if "sign" in combined or "integrity" in combined or "attest" in combined or "safetynet" in combined or "installer" in combined:
        return "Integrity / Signature"
    for layer, needles in _KEYWORD_LAYER_HINTS:
        if any(n in combined for n in needles):
            return layer
    return None


def _is_excluded_class(class_name):
    name = (class_name or "").lstrip("L").rstrip(";").replace("/", ".")
    if any(name.startswith(p) for p in _EXCLUDED_PREFIXES):
        return True
    segments = name.split(".")[:-1]
    return any(seg in _EXCLUDED_SEGMENTS for seg in segments)


def _ret_from_reference(ref):
    """``LA/B;->a(Ljava/lang/Object;)V`` -> ``V`` (or ``L`` for object)."""
    if not ref or ")" not in ref:
        return None
    tail = ref.split(")", 1)[1].strip()
    if not tail:
        return None
    if tail.startswith("["):
        return "L"
    if tail.startswith("L"):
        return "L"
    return tail[0]


def _ret_from_signature(sig):
    if not sig:
        return None
    m = re.match(r"^(?:[\w-]+\s+)*([\w.$\[\]]+)\s+([\w$<>]+)\s*\(", sig.strip())
    if not m:
        return None
    java_ret = m.group(1)
    return {
        "void": "V", "boolean": "Z", "int": "I", "byte": "B", "short": "S",
        "long": "J", "float": "F", "double": "D",
    }.get(java_ret, "L")


def _normalize_target(t, source=None):
    if not isinstance(t, (list, tuple)) or len(t) < 4:
        return None
    cls = str(t[0] or "").strip().lstrip("L").rstrip(";").replace("/", ".")
    method = str(t[1] or "").strip()
    ret = str(t[2] or "").strip().upper()[:1]
    layer = str(t[3] or "").strip()
    if not cls or not method or ret not in SCALAR_RETURNS:
        return None
    if method.startswith("<") or _is_excluded_class(cls):
        return None
    out = [cls, method, ret, layer]
    if source:
        out.append(source)
    return out


# --------------------------------------------------------------------------- APK / decoded artifacts

def _inspect_apk(analysis):
    paths = []
    for p in [analysis.get("apk_path")] + list(analysis.get("apk_paths") or []):
        if p and p not in paths and os.path.isfile(p):
            paths.append(p)
    info = {
        "apk": bool(paths),
        "apk_paths": paths,
        "dex_files": [],
        "native_abis": [],
        "native_libs": {},
        "flutter": False,
        "react_native": False,
        "xml_candidates": [],
        "entries": 0,
    }
    if not paths:
        return info
    try:
        names = []
        for apk_path in paths:
            with zipfile.ZipFile(apk_path) as zf:
                names.extend(zf.namelist())
    except Exception:
        return info
    info["entries"] = len(names)
    for name in names:
        if re.fullmatch(r"classes\d*\.dex", name):
            if name not in info["dex_files"]:
                info["dex_files"].append(name)
        elif name.startswith("lib/") and name.endswith(".so"):
            parts = name.split("/")
            if len(parts) == 3:
                abi, lib = parts[1], parts[2]
                if abi not in info["native_abis"]:
                    info["native_abis"].append(abi)
                libs = info["native_libs"].setdefault(abi, [])
                if lib not in libs:
                    libs.append(lib)
                if lib == "libflutter.so":
                    info["flutter"] = True
        elif name == "assets/index.android.bundle" or name.endswith("libhermes.so") or name.endswith("libreactnativejni.so"):
            info["react_native"] = True
        elif name.startswith("res/xml/") and name.endswith(".xml"):
            base = os.path.basename(name).lower()
            if any(k in base for k in ("network", "security", "cert", "pin", "trust", "ssl", "config")):
                if name not in info["xml_candidates"]:
                    info["xml_candidates"].append(name)
    info["dex_files"].sort(key=lambda n: (n != "classes.dex", len(n), n))
    info["native_abis"].sort()
    return info


def _scan_decoded(analysis, layers, targets):
    decoded = analysis.get("decoded_dir") or ""
    manifest = {"package": None, "application": {}, "has_manifest": False}
    nsc_files = []
    if not decoded or not os.path.isdir(decoded):
        return manifest, nsc_files
    manifest_path = os.path.join(decoded, "AndroidManifest.xml")
    if os.path.isfile(manifest_path):
        text = _read_text(manifest_path, 2_000_000)
        parsed = parse_manifest_xml(text)
        if parsed.get("has_manifest"):
            manifest = parsed
    # Network security config XML files in decoded resources.
    xml_dir = os.path.join(decoded, "res", "xml")
    if os.path.isdir(xml_dir):
        for fname in sorted(os.listdir(xml_dir)):
            if not fname.endswith(".xml"):
                continue
            fpath = os.path.join(xml_dir, fname)
            text = _read_text(fpath, 300_000)
            if "<network-security-config" in text:
                nsc_files.append({"path": "res/xml/" + fname, "xml": text})
    # Smali deep target discovery (TrustManager / HostnameVerifier / WebView).
    smali_root = decoded
    found_classes = 0
    seen = set()
    scanned_files = 0
    stop_smali = False
    for root, _dirs, files in os.walk(smali_root):
        if stop_smali:
            break
        rel_dir = os.path.relpath(root, smali_root)
        if rel_dir.startswith(("build", "original", "res")):
            continue
        for fname in files:
            if not fname.endswith(".smali"):
                continue
            scanned_files += 1
            if scanned_files > 20000:
                stop_smali = True
                break
            fpath = os.path.join(root, fname)
            content = _read_text(fpath, 400_000)
            if not content or not _SMALI_HOT_RE.search(content):
                continue
            cls_m = re.search(r"\.class\s+[^\n]*L([A-Za-z0-9_$/]+);", content)
            if not cls_m:
                continue
            cls_path = cls_m.group(1)
            cls_name = cls_path.replace("/", ".")
            if _is_excluded_class(cls_name):
                continue
            found_classes += 1
            low = content.lower()
            ssl_iface = (
                "ljavax/net/ssl/x509trustmanager;" in low
                or "ljavax/net/ssl/hostnameverifier;" in low
                or "landroid/webkit/webviewclient;" in low
                or "checkServerTrusted".lower() in low
                or "onReceivedSslError".lower() in low
            )
            methods = []
            for mm in re.finditer(
                r"^\.method\s+[^\n]*?\b([A-Za-z0-9_$<>]+)\(([^)]*)\)(\S+)", content, re.M
            ):
                methods.append((mm.group(1), mm.group(3)))
            for method, ret in methods:
                ret = ret[:1].upper() if ret else ""
                layer = None
                if ssl_iface and (
                    method in ("checkServerTrusted", "checkClientTrusted", "verify", "onReceivedSslError")
                    or _SECURITY_METHOD_RE.search(method)
                ) and ret in SCALAR_RETURNS:
                    layer = "SSL Pinning"
                if layer is None and _SECURITY_METHOD_RE.search(method):
                    layer = _layer_for_target(cls_name, method)
                if not layer or ret not in SCALAR_RETURNS:
                    continue
                key = (cls_name, method, ret, layer)
                if key in seen:
                    continue
                seen.add(key)
                targets.append(list(key) + ["smali"])
                layers.add(layer, _indicator_for_name(layer, cls_name + " " + method),
                           f"smali target {cls_name}.{method}():{ret}", "smali")
                if len(targets) >= 80:
                    break
    return manifest, nsc_files


# --------------------------------------------------------------------------- REA

def _rea_call(args, timeout=180):
    node, script = toolchain.find_rea()
    if not node or not script:
        return False, None, "REA not installed (needs Node + rea-agents)"
    cmd = [node, script, *args]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            cwd=BASE_DIR, env=toolchain.tool_env(),
        )
    except subprocess.TimeoutExpired:
        return False, None, f"REA timed out after {timeout}s"
    except Exception as exc:
        return False, None, str(exc)
    out = (proc.stdout or "").strip()
    if proc.returncode != 0:
        msg = out or (proc.stderr or "").strip()
        try:
            parsed = json.loads(out)
            msg = parsed.get("message") or parsed.get("code") or msg
        except Exception:
            pass
        return False, None, msg[:600]
    try:
        return True, json.loads(out), ""
    except Exception:
        return True, out, ""


def _rea_window_strings(path, offset, length, timeout):
    """Read one string window, narrowing automatically on the 32768-string budget."""
    last_err = ""
    last_actual = 0
    for min_len in (5, 6, 8):
        win = length
        for _ in range(5):
            args = [
                "inspect-file-strings", path, "--json",
                "--min-length", str(min_len),
                "--offset", str(offset),
                "--length", str(win),
                "--filter-output", "normalized_result",
            ]
            ok, data, err = _rea_call(args, timeout=timeout)
            if ok and isinstance(data, dict):
                nr = data.get("normalized_result") or {}
                vals = []
                for item in nr.get("strings") or []:
                    if isinstance(item, dict):
                        val = item.get("value")
                        if val:
                            vals.append(str(val))
                actual = (nr.get("window") or {}).get("length") or win
                return vals, int(actual), ""
            last_err = err or "inspect-file-strings failed"
            # The CLI reports the largest fitting window in its message.
            fit = re.search(r"A window of (\d+) bytes from offset \d+ fits", last_err)
            if fit:
                fit_len = int(fit.group(1))
                if 0 < fit_len < win:
                    win = fit_len
                    continue
            if any(tok in last_err for tok in ("32768", "resource_constraint", "capacity", "too many")):
                win = max(200_000, win // 2)
                continue
            return [], last_actual, last_err
    return [], last_actual, last_err


def _extract_dex(analysis, apk, dex_names, max_files=8):
    aid = str(analysis.get("id") or "deep")
    aid = re.sub(r"[^A-Za-z0-9_-]", "_", aid)
    dest = os.path.join(BASE_DIR, "tmp", "rasp_analyses", aid, "artifacts", "deep_dex")
    out = []
    try:
        os.makedirs(dest, exist_ok=True)
        with zipfile.ZipFile(apk) as zf:
            for name in dex_names[:max_files]:
                target = os.path.join(dest, os.path.basename(name))
                if not os.path.isfile(target) or os.path.getsize(target) == 0:
                    with zf.open(name) as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                out.append(target)
    except Exception:
        pass
    return out


def _fallback_dex_scan(analysis, apk_info, layers, extra_dex_paths=None):
    """Pure-Python DEX string fallback when REA is not installed."""
    apk = analysis.get("apk_path")
    dex_paths = []
    for p in list(extra_dex_paths or []):
        if p and os.path.isfile(p) and p not in dex_paths:
            dex_paths.append(p)
    if apk and os.path.exists(apk) and apk_info.get("dex_files"):
        for p in _extract_dex(analysis, apk, apk_info["dex_files"]):
            if p not in dex_paths:
                dex_paths.append(p)
    if not dex_paths:
        return 0
    indicators = _indicators()
    scanned = 0
    seen = set()
    for dex in dex_paths:
        try:
            with open(dex, "rb") as fh:
                blob = fh.read(8_000_000)
        except OSError:
            continue
        scanned += len(blob)
        candidates = []
        for m in re.finditer(rb"[\x20-\x7e]{5,180}", blob):
            val = m.group(0).decode("ascii", "ignore")
            if val in seen or not _DEX_KEYWORD_RE.search(val):
                continue
            seen.add(val)
            candidates.append(val)
            if len(candidates) >= 500:
                break
        if candidates:
            layers.merge_indicator_matches(_indicator_matches(candidates, indicators), source="dex-strings")
    return scanned


def _rea_deep(analysis, apk_info, layers, timeout=180, scan_budget=32 * 1024 * 1024,
              extra_dex_paths=None):
    result = {
        "available": bool(toolchain.find_rea()[0] and toolchain.find_rea()[1]),
        "engines": [],
        "notes": [],
        "dex": {"files": [], "strings_scanned": 0, "hits": []},
        "flutter": None,
        "available_reason": None,
    }
    if not result["available"]:
        result["notes"].append("REA not installed on this host; using Python DEX string fallback")
        scanned = _fallback_dex_scan(analysis, apk_info, layers, extra_dex_paths=extra_dex_paths)
        result["dex"]["scanned_bytes"] = scanned
        result["dex"]["files"] = list(apk_info.get("dex_files") or [])
        if scanned:
            result["engines"].append("dex-strings")
            result["notes"].append(f"DEX string fallback scanned {scanned // 1024} KB")
        return result
    result["engines"].append("rea")
    indicators = _indicators()

    # 1) Flutter build identification (pure APK parsing).
    apk = analysis.get("apk_path")
    if apk_info.get("flutter") and apk and os.path.exists(apk):
        ok, data, err = _rea_call(["identify-flutter-build", apk, "--json"], timeout=timeout)
        if ok and isinstance(data, dict):
            nr = data.get("normalized_result") or {}
            result["flutter"] = {
                "detected": bool(nr.get("flutter_detected")),
                "abis": [a.get("abi") for a in (nr.get("abis") or []) if isinstance(a, dict)],
                "snapshot_hashes": sorted({
                    a.get("snapshot_hash") for a in (nr.get("abis") or [])
                    if isinstance(a, dict) and a.get("snapshot_hash")
                }),
            }
            result["notes"].append(
                "REA Flutter build identified: "
                + (", ".join(result["flutter"]["abis"]) or "abi unknown")
            )
            layers.add(
                "SSL Pinning", "Flutter / native TLS",
                "Flutter runtime: libflutter.so (" + ", ".join(result["flutter"]["abis"]) + ")",
                "rea",
            )
        else:
            result["notes"].append(f"REA identify-flutter-build unavailable: {str(err)[:180]}")

    # 2) DEX string scan through REA (paged for large multidex APKs).
    # DexProtector-decrypted DEX files are scanned first so real app strings
    # are covered even when the public stub is small.
    dex_paths = []
    for p in list(extra_dex_paths or []):
        if p and os.path.isfile(p) and p not in dex_paths:
            dex_paths.append(p)
    if apk and os.path.exists(apk) and apk_info.get("dex_files"):
        for p in _extract_dex(analysis, apk, apk_info["dex_files"]):
            if p not in dex_paths:
                dex_paths.append(p)
    scanned = 0
    seen_hits = set()
    all_strings_matched = {}
    for dex in dex_paths:
        try:
            size = os.path.getsize(dex)
        except OSError:
            continue
        result["dex"]["files"].append(os.path.basename(dex))
        offset = 0
        while offset < size and scanned < scan_budget:
            remaining = size - offset
            req = min(8_000_000, remaining, scan_budget - scanned)
            vals, actual, err = _rea_window_strings(dex, offset, req, timeout=timeout)
            if not vals and err:
                result["notes"].append(f"REA dex scan {os.path.basename(dex)}@{offset}: {str(err)[:160]}")
                offset += max(1, req)
                continue
            if actual <= 0:
                offset += max(1, req)
                continue
            offset += actual
            scanned += actual
            result["dex"]["strings_scanned"] += len(vals)
            candidates = []
            for val in vals:
                if not val or len(val) < 4:
                    continue
                if not _DEX_KEYWORD_RE.search(val):
                    continue
                if val not in seen_hits:
                    seen_hits.add(val)
                    candidates.append(val)
                if len(candidates) >= 400:
                    break
            if candidates:
                matches = _indicator_matches(candidates, indicators)
                for layer, entry in matches.items():
                    cur = all_strings_matched.setdefault(layer, {"indicators": set(), "evidence": []})
                    cur["indicators"].update(entry.get("indicators") or [])
                    for ev in entry.get("evidence") or []:
                        if len(cur["evidence"]) < 10 and ev not in cur["evidence"]:
                            cur["evidence"].append(ev)
                for layer, entry in matches.items():
                    layers.merge_indicator_matches(
                        {layer: entry}, source="rea", prefix=f"dex:{os.path.basename(dex)}: "
                    )
            if offset >= size:
                break
    result["dex"]["scanned_bytes"] = scanned
    result["dex"]["hits"] = [
        {"layer": layer, "indicators": sorted(entry["indicators"])[:12], "examples": entry["evidence"][:4]}
        for layer, entry in all_strings_matched.items()
    ]
    result["dex"]["hits_count"] = sum(len(v["indicators"]) for v in result["dex"]["hits"])
    if result["dex"]["files"]:
        result["notes"].append(
            f"REA DEX scan: {len(result['dex']['files'])} dex, "
            f"{result['dex']['strings_scanned']} strings, {scanned // 1024} KB scanned"
        )

    # 3) Optional JADX-backed REA commands when the provider is configured.
    if os.environ.get("REA_JADX_MCP_JAR") and apk and os.path.exists(apk):
        ok, data, err = _rea_call(["inspect-android-package", apk, "--json"], timeout=min(timeout, 180))
        if ok and isinstance(data, dict):
            texts = []
            _collect_strings(data, texts, limit=1500)
            texts = [t for t in texts if _DEX_KEYWORD_RE.search(t)][:400]
            if texts:
                layers.merge_indicator_matches(_indicator_matches(texts, indicators), source="rea:jadx")
                result["notes"].append("REA JADX package inspection included")
        elif err:
            result["notes"].append(f"REA JADX inspection skipped: {str(err)[:160]}")
    return result


def _collect_strings(value, out, limit=2000):
    if len(out) >= limit:
        return out
    if isinstance(value, str):
        text = value.strip()
        if text:
            out.append(text[:300])
    elif isinstance(value, dict):
        for item in value.values():
            _collect_strings(item, out, limit)
    elif isinstance(value, list):
        for item in value:
            _collect_strings(item, out, limit)
    return out


# --------------------------------------------------------------------------- Craft

def _craft_classes(apk, query, limit=60, timeout=60, offset=0):
    ok, data, err = _run_craft_cli(
        [
            "android-classes-find", "--path", apk, "--query", query,
            "--limit", str(limit), "--offset", str(offset),
        ],
        timeout=timeout,
    )
    if not ok or not isinstance(data, dict):
        return [], None, err or "classes-find failed"
    res = data.get("result") or {}
    return res.get("classes") or [], res.get("classes_total"), ""


def _craft_all_classes(apk, max_classes=8000, timeout=120):
    """List every class in one paged call (local filtering beats 20+ queries)."""
    out = []
    offset = 0
    total = None
    page = 5000
    while offset < max_classes:
        classes, total_now, err = _craft_classes(
            apk, "", limit=page, timeout=timeout, offset=offset
        )
        if err:
            return out, total, err
        if total_now is not None:
            total = total_now
        if not classes:
            break
        out.extend(classes)
        offset += len(classes)
        if total is not None and offset >= total:
            break
        if len(classes) < page:
            break
    return out, total, ""


def _craft_class_show(apk, class_name, timeout=45):
    ok, data, err = _run_craft_cli(
        ["android-class-show", "--path", apk, "--class-name", class_name], timeout=timeout
    )
    if not ok or not isinstance(data, dict):
        return None, err or "class-show failed"
    return data.get("result") or {}, ""


def _craft_method_show(apk, class_name, method_name, timeout=45):
    ok, data, err = _run_craft_cli(
        ["android-method-show", "--path", apk, "--class-name", class_name, "--method-name", method_name],
        timeout=timeout,
    )
    if not ok or not isinstance(data, dict):
        return None, err or "method-show failed"
    return data.get("result") or {}, ""


def _craft_deep(analysis, layers, targets, timeout=180, extra_dex_paths=None):
    result = {
        "available": bool(toolchain.find_craft_cli()),
        "engines": [],
        "notes": [],
        "manifest": None,
        "graph": None,
        "class_matches": {},
        "target_evidence": [],
        "extra_dex_scanned": [],
    }
    if not result["available"]:
        result["notes"].append("Craft Anything CLI not installed")
        return result
    apk = analysis.get("apk_path")
    if not apk or not os.path.exists(apk):
        result["notes"].append("APK path not available")
        return result
    result["engines"].append("craft-anything")

    # 1) Package show -> manifest + signing + dex metadata.
    ok, data, err = _run_craft_cli(["android-package-show", "--path", apk], timeout=min(timeout, 120))
    if ok and isinstance(data, dict):
        res = data.get("result") or {}
        manifest = res.get("manifest") or {}
        app = manifest.get("application") or {}
        result["manifest"] = {
            "package": res.get("package"),
            "debuggable": app.get("debuggable"),
            "network_security_config": app.get("network_security_config"),
            "uses_cleartext_traffic": app.get("uses_cleartext_traffic"),
            "application_name": app.get("name"),
            "dex": [
                {"name": d.get("name"), "classes": d.get("classes"), "strings": d.get("strings")}
                for d in (res.get("dex") or []) if isinstance(d, dict)
            ],
            "signing": res.get("signing"),
            "native_libraries": res.get("native_libraries"),
        }
        result["notes"].append(
            f"Craft package-show: package={res.get('package') or 'unknown'}, "
            f"debuggable={app.get('debuggable')}, nsc={app.get('network_security_config')}"
        )
    else:
        result["notes"].append(f"Craft android-package-show failed: {str(err)[:180]}")

    # 2) App graph -> runtimes (Flutter/React Native/Kotlin...) + native libs.
    ok, data, err = _run_craft_cli(["android-app-graph-build", "--path", apk], timeout=min(timeout, 120))
    if ok and isinstance(data, dict):
        res = data.get("result") or {}
        runtimes = [
            {"runtime": r.get("runtime"), "confidence": r.get("confidence")}
            for r in (res.get("runtimes") or []) if isinstance(r, dict)
        ]
        result["graph"] = {
            "runtimes": runtimes,
            "native_libraries": res.get("native_libraries"),
            "code": res.get("code"),
            "resources": res.get("resources"),
        }
        runtime_names = {str(r.get("runtime") or "").lower() for r in runtimes}
        if "flutter" in runtime_names:
            layers.add("SSL Pinning", "Flutter / native TLS", "runtime: flutter (Craft app-graph)", "craft")
        result["notes"].append(
            "Craft app-graph: runtimes=" + (", ".join(sorted(runtime_names)) or "none")
        )
    else:
        result["notes"].append(f"Craft android-app-graph-build failed: {str(err)[:180]}")

    # 3) Class discovery: one paged inventory, then strict local filtering.
    # DexProtector-decrypted DEX files are inventoried first so their real
    # classes win over any duplicate stub class descriptors.
    candidates = []
    seen_cls = set()
    inventory = []          # (source_path, class_item)
    manifest_dex = (result.get("manifest") or {}).get("dex") or []
    has_readable_dex = any(int(d.get("classes") or 0) > 0 for d in manifest_dex if isinstance(d, dict))
    base_classes = []
    base_err = ""
    if not result.get("manifest") or has_readable_dex:
        base_classes, base_total, base_err = _craft_all_classes(
            apk, max_classes=60000, timeout=min(timeout, 120)
        )
    else:
        base_err = "no readable classes*.dex in manifest/dex inventory"
    base_inventory_listed = (not base_err) and (base_total is not None or bool(base_classes))

    extra_paths = []
    for p in list(extra_dex_paths or []):
        if p and os.path.isfile(p) and p not in extra_paths:
            extra_paths.append(p)
    extra_total_classes = 0
    for dex_path in extra_paths:
        classes, total, derr = _craft_all_classes(
            dex_path, max_classes=60000, timeout=min(timeout, 120)
        )
        if classes:
            inventory.extend((dex_path, item) for item in classes)
            extra_total_classes += len(classes)
            result["extra_dex_scanned"].append(os.path.basename(dex_path))
        elif derr:
            result["notes"].append(
                f"Craft inventory {os.path.basename(dex_path)} failed: {str(derr)[:140]}"
            )
    if extra_paths:
        result["notes"].append(
            f"Craft DexProtector inventory: {extra_total_classes} classes from "
            f"{len(extra_paths)} decrypted DEX"
        )
    inventory.extend((apk, item) for item in base_classes)
    if not inventory and not base_inventory_listed:
        # Fallback path: query-based search when the full inventory failed.
        for query in _CANDIDATE_QUERIES:
            classes, _total, cerr = _craft_classes(
                apk, query, limit=60, timeout=min(timeout, 60)
            )
            if cerr:
                continue
            inventory.extend((apk, item) for item in classes)
    pkg = str((result.get("manifest") or {}).get("package") or "")
    scored = []
    for source_path, item in inventory:
        if isinstance(item, dict):
            name = item.get("name") or item.get("descriptor") or ""
            desc = item.get("descriptor") or ""
        else:
            name, desc = str(item), ""
        name = str(name).lstrip("L").rstrip(";").replace("/", ".")
        if not name or _is_excluded_class(name):
            continue
        pattern = desc or name
        if not _CLASS_CANDIDATE_RE.search(pattern) and not _CLASS_CANDIDATE_RE.search(name):
            continue
        if _CLASS_REJECT_RE.search(name):
            continue
        if name in seen_cls:
            continue
        seen_cls.add(name)
        layer = _layer_for_target(name, "")
        score = 0
        low = name.lower()
        for token, pts in (
            ("trustmanager", 5), ("hostnameverifier", 5), ("certificatepinner", 5),
            ("rootbeer", 5), ("rootcheck", 5), ("root", 3), ("sslpin", 5),
            ("pinning", 4), ("tamper", 4), ("frida", 4), ("xposed", 4),
            ("integrity", 3), ("signature", 3), ("safetynet", 4), ("attest", 3),
            ("security", 3), ("rasp", 4), ("guard", 2), ("shield", 2),
            ("emulat", 3), ("debug", 2), ("magisk", 3), ("busybox", 3),
        ):
            if token in low:
                score += pts
        if pkg and name.startswith(pkg + "."):
            score += 6
        if source_path != apk:
            score += 4
        scored.append((score, name, layer, source_path))
    scored.sort(key=lambda x: (-x[0], x[1]))
    selected = [s for s in scored if s[0] >= 5][:18]
    if len(selected) < 8:
        selected = scored[:18]
    for _score, name, layer, source_path in selected:
        candidates.append({"name": name, "layer": layer, "query": "", "path": source_path})
    result["class_matches"] = {
        c["name"]: (c["layer"] or "Security") for c in candidates
    }
    if candidates:
        total_classes = len(base_classes) + extra_total_classes
        result["notes"].append(
            f"Craft classes-find: {len(candidates)} candidate security class(es) "
            + (
                f"selected from {total_classes} classes"
                if total_classes else "from targeted queries"
            )
        )

    # 4) class-show: confirm methods + scalar return types; collect targets.
    confirmed = []
    confirmed_seen = set()
    class_path = {c["name"]: c.get("path") or apk for c in candidates}
    probe_deadline = time.time() + max(20, min(timeout, 120))
    for cand in candidates:
        if time.time() > probe_deadline and confirmed:
            break
        cls = cand["name"]
        info, cerr = _craft_class_show(cand.get("path") or apk, cls, timeout=min(timeout, 45))
        if not info:
            continue
        interfaces = [str(i) for i in (info.get("interfaces") or [])]
        superclass = str(info.get("superclass") or "")
        iface_low = " ".join(interfaces + [superclass]).lower()
        ssl_iface = (
            "x509trustmanager" in iface_low
            or "hostnameverifier" in iface_low
            or "webviewclient" in iface_low
        )
        if ssl_iface:
            layers.add("SSL Pinning", "TrustManager / HostnameVerifier",
                       f"Craft class {cls} implements {', '.join(interfaces) or superclass}", "craft")
        methods = info.get("methods") or []
        for m in methods:
            if not isinstance(m, dict):
                continue
            mname = str(m.get("name") or "")
            if not mname or mname.startswith("<"):
                continue
            ref = m.get("reference") or ""
            sig = m.get("signature") or ""
            ret = _ret_from_reference(ref) or _ret_from_signature(sig)
            if ret not in SCALAR_RETURNS:
                continue
            is_ssl_method = mname in ("checkServerTrusted", "checkClientTrusted", "verify", "onReceivedSslError")
            if not (_SECURITY_METHOD_RE.search(mname) or (ssl_iface and is_ssl_method)):
                continue
            layer = "SSL Pinning" if (ssl_iface and is_ssl_method) else _layer_for_target(cls, mname)
            if not layer:
                continue
            key = (cls, mname, ret, layer)
            if key in confirmed_seen:
                continue
            confirmed_seen.add(key)
            target = [cls, mname, ret, layer]
            confirmed.append(target)
            targets.append(target + ["craft:class-show"])
            layers.add(layer, _indicator_for_name(layer, cls + " " + mname),
                       f"Craft class-show {cls}.{mname}():{ret}", "craft")
    result["confirmed_targets"] = confirmed

    # 5) method-show on a bounded set: resolve embedded check strings.
    method_probe = []
    for target in confirmed[:18]:
        cls, mname, ret, layer = target
        if layer not in ("Root / Tamper", "SSL Pinning", "Integrity / Signature",
                         "Hooking / Instrumentation", "Debugger", "Emulator"):
            continue
        method_probe.append(target)
        if len(method_probe) >= 5:
            break
    indicators = _indicators()
    for cls, mname, ret, layer in method_probe:
        info, merr = _craft_method_show(
            class_path.get(cls, apk), cls, mname, timeout=min(timeout, 40)
        )
        if not info:
            continue
        texts = []
        for ins in info.get("instructions") or []:
            if isinstance(ins, dict) and ins.get("text"):
                texts.append(str(ins["text"]))
        listing = info.get("listing")
        if listing:
            texts.append(str(listing)[:4000])
        if not texts:
            continue
        blob = "\n".join(texts)
        matches = _indicator_matches([blob], indicators)
        for match_layer, entry in matches.items():
            layers.merge_indicator_matches({match_layer: entry}, source="craft:method", prefix=f"{cls}.{mname}: ")
        ev = {
            "class": cls,
            "method": mname,
            "layer": layer,
            "return": ret,
            "exit_calls": bool(re.search(r"System\.exit|killProcess|Runtime\.exit|SecurityException|Process\.kill", blob)),
            "strings": [t for t in texts if _DEX_KEYWORD_RE.search(t)][:6],
            "indicators": sorted({
                ind for entry in matches.values() for ind in (entry.get("indicators") or [])
            }),
        }
        result["target_evidence"].append(ev)
        layers.add(layer, _indicator_for_name(layer, cls + " " + mname),
                   f"Craft method-show {cls}.{mname}():{ret} ({len(ev['strings'])} check strings)", "craft")
    return result


def _decode_nsc_with_craft(analysis, apk_info, layers):
    """Decode compiled res/xml/*.xml through Craft's built-in AXML parser."""
    candidates = list(apk_info.get("xml_candidates") or [])
    if not candidates:
        return []
    decoded = []
    max_files = 16
    for start in range(0, min(len(candidates), 32), max_files):
        batch = candidates[start:start + max_files]
        ok, data, err = _run_craft_cli(
            [
                "android-resources-read", "--path", analysis.get("apk_path"),
                "--with-strings", "false", "--limit", "1",
                "--xml-files", json.dumps(batch),
            ],
            timeout=90,
        )
        if not ok or not isinstance(data, dict):
            continue
        res = data.get("result") or {}
        for item in res.get("xml") or []:
            if not isinstance(item, dict):
                continue
            xml_text = item.get("xml") or ""
            if "<network-security-config" in xml_text:
                decoded.append({"path": item.get("path") or "", "xml": xml_text})
    return decoded


# --------------------------------------------------------------------------- Ghidra

def _ghidra_deep(layers, timeout=8):
    result = {"available": False, "imports": [], "notes": []}
    base = get_ghidra_server_url()
    try:
        import requests

        probe = requests.get(base, timeout=2)
    except Exception as exc:
        result["notes"].append(f"Ghidra MCP not reachable: {str(exc)[:120]}")
        return result
    if not getattr(probe, "ok", False):
        result["notes"].append("Ghidra MCP not reachable")
        return result
    result["available"] = True
    try:
        from urllib.parse import urljoin

        resp = requests.get(urljoin(base, "list_imports"), timeout=timeout)
        if resp.ok:
            imports = [ln.strip() for ln in resp.text.splitlines() if ln.strip()]
            result["imports"] = imports[:200]
    except Exception as exc:
        result["notes"].append(f"Ghidra list_imports failed: {str(exc)[:140]}")
    tls_imports = [
        imp for imp in result["imports"]
        if re.search(r"SSL_CTX_set_custom_verify|SSL_get_verify_result|SSL_CTX_set_verify|"
                     r"SSL_CTX_set_cert_verify_callback|X509_verify_cert|X509_STORE_set_verify",
                     imp)
    ]
    if tls_imports:
        for imp in tls_imports[:6]:
            layers.add("SSL Pinning", "Flutter / native TLS", f"Ghidra import: {imp}", "ghidra")
    weak_re = re.compile(r"ptrace|fopen|open|access|stat|strstr|strcmp|system|exec|kill|syscall|property_get", re.I)
    result["security_imports"] = [imp for imp in result["imports"] if weak_re.search(imp)][:40]
    if result["security_imports"]:
        result["notes"].append(
            f"Ghidra imports: {len(result['imports'])} total, {len(result['security_imports'])} security-relevant"
        )
    return result


# --------------------------------------------------------------------------- public API

def deep_analyze(analysis, engine="deep", abi=None, timeout=180):
    """Run the deep evidence pass and return a JSON-serialisable dict.

    Never raises: pipeline callers can merge whatever evidence was produced.
    """
    started = time.time()
    result = {
        "engine": "deep",
        "available": True,
        "requested_engine": engine,
        "engines": [],
        "notes": [],
        "layers": {},
        "targets": [],
        "target_evidence": [],
        "artifact": {},
        "manifest": {"package": None, "application": {}, "has_manifest": False},
        "runtime": {"flutter": False, "react_native": False},
        "network_security_config": {
            "files": [], "pinned_domains": [], "pins": [], "trust_anchors": [],
            "cleartext": None, "debug_overrides": False,
        },
        "ssl": {
            "detected": False, "pins": [], "pinned_domains": [], "trust_anchors": [],
            "cleartext": None, "debug_overrides": False,
            "network_security_config": [], "flutter": False,
            "okhttp": False, "trustkit": False, "conscrypt": False,
            "custom_trustmanager": False, "hostname_verifier": False,
            "webview_ssl": False, "native_tls_imports": [],
        },
        "dex": {"files": [], "strings_scanned": 0, "hits": [], "hits_count": 0, "scanned_bytes": 0},
        "dexprotector": {"detected": False, "ran": False, "markers": []},
        "class_matches": {},
        "manifest_source": None,
        "nsc_source": None,
        "ghidra": {"available": False, "imports": []},
        "at": time.time(),
    }
    try:
        layers = _Layers()
        targets = []
        indicators = _indicators()

        apk = analysis.get("apk_path")
        apk_info = _inspect_apk(analysis)
        result["artifact"] = apk_info
        result["runtime"]["flutter"] = bool(apk_info.get("flutter"))
        result["runtime"]["react_native"] = bool(apk_info.get("react_native"))
        if apk_info.get("flutter"):
            result["engines"].append("artifact")
            layers.add("SSL Pinning", "Flutter / native TLS",
                       "libflutter.so present in " + ", ".join(apk_info.get("native_abis") or []),
                       "artifact")

        # --- DexProtector marker-gated unpack (only runs when markers exist) ---
        dp_raw = None
        dp_dex_paths = []
        dp_strings = []
        try:
            dp_raw = dex_protect.run_unpack(
                analysis,
                out_dir=dex_protect.default_out_dir(analysis),
                allow_runtime=bool(analysis.get("dexprotector_runtime")),
            )
        except Exception as exc:
            dp_raw = {
                "detected": False, "ran": False, "markers": [],
                "notes": [f"DexProtector integration failed: {exc}"],
            }
        result["dexprotector"] = dex_protect.public_summary(dp_raw)
        analysis["dexprotector"] = result["dexprotector"]
        if dp_raw.get("detected"):
            result["notes"].extend(dp_raw.get("notes") or [])
            if dp_raw.get("ran"):
                result["engines"].append("dexunprotector")
            dp_dex_paths = [
                p for p in (dp_raw.get("decrypted_dex") or []) if p and os.path.isfile(p)
            ]
            dp_strings = list(dp_raw.get("resolved_strings") or [])
            if dp_strings:
                matches = _indicator_matches(dp_strings, indicators)
                layers.merge_indicator_matches(
                    matches, source="dexprotector", prefix="DexProtector string: "
                )
                result["notes"].append(
                    f"DexProtector resolved strings: {len(dp_strings)} relevant literal(s)"
                )
            if dp_raw.get("error"):
                result["notes"].append(f"DexProtector: {dp_raw['error']}")

        # --- decoded resources / manifest / smali (apktool output) ---
        manifest, nsc_docs = _scan_decoded(analysis, layers, targets)
        if manifest.get("has_manifest"):
            result["manifest"] = manifest
            result["manifest_source"] = "decoded"
            result["engines"].append("decoded")
            app = manifest.get("application") or {}
            if app.get("network_security_config"):
                layers.add(
                    "SSL Pinning", "Network Security Config",
                    f"manifest networkSecurityConfig={app.get('network_security_config')}",
                    "decoded",
                )

        # --- Craft deep (package show, app graph, resources, class/method) ---
        run_craft = engine in ("deep", "smart", "all", "mcp", "rea+craft", "craft", "craft-anything", "both", None)
        craft_res = None
        if run_craft:
            try:
                craft_res = _craft_deep(
                    analysis, layers, targets, timeout=timeout,
                    extra_dex_paths=dp_dex_paths,
                )
            except Exception as exc:
                craft_res = {"available": False, "engines": [], "notes": [f"Craft deep failed: {exc}"]}
            result["engines"].extend(craft_res.get("engines") or [])
            result["notes"].extend(craft_res.get("notes") or [])
            result["class_matches"] = craft_res.get("class_matches") or {}
            result["target_evidence"].extend(craft_res.get("target_evidence") or [])
            if craft_res.get("manifest"):
                result["manifest"] = craft_res["manifest"]
                result["manifest_source"] = "craft"
                if not nsc_docs:
                    nsc_docs = _decode_nsc_with_craft(analysis, apk_info, layers) or []
                if craft_res["manifest"].get("network_security_config"):
                    result["engines"].append("craft")

        # --- manifest/XML -> NSC evidence ---
        if nsc_docs:
            result["nsc_source"] = "decoded" if any(d["path"].startswith("res/") and not d["path"].startswith("res/xml/x") for d in nsc_docs) else "craft"
            for doc in nsc_docs:
                parsed = parse_network_security_config(doc.get("xml") or "")
                if not parsed:
                    continue
                result["network_security_config"]["files"].append(doc.get("path"))
                layers.add("SSL Pinning", "Network Security Config",
                           f"network_security_config: {doc.get('path')}", "artifact")
                for dom in parsed["domains"]:
                    if dom not in result["network_security_config"]["pinned_domains"]:
                        result["network_security_config"]["pinned_domains"].append(dom)
                if parsed["pins"]:
                    layers.add(
                        "SSL Pinning", "Network Security Config",
                        f"pin-set: {len(parsed['pins'])} pin(s) for "
                        + (", ".join(parsed["domains"][:4]) or "base-config"),
                        "artifact",
                    )
                for pin in parsed["pins"]:
                    entry = dict(pin)
                    if entry not in result["network_security_config"]["pins"]:
                        result["network_security_config"]["pins"].append(entry)
                for src in parsed["trust_anchors"]:
                    if src not in result["network_security_config"]["trust_anchors"]:
                        result["network_security_config"]["trust_anchors"].append(src)
                    layers.add("SSL Pinning", "TrustManager / HostnameVerifier",
                               f"trust-anchors src={src}", "artifact")
                if parsed["cleartext"] is not None:
                    result["network_security_config"]["cleartext"] = parsed["cleartext"]
                result["network_security_config"]["debug_overrides"] = (
                    result["network_security_config"]["debug_overrides"] or parsed["debug_overrides"]
                )
        if result["manifest"].get("application", {}).get("network_security_config") and not result["network_security_config"]["files"]:
            # Manifest declares NSC but we could not decode it: still flag the layer.
            layers.add("SSL Pinning", "Network Security Config",
                       "manifest declares networkSecurityConfig="
                       + str(result["manifest"]["application"]["network_security_config"]),
                       result.get("manifest_source") or "artifact")

        # --- REA deep (Flutter build ID + DEX string tables) ---
        run_rea = engine in ("deep", "smart", "all", "mcp", "rea+craft", "rea", "both", None)
        rea_res = None
        if run_rea:
            try:
                rea_res = _rea_deep(
                    analysis, apk_info, layers, timeout=timeout,
                    extra_dex_paths=dp_dex_paths,
                )
            except Exception as exc:
                rea_res = {"available": False, "engines": [], "notes": [f"REA deep failed: {exc}"]}
            result["engines"].extend(rea_res.get("engines") or [])
            result["notes"].extend(rea_res.get("notes") or [])
            result["dex"] = rea_res.get("dex") or result["dex"]
            if rea_res.get("flutter"):
                detected = bool(rea_res["flutter"].get("detected"))
                result["runtime"]["flutter"] = bool(result["runtime"].get("flutter")) or detected
                if detected:
                    result["flutter_build"] = rea_res["flutter"]

        # --- Ghidra deep (imports) ---
        run_ghidra = engine in ("deep", "smart", "all", "mcp", "both", "ghidra", "rea+craft", None)
        if run_ghidra:
            try:
                ghidra_res = _ghidra_deep(layers, timeout=8)
            except Exception as exc:
                ghidra_res = {"available": False, "imports": [], "notes": [f"Ghidra deep failed: {exc}"]}
            result["ghidra"] = ghidra_res
            result["notes"].extend(ghidra_res.get("notes") or [])
            if ghidra_res.get("available"):
                result["engines"].append("ghidra")

        # --- normalize / dedupe targets (scalar returns only) ---
        normalized = []
        seen_targets = set()
        for raw in targets:
            src = raw[4] if len(raw) > 4 else None
            t = _normalize_target(raw, source=src)
            if not t:
                continue
            key = tuple(t[:4])
            if key in seen_targets:
                continue
            seen_targets.add(key)
            normalized.append(t)
            if len(normalized) >= 80:
                break
        result["targets"] = normalized
        if normalized:
            result["notes"].append(
                f"Deep confirmed {len(normalized)} hook target(s): "
                + ", ".join(f"{t[0]}.{t[1]}" for t in normalized[:6])
            )

        # --- merge layer-level indicator matches from text sources ---
        layer_dict = layers.as_dict()
        result["layers"] = layer_dict

        # --- SSL summary ---
        ssl = result["ssl"]
        ssl["flutter"] = bool(result["runtime"].get("flutter"))
        ssl["pins"] = result["network_security_config"]["pins"]
        ssl["pinned_domains"] = result["network_security_config"]["pinned_domains"]
        ssl["trust_anchors"] = result["network_security_config"]["trust_anchors"]
        ssl["cleartext"] = result["network_security_config"]["cleartext"]
        ssl["debug_overrides"] = result["network_security_config"]["debug_overrides"]
        ssl["network_security_config"] = result["network_security_config"]["files"]
        ssl_inds = (layer_dict.get("SSL Pinning") or {}).get("indicators") or []
        ssl_text = " | ".join(ssl_inds).lower()
        ssl["okhttp"] = "okhttp" in ssl_text or any("okhttp" in (c or "").lower() for c in result["class_matches"])
        ssl["trustkit"] = "trustkit" in ssl_text or any("trustkit" in (c or "").lower() for c in result["class_matches"])
        ssl["conscrypt"] = "conscrypt" in ssl_text
        cm_low = ssl_text.lower()
        ssl["custom_trustmanager"] = (
            "trustmanager" in cm_low or "trust manager" in cm_low
            or any(
                str(t[3]) == "SSL Pinning" and (
                    "checkservertrusted" in str(t[1]).lower()
                    or "checkclienttrusted" in str(t[1]).lower()
                )
                for t in normalized
            )
        )
        ssl["hostname_verifier"] = (
            "hostnameverifier" in cm_low or "hostname verifier" in cm_low
            or any(
                str(t[3]) == "SSL Pinning" and str(t[1]).lower() == "verify"
                for t in normalized
            )
        )
        ssl["webview_ssl"] = bool(any(
            t[3] == "SSL Pinning" and "sslerror" in t[1].lower() for t in normalized
        ))
        ssl["native_tls_imports"] = list(result.get("ghidra", {}).get("security_imports") or [])[:20]
        ssl["detected"] = bool(ssl_inds) or bool(result["network_security_config"]["files"]) or bool(
            [t for t in normalized if t[3] == "SSL Pinning"]
        )
        if ssl["detected"]:
            # Guarantee canonical indicators exist so hook-plan picks modules.
            if ssl["pins"] or ssl["pinned_domains"] or ssl["network_security_config"]:
                layers.add("SSL Pinning", "Network Security Config", None, "deep")
            if ssl["flutter"]:
                layers.add("SSL Pinning", "Flutter / native TLS", None, "deep")
            if ssl["custom_trustmanager"] or ssl["hostname_verifier"]:
                layers.add("SSL Pinning", "TrustManager / HostnameVerifier", None, "deep")
            if ssl["okhttp"]:
                layers.add("SSL Pinning", "OkHttp CertificatePinner", None, "deep")
            if ssl["trustkit"]:
                layers.add("SSL Pinning", "TrustKit", None, "deep")
            result["layers"] = layers.as_dict()
            ssl["indicators"] = (result["layers"].get("SSL Pinning") or {}).get("indicators") or []
    except Exception as exc:
        result["error"] = str(exc)[:400]
        try:
            from fsr.state import log_to_fsr_logs

            log_to_fsr_logs(f"[RASP] deep analysis error: {exc}")
        except Exception:
            pass
    result["elapsed_ms"] = int((time.time() - started) * 1000)
    return result


def deep_public(deep):
    """Trim the deep result for API responses / UI rendering."""
    if not isinstance(deep, dict):
        return None
    ssl = deep.get("ssl") or {}
    return {
        "available": bool(deep.get("available", True)),
        "engines": deep.get("engines") or [],
        "notes": (deep.get("notes") or [])[:20],
        "elapsed_ms": deep.get("elapsed_ms"),
        "layers": {
            layer: {
                "indicators": (entry or {}).get("indicators") or [],
                "sources": (entry or {}).get("sources") or [],
                "evidence": ((entry or {}).get("evidence") or [])[:8],
            }
            for layer, entry in (deep.get("layers") or {}).items()
        },
        "targets": deep.get("targets") or [],
        "runtime": deep.get("runtime") or {},
        "manifest": deep.get("manifest") or {},
        "network_security_config": deep.get("network_security_config") or {},
        "ssl": {
            key: ssl.get(key) for key in (
                "detected", "pins", "pinned_domains", "trust_anchors", "cleartext",
                "debug_overrides", "network_security_config", "flutter", "okhttp",
                "trustkit", "conscrypt", "custom_trustmanager", "hostname_verifier",
                "webview_ssl", "indicators",
            )
        },
        "dex": {
            "files": (deep.get("dex") or {}).get("files") or [],
            "strings_scanned": (deep.get("dex") or {}).get("strings_scanned") or 0,
            "hits": (deep.get("dex") or {}).get("hits") or [],
            "hits_count": (deep.get("dex") or {}).get("hits_count") or 0,
        },
        "class_matches": deep.get("class_matches") or {},
        "dexprotector": deep.get("dexprotector") or {"detected": False, "ran": False, "markers": []},
        "target_evidence": (deep.get("target_evidence") or [])[:8],
        "ghidra": {
            "available": bool((deep.get("ghidra") or {}).get("available")),
            "imports": len((deep.get("ghidra") or {}).get("imports") or []),
        },
        "error": deep.get("error"),
    }
