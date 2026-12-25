"""Generate targeted, crash-safe Frida hook scripts from a RASP analysis.

The static ``rasp-bypass.js`` bundle hooks a very wide surface (Build spoofing,
SystemProperties, Runtime.exec, PackageManager, libc fopen/open/stat/fgets/strstr/
ptrace...). That is safe on some targets (RootBeer) but breaks or crashes others.

This module builds a per-analysis hook plan from the actual findings/evidence
(indicators, native analysis layers, MCP evidence) and emits only the hooks that
are relevant. Every hook install is wrapped and reports the standard
``[RASP-BYPASS] hook <Layer> :: <name>`` / ``hit`` / ``skip`` evidence contract
so the existing gate can verify it.
"""
import json
import os
import re

SUPPORTED_LAYERS = (
    "Root / Tamper",
    "Hooking / Instrumentation",
    "Debugger",
    "Emulator",
    "Integrity / Signature",
    "SSL Pinning",
)

ROOT_PROPS = {
    "ro.debuggable": "0",
    "ro.secure": "1",
    "ro.build.tags": "release-keys",
    "ro.build.selinux": "0",
    "service.adb.root": "0",
    "ro.boot.verifiedbootstate": "green",
    "ro.boot.flash.locked": "1",
    "ro.boot.vbmeta.device_state": "locked",
    "ro.boot.selinux": "enforcing",
    "ro.boot.hardware": "qcom",
    "ro.boot.qemu": "",
    "ro.boot.mode": "normal",
    "ro.boot.warranty_bit": "0",
    "sys.oem_unlock_allowed": "0",
}

EMU_PROPS = {
    "ro.kernel.qemu": "",
    "ro.kernel.qemu.gles": "",
    "ro.boot.qemu": "",
    "ro.hardware": "qcom",
    "ro.boot.hardware": "qcom",
    "ro.product.model": "SM-G960F",
    "ro.product.brand": "samsung",
    "ro.product.manufacturer": "samsung",
    "ro.product.device": "starlte",
    "ro.product.name": "starltexx",
    "ro.build.product": "starlte",
    "ro.build.device": "starlte",
    "ro.build.fingerprint": "samsung/starltexx/starlte:10/QP1A.190711.020/G960FXXU9DTF1:user/release-keys",
    "ro.build.display.id": "QP1A.190711.020.G960FXXU9DTF1",
    "ro.boot.serialno": "R58M123456A",
    "ro.serialno": "R58M123456A",
    "ro.bootmode": "normal",
    "ro.baseband": "sdm845",
    "ro.boot.baseband": "sdm845",
    "gsm.version.baseband": "G960FXXU9DTF1",
}


def _indicators(analysis, layer):
    """Collect indicator names from smali findings, deep/native analysis and MCP."""
    inds = set()
    sources = [
        (analysis.get("findings") or {}).get(layer),
        ((analysis.get("mcp") or {}).get("layers") or {}).get(layer),
        (((analysis.get("native_analysis") or {}).get("result") or {}).get("layers") or {}).get(layer),
        ((analysis.get("deep") or {}).get("layers") or {}).get(layer),
    ]
    ssl_deep = ((analysis.get("deep") or {}).get("ssl") or {})
    if layer == "SSL Pinning" and isinstance(ssl_deep, dict):
        if ssl_deep.get("pins") or ssl_deep.get("pinned_domains") or ssl_deep.get("network_security_config"):
            inds.add("Network Security Config")
        if ssl_deep.get("flutter"):
            inds.add("Flutter / native TLS")
        if ssl_deep.get("okhttp"):
            inds.add("OkHttp CertificatePinner")
        if ssl_deep.get("trustkit"):
            inds.add("TrustKit")
        if ssl_deep.get("custom_trustmanager") or ssl_deep.get("hostname_verifier"):
            inds.add("TrustManager / HostnameVerifier")
    for src in sources:
        if not isinstance(src, dict):
            continue
        for ind in src.get("indicators") or []:
            inds.add(str(ind))
    return inds


def _deep_targets(analysis):
    """Confirmed [class, method, ret, layer] targets from the deep analysis pass."""
    deep = analysis.get("deep") or {}
    out = []
    seen = set()
    for raw in deep.get("targets") or []:
        if not isinstance(raw, (list, tuple)) or len(raw) < 4:
            continue
        cls = str(raw[0] or "").lstrip("L").rstrip(";").replace("/", ".")
        method = str(raw[1] or "")
        ret = str(raw[2] or "").upper()[:1]
        layer = str(raw[3] or "")
        if not cls or not method or ret not in ("Z", "I", "B", "S", "V"):
            continue
        key = (cls, method)
        if key in seen:
            continue
        seen.add(key)
        out.append([cls, method, ret, layer])
    return out


def _has_any(indicators, needles):
    text = " | ".join(sorted(indicators)).lower()
    return any(needle.lower() in text for needle in needles)


def _evidence_text(analysis, layer):
    entry = (analysis.get("findings") or {}).get(layer) or {}
    chunks = []
    for ev in entry.get("evidence") or []:
        if isinstance(ev, dict):
            chunks.append(str(ev.get("class") or ""))
            chunks.append(str(ev.get("snippet") or ""))
        else:
            chunks.append(str(ev))
    chunks.extend(str(x) for x in entry.get("mcp_evidence") or [])
    return " ".join(chunks).lower()


# --------------------------------------------------------------------------- JS blocks

_PREAMBLE = """/*
 * FSR dynamic RASP bypass - generated from analysis evidence
 * generated : {generated_at}
 * layers    : {layers_text}
 * modules   : {modules_text}
 */
'use strict';
var P = '[RASP-BYPASS]';
var _hits = 0;
function emit(kind, layer, name) {
    console.log(P + ' ' + kind + ' ' + layer + ' :: ' + name);
}
function hit(layer, msg) {
    _hits += 1;
    if (_hits <= 16) emit('hit', layer, msg);
}
function safeMany(layers, name, fn) {
    try {
        fn();
        for (var i = 0; i < layers.length; i++) emit('hook', layers[i], name);
        return true;
    } catch (e) {
        for (var j = 0; j < layers.length; j++) {
            emit('skip', layers[j], name + ': ' + (e && e.message ? e.message : e));
        }
        return false;
    }
}
function findExport(name) {
    try { if (typeof Module !== 'undefined' && Module.getGlobalExportByName) { var a = Module.getGlobalExportByName(name); if (a) return a; } } catch (e) {}
    try { if (typeof Module !== 'undefined' && Module.findExportByName) { var b = Module.findExportByName(null, name); if (b) return b; } } catch (e) {}
    try {
        if (typeof Process !== 'undefined') {
            var libs = ['libc.so', 'libssl.so', 'libflutter.so', 'libcrypto.so'];
            for (var i = 0; i < libs.length; i++) {
                try {
                    var m = Process.getModuleByName(libs[i]);
                    if (m.findExportByName) { var c = m.findExportByName(name); if (c) return c; }
                    if (m.getExportByName) { var d = m.getExportByName(name); if (d) return d; }
                } catch (e2) { /* try next module */ }
            }
        }
    } catch (e) {}
    return null;
}
function hookAll(method, impl) {
    if (!method) throw new Error('method missing');
    var overloads = method.overloads || [];
    var applied = 0;
    for (var i = 0; i < overloads.length; i++) {
        try { overloads[i].implementation = impl; applied += 1; } catch (e) { /* next overload */ }
    }
    if (!applied) {
        method.implementation = impl;
        applied = 1;
    }
    if (!applied) throw new Error('no hookable overload');
    return applied;
}
"""

_FILE_EXISTS_JS = r"""
    safeMany(@@LAYERS@@, 'java.io.File path filter', function () {
        var File = Java.use('java.io.File');
        var HIDE = /(^|\/)(su|busybox|magisk|supersu|superuser|frida|frida-server|linjector|gum-js-loop|gmain|qemu_pipe|goldfish|goldfish_pipe|qemu_trace|qemud|genymotion|vbox86p|nox|bluestacks|ldplayer|memu|android_x86|xposed|lsposed|substrate|zygisk|riru|shamiko|rootbeer|daemonsu)(\/|$)|system\/(app|bin|xbin)\/(Superuser\.apk|su|daemonsu)|\/data\/adb|\/sbin\/\.magisk|\/su\/bin/i;
        function hidden(f) {
            try { var p = String(f.getAbsolutePath()); return !!(p && HIDE.test(p)); } catch (e) { return false; }
        }
        var origExists = File.exists;
        File.exists.implementation = function () {
            if (hidden(this)) { hit(@@PRIMARY_LAYER@@, 'File.exists HIDDEN: ' + this.getAbsolutePath()); return false; }
            return origExists.call(this);
        };
        function guardBool(name) {
            try {
                var orig = File[name];
                if (!orig) return;
                orig.implementation = function () {
                    if (hidden(this)) { hit(@@PRIMARY_LAYER@@, 'File.' + name + ' HIDDEN: ' + this.getAbsolutePath()); return false; }
                    return orig.call(this);
                };
            } catch (e) { /* method absent */ }
        }
        guardBool('canRead');
        guardBool('isDirectory');
        guardBool('isFile');
        try {
            var FIS = Java.use('java.io.FileInputStream');
            FIS.$init.overloads.forEach(function (over) {
                var types = over.argumentTypes || [];
                if (types.length !== 1) return;
                var isStr = String(types[0].className) === 'java.lang.String';
                var isFile = String(types[0].className) === 'java.io.File';
                if (!isStr && !isFile) return;
                over.implementation = function (arg) {
                    var p = isStr ? String(arg) : (arg && arg.getAbsolutePath ? String(arg.getAbsolutePath()) : '');
                    if (p && HIDE.test(p)) {
                        hit(@@PRIMARY_LAYER@@, 'FileInputStream HIDDEN: ' + p);
                        return over.call(this, isStr ? '/dev/null' : Java.use('java.io.File').$new('/dev/null'));
                    }
                    return over.call(this, arg);
                };
            });
        } catch (e) { /* ignore */ }
    });
"""

_SYSTEM_PROPS_JS = """
    safeMany(@@LAYERS@@, 'android.os.SystemProperties.get (targeted keys)', function () {
        var SP = Java.use('android.os.SystemProperties');
        var SPOOF = @@SPOOF@@;
        SP.get.overloads.forEach(function (over) {
            over.implementation = function () {
                var key = '';
                try { key = String(arguments[0]); } catch (e) { key = ''; }
                if (Object.prototype.hasOwnProperty.call(SPOOF, key)) {
                    hit(@@PRIMARY_LAYER@@, 'SystemProperties ' + key + ' -> ' + SPOOF[key]);
                    return SPOOF[key];
                }
                return over.apply(this, arguments);
            };
        });
    });
"""

_DEBUG_FLAGS_JS = """
    safeMany(@@LAYERS@@, 'android.os.Debug flags', function () {
        var Debug = Java.use('android.os.Debug');
        Debug.isDebuggerConnected.implementation = function () {
            hit(@@PRIMARY_LAYER@@, 'Debug.isDebuggerConnected() -> false');
            return false;
        };
        Debug.waitingForDebugger.implementation = function () {
            hit(@@PRIMARY_LAYER@@, 'Debug.waitingForDebugger() -> false');
            return false;
        };
    });
"""

_CLASS_HIDE_JS = r"""
    safeMany(@@LAYERS@@, 'Class.forName / ClassLoader.loadClass hide', function () {
        var HIDE_CLASS = /^(de\.robv\.android\.xposed\.|com\.saurik\.substrate\.|re\.frida\.|org\.lsposed\.|io\.github\.frida\.)/;
        var CNFE = Java.use('java.lang.ClassNotFoundException');
        var hooked = false;
        try {
            var Cls = Java.use('java.lang.Class');
            Cls.forName.overloads.forEach(function (over) {
                if (!over.argumentTypes || over.argumentTypes.length !== 1) return;
                over.implementation = function (name) {
                    if (typeof name === 'string' && HIDE_CLASS.test(name)) {
                        hit(@@PRIMARY_LAYER@@, 'Class.forName hidden: ' + name);
                        throw CNFE.$new(name);
                    }
                    return over.call(this, name);
                };
                hooked = true;
            });
        } catch (e) { /* ignore */ }
        try {
            var CL = Java.use('java.lang.ClassLoader');
            CL.loadClass.overloads.forEach(function (over) {
                if (!over.argumentTypes || over.argumentTypes.length !== 1) return;
                over.implementation = function (name) {
                    if (typeof name === 'string' && HIDE_CLASS.test(name)) {
                        hit(@@PRIMARY_LAYER@@, 'ClassLoader.loadClass hidden: ' + name);
                        throw CNFE.$new(name);
                    }
                    return over.call(this, name);
                };
                hooked = true;
            });
        } catch (e) { /* ignore */ }
        if (!hooked) throw new Error('Class.forName not hookable');
    });
"""

_RUNTIME_EXEC_JS = """
    safeMany(@@LAYERS@@, 'Runtime.exec (root-probe/getprop filter)', function () {
        var Runtime = Java.use('java.lang.Runtime');
        var SPOOF = @@PROP_SPOOF@@;
        var execArr = Runtime.exec.overload('[Ljava.lang.String;');
        var execStr = Runtime.exec.overload('java.lang.String');
        function getpropKey(argv) {
            for (var i = 0; i < argv.length - 1; i++) {
                var base = String(argv[i]).replace(/\\\\/g, '/').split('/').pop();
                if (base === 'getprop') {
                    var key = String(argv[i + 1]);
                    if (Object.prototype.hasOwnProperty.call(SPOOF, key)) return key;
                }
            }
            return null;
        }
        function isProbe(argv) {
            if (!argv || !argv.length) return false;
            var joined = ' ' + argv.join(' ') + ' ';
            if (/(^|[\\s/])(su|busybox|magisk|supersu|superuser|rootbeer|xposed|lsposed|substrate|frida|zygisk|riru|shamiko|daemonsu)([\\s/]|$)/i.test(joined)) return true;
            if (/\\bwhich\\s+(su|busybox|magisk)\\b/i.test(joined)) return true;
            return false;
        }
        function echoCmd(value) {
            return Java.array('java.lang.String', ['/system/bin/echo', String(value)]);
        }
        function runFake(cmdArray, origOverload, self) {
            return origOverload.call(self, cmdArray);
        }
        execArr.implementation = function (cmd) {
            try {
                var list = [];
                for (var i = 0; i < cmd.length; i++) list.push(String(cmd[i]));
                var key = getpropKey(list);
                if (key !== null) {
                    hit(@@PRIMARY_LAYER@@, 'Runtime.exec getprop ' + key + ' -> ' + JSON.stringify(SPOOF[key]));
                    return runFake(echoCmd(SPOOF[key]), execArr, this);
                }
                if (isProbe(list)) {
                    hit(@@PRIMARY_LAYER@@, 'Runtime.exec BLOCKED: ' + list.join(' '));
                    return runFake(Java.array('java.lang.String', ['/system/bin/true']), execArr, this);
                }
            } catch (e) { /* fall through */ }
            return execArr.call(this, cmd);
        };
        execStr.implementation = function (cmd) {
            try {
                var s = String(cmd);
                var list = s.trim().split(/\\s+/);
                var key = getpropKey(list);
                if (key !== null) {
                    hit(@@PRIMARY_LAYER@@, 'Runtime.exec getprop ' + key + ' -> ' + JSON.stringify(SPOOF[key]));
                    return runFake(echoCmd(SPOOF[key]), execArr, this);
                }
                if (isProbe(list)) {
                    hit(@@PRIMARY_LAYER@@, 'Runtime.exec BLOCKED: ' + s);
                    return runFake(Java.array('java.lang.String', ['/system/bin/true']), execArr, this);
                }
            } catch (e) { /* ignore */ }
            return execStr.call(this, cmd);
        };
    });
"""

_PROCESS_BUILDER_JS = """
    safeMany(@@LAYERS@@, 'ProcessBuilder.start (root-probe/getprop filter)', function () {
        var PB = Java.use('java.lang.ProcessBuilder');
        var Arrays = Java.use('java.util.Arrays');
        var SPOOF = @@PROP_SPOOF@@;
        var origStart = PB.start;
        function getpropKey(list) {
            for (var i = 0; i < list.length - 1; i++) {
                var base = String(list[i]).replace(/\\\\/g, '/').split('/').pop();
                if (base === 'getprop') {
                    var key = String(list[i + 1]);
                    if (Object.prototype.hasOwnProperty.call(SPOOF, key)) return key;
                }
            }
            return null;
        }
        PB.start.implementation = function () {
            try {
                var cmd = this.command();
                if (cmd && cmd.size()) {
                    var list = [];
                    for (var i = 0; i < cmd.size(); i++) list.push(String(cmd.get(i)));
                    var rewritten = null;
                    var key = getpropKey(list);
                    if (key !== null) {
                        hit(@@PRIMARY_LAYER@@, 'ProcessBuilder getprop ' + key + ' -> ' + JSON.stringify(SPOOF[key]));
                        rewritten = Java.array('java.lang.String', ['/system/bin/echo', String(SPOOF[key])]);
                    } else {
                        var joined = list.join(' ');
                        if (/(^|[\\s/])(su|busybox|magisk|supersu|superuser|rootbeer|xposed|lsposed|substrate|frida|zygisk|riru|shamiko|daemonsu)([\\s/]|$)|\\bwhich\\s+(su|busybox|magisk)\\b/i.test(joined)) {
                            hit(@@PRIMARY_LAYER@@, 'ProcessBuilder BLOCKED: ' + joined);
                            rewritten = Java.array('java.lang.String', ['/system/bin/true']);
                        }
                    }
                    if (rewritten) {
                        this.command.overload('java.util.List').call(this, Arrays.asList(rewritten));
                    }
                }
            } catch (e) { /* ignore */ }
            return origStart.call(this);
        };
    });
"""

_PACKAGE_HIDE_JS = """
    safeMany(@@LAYERS@@, 'PackageManager root/hook package hiding', function () {
        var PM = Java.use('android.app.ApplicationPackageManager');
        var NNF = Java.use('android.content.pm.PackageManager$NameNotFoundException');
        var HIDE_PKG = /(magisk|superuser|supersu|noshufou\\.android\\.su|koushikdutta|chainfire\\.supersu|topjohnwu|kingouser|rootcloak|hidemyroot|rootbeer|xposed|lsposed|edxposed|substrate|saurik|frida|re\\.frida|frida\\.server|zygisk|riru|shamiko|kernelsu|apatch)/i;
        PM.getPackageInfo.overloads.forEach(function (over) {
            over.implementation = function () {
                var pkg = String(arguments[0]);
                if (HIDE_PKG.test(pkg)) {
                    hit(@@PRIMARY_LAYER@@, 'PackageManager HIDDEN: ' + pkg);
                    throw NNF.$new(pkg);
                }
                return over.apply(this, arguments);
            };
        });
        ['getInstalledPackages', 'getInstalledApplications'].forEach(function (method) {
            if (!PM[method]) return;
            PM[method].overloads.forEach(function (over) {
                over.implementation = function () {
                    var list = over.apply(this, arguments);
                    try {
                        var out = Java.use('java.util.ArrayList').$new();
                        var n = list.size();
                        for (var i = 0; i < n; i++) {
                            var item = list.get(i);
                            var pname = '';
                            try { pname = String(item.packageName.value); } catch (e) { pname = ''; }
                            if (pname && HIDE_PKG.test(pname)) {
                                hit(@@PRIMARY_LAYER@@, method + ' HIDDEN: ' + pname);
                                continue;
                            }
                            out.add(item);
                        }
                        return out;
                    } catch (e) { return list; }
                };
            });
        });
    });
"""

_ROOTBEER_JS = """
    safeMany(@@LAYERS@@, 'RootBeer SDK hooks', function () {
        var RB = Java.use('com.scottyab.rootbeer.RootBeer');
        var bools = [
            'isRooted', 'isRootedWithBusyBoxCheck', 'isRootedWithoutBusyBoxCheck',
            'checkForRootNative', 'checkForRoot', 'checkForBinary', 'checkSuExists',
            'checkForSuBinary', 'checkForBusyBoxBinary', 'checkForDangerousProps', 'checkForMagiskBinary',
            'checkForRWPaths', 'detectPotentiallyDangerousApps', 'detectRootCloakingApps',
            'detectRootManagementApps', 'detectTestKeys', 'checkForNativeLibraryReadAccess'
        ];
        bools.forEach(function (name) {
            try {
                var method = RB[name];
                if (!method) return;
                method.overloads.forEach(function (over) {
                    over.implementation = function () {
                        hit(@@PRIMARY_LAYER@@, 'RootBeer.' + name + '() -> false');
                        return false;
                    };
                });
            } catch (e) { /* method absent */ }
        });
        try {
            RB.canLoadNativeLibrary.overloads.forEach(function (over) {
                over.implementation = function () {
                    hit(@@PRIMARY_LAYER@@, 'RootBeer.canLoadNativeLibrary() -> true');
                    return true;
                };
            });
        } catch (e) { /* ignore */ }
        try {
            var RBN = Java.use('com.scottyab.rootbeer.RootBeerNative');
            RBN.checkForRoot.overloads.forEach(function (over) {
                over.implementation = function () {
                    hit(@@PRIMARY_LAYER@@, 'RootBeerNative.checkForRoot() -> 0');
                    return 0;
                };
            });
        } catch (e) { /* optional native helper */ }
    });
"""

_BUFFERED_READER_JS = """
    safeMany(@@LAYERS@@, 'BufferedReader.readLine (TracerPid/frida/build.prop filter)', function () {
        var BR = Java.use('java.io.BufferedReader');
        var orig = BR.readLine.overload();
        orig.implementation = function () {
            var line = orig.call(this);
            if (line !== null && line !== undefined) {
                var s = String(line);
                if (/(frida|linjector|gum-js-loop|gmain|frida-agent|magisk|zygisk|riru|shamiko|xposed|lsposed|substrate)/i.test(s)) {
                    hit(@@PRIMARY_LAYER@@, 'frida line filtered from /proc read');
                    return '';
                }
                if (/(ranchu|goldfish|qemu|Android SDK built for|sdk_gphone|google_sdk|generic\\/sdk\\/generic|emulator)/i.test(s)) {
                    hit(@@PRIMARY_LAYER@@, 'emulator line filtered from proc read');
                    return '';
                }
                if (/^TracerPid:\\s*[1-9]/.test(s)) {
                    hit(@@PRIMARY_LAYER@@, 'TracerPid masked');
                    return 'TracerPid:\\t0\\n';
                }
                if (s.indexOf('ro.build.tags=test-keys') !== -1) {
                    hit(@@PRIMARY_LAYER@@, 'build.prop test-keys filtered');
                    return s.replace('ro.build.tags=test-keys', 'ro.build.tags=release-keys');
                }
            }
            return line;
        };
    });
"""

_EMULATOR_BUILD_JS = """
    safeMany(@@LAYERS@@, 'Build fields spoof (TAGS/TYPE/FINGERPRINT)', function () {
        var layers = @@LAYERS@@;
        var isEmu = layers.indexOf('Emulator') !== -1;
        var Build = Java.use('android.os.Build');
        var fields = { TAGS: 'release-keys', TYPE: 'user' };
        if (isEmu) {
            fields.PRODUCT = 'starltexx';
            fields.MANUFACTURER = 'samsung';
            fields.BRAND = 'samsung';
            fields.DEVICE = 'starlte';
            fields.MODEL = 'SM-G960F';
            fields.HARDWARE = 'qcom';
            fields.BOARD = 'starlte';
            fields.BOOTLOADER = 'G960FXXU9DTF1';
            fields.DISPLAY = 'QP1A.190711.020';
            fields.SOC_MANUFACTURER = 'Qualcomm';
            fields.SOC_MODEL = 'SDM845';
            fields.FINGERPRINT = 'samsung/starltexx/starlte:10/QP1A.190711.020/G960FXXU9DTF1:user/release-keys';
        }
        Object.keys(fields).forEach(function (k) {
            try { if (Build[k]) Build[k].value = fields[k]; } catch (e) { /* ROM locked field */ }
        });
    });
"""

_EMULATOR_ENV_JS = """
    safeMany(@@LAYERS@@, 'emulator telephony/settings spoof', function () {
        var TM = Java.use('android.telephony.TelephonyManager');
        function hookNoArg(name, value) {
            try {
                var method = TM[name];
                if (!method) return;
                var overloads = method.overloads || [];
                overloads.forEach(function (over) {
                    if (over.argumentTypes && over.argumentTypes.length) return;
                    over.implementation = function () {
                        hit(@@PRIMARY_LAYER@@, 'TelephonyManager.' + name + '() spoofed');
                        return value;
                    };
                });
            } catch (e) { /* method absent / hidden API */ }
        }
        hookNoArg('getDeviceId', '359123456789012');
        hookNoArg('getImei', '359123456789012');
        hookNoArg('getMeid', '359123456789012');
        hookNoArg('getSubscriberId', '510100123456789');
        hookNoArg('getSimSerialNumber', '89621012345678901234');
        hookNoArg('getLine1Number', '+6281234567890');
        hookNoArg('getSimOperator', '51010');
        hookNoArg('getSimOperatorName', 'Indosat');
        hookNoArg('getNetworkOperator', '51010');
        hookNoArg('getNetworkOperatorName', 'Indosat');
        hookNoArg('getSimCountryIso', 'id');
        hookNoArg('getNetworkCountryIso', 'id');
        hookNoArg('getSimState', 5);
        hookNoArg('getPhoneType', 1);
        try {
            var Sec = Java.use('android.provider.Settings$Secure');
            var Glob = Java.use('android.provider.Settings$Global');
            var CHECK_KEYS = /^(adb_enabled|development_settings_enabled|mock_location)$/;
            [Sec, Glob].forEach(function (Cls) {
                ['getInt', 'getString'].forEach(function (mn) {
                    try {
                        if (!Cls[mn]) return;
                        Cls[mn].overloads.forEach(function (over) {
                            over.implementation = function () {
                                var key = '';
                                for (var i = 0; i < arguments.length; i++) {
                                    if (typeof arguments[i] === 'string') { key = arguments[i]; break; }
                                }
                                if (CHECK_KEYS.test(key)) {
                                    hit(@@PRIMARY_LAYER@@, 'Settings.' + mn + '(' + key + ') spoofed');
                                    return mn === 'getString' ? '0' : 0;
                                }
                                return over.apply(this, arguments);
                            };
                        });
                    } catch (e) { /* ignore */ }
                });
            });
        } catch (e) { /* Settings unavailable */ }
    });
"""

_INTEGRITY_INSTALLER_JS = """
    safeMany(@@LAYERS@@, 'PackageManager installer spoof', function () {
        var PM = Java.use('android.app.ApplicationPackageManager');
        var orig = PM.getInstallerPackageName;
        PM.getInstallerPackageName.implementation = function (pkg) {
            var who = orig.call(this, pkg);
            if (who === null || who === undefined || /unknown|adb|test|sideload/i.test(String(who))) {
                hit(@@PRIMARY_LAYER@@, 'installer forged for ' + pkg);
                return 'com.android.vending';
            }
            return who;
        };
    });
"""

_INTEGRITY_SIGNATURES_JS = """
    safeMany(@@LAYERS@@, 'PackageManager.checkSignatures hook', function () {
        var hooked = false;
        var classes = ['android.content.pm.PackageManager', 'android.app.ApplicationPackageManager'];
        for (var i = 0; i < classes.length; i++) {
            try {
                var Cls = Java.use(classes[i]);
                if (Cls.checkSignatures) {
                    hookAll(Cls.checkSignatures, function () {
                        hit(@@PRIMARY_LAYER@@, 'checkSignatures -> SIGNATURE_MATCH');
                        return 0;
                    });
                    hooked = true;
                }
            } catch (e) { /* try next class */ }
        }
        if (!hooked) throw new Error('checkSignatures not found');
    });
"""

_SSL_WEBVIEW_JS = """
    safeMany(['SSL Pinning'], 'WebViewClient.onReceivedSslError proceed', function () {
        var WVC = Java.use('android.webkit.WebViewClient');
        hookAll(WVC.onReceivedSslError, function (view, handler, error) {
            try { handler.proceed(); hit('SSL Pinning', 'WebView SSL error proceeded'); } catch (e) { /* ignore */ }
        });
    });
"""

_SSL_TRUSTMANAGER_JS = """
    safeMany(['SSL Pinning'], 'conscrypt.TrustManagerImpl.verifyChain', function () {
        var classes = ['com.android.org.conscrypt.TrustManagerImpl', 'org.conscrypt.TrustManagerImpl'];
        var installed = false;
        for (var i = 0; i < classes.length; i++) {
            try {
                var TM = Java.use(classes[i]);
                var overloads = TM.verifyChain.overloads || [];
                var applied = 0;
                overloads.forEach(function (over) {
                    if (over.argumentTypes && over.argumentTypes.length < 4) return;
                    try {
                        over.implementation = function () {
                            try { hit('SSL Pinning', 'TrustManagerImpl.verifyChain bypassed'); } catch (e) { /* ignore */ }
                            return arguments[0];
                        };
                        applied += 1;
                    } catch (e) { /* overload not hookable */ }
                });
                if (applied) installed = true;
            } catch (e) { /* try next */ }
        }
        if (!installed) throw new Error('TrustManagerImpl.verifyChain not hookable');
    });
"""

_SSL_OKHTTP_JS = """
    safeMany(['SSL Pinning'], 'OkHttp CertificatePinner.check no-op', function () {
        var hooked = false;
        try {
            var Pinner = Java.use('okhttp3.CertificatePinner');
            hookAll(Pinner.check, function () {
                try { hit('SSL Pinning', 'CertificatePinner.check(' + arguments[0] + ')'); } catch (e) { /* ignore */ }
            });
            hooked = true;
        } catch (e) { /* okhttp3 absent */ }
        try {
            var Legacy = Java.use('com.squareup.okhttp.CertificatePinner');
            hookAll(Legacy.check, function () {
                try { hit('SSL Pinning', 'legacy CertificatePinner.check(' + arguments[0] + ')'); } catch (e) { /* ignore */ }
            });
            hooked = true;
        } catch (e) { /* legacy absent */ }
        if (!hooked) throw new Error('CertificatePinner not found');
    });
"""

_SSL_TRUSTKIT_JS = """
    safeMany(['SSL Pinning'], 'TrustKit hostname/pinning bypass', function () {
        var OkHostnameVerifier = Java.use('com.datatheorem.android.trustkit.pinning.OkHostnameVerifier');
        hookAll(OkHostnameVerifier.verify, function () {
            try { hit('SSL Pinning', 'TrustKit OkHostnameVerifier.verify(' + arguments[0] + ')'); } catch (e) { /* ignore */ }
            return true;
        });
        try {
            var PinningTrustManager = Java.use('com.datatheorem.android.trustkit.pinning.PinningTrustManager');
            hookAll(PinningTrustManager.checkServerTrusted, function () {
                hit('SSL Pinning', 'TrustKit PinningTrustManager.checkServerTrusted');
            });
        } catch (e) { /* optional */ }
    });
"""

_SSL_HOSTNAME_JS = """
    safeMany(['SSL Pinning'], 'OkHostnameVerifier.verify -> true', function () {
        var hooked = false;
        var names = [
            'okhttp3.internal.tls.OkHostnameVerifier',
            'com.android.okhttp.internal.tls.OkHostnameVerifier'
        ];
        for (var i = 0; i < names.length; i++) {
            try {
                var Cls = Java.use(names[i]);
                hookAll(Cls.verify, function () {
                    try { hit('SSL Pinning', 'HostnameVerifier.verify(' + arguments[0] + ')'); } catch (e) { /* ignore */ }
                    return true;
                });
                hooked = true;
            } catch (e) { /* try next */ }
        }
        if (!hooked) throw new Error('OkHostnameVerifier not found');
    });
"""

_SSL_NATIVE_JS = """
    safeMany(['SSL Pinning'], 'native SSL_get_verify_result -> 0', function () {
        var addr = findExport('SSL_get_verify_result');
        if (!addr) throw new Error('SSL_get_verify_result not found');
        Interceptor.attach(addr, {
            onLeave: function (retval) {
                try { retval.replace(ptr(0)); hit('SSL Pinning', 'SSL_get_verify_result -> 0'); } catch (e) { /* ignore */ }
            }
        });
    });
    safeMany(['SSL Pinning'], 'native ssl_crypto_x509_session_verify_cert_chain -> 1', function () {
        var addr = findExport('ssl_crypto_x509_session_verify_cert_chain');
        if (!addr) throw new Error('ssl_crypto_x509_session_verify_cert_chain not found');
        Interceptor.attach(addr, {
            onLeave: function (retval) {
                try { retval.replace(ptr(1)); hit('SSL Pinning', 'session_verify_cert_chain -> 1'); } catch (e) { /* ignore */ }
            }
        });
    });
    safeMany(['SSL Pinning'], 'native X509_verify_cert -> 1', function () {
        var addr = findExport('X509_verify_cert');
        if (!addr) throw new Error('X509_verify_cert not found');
        Interceptor.attach(addr, {
            onLeave: function (retval) {
                try { retval.replace(ptr(1)); hit('SSL Pinning', 'X509_verify_cert -> 1'); } catch (e) { /* ignore */ }
            }
        });
    });
    safeMany(['SSL Pinning'], 'native X509_STORE_CTX_get_error -> 0', function () {
        var addr = findExport('X509_STORE_CTX_get_error');
        if (!addr) throw new Error('X509_STORE_CTX_get_error not found');
        Interceptor.attach(addr, {
            onLeave: function (retval) {
                try { retval.replace(ptr(0)); } catch (e) { /* ignore */ }
            }
        });
    });
    safeMany(['SSL Pinning'], 'native SSL_CTX_set_custom_verify bypass', function () {
        var addr = findExport('SSL_CTX_set_custom_verify');
        if (!addr) throw new Error('SSL_CTX_set_custom_verify not found');
        var okCb = new NativeCallback(function (ssl, state, outAlert) {
            try { hit('SSL Pinning', 'custom_verify callback -> ok'); } catch (e) { /* ignore */ }
            return 0;
        }, 'int', ['pointer', 'int', 'pointer']);
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try { args[1] = okCb; } catch (e) { /* ignore */ }
            }
        });
        hit('SSL Pinning', 'SSL_CTX_set_custom_verify callback patched');
    });
"""

_NATIVE_PATHS_JS = r"""
    safeMany(@@LAYERS@@, 'native libc root/frida path filter', function () {
        if (typeof Interceptor === 'undefined') throw new Error('native API unavailable');
        var HIDE = /(^|\/)(su|busybox|magisk|supersu|superuser|frida|linjector|gum-js-loop|gmain|qemu_pipe|goldfish|goldfish_pipe|qemu_trace|qemud|genymotion|vbox86p|nox|bluestacks|ldplayer|memu|android_x86|xposed|lsposed|substrate|zygisk|riru|shamiko|rootbeer|daemonsu)(\/|$)|system\/(app|bin|xbin)\/(Superuser\.apk|su|daemonsu)|\/data\/adb|\/sbin\/\.magisk|\/su\/bin|frida/i;
        var SAFE = Memory.allocUtf8String('/nonexistent-fsr-hidden');
        var hooked = 0;
        function guard(name, idx) {
            var addr = findExport(name);
            if (!addr) return false;
            try {
                Interceptor.attach(addr, {
                    onEnter: function (args) {
                        try {
                            var p = args[idx];
                            if (!p || p.isNull()) return;
                            var path = p.readCString() || '';
                            if (path && HIDE.test(path)) {
                                args[idx] = SAFE;
                                hit(@@PRIMARY_LAYER@@, 'native ' + name + ' HIDDEN: ' + path);
                            }
                        } catch (e) { /* ignore */ }
                    }
                });
                return true;
            } catch (e) { return false; }
        }
        if (guard('fopen', 0)) hooked++;
        if (guard('open', 0)) hooked++;
        if (guard('openat', 1)) hooked++;
        if (guard('access', 0)) hooked++;
        if (guard('faccessat', 1)) hooked++;
        if (guard('stat', 0)) hooked++;
        if (guard('lstat', 0)) hooked++;
        if (guard('fstatat', 1)) hooked++;
        if (guard('opendir', 0)) hooked++;
        if (!hooked) throw new Error('no libc path symbols found');
    });
"""

_NATIVE_EXIT_GUARD_JS = """
    safeMany(@@LAYERS@@, 'native _exit/exit/kill/abort guard', function () {
        if (typeof Interceptor === 'undefined' || typeof NativeCallback === 'undefined') {
            throw new Error('native API unavailable');
        }
        function stack() {
            try {
                if (typeof Thread === 'undefined' || typeof Backtracer === 'undefined') return '';
                var frames = Thread.backtrace(null, Backtracer.ACCURATE);
                return frames.slice(0, 8).map(function (a) {
                    try { return String(DebugSymbol.fromAddress(a)); } catch (e) { return a.toString(); }
                }).join(' <- ');
            } catch (e) { return ''; }
        }
        function isTermSig(sig) {
            return sig === 3 || sig === 6 || sig === 9 || sig === 15 || sig === 31;
        }
        function replaceVoid(name, sig) {
            var addr = findExport(name);
            if (!addr) return false;
            Interceptor.replace(addr, new NativeCallback(function () {
                try {
                    var first = arguments.length ? arguments[0] : '';
                    hit(@@PRIMARY_LAYER@@, 'native ' + name + '(' + first + ') blocked ' + stack());
                } catch (e) { /* ignore */ }
            }, 'void', sig || ['int']));
            return true;
        }
        var applied = 0;
        if (replaceVoid('exit', ['int'])) applied++;
        if (replaceVoid('_exit', ['int'])) applied++;
        if (replaceVoid('_Exit', ['int'])) applied++;
        if (replaceVoid('abort', [])) applied++;
        if (replaceVoid('pthread_exit', ['pointer'])) applied++;
        function guardSignal(name, sigIndex, argc) {
            var addr = findExport(name);
            if (!addr) return false;
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    try {
                        var sig = args[sigIndex].toInt32();
                        if (isTermSig(sig)) {
                            hit(@@PRIMARY_LAYER@@, 'native ' + name + '(sig=' + sig + ') blocked ' + stack());
                            args[sigIndex] = ptr(0);
                        }
                    } catch (e) { /* ignore */ }
                }
            });
            return true;
        }
        if (guardSignal('kill', 1)) applied++;
        if (guardSignal('raise', 0)) applied++;
        if (guardSignal('tgkill', 2)) applied++;
        if (guardSignal('tkill', 1)) applied++;
        // Direct libc syscall() guard: exit/exit_group/kill/tkill/tgkill and
        // root/frida file probes issued through syscall(SYS_...) are rewritten.
        try {
            var arch = (typeof Process !== 'undefined' && Process.arch) ? Process.arch : 'arm64';
            var MAPS = {
                arm64: { exit: 93, exit_group: 94, kill: 129, tkill: 130, tgkill: 131,
                    rt_sigqueueinfo: 138, rt_tgsigqueueinfo: 240, openat: 56,
                    faccessat: 48, newfstatat: 79, readlinkat: 78, statx: 291, getpid: 172 },
                x64: { exit: 60, exit_group: 231, kill: 62, tkill: 200, tgkill: 234,
                    rt_sigqueueinfo: 129, rt_tgsigqueueinfo: 297, openat: 257,
                    faccessat: 269, newfstatat: 262, readlinkat: 267, statx: 332,
                    open: 2, access: 21, stat: 4, lstat: 6, readlink: 89, getpid: 39 },
                arm: { exit: 1, exit_group: 248, kill: 37, tkill: 238, tgkill: 268,
                    rt_sigqueueinfo: 178, rt_tgsigqueueinfo: 304, openat: 322,
                    faccessat: 334, newfstatat: 327, getpid: 20 }
            };
            var nr = MAPS[arch] || MAPS.arm64;
            var SYSCALL = findExport('syscall');
            if (SYSCALL) {
                var hidePath = new RegExp('(^|/)(su|busybox|magisk|supersu|superuser|frida|linjector|gum-js-loop|gmain|qemu_pipe|goldfish|goldfish_pipe|qemu_trace|qemud|genymotion|vbox86p|nox|bluestacks|ldplayer|memu|android_x86|xposed|lsposed|substrate|zygisk|riru|shamiko|rootbeer|daemonsu)(/|$)|system/(app|bin|xbin)/(Superuser|su|daemonsu)|/data/adb|/sbin/[.]magisk|/su/bin|frida', 'i');
                var neg2 = Process.pointerSize === 8 ? ptr('0xfffffffffffffffe') : ptr('0xfffffffe');
                var readPath = function (p) {
                    try { if (!p || p.isNull()) return ''; return p.readCString() || ''; } catch (e) { return ''; }
                };
                Interceptor.attach(SYSCALL, {
                    onEnter: function (args) {
                        this.blockedKind = '';
                        try {
                            var num = args[0].toInt32();
                            if (num === nr.exit || num === nr.exit_group || num === nr.kill ||
                                num === nr.tkill || num === nr.tgkill ||
                                num === nr.rt_sigqueueinfo || num === nr.rt_tgsigqueueinfo) {
                                this.blockedKind = 'exit';
                                hit(@@PRIMARY_LAYER@@, 'native syscall #' + num + ' blocked ' + stack());
                                args[0] = ptr(nr.getpid);
                                return;
                            }
                            var path = '';
                            if (num === nr.openat || num === nr.faccessat || num === nr.newfstatat ||
                                num === nr.readlinkat || num === nr.statx) {
                                path = readPath(args[2]);
                            } else if (num === nr.open || num === nr.access || num === nr.stat ||
                                       num === nr.lstat || num === nr.readlink) {
                                path = readPath(args[1]);
                            }
                            if (path && hidePath.test(path)) {
                                this.blockedKind = 'path';
                                hit(@@PRIMARY_LAYER@@, 'native syscall path hidden: ' + path);
                                args[0] = ptr(nr.getpid);
                            }
                        } catch (e) { /* ignore */ }
                    },
                    onLeave: function (retval) {
                        if (!this.blockedKind) return;
                        try { retval.replace(this.blockedKind === 'path' ? neg2 : ptr(0)); } catch (e) { /* ignore */ }
                    }
                });
                applied++;
            }
        } catch (e) { /* syscall wrapper unavailable */ }
        if (!applied) throw new Error('no exit symbols found');
    });
"""

_EXIT_GUARD_JS = """
    safeMany(@@LAYERS@@, 'native _exit/exit/kill/abort guard', function () {
        if (typeof Interceptor === 'undefined' || typeof NativeCallback === 'undefined') {
            throw new Error('native API unavailable');
        }
        function stack() {
            try {
                if (typeof Thread === 'undefined' || typeof Backtracer === 'undefined') return '';
                var frames = Thread.backtrace(null, Backtracer.ACCURATE);
                return frames.slice(0, 8).map(function (a) {
                    try { return String(DebugSymbol.fromAddress(a)); } catch (e) { return a.toString(); }
                }).join(' <- ');
            } catch (e) { return ''; }
        }
        function replaceVoid(name, sig) {
            var addr = findExport(name);
            if (!addr) return false;
            Interceptor.replace(addr, new NativeCallback(function () {
                try {
                    var first = arguments.length ? arguments[0] : '';
                    hit(@@PRIMARY_LAYER@@, 'native ' + name + '(' + first + ') blocked ' + stack());
                } catch (e) { /* ignore */ }
            }, 'void', sig || ['int']));
            return true;
        }
        var applied = 0;
        if (replaceVoid('exit', ['int'])) applied++;
        if (replaceVoid('_exit', ['int'])) applied++;
        if (replaceVoid('_Exit', ['int'])) applied++;
        try {
            var killAddr = findExport('kill');
            if (killAddr) {
                Interceptor.replace(killAddr, new NativeCallback(function (pid, sig) {
                    try { hit(@@PRIMARY_LAYER@@, 'native kill(' + pid + ',' + sig + ') blocked ' + stack()); } catch (e) { /* ignore */ }
                    return 0;
                }, 'int', ['int', 'int']));
                applied++;
            }
        } catch (e) { /* ignore */ }
        try {
            var raiseAddr = findExport('raise');
            if (raiseAddr) {
                Interceptor.replace(raiseAddr, new NativeCallback(function (sig) {
                    try { hit(@@PRIMARY_LAYER@@, 'native raise(' + sig + ') blocked ' + stack()); } catch (e) { /* ignore */ }
                    return 0;
                }, 'int', ['int']));
                applied++;
            }
        } catch (e) { /* ignore */ }
        if (!applied) throw new Error('no exit symbols found');
    });
"""

_EXIT_GUARD_JS = """
    safeMany(@@LAYERS@@, 'System.exit / killProcess guard', function () {
        function stackHint() {
            try {
                var Throwable = Java.use('java.lang.Throwable');
                var Log = Java.use('android.util.Log');
                var text = String(Log.getStackTraceString(Throwable.$new()));
                var lines = text.split('\\n');
                return lines.slice(0, 6).join(' <- ');
            } catch (e) { return ''; }
        }
        try {
            var System = Java.use('java.lang.System');
            hookAll(System.exit, function (code) {
                hit(@@PRIMARY_LAYER@@, 'System.exit(' + code + ') blocked ' + stackHint());
            });
        } catch (e) { /* ignore */ }
        try {
            var Runtime = Java.use('java.lang.Runtime');
            if (Runtime.exit) hookAll(Runtime.exit, function (code) {
                hit(@@PRIMARY_LAYER@@, 'Runtime.exit(' + code + ') blocked ' + stackHint());
            });
            if (Runtime.halt) hookAll(Runtime.halt, function (code) {
                hit(@@PRIMARY_LAYER@@, 'Runtime.halt(' + code + ') blocked ' + stackHint());
            });
        } catch (e) { /* ignore */ }
        try {
            var Proc = Java.use('android.os.Process');
            if (Proc.killProcess) hookAll(Proc.killProcess, function (pid) {
                hit(@@PRIMARY_LAYER@@, 'Process.killProcess(' + pid + ') blocked ' + stackHint());
            });
            if (Proc.sendSignal) {
                var sendOverloads = Proc.sendSignal.overloads || [];
                for (var i = 0; i < sendOverloads.length; i++) {
                    (function (over) {
                        over.implementation = function (pid, sig) {
                            if (sig === 9 || sig === 15) {
                                hit(@@PRIMARY_LAYER@@, 'Process.sendSignal(' + pid + ',' + sig + ') blocked ' + stackHint());
                                return;
                            }
                            return over.apply(this, arguments);
                        };
                    })(sendOverloads[i]);
                }
            }
        } catch (e) { /* ignore */ }
    });
"""

_APP_CHECKS_JS = """
    (function () {
        var targets = @@TARGETS@@;
        var installed = {};
        var attempted = {};
        function isSslLayer(layer) { return layer === 'SSL Pinning'; }
        function decideBool(layer, name) {
            var n = String(name || '');
            if (isSslLayer(layer)) return true;
            // e.g. isTamperFree / isRootFree / isHookClean -> true
            if (/(free|clean|ok|passed|intact)$/i.test(n) && /(tamper|root|debug|hook|frida|jail|emulat)/i.test(n)) return true;
            // negative semantics: true means detected / unsafe
            if (/(invalid|not.?valid|mismatch|failed?|root|detect|tamper|tampered|compromis|emulat|qemu|frida|hooked|isdebug|debugger|debug|tracer|inject|spoof|mock|fake|proxy|vpn|unsafe|risk|malicious|evil|cheat|clone|cloned|jail|magisk|busybox|xposed)/i.test(n)) return false;
            // positive semantics: true means verified / safe
            if (/(valid|verify|verified|signature|authentic|genuine|secure|safe|intact|trusted|pass|allow|match|legit|original|integrity)/i.test(n)) return true;
            return false;
        }
        var PRIORITY = /^(checkServerTrusted|checkClientTrusted|onReceivedSslError|verify|isRooted|isDeviceRooted|isRootedWithBusyBoxCheck|detectRootManagementApps|checkSuExists|checkForBinary|detectFrida|isDebuggerConnected|waitingForDebugger)/;
        targets = targets.slice().sort(function (a, b) {
            var pa = PRIORITY.test(a[1]) ? 0 : 1;
            var pb = PRIORITY.test(b[1]) ? 0 : 1;
            return pa - pb;
        });
        targets.forEach(function (t) {
            var layer = t[3];
            attempted[layer] = true;
            try {
                var Cls = Java.use(t[0]);
                var method = Cls[t[1]];
                if (!method || !method.overloads || !method.overloads.length) return;
                var applied = 0;
                method.overloads.forEach(function (over) {
                    try {
                        over.implementation = function () {
                            var rv = t[2] === 'Z' ? decideBool(layer, t[1]) : (t[2] === 'V' ? undefined : 0);
                            hit(layer, 'app check ' + t[0] + '.' + t[1] + '() -> ' + (t[2] === 'V' ? 'void' : String(rv)));
                            if (t[1] === 'onReceivedSslError') {
                                try {
                                    var args = Array.prototype.slice.call(arguments);
                                    for (var i = 0; i < args.length; i++) {
                                        if (args[i] && typeof args[i].proceed === 'function') { args[i].proceed(); break; }
                                    }
                                } catch (e) { /* ignore */ }
                            }
                            if (isSslLayer(layer) && t[2] === 'I') return 1;
                            return rv;
                        };
                        applied += 1;
                    } catch (e) { /* overload not hookable */ }
                });
                if (applied) installed[layer] = (installed[layer] || 0) + applied;
            } catch (e) { /* class/method not present at runtime */ }
        });
        Object.keys(attempted).forEach(function (layer) {
            if (installed[layer]) emit('hook', layer, 'app checks (' + installed[layer] + ' methods)');
            else emit('skip', layer, 'app check methods: not hookable at runtime');
        });
    })();
"""

_FOOTER = """
function startDynamic() {
    var Java = globalThis.Java;
    var done = false;
    var attempt = 0;
    function run() {
        if (done) return;
        done = true;
        MODULES_HERE
        console.log('[RASP-BUNDLE] dynamic hooks installed for ' + @@LAYERS_JSON@@.join(', '));
    }
    if (!Java || !Java.available || !Java.perform) {
        console.log('[RASP-BUNDLE] Java unavailable - running native-only modules');
        run();
        return;
    }
    function retry() {
        if (done) return;
        try {
            Java.perform(function () {
                if (done) return;
                run();
            });
        } catch (e) {
            console.log('[RASP-BUNDLE] dynamic Java.perform failed: ' + (e && e.message ? e.message : e));
        }
        if (!done && attempt < 12) {
            attempt += 1;
            setTimeout(retry, 250);
        }
    }
    retry();
}
setImmediate(startDynamic);
"""


# --------------------------------------------------------------------------- plan builder

_APP_METHOD_NAME_RE = re.compile(
    r"(root|tamper|frida|hook|debug|emulat|integrity|signature|verify|check.?sign|secure|"
    r"jail|magisk|busybox|rootbeer|detect|attest|safetynet|cloak|sandbox|bypass|pin|trust)",
    re.I,
)
_EXCLUDED_CHECK_PREFIXES = (
    "android/", "androidx/", "java/", "javax/", "kotlin/", "kotlinx/",
    "okhttp3/", "com/squareup/okhttp/", "com/datatheorem/trustkit/",
    "org/conscrypt/", "com/android/org/conscrypt/", "com/scottyab/rootbeer/",
    "de/robv/android/xposed/", "com/saurik/substrate/", "org/lsposed/",
    "com/applovin/", "com/tencent/", "com/iab/", "com/mbridge/",
    "com/adcolony/", "com/appsflyer/", "io/flutter/", "com/google/firebase/",
    "com/google/android/",
)
_SMALI_INVOKE_RE = re.compile(
    r"invoke-\w+(?:/\w+)?\s+\{[^}]*\},\s*L([A-Za-z0-9_$/]+);->([A-Za-z0-9_$<>]+)\(([^)]*)\)(Z|I|B|S|V)"
)


def _extract_ssl_trustmanager_methods(analysis):
    """Find app-defined X509TrustManager checkServerTrusted/checkClientTrusted methods."""
    findings = (analysis.get("findings") or {}).get("SSL Pinning") or {}
    decoded = analysis.get("decoded_dir") or ""
    if not decoded or not os.path.isdir(decoded):
        return []
    targets = []
    seen = set()
    for rel in list(findings.get("files") or [])[:24]:
        path = os.path.join(decoded, rel)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read(200000)
        except OSError:
            continue
        if "checkServerTrusted" not in content and "checkClientTrusted" not in content:
            continue
        cls_match = re.search(r"\.class\s+[^\n]*L([A-Za-z0-9_$/]+);", content)
        if not cls_match:
            continue
        cls_path = cls_match.group(1)
        if cls_path.startswith(_EXCLUDED_CHECK_PREFIXES):
            continue
        cls = cls_path.replace("/", ".")
        for method in ("checkServerTrusted", "checkClientTrusted"):
            if not re.search(r"\.method\s+[^\n]*\b" + method + r"\([^)]*\)V", content):
                continue
            key = (cls, method)
            if key in seen:
                continue
            seen.add(key)
            targets.append([cls, method, "V", "SSL Pinning"])
            if len(targets) >= 12:
                return targets
    return targets


def _extract_app_check_targets(analysis, layer):
    """Find app/framework security-check method invocations in evidence files.

    Only boolean/int/void returning methods with security-related names are
    returned, so the generated hooks cannot corrupt object-returning APIs.
    """
    findings = (analysis.get("findings") or {}).get(layer) or {}
    decoded = analysis.get("decoded_dir") or ""
    files = list(findings.get("files") or [])[:20]
    lines = []
    for ev in findings.get("evidence") or []:
        if isinstance(ev, dict) and ev.get("snippet"):
            lines.append(str(ev["snippet"]))
    if decoded and os.path.isdir(decoded):
        for rel in files:
            path = os.path.join(decoded, rel)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    content = fh.read(200000)
            except OSError:
                continue
            lines.extend(ln for ln in content.splitlines() if "invoke-" in ln)
    targets = []
    seen = set()
    for line in lines:
        for match in _SMALI_INVOKE_RE.finditer(line):
            cls_path, method, _args, ret = match.groups()
            if cls_path.startswith(_EXCLUDED_CHECK_PREFIXES):
                continue
            if not _APP_METHOD_NAME_RE.search(method):
                continue
            cls_name = cls_path.replace("/", ".")
            key = (cls_name, method)
            if key in seen:
                continue
            seen.add(key)
            targets.append([cls_name, method, ret, layer])
            if len(targets) >= 24:
                return targets
    return targets


def build_hook_plan(analysis, mode="default"):
    """Return a plan describing which dynamic hook modules apply to this analysis."""
    layers = [l for l in (analysis.get("layers") or []) if l in SUPPORTED_LAYERS]
    lset = list(layers)
    modules = []
    minimal = mode == "minimal"

    def add(mid, tag_layers, label, description):
        tag_layers = [l for l in tag_layers if l in lset]
        if tag_layers:
            modules.append({
                "id": mid,
                "layers": tag_layers,
                "label": label,
                "description": description,
            })

    root = "Root / Tamper" in lset
    hook = "Hooking / Instrumentation" in lset
    debug = "Debugger" in lset
    emu = "Emulator" in lset
    integ = "Integrity / Signature" in lset

    inds = {layer: _indicators(analysis, layer) for layer in layers}
    root_inds = inds.get(root and "Root / Tamper" or "", set())
    hook_inds = inds.get("Hooking / Instrumentation", set())
    dbg_inds = inds.get("Debugger", set())
    emu_inds = inds.get("Emulator", set())
    int_inds = inds.get("Integrity / Signature", set())

    # --- baseline hooks (also used by minimal mode) ---
    if root or hook:
        add(
            "file_exists",
            [l for l in ("Root / Tamper", "Hooking / Instrumentation") if l in lset],
            "File.exists path filter",
            "Hide root/hook artifact paths only when the app checks them via File.exists.",
        )
        add(
            "native_paths",
            [l for l in ("Root / Tamper", "Hooking / Instrumentation") if l in lset],
            "native libc root/frida path filter",
            "Redirect libc open/openat/access/stat/fopen probes of root/frida paths to a non-existent path only.",
        )
    if root or emu:
        add(
            "system_props",
            [l for l in ("Root / Tamper", "Emulator") if l in lset],
            "SystemProperties.get targeted spoof",
            "Only spoof known root/emulator property keys; all other keys pass through.",
        )
    if debug:
        add(
            "debug_flags",
            ["Debugger"],
            "android.os.Debug flags",
            "Return false from isDebuggerConnected()/waitingForDebugger().",
        )
    if hook:
        add(
            "class_hide",
            ["Hooking / Instrumentation"],
            "Class.forName/ClassLoader hide",
            "Hide Xposed/Substrate/Frida class lookups.",
        )
    # --- exit guard: RASP checks often self-terminate the app on detection ---
    rasp_layers = [l for l in layers if l != "SSL Pinning"]
    if rasp_layers:
        add(
            "exit_guard",
            rasp_layers,
            "System.exit / killProcess guard",
            "Block app self-termination (System.exit, Runtime.exit/halt, killProcess) and log the caller stack.",
        )
        add(
            "native_exit_guard",
            rasp_layers,
            "native _exit/exit/kill/abort guard",
            "Block native self-termination (_exit/exit/abort/kill/raise) and log the backtrace.",
        )

    if integ:
        add(
            "integrity_installer",
            ["Integrity / Signature"],
            "Installer spoof (getInstallerPackageName)",
            "Report Play Store as installer for sideloaded/unknown installs.",
        )
        if not minimal and _has_any(int_inds, ("signature", "checkSignatures", "GET_SIGNATURES", "GET_SIGNING_CERTIFICATES")):
            add(
                "integrity_signatures",
                ["Integrity / Signature"],
                "checkSignatures -> SIGNATURE_MATCH",
                "Return SIGNATURE_MATCH (0) for app signature checks.",
            )

    # --- SSL pinning modules (only hooks matching the detected indicators) ---
    ssl = "SSL Pinning" in lset
    ssl_inds = inds.get("SSL Pinning", set())
    if ssl:
        okhttp = _has_any(ssl_inds, ("OkHttp", "CertificatePinner"))
        trustkit = _has_any(ssl_inds, ("TrustKit",))
        tm = _has_any(ssl_inds, ("TrustManager", "Conscrypt", "HostnameVerifier", "Network Security Config", "Custom SSL"))
        webview = _has_any(ssl_inds, ("Network Security Config",))
        hostname = _has_any(ssl_inds, ("HostnameVerifier",))
        native_tls = _has_any(ssl_inds, ("Flutter / native TLS",))
        # always install both safe Java baselines so the SSL layer has evidence
        # even when the app uses a custom TLS stack (the other module skips).
        add("ssl_okhttp", ["SSL Pinning"], "OkHttp CertificatePinner.check no-op",
            "No-op CertificatePinner.check (okhttp3 and legacy) when present.")
        add("ssl_trustmanager", ["SSL Pinning"], "conscrypt.TrustManagerImpl.verifyChain bypass",
            "Return the untrusted chain from TrustManagerImpl.verifyChain.")
        if trustkit:
            add("ssl_trustkit", ["SSL Pinning"], "TrustKit hostname/pinning bypass",
                "Force TrustKit OkHostnameVerifier.verify -> true and skip PinningTrustManager.")
        if webview and not minimal:
            add("ssl_webview", ["SSL Pinning"], "WebViewClient.onReceivedSslError proceed",
                "Call handler.proceed() on WebView SSL errors.")
        if hostname and not minimal:
            add("ssl_hostname", ["SSL Pinning"], "OkHostnameVerifier.verify -> true",
                "Force OkHttp hostname verification to true.")
        if native_tls and not minimal:
            add("ssl_native", ["SSL Pinning"], "native libssl verify bypass",
                "Hook SSL_get_verify_result / ssl_crypto_x509_session_verify_cert_chain if exported.")

    if not minimal:
        check_targets = []
        for layer in layers:
            check_targets.extend(_extract_app_check_targets(analysis, layer))
        ssl_tm_targets = _extract_ssl_trustmanager_methods(analysis) if ssl else []
        check_targets.extend(ssl_tm_targets)
        # Confirmed deep targets (Craft class-show / smali) take priority.
        deep_targets = _deep_targets(analysis)
        if deep_targets:
            seen = {(t[0], t[1]) for t in check_targets}
            prioritized = []
            for t in deep_targets:
                if t[3] not in layers:
                    continue
                key = (t[0], t[1])
                if key in seen:
                    continue
                seen.add(key)
                prioritized.append(t)
            check_targets = prioritized + check_targets
        check_targets = check_targets[:64]
        if check_targets:
            check_layers = []
            for target in check_targets:
                if target[3] not in check_layers:
                    check_layers.append(target[3])
            modules.append({
                "id": "app_checks",
                "layers": check_layers,
                "label": f"App check method hooks ({len(check_targets)})",
                "description": "Hook app security-check methods found in evidence (boolean/int/void returns only): "
                + ", ".join(f"{t[0]}.{t[1]}" for t in check_targets[:6]),
                "targets": check_targets,
            })

    if minimal:
        for m in modules:
            m["minimal"] = True
        return {
            "layers": layers,
            "mode": "minimal",
            "modules": modules,
            "indicators": {k: sorted(v) for k, v in inds.items() if v},
        }

    # --- targeted/optional hooks selected from indicators/evidence ---
    if root and _has_any(root_inds, ("RootBeer", "su binary", "busybox", "superuser", "test-keys", "build tags")):
        add(
            "runtime_exec",
            ["Root / Tamper"],
            "Runtime.exec root-probe filter",
            "Only replace commands that are root probes (su/busybox/magisk/root props) with /system/bin/true.",
        )
        add(
            "process_builder",
            ["Root / Tamper"],
            "ProcessBuilder root-probe filter",
            "Filter root-probe command lists only; normal app commands are untouched.",
        )
    if (root and _has_any(root_inds, ("superuser", "RootBeer"))) or (
        hook and _has_any(hook_inds, ("frida", "Xposed", "Substrate"))
    ):
        tag = []
        if root and _has_any(root_inds, ("superuser", "RootBeer")):
            tag.append("Root / Tamper")
        if hook and _has_any(hook_inds, ("frida", "Xposed", "Substrate")):
            tag.append("Hooking / Instrumentation")
        add(
            "package_hide",
            tag,
            "PackageManager root/hook package hiding",
            "Hide known root/hook packages from getPackageInfo/getInstalledPackages.",
        )
    if root and ("RootBeer" in root_inds or "rootbeer" in _evidence_text(analysis, "Root / Tamper")):
        add(
            "rootbeer",
            ["Root / Tamper"],
            "RootBeer SDK hooks",
            "Return false from RootBeer check methods when the RootBeer SDK is present.",
        )
    if emu or root:
        add(
            "emulator_build",
            [l for l in ("Root / Tamper", "Emulator") if l in lset],
            "Build fields spoof (TAGS/TYPE/FINGERPRINT)",
            "Spoof Build.TAGS/TYPE for root checks and emulator fingerprint/model fields when emulator layer present.",
        )
    if emu and not minimal:
        add(
            "emulator_env",
            ["Emulator"],
            "emulator telephony/settings spoof",
            "Spoof emulator telephony identifiers and adb/development settings flags.",
        )

    br_layers = []
    if debug and _has_any(dbg_inds, ("TracerPid", "ptrace", "maps scan")):
        br_layers.append("Debugger")
    if hook and _has_any(hook_inds, ("frida", "maps scan", "Xposed", "Substrate", "stack")):
        br_layers.append("Hooking / Instrumentation")
    if root and _has_any(root_inds, ("test-keys", "build tags", "su binary", "busybox")):
        br_layers.append("Root / Tamper")
    if br_layers:
        add(
            "buffered_reader",
            br_layers,
            "BufferedReader.readLine filter",
            "Filter TracerPid / frida lines and build.prop test-keys from Java stream reads.",
        )

    return {
        "layers": layers,
        "mode": "default",
        "modules": modules,
        "indicators": {k: sorted(v) for k, v in inds.items() if v},
    }


def _js_block(module_id, layers, targets=None):
    """Render a module's JS with its layers injected."""
    if not layers:
        return ""
    primary = layers[0]
    if module_id in ("app_checks", "ssl_app_trust"):
        return (
            _APP_CHECKS_JS
            .replace("@@TARGETS@@", json.dumps(targets or []))
            .replace("@@PRIMARY_LAYER@@", json.dumps(primary))
        )
    if module_id == "file_exists":
        return _FILE_EXISTS_JS.replace("@@LAYERS@@", json.dumps(layers)).replace(
            "@@PRIMARY_LAYER@@", json.dumps(primary)
        )
    if module_id == "system_props":
        spoof = {}
        if "Root / Tamper" in layers:
            spoof.update(ROOT_PROPS)
        if "Emulator" in layers:
            for k, v in EMU_PROPS.items():
                if k not in spoof:
                    spoof[k] = v
        return (
            _SYSTEM_PROPS_JS
            .replace("@@LAYERS@@", json.dumps(layers))
            .replace("@@PRIMARY_LAYER@@", json.dumps(primary))
            .replace("@@SPOOF@@", json.dumps(spoof))
        )
    simple = {
        "debug_flags": _DEBUG_FLAGS_JS,
        "class_hide": _CLASS_HIDE_JS,
        "runtime_exec": _RUNTIME_EXEC_JS,
        "process_builder": _PROCESS_BUILDER_JS,
        "package_hide": _PACKAGE_HIDE_JS,
        "rootbeer": _ROOTBEER_JS,
        "buffered_reader": _BUFFERED_READER_JS,
        "emulator_build": _EMULATOR_BUILD_JS,
        "emulator_env": _EMULATOR_ENV_JS,
        "integrity_installer": _INTEGRITY_INSTALLER_JS,
        "integrity_signatures": _INTEGRITY_SIGNATURES_JS,
        "native_paths": _NATIVE_PATHS_JS,
        "exit_guard": _EXIT_GUARD_JS,
        "native_exit_guard": _NATIVE_EXIT_GUARD_JS,
        "ssl_okhttp": _SSL_OKHTTP_JS,
        "ssl_trustkit": _SSL_TRUSTKIT_JS,
        "ssl_trustmanager": _SSL_TRUSTMANAGER_JS,
        "ssl_webview": _SSL_WEBVIEW_JS,
        "ssl_hostname": _SSL_HOSTNAME_JS,
        "ssl_native": _SSL_NATIVE_JS,
    }
    block = simple.get(module_id, "")
    spoof = dict(ROOT_PROPS)
    if "Emulator" in layers:
        for k, v in EMU_PROPS.items():
            spoof.setdefault(k, v)
    return (
        block
        .replace("@@LAYERS@@", json.dumps(layers))
        .replace("@@PRIMARY_LAYER@@", json.dumps(primary))
        .replace("@@PROP_SPOOF@@", json.dumps(spoof))
    )


def generate(analysis, mode="default"):
    """Build the hook plan and JS source for an analysis (mode: default|minimal)."""
    plan = build_hook_plan(analysis, mode=mode)
    mods = list(plan["modules"])
    rendered = [
        _js_block(mod["id"], mod["layers"], targets=mod.get("targets"))
        for mod in mods
    ]

    layers = plan["layers"]
    generated_at = analysis.get("created_at") or ""
    preamble = (
        _PREAMBLE
        .replace("{generated_at}", str(generated_at))
        .replace("{layers_text}", ", ".join(layers) or "none")
        .replace("{modules_text}", ", ".join(m["id"] for m in mods) or "none")
    )
    footer = _FOOTER.replace("MODULES_HERE", "\n".join(x for x in rendered if x))
    footer = footer.replace("@@LAYERS_JSON@@", json.dumps(layers))
    plan_public = {
        "layers": layers,
        "mode": plan["mode"],
        "modules": [
            {
                "id": m["id"],
                "layers": m["layers"],
                "label": m["label"],
                "description": m["description"],
                **({"targets": len(m["targets"])} if m.get("targets") else {}),
            }
            for m in mods
        ],
        "indicators": plan.get("indicators") or {},
    }
    # never expose the internal _rendered flag
    return plan_public, preamble + footer
