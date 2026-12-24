/*
 * FSR RASP / Anti-Tamper Bypass (universal, crash-safe)
 * Target : Android (Java + native libc) - Frida 16/17
 * Usage  : frida -U -f com.target.app -l rasp-bypass.js
 *
 * Layers covered (matches fsr/rasp_routes.py RASP_INDICATORS):
 *  - Root / Tamper            : RootBeer, su/busybox paths, SystemProperties, Build.TAGS,
 *                               Runtime.exec, ProcessBuilder, BufferedReader, PackageManager
 *  - Hooking / Instrumentation: package hiding (Magisk/Xposed/LSPosed/Frida), maps filter,
 *                               ptrace, class probes
 *  - Debugger                 : Debug.isDebuggerConnected / waitingForDebugger, ptrace, TracerPid
 *  - Emulator                 : Build props, qemu files, android_getCpuFamily, qemu props
 *  - Integrity / Signature    : installer package, checkSignatures, package info lookup
 *
 * Evidence contract (parsed by rasp_routes._runtime_report / _gate_verdict):
 *   [RASP-BYPASS] hook <Layer> :: <name>       hook installed for layer
 *   [RASP-BYPASS] hit  <Layer> :: <detail>     app check intercepted at runtime
 *   [RASP-BYPASS] skip <Layer> :: <name>: err  optional hook not available
 *
 * Design rules for crash-safety:
 *  - Never write into app-owned memory (path strings may live in read-only pages).
 *  - Native hooks use the caller's return convention: fopen -> NULL, open/access/stat -> -1.
 *  - Every hook is installed inside its own try/catch, Java hooks inside Java.perform.
 */
'use strict';

var P = '[RASP-BYPASS]';
var L_ROOT = 'Root / Tamper';
var L_HOOK = 'Hooking / Instrumentation';
var L_DBG = 'Debugger';
var L_EMU = 'Emulator';
var L_INT = 'Integrity / Signature';

function log(msg) { console.log(P + ' ' + msg); }
var _hooks = 0;
var _skips = 0;
var _layers = {};
var _hits = {};
function emit(kind, layer, msg) {
    console.log(P + ' ' + kind + ' ' + layer + ' :: ' + msg);
    if (kind === 'hook') { _hooks++; _layers[layer] = (_layers[layer] || 0) + 1; }
    if (kind === 'skip') _skips++;
}

function install(layer, name, fn) {
    try {
        fn();
        emit('hook', layer, name);
        return true;
    } catch (e) {
        emit('skip', layer, name + ': ' + (e && e.message ? e.message : e));
        return false;
    }
}

function hit(layer, msg) {
    var key = layer + '|' + msg;
    _hits[key] = (_hits[key] || 0) + 1;
    if (_hits[key] <= 4) emit('hit', layer, msg);
}
function totalHits() {
    var n = 0;
    Object.keys(_hits).forEach(function (k) { n += _hits[k]; });
    return n;
}
function emitSummary() {
    var ls = Object.keys(_layers).map(function (k) { return k + '=' + _layers[k]; }).join(',');
    var hc = {};
    Object.keys(_hits).forEach(function (k) {
        var layer = k.split('|')[0];
        hc[layer] = (hc[layer] || 0) + _hits[k];
    });
    var hl = Object.keys(hc).map(function (k) { return k + '=' + hc[k]; }).join(',');
    console.log(P + ' summary hooks=' + _hooks + ' skips=' + _skips + ' hits=' + totalHits() + ' layers=' + ls + ' hitlayers=' + hl);
}

var SUSPICIOUS_PATH = /(^|\/)(su|busybox|magisk|supersu|superuser|frida|frida-server|linjector|qemu_pipe|goldfish|qemud|genymotion|xposed|lsposed|substrate)(\/|$)/i;
var ROOT_PACKAGES = /(magisk|superuser|supersu|noshufou\.android\.su|koushikdutta|chainfire\.supersu|topjohnwu|kingouser|rootcloak|hidemyroot|rootbeer)/i;
var HOOK_PACKAGES = /(xposed|lsposed|edxposed|substrate|saurik|frida|re\.frida|frida\.server)/i;
var EMU_FILES = /(qemu_pipe|qemud|goldfish|genymotion|vbox86|libc_malloc_debug_qemu|android_getCpuFamily)/i;
var ROOT_PROPS = {
    'ro.debuggable': '0',
    'ro.secure': '1',
    'ro.build.tags': 'release-keys',
    'ro.build.selinux': '0',
    'service.adb.root': '0',
    'ro.boot.verifiedbootstate': 'green',
    'ro.boot.flash.locked': '1',
    'ro.boot.vbmeta.device_state': 'locked',
    'sys.oem_unlock_allowed': '0'
};
var EMU_PROPS = {
    'ro.kernel.qemu': '',
    'ro.kernel.qemu.gles': '',
    'ro.hardware': 'qcom',
    'ro.boot.qemu': '',
    'ro.product.model': 'SM-N935F'
};

/* ------------------------------------------------------------------ */
/* Java layer                                                          */
/* ------------------------------------------------------------------ */
function hookNativeEmulator(libc) {
    var addr = null;
    try { addr = libc.findExportByName('android_getCpuFamily'); } catch (e) { addr = null; }
    if (!addr) return false;
    Interceptor.attach(addr, {
        onLeave: function (retval) {
            try {
                var v = retval.toInt32();
                if (v === 2 || v === 5) {          /* x86 / x86_64 family */
                    retval.replace(ptr(4));         /* arm64 */
                    hit(L_EMU, 'android_getCpuFamily ' + v + ' -> 4');
                }
            } catch (e) { /* ignore */ }
        }
    });
    emit('hook', L_EMU, 'android_getCpuFamily');
    return true;
}

var _javaHooksInstalled = false;

function installJavaHooks() {
        /* Build fields for emulator fingerprints (static fields, no read hook needed) */
        install(L_EMU, 'Build field spoof', function () {
            var Build = Java.use('android.os.Build');
            var fields = {
                PRODUCT: 'gracerltexx', MANUFACTURER: 'samsung', BRAND: 'samsung',
                DEVICE: 'gracerlte', MODEL: 'SM-N935F', HARDWARE: 'samsungexynos8890',
                FINGERPRINT: 'samsung/gracerltexx/gracerlte:10/QP1A.190711.020/N935FXXS4BRK2:user/release-keys'
            };
            Object.keys(fields).forEach(function (k) {
                try { if (Build[k]) Build[k].value = fields[k]; } catch (e) { /* some ROMs lock it */ }
            });
            try { if (Build.TAGS) Build.TAGS.value = 'release-keys'; } catch (e) { /* ignore */ }
            try { if (Build.TYPE) Build.TYPE.value = 'user'; } catch (e) { /* ignore */ }
        });

        /* ---------------- Debugger ---------------- */
        install(L_DBG, 'android.os.Debug', function () {
            var Debug = Java.use('android.os.Debug');
            Debug.isDebuggerConnected.implementation = function () {
                hit(L_DBG, 'Debug.isDebuggerConnected() -> false');
                return false;
            };
            Debug.waitingForDebugger.implementation = function () {
                hit(L_DBG, 'Debug.waitingForDebugger() -> false');
                return false;
            };
        });

        /* ---------------- SystemProperties ---------------- */
        install(L_ROOT, 'SystemProperties.get', function () {
            var SP = Java.use('android.os.SystemProperties');
            SP.get.overloads.forEach(function (over) {
                over.implementation = function () {
                    var key = arguments[0];
                    if (EMU_PROPS.hasOwnProperty(key)) {
                        hit(L_EMU, 'SystemProperties ' + key + ' -> "' + EMU_PROPS[key] + '"');
                        return EMU_PROPS[key];
                    }
                    if (ROOT_PROPS.hasOwnProperty(key)) {
                        hit(L_ROOT, 'SystemProperties ' + key + ' -> ' + ROOT_PROPS[key]);
                        return ROOT_PROPS[key];
                    }
                    return over.apply(this, arguments);
                };
            });
        });

        /* ---------------- File.exists ---------------- */
        install(L_ROOT, 'java.io.File.exists', function () {
            var File = Java.use('java.io.File');
            var orig = File.exists;
            File.exists.implementation = function () {
                var path = '';
                try { path = this.getAbsolutePath(); } catch (e) { path = ''; }
                if (path && EMU_FILES.test(path)) {
                    hit(L_EMU, 'File.exists HIDDEN: ' + path);
                    return false;
                }
                if (path && SUSPICIOUS_PATH.test(path)) {
                    hit(L_ROOT, 'File.exists HIDDEN: ' + path);
                    return false;
                }
                return orig.call(this);
            };
        });

        /* ---------------- Runtime.exec ---------------- */
        install(L_ROOT, 'Runtime.exec', function () {
            var Runtime = Java.use('java.lang.Runtime');
            var TRUE_CMD = ['/system/bin/true'];
            function isRootProbe(argv) {
                if (!argv || !argv.length) return false;
                var joined = argv.join(' ');
                if (/(^|\s)(which|whereis|id|getprop|mount|su|busybox)(\s|$)/.test(joined)) return true;
                if (joined.indexOf('build.prop') !== -1) return true;
                try { if (Java.use('java.io.File').$new(argv[0]).exists() && /(^|\/)(su|busybox|magisk)$/.test(argv[0])) return true; } catch (e) { /* ignore */ }
                return false;
            }
            var execArr = Runtime.exec.overload('[Ljava.lang.String;');
            execArr.implementation = function (cmd) {
                try {
                    var list = [];
                    for (var i = 0; i < cmd.length; i++) list.push(String(cmd[i]));
                    if (isRootProbe(list)) {
                        hit(L_ROOT, 'Runtime.exec BLOCKED: ' + list.join(' '));
                        var fake = Java.array('java.lang.String', TRUE_CMD);
                        return execArr.call(this, fake);
                    }
                } catch (e) { /* fall through to original */ }
                return execArr.call(this, cmd);
            };
            var execStr = Runtime.exec.overload('java.lang.String');
            execStr.implementation = function (cmd) {
                try {
                    if (typeof cmd === 'string' && isRootProbe(cmd.split(/\s+/))) {
                        hit(L_ROOT, 'Runtime.exec BLOCKED: ' + cmd);
                        return execStr.call(this, '/system/bin/true');
                    }
                } catch (e) { /* ignore */ }
                return execStr.call(this, cmd);
            };
        });

        /* ---------------- ProcessBuilder ---------------- */
        install(L_ROOT, 'ProcessBuilder.start', function () {
            var PB = Java.use('java.lang.ProcessBuilder');
            var origStart = PB.start;
            PB.start.implementation = function () {
                try {
                    var cmd = this.command();
                    if (cmd && cmd.size()) {
                        var list = [];
                        for (var i = 0; i < cmd.size(); i++) list.push(String(cmd.get(i)));
                        var joined = list.join(' ');
                        if (/(^|\s)(which|whereis|id|getprop|mount|su|busybox)(\s|$)|build\.prop/.test(joined)) {
                            hit(L_ROOT, 'ProcessBuilder BLOCKED: ' + joined);
                            var Arrays = Java.use('java.util.Arrays');
                            var fake = Java.array('java.lang.String', TRUE_CMD_ARRAY);
                            this.command.overload('java.util.List').call(this, Arrays.asList(fake));
                        }
                    }
                } catch (e) { /* ignore */ }
                return origStart.call(this);
            };
        });

        /* ---------------- BufferedReader.readLine (build.prop) ---------------- */
        install(L_ROOT, 'BufferedReader.readLine', function () {
            var BR = Java.use('java.io.BufferedReader');
            var orig = BR.readLine;
            orig.overload().implementation = function () {
                var line = orig.call(this);
                if (line !== null && line !== undefined && line.indexOf('ro.build.tags=test-keys') !== -1) {
                    hit(L_ROOT, 'build.prop read filtered');
                    return line.replace('ro.build.tags=test-keys', 'ro.build.tags=release-keys');
                }
                return line;
            };
        });

        /* ---------------- PackageManager ---------------- */
        install(L_ROOT, 'PackageManager.getPackageInfo', function () {
            var PM = Java.use('android.app.ApplicationPackageManager');
            var NNF = Java.use('android.content.pm.PackageManager$NameNotFoundException');
            PM.getPackageInfo.overloads.forEach(function (over) {
                over.implementation = function () {
                    var pkg = String(arguments[0]);
                    if (ROOT_PACKAGES.test(pkg)) {
                        hit(L_ROOT, 'PackageManager HIDDEN: ' + pkg);
                        throw NNF.$new(pkg);
                    }
                    if (HOOK_PACKAGES.test(pkg)) {
                        hit(L_HOOK, 'PackageManager HIDDEN: ' + pkg);
                        throw NNF.$new(pkg);
                    }
                    return over.apply(this, arguments);
                };
            });
        });

        install(L_ROOT, 'PackageManager.getInstalledPackages', function () {
            var PM = Java.use('android.app.ApplicationPackageManager');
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
                                if (pname && (ROOT_PACKAGES.test(pname) || HOOK_PACKAGES.test(pname))) {
                                    hit(L_ROOT, method + ' HIDDEN: ' + pname);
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

        install(L_INT, 'PackageManager.getInstallerPackageName', function () {
            var PM = Java.use('android.app.ApplicationPackageManager');
            var orig = PM.getInstallerPackageName;
            PM.getInstallerPackageName.implementation = function (pkg) {
                var who = orig.call(this, pkg);
                if (who === null || who === undefined || /unknown|adb|test|sideload/i.test(String(who))) {
                    hit(L_INT, 'installer forged for ' + pkg);
                    return 'com.android.vending';
                }
                return who;
            };
        });

        install(L_INT, 'PackageManager.checkSignatures', function () {
            var PM = Java.use('android.content.pm.PackageManager');
            PM.checkSignatures.overloads.forEach(function (over) {
                over.implementation = function () {
                    hit(L_INT, 'checkSignatures -> SIGNATURE_MATCH');
                    return 0; /* PackageManager.SIGNATURE_MATCH */
                };
            });
        });

        /* ---------------- RootBeer SDK ---------------- */
        install(L_ROOT, 'RootBeer', function () {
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
                    var over = RB[name];
                    if (!over) return;
                    over.overloads.forEach(function (o) {
                        o.implementation = function () {
                            hit(L_ROOT, 'RootBeer.' + name + '() -> false');
                            return false;
                        };
                    });
                } catch (e) { /* method absent in this version */ }
            });
            try {
                var canLoad = RB.canLoadNativeLibrary;
                canLoad.overloads.forEach(function (o) {
                    o.implementation = function () {
                        hit(L_ROOT, 'RootBeer.canLoadNativeLibrary() -> true');
                        return true;
                    };
                });
            } catch (e) { /* ignore */ }
        });
        install(L_ROOT, 'RootBeerNative.checkForRoot', function () {
            var RBN = Java.use('com.scottyab.rootbeer.RootBeerNative');
            RBN.checkForRoot.overloads.forEach(function (o) {
                o.implementation = function () {
                    hit(L_ROOT, 'RootBeerNative.checkForRoot() -> 0');
                    return 0;
                };
            });
        });

        /* ---------------- Class loading hide (Xposed/Substrate/Frida) ---------------- */
        install(L_HOOK, 'Class.forName hide', function () {
            var Cls = Java.use('java.lang.Class');
            var CNFE = Java.use('java.lang.ClassNotFoundException');
            var HIDE_CLASS = /^(de\.robv\.android\.xposed\.|com\.saurik\.substrate\.|re\.frida\.|org\.lsposed\.|io\.github\.frida\.)/;
            Cls.forName.overloads.forEach(function (over) {
                over.implementation = function () {
                    var name = arguments[0];
                    if (typeof name === 'string' && HIDE_CLASS.test(name)) {
                        hit(L_HOOK, 'Class.forName hidden: ' + name);
                        throw CNFE.$new(name);
                    }
                    return over.apply(this, arguments);
                };
            });
        });
        install(L_HOOK, 'ClassLoader.loadClass hide', function () {
            var CL = Java.use('java.lang.ClassLoader');
            var CNFE = Java.use('java.lang.ClassNotFoundException');
            var HIDE_CLASS = /^(de\.robv\.android\.xposed\.|com\.saurik\.substrate\.|re\.frida\.|org\.lsposed\.|io\.github\.frida\.)/;
            CL.loadClass.overloads.forEach(function (over) {
                over.implementation = function () {
                    var name = arguments[0];
                    if (typeof name === 'string' && HIDE_CLASS.test(name)) {
                        hit(L_HOOK, 'ClassLoader.loadClass hidden: ' + name);
                        throw CNFE.$new(name);
                    }
                    return over.apply(this, arguments);
                };
            });
        });

        /* ---------------- Hooking framework probes ---------------- */
        install(L_HOOK, 'Xposed/Substrate class probe', function () {
            ['de.robv.android.xposed.XposedBridge',
             'de.robv.android.xposed.XC_MethodHook',
             'com.saurik.substrate.MS',
             're.frida.server.Agent'].forEach(function (cls) {
                try {
                    Java.use(cls);
                    hit(L_HOOK, 'hooking class visible: ' + cls);
                } catch (e) { /* expected: class is not present */ }
            });
        });
}

function hookJava(attempt) {
    attempt = attempt || 0;
    if (typeof Java === 'undefined' || !Java.available) {
        log('Java VM not available (native-only target?)');
        return;
    }
    if (_javaHooksInstalled) return;
    var ran = false;
    var run = function () {
        if (_javaHooksInstalled) return;
        _javaHooksInstalled = true;
        ran = true;
        installJavaHooks();
    };
    try {
        Java.perform(run);
    } catch (e) {
        log('Java.perform failed: ' + (e && e.message ? e.message : e));
    }
    if (!ran && attempt < 12) {
        /* spawn timing: Java.perform may not invoke its callback until the runtime is ready */
        setTimeout(function () { hookJava(attempt + 1); }, 250);
    }
}

/* ------------------------------------------------------------------ */
/* Native layer                                                        */
/* ------------------------------------------------------------------ */
/* replacement for a pointer-returning libc call when the path is hidden */
function ptrReplacement(name) {
    if (name === 'fopen' || name === 'fopen64' || name === 'freopen') return ptr(0);   /* NULL */
    return ptr(-1);                                                                     /* -1 (fd / errno) */
}

function hookNative() {
    var libc = null;
    try { libc = Process.getModuleByName('libc.so'); } catch (e) { libc = null; }
    if (!libc) {
        log('libc.so not found');
        return;
    }
    function sym(name) {
        try { return libc.findExportByName(name); } catch (e) { return null; }
    }

    ['fopen', 'fopen64', 'open', 'openat', 'access', 'stat', 'lstat', 'stat64', 'lstat64'].forEach(function (name) {
        install(L_ROOT, 'native ' + name, function () {
            var addr = sym(name);
            if (!addr) throw new Error('symbol not exported');
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    try {
                        if (args[0].isNull()) return;
                        var path = args[0].readCString();
                        if (!path) return;
                        if (EMU_FILES.test(path)) {
                            hit(L_EMU, 'native ' + name + ' HIDDEN: ' + path);
                            this.hide = true;
                            this.layer = L_EMU;
                            return;
                        }
                        if (SUSPICIOUS_PATH.test(path)) {
                            hit(L_ROOT, 'native ' + name + ' HIDDEN: ' + path);
                            this.hide = true;
                        }
                    } catch (e) { /* never throw in a native callback */ }
                },
                onLeave: function (retval) {
                    if (!this.hide) return;
                    try { retval.replace(ptrReplacement(name)); } catch (e) { /* ignore */ }
                }
            });
        });
    });

    /* /proc/self/maps & /proc/self/status filtering through fgets */
    install(L_HOOK, 'libc fgets filter', function () {
        var addr = sym('fgets');
        if (!addr) throw new Error('fgets not exported');
        Interceptor.attach(addr, {
            onLeave: function (retval) {
                try {
                    if (retval.isNull()) return;
                    var line = retval.readCString();
                    if (line && /(frida|linjector|gum-js-loop|gmain|frida-agent)/i.test(line)) {
                        hit(L_HOOK, 'fgets filtered a frida line');
                        retval.writeUtf8String('\n');
                    } else if (line && /^TracerPid:\s*[1-9]/.test(line)) {
                        hit(L_DBG, 'TracerPid masked');
                        retval.writeUtf8String('TracerPid:\t0\n');
                    }
                } catch (e) { /* ignore */ }
            }
        });
    });

    install(L_HOOK, 'libc strstr filter', function () {
        var addr = sym('strstr');
        if (!addr) throw new Error('strstr not exported');
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    this.needle = args[1].isNull() ? null : args[1].readCString();
                } catch (e) { this.needle = null; }
            },
            onLeave: function (retval) {
                try {
                    if (!this.needle || retval.isNull()) return;
                    if (/(frida|linjector|gum-js-loop|xposed|magisk|supersu|\bsu\b)/i.test(this.needle)) {
                        hit(L_HOOK, 'strstr BLOCKED: "' + this.needle + '"');
                        retval.replace(ptr(0));
                    }
                } catch (e) { /* ignore */ }
            }
        });
    });

    install(L_DBG, 'libc ptrace', function () {
        var addr = sym('ptrace');
        if (!addr) throw new Error('ptrace not exported');
        Interceptor.replace(addr, new NativeCallback(function () {
            hit(L_DBG, 'ptrace() -> 0');
            return 0;
        }, 'long', ['int', 'int', 'pointer', 'pointer']));
    });

    try {
        if (hookNativeEmulator(libc)) emit('hook', L_EMU, 'android_getCpuFamily');
    } catch (e) { emit('skip', L_EMU, 'android_getCpuFamily: ' + (e && e.message ? e.message : e)); }
}

var TRUE_CMD_ARRAY = ['/system/bin/true'];

setImmediate(function () {
    log('Starting RASP bypass');
    hookJava();
    hookNative();
    log('Hooks installed');
    /* summary snapshots: early (hook install) + later (after app checks run) */
    var _summaryEmits = 0;
    function scheduleSummary() {
        var delays = [1200, 2600, 5000, 9000];
        if (_summaryEmits >= delays.length) return;
        setTimeout(function () {
            _summaryEmits++;
            emitSummary();
            scheduleSummary();
        }, delays[_summaryEmits]);
    }
    scheduleSummary();
});
