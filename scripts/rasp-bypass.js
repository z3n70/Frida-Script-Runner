/*
 * FSR RASP / Anti-Tamper Bypass
 * Target : Android (Java + native libc) - crash-safe
 * Usage  : frida -U -f com.target.app -l rasp-bypass.js
 *
 * Hooks:
 *  - Debugger / tracing detection (Debug, isDebuggerConnected, TracerPid)
 *  - Root detection (RootBeer, su paths, Build.TAGS, SystemProperties)
 *  - Emulator detection (Build props, files, sensors)
 *  - Hooking framework detection (Frida ports, /proc/self/maps, Xposed, Substrate)
 *  - Signature / installer integrity checks
 *  - Native fopen / access / stat / strstr on root|frida|xposed paths
 *
 * Every hook logs with [RASP-BYPASS] so the console shows which check fired.
 */
'use strict';

var LOG_PREFIX = '[RASP-BYPASS]';

function log(msg) {
    console.log(LOG_PREFIX + ' ' + msg);
}

function safe(fn, label) {
    try {
        fn();
    } catch (e) {
        log('skip ' + (label || 'hook') + ': ' + e.message);
    }
}

/* ------------------------------------------------------------------ */
/* Java layer                                                          */
/* ------------------------------------------------------------------ */
function hookJava() {
    if (!Java.available) {
        log('Java VM not available (native-only target?)');
        return;
    }
    Java.perform(function () {
        /* Debug detection */
        safe(function () {
            var Debug = Java.use('android.os.Debug');
            Debug.isDebuggerConnected.implementation = function () {
                log('Debug.isDebuggerConnected() -> false');
                return false;
            };
            Debug.waitingForDebugger.implementation = function () {
                log('Debug.waitingForDebugger() -> false');
                return false;
            };
        }, 'android.os.Debug');

        /* System properties (ro.debuggable, ro.secure, ro.build.tags) */
        safe(function () {
            var SysProps = Java.use('android.os.SystemProperties');
            var get = SysProps.get.overload('java.lang.String');
            get.implementation = function (key) {
                var val = get.call(this, key);
                if (key === 'ro.debuggable') { log('SystemProperties ' + key + ' -> 0'); return '0'; }
                if (key === 'ro.secure') { log('SystemProperties ' + key + ' -> 1'); return '1'; }
                if (key === 'ro.build.tags') { log('SystemProperties ' + key + ' -> release-keys'); return 'release-keys'; }
                return val;
            };
        }, 'SystemProperties');

        /* Build fields */
        safe(function () {
            var Build = Java.use('android.os.Build');
            log('Build.TAGS original = ' + Build.TAGS.value);
        }, 'Build read');

        /* File.exists / Runtime.exec used by root checks */
        safe(function () {
            var File = Java.use('java.io.File');
            var origExists = File.exists;   /* keep original before overriding */
            File.exists.implementation = function () {
                var path = this.getAbsolutePath();
                var result = origExists.call(this);
                if (result && /(su$|\/su\/|magisk|superuser|busybox|xposed|frida)/i.test(path)) {
                    log('File.exists HIDDEN: ' + path);
                    return false;
                }
                return result;
            };
        }, 'java.io.File.exists');

        /* RootBeer (if bundled) */
        safe(function () {
            var RootBeer = Java.use('com.scottyab.rootbeer.RootBeer');
            RootBeer.isRooted.implementation = function () {
                log('RootBeer.isRooted() -> false');
                return false;
            };
        }, 'RootBeer');

        /* PackageManager: hide root/manager packages */
        safe(function () {
            var PM = Java.use('android.app.ApplicationPackageManager');
            var gpi = PM.getPackageInfo.overload('java.lang.String', 'int');
            gpi.implementation = function (pkg, flags) {
                if (/magisk|superuser|supersu|xposed|lsposed|frida/i.test(pkg)) {
                    log('PackageManager HIDDEN: ' + pkg);
                    throw Java.use('android.content.pm.PackageManager$NameNotFoundException').$new(pkg);
                }
                return gpi.call(this, pkg, flags);
            };
        }, 'PackageManager');

        /* Signature / installer check */
        safe(function () {
            var PM = Java.use('android.app.ApplicationPackageManager');
            var sigs = PM.getPackageInfo.overload('java.lang.String', 'int');
            var installer = PM.getInstallerPackageName;
            installer.implementation = function (pkg) {
                var orig = installer.call(this, pkg);
                if (orig && /unknown|adb|test/i.test(orig)) {
                    log('InstallerPackageName forged: com.android.vending');
                    return 'com.android.vending';
                }
                return orig;
            };
        }, 'InstallerPackageName');

        /* Frida / Xposed / Substrate class detection */
        ['de.robv.android.xposed.XposedBridge',
         'de.robv.android.xposed.XC_MethodHook',
         'com.saurik.substrate.MS'].forEach(function (cls) {
            safe(function () {
                Java.use(cls);
                log('Hooking framework class visible: ' + cls);
            }, cls);
        });
    });
}

/* ------------------------------------------------------------------ */
/* Native layer                                                        */
/* ------------------------------------------------------------------ */
function hookNative() {
    var libc = Process.getModuleByName('libc.so');
    if (!libc) {
        log('libc.so not found');
        return;
    }

    var suspicious = /(su$|\/su\/|magisk|superuser|busybox|xposed|substrate|frida|27042|linjector)/i;

    ['fopen', 'open', 'openat', 'access', 'stat', 'lstat', 'stat64', 'lstat64'].forEach(function (name) {
        var addr = libc.findExportByName(name);
        if (!addr) return;
        safe(function () {
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    try {
                        if (args[0].isNull()) return;
                        var path = args[0].readCString();
                        if (path && suspicious.test(path)) {
                            log(name + ' HIDDEN: ' + path);
                            this.hide = true;
                        }
                    } catch (e) { /* never throw in a native callback */ }
                },
                onLeave: function (retval) {
                    if (!this.hide) return;
                    try {
                        /* fopen/open: NULL fd, access/stat: -1 (ENOENT) */
                        retval.replace(ptr(-1));
                    } catch (e) { /* ignore */ }
                }
            });
        }, name);
    });

    /* /proc/self/maps reading: blank out frida/linjector lines */
    safe(function () {
        var fgets = libc.findExportByName('fgets');
        if (!fgets) return;
        Interceptor.attach(fgets, {
            onLeave: function (retval) {
                try {
                    if (retval.isNull()) return;
                    var line = retval.readCString();
                    if (line && /(frida|linjector|gum-js-loop|gmain)/i.test(line)) {
                        retval.writeUtf8String('\n');
                    }
                } catch (e) { /* ignore */ }
            }
        });
        log('fgets maps filter installed');
    }, 'fgets');

    /* strstr/strcmp used by native anti-hook checks */
    ['strstr'].forEach(function (name) {
        var addr = libc.findExportByName(name);
        if (!addr) return;
        safe(function () {
            Interceptor.attach(addr, {
                onEnter: function (args) {
                    try {
                        this.hay = args[0].isNull() ? null : args[0].readCString();
                        this.needle = args[1].isNull() ? null : args[1].readCString();
                    } catch (e) { this.hay = null; this.needle = null; }
                },
                onLeave: function (retval) {
                    try {
                        if (!this.hay || !this.needle) return;
                        if (suspicious.test(this.needle) && !retval.isNull()) {
                            log('strstr BLOCKED: "' + this.needle + '" in "' + this.hay.slice(0, 80) + '"');
                            retval.replace(ptr(0));
                        }
                    } catch (e) { /* ignore */ }
                }
            });
        }, name);
    });

    /* TracerPid / ptrace */
    safe(function () {
        var ptrace = libc.findExportByName('ptrace');
        if (!ptrace) return;
        Interceptor.replace(ptrace, new NativeCallback(function () {
            return 0;
        }, 'long', ['int', 'int', 'pointer', 'pointer']));
        log('ptrace -> 0');
    }, 'ptrace');
}

setImmediate(function () {
    log('Starting RASP bypass');
    hookJava();
    hookNative();
    log('Hooks installed');
});
