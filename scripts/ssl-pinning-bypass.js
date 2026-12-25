/*
 * FSR SSL Pinning Bypass (universal, crash-safe)
 * Target : Android (Java TLS + OkHttp/TrustKit/Conscrypt/WebView + native libssl)
 * Usage  : frida -U -f com.target.app -l ssl-pinning-bypass.js
 *
 * Evidence contract (parsed by fsr/rasp_routes.py _parse_bypass_markers):
 *   [RASP-BYPASS] hook SSL Pinning :: <name>       hook installed for SSL Pinning layer
 *   [RASP-BYPASS] hit  SSL Pinning :: <detail>     pinning check intercepted at runtime
 *   [RASP-BYPASS] skip SSL Pinning :: <name>: err  optional hook not available
 *
 * Design rules:
 *  - Every hook is installed inside its own try/catch; obfuscated apps may lack a class.
 *  - No external certificate files are required.
 *  - Native hooks use the caller's return convention (0 = X509_V_OK, 1 = verified).
 */
'use strict';

var P = '[RASP-BYPASS]';
var LAYER = 'SSL Pinning';
var _hits = 0;

function emit(kind, name) {
    console.log(P + ' ' + kind + ' ' + LAYER + ' :: ' + name);
}

function hit(msg) {
    _hits += 1;
    if (_hits <= 12) emit('hit', msg);
}

function install(name, fn) {
    try {
        fn();
        emit('hook', name);
        return true;
    } catch (e) {
        emit('skip', name + ': ' + (e && e.message ? e.message : e));
        return false;
    }
}

/* Overload-safe method hook: applies the implementation to every overload. */
function hookAll(cls, methodName, impl) {
    var method = cls[methodName];
    if (!method) throw new Error(methodName + ' not present');
    var overloads = method.overloads || [];
    var applied = 0;
    for (var i = 0; i < overloads.length; i++) {
        try {
            overloads[i].implementation = impl;
            applied += 1;
        } catch (e) { /* keep trying other overloads */ }
    }
    if (!applied) {
        method.implementation = impl;
        applied = 1;
    }
    if (!applied) throw new Error(methodName + ' has no hookable overload');
}

function installJavaHooks() {
    var Java = globalThis.Java;
    if (!Java) return;

    /* ---- OkHttp3 (modern) ---- */
    install('okhttp3.CertificatePinner.check', function () {
        var Pinner = Java.use('okhttp3.CertificatePinner');
        hookAll(Pinner, 'check', function () {
            try {
                var host = arguments[0];
                hit('CertificatePinner.check(' + host + ')');
            } catch (e) { /* ignore */ }
        });
    });

    install('okhttp3.OkHttpClient.setCertificatePinner', function () {
        var Client = Java.use('okhttp3.OkHttpClient');
        hookAll(Client, 'setCertificatePinner', function (pinner) {
            hit('OkHttpClient.setCertificatePinner');
            return this;
        });
        var Builder = Java.use('okhttp3.OkHttpClient$Builder');
        hookAll(Builder, 'certificatePinner', function (pinner) {
            hit('OkHttpClient$Builder.certificatePinner');
            return this;
        });
    });

    /* ---- OkHttp legacy (com.squareup.okhttp) ---- */
    install('com.squareup.okhttp.CertificatePinner.check', function () {
        var LegacyPinner = Java.use('com.squareup.okhttp.CertificatePinner');
        hookAll(LegacyPinner, 'check', function () {
            try { hit('legacy CertificatePinner.check(' + arguments[0] + ')'); } catch (e) { /* ignore */ }
        });
    });

    install('com.squareup.okhttp.OkHttpClient.setCertificatePinner', function () {
        var LegacyClient = Java.use('com.squareup.okhttp.OkHttpClient');
        hookAll(LegacyClient, 'setCertificatePinner', function () {
            hit('legacy OkHttpClient.setCertificatePinner');
            return this;
        });
    });

    /* ---- TrustKit ---- */
    install('TrustKit / OkHostnameVerifier', function () {
        var OkHostnameVerifier = Java.use('com.datatheorem.android.trustkit.pinning.OkHostnameVerifier');
        hookAll(OkHostnameVerifier, 'verify', function () {
            try { hit('TrustKit OkHostnameVerifier.verify(' + arguments[0] + ')'); } catch (e) { /* ignore */ }
            return true;
        });
        var PinningTrustManager = Java.use('com.datatheorem.android.trustkit.pinning.PinningTrustManager');
        hookAll(PinningTrustManager, 'checkServerTrusted', function () {
            hit('TrustKit PinningTrustManager.checkServerTrusted');
        });
    });

    /* ---- Conscrypt (Android platform TrustManagerImpl) ---- */
    install('conscrypt.TrustManagerImpl.verifyChain', function () {
        var names = [
            'com.android.org.conscrypt.TrustManagerImpl',
            'org.conscrypt.TrustManagerImpl',
        ];
        var installed = false;
        for (var i = 0; i < names.length; i++) {
            try {
                var TrustManagerImpl = Java.use(names[i]);
                hookAll(TrustManagerImpl, 'verifyChain', function () {
                    try { hit('TrustManagerImpl.verifyChain(' + arguments[2] + ')'); } catch (e) { /* ignore */ }
                    return arguments[0];
                });
                installed = true;
            } catch (e) { /* try next class name */ }
        }
        if (!installed) throw new Error('TrustManagerImpl not found');
    });

    install('conscrypt.OpenSSLSocketImpl.verifyCertificateChain', function () {
        var OpenSSLSocketImpl = Java.use('com.android.org.conscrypt.OpenSSLSocketImpl');
        hookAll(OpenSSLSocketImpl, 'verifyCertificateChain', function () {
            hit('OpenSSLSocketImpl.verifyCertificateChain');
        });
    });

    /* ---- javax.net.ssl.SSLContext / permissive TrustManager ---- */
    install('SSLContext.init permissive TrustManager', function () {
        var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        var TrustManager = Java.registerClass({
            name: 'dev.fsr.PermissiveTrustManager',
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function () {},
                checkServerTrusted: function () { hit('PermissiveTrustManager.checkServerTrusted'); },
                getAcceptedIssuers: function () { return []; },
            },
        });
        var TrustManagers = Java.array('javax.net.ssl.TrustManager', [TrustManager.$new()]);
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        var overloads = SSLContext.init.overloads || [];
        var applied = 0;
        for (var i = 0; i < overloads.length; i++) {
            (function (overload) {
                if (overload.argumentTypes.length !== 3) return;
                overload.implementation = function (keyManagers, trustManagers, secureRandom) {
                    hit('SSLContext.init replaced TrustManager');
                    return overload.call(this, keyManagers, TrustManagers, secureRandom);
                };
                applied += 1;
            })(overloads[i]);
        }
        if (!applied) throw new Error('SSLContext.init overload not found');
    });

    /* ---- Android WebView SSL errors ---- */
    install('WebViewClient.onReceivedSslError', function () {
        var WebViewClient = Java.use('android.webkit.WebViewClient');
        hookAll(WebViewClient, 'onReceivedSslError', function (view, handler, error) {
            try { handler.proceed(); hit('WebViewClient.onReceivedSslError -> proceed'); } catch (e) { /* ignore */ }
        });
    });

    /* ---- HostnameVerifier (common implementations) ---- */
    install('OkHostnameVerifier / HostnameVerifier', function () {
        var names = [
            'okhttp3.internal.tls.OkHostnameVerifier',
            'com.android.okhttp.internal.tls.OkHostnameVerifier',
        ];
        var installed = false;
        for (var i = 0; i < names.length; i++) {
            try {
                var Verifier = Java.use(names[i]);
                hookAll(Verifier, 'verify', function () {
                    try { hit('HostnameVerifier.verify(' + arguments[0] + ')'); } catch (e) { /* ignore */ }
                    return true;
                });
                installed = true;
            } catch (e) { /* try next */ }
        }
        if (!installed) throw new Error('OkHostnameVerifier not found');
    });
}

function installNativeHooks() {
    var Module = globalThis.Module;
    var Interceptor = globalThis.Interceptor;
    var ptr = globalThis.ptr;
    if (!Module || !Interceptor) return;

    install('native SSL_get_verify_result -> 0', function () {
        var addr = null;
        try { addr = Module.findExportByName(null, 'SSL_get_verify_result'); } catch (e) { addr = null; }
        if (!addr) throw new Error('SSL_get_verify_result not found');
        Interceptor.attach(addr, {
            onLeave: function (retval) {
                try {
                    var prev = retval.toInt32();
                    retval.replace(ptr(0)); /* X509_V_OK */
                    hit('SSL_get_verify_result ' + prev + ' -> 0');
                } catch (e) { /* ignore */ }
            },
        });
    });

    install('native ssl_crypto_x509_session_verify_cert_chain -> 1', function () {
        var addr = null;
        try { addr = Module.findExportByName(null, 'ssl_crypto_x509_session_verify_cert_chain'); } catch (e) { addr = null; }
        if (!addr) throw new Error('ssl_crypto_x509_session_verify_cert_chain not found');
        Interceptor.attach(addr, {
            onLeave: function (retval) {
                try {
                    retval.replace(ptr(1));
                    hit('ssl_crypto_x509_session_verify_cert_chain -> 1');
                } catch (e) { /* ignore */ }
            },
        });
    });
}

(function () {
    var Java = globalThis.Java;
    if (Java && Java.perform) {
        Java.perform(function () {
            installJavaHooks();
            installNativeHooks();
        });
    } else {
        installNativeHooks();
    }
})();
