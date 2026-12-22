---
name: Android SSL Pinning Bypass
description: Playbook for bypassing TLS certificate pinning on Android (OkHttp3, TrustManager, Conscrypt, WebView, Flutter).
category: Network
platform: Android
tags: ssl, tls, pinning, okhttp, conscrypt, webview, network
---

# Android SSL Pinning Bypass Playbook

## Triage Order
1. Run `analyze_ssl_pinning` on the target package to identify exact pinning libraries (OkHttp3, Conscrypt, TrustKit, Appcelerator, Flutter `libflutter.so`).
2. Check whether `frida-server` is running and matches the local Frida client version.

## Hook Strategy
- **Java Layer (Standard):**
  - Hook `javax.net.ssl.SSLContext.init` with a custom permissive `X509TrustManager`.
  - Hook `com.android.org.conscrypt.TrustManagerImpl.verifyChain` and `checkTrustedRecursive` to return the untrusted chain.
  - Hook `okhttp3.CertificatePinner.check` (all overloads) as a no-op.
  - Hook `android.webkit.WebViewClient.onReceivedSslError` and call `handler.proceed()`.
- **Native / Flutter:**
  - Look for `libflutter.so` and hook `ssl_crypto_x509_session_verify_cert_chain` via `Interceptor.replace` returning `1`.

## Stability Rules
- Always wrap `Java.use(...)` calls in `try { ... } catch (e) {}` because obfuscated or minimal APKs may not include every library.
- Log each installed hook with a `[SSL-BYPASS]` prefix so Frida Output clearly confirms which hooks fired.
