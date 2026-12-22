---
name: Crypto & Auth Token Tracer
description: Playbook for hooking Android/iOS cryptographic APIs, keys, IVs, SharedPreferences, and auth headers at runtime.
category: Dynamic Analysis
platform: Cross-Platform
tags: crypto, aes, rsa, cipher, token, jwt, auth, sharedpreferences
---

# Crypto & Auth Token Tracer Playbook

## Android Targets
- `javax.crypto.spec.SecretKeySpec.$init` — capture algorithm name and raw key bytes (hex + UTF-8).
- `javax.crypto.spec.IvParameterSpec.$init` — capture IV bytes.
- `javax.crypto.Cipher.init` & `Cipher.doFinal` — log mode (ENCRYPT/DECRYPT), algorithm, input bytes, and output bytes.
- `java.security.MessageDigest.update` / `digest` & `javax.crypto.Mac.doFinal` — inspect signing/HMAC inputs.
- `android.app.SharedPreferencesImpl.getString` / `EditorImpl.putString` — catch stored tokens and secrets.

## iOS Targets
- `CommonCrypto` `CCCrypt` (`libcommonCrypto.dylib`) — log operation, algorithm, key, IV, input, and output buffers.
- `Security` `SecItemCopyMatching` / `SecItemAdd` — inspect Keychain reads/writes.

## Output Formatting
- Helper function `bytesToHex(byteArray)` and safe ASCII preview (capped at 256 bytes) keep logs readable without flooding the console.
