---
name: Android Root & Tamper Bypass
description: Playbook for bypassing Android root detection (RootBeer, Magisk, su binaries, Build.TAGS, native fopen/access).
category: Evasion
platform: Android
tags: root, rootbeer, magisk, su, evasion, tamper, safetynet
---

# Android Root & Tamper Bypass Playbook

## Common Detection Vectors
1. **Java File & Package Checks:** `java.io.File.exists()` for `/system/bin/su`, `/sbin/su`, `/system/xbin/su`, Magisk paths, and `PackageManager.getPackageInfo` for root manager packages (`com.topjohnwu.magisk`, `eu.chainfire.supersu`).
2. **System Properties & Build:** `android.os.Build.TAGS` containing `test-keys`, `SystemProperties.get("ro.debuggable") == "1"`.
3. **Command Execution:** `Runtime.exec("su")` or `ProcessBuilder` invoking `which su`.
4. **Native Layer:** `libc.so` `fopen`, `access`, `stat`, `lstat` checking `su` or `magisk` paths.

## Hook Guidelines
- Filter hooks tightly on known root paths/keywords so normal app file I/O does not break.
- Always guard `Memory.readUtf8String(args[0])` with null checks in native `Interceptor.attach` callbacks to avoid `SIGSEGV` on ARM64.
- Log triggered checks with `[ROOT-BYPASS]` so the pentester sees exactly which check the app relied on.
