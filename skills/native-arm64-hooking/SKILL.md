---
name: Native ARM64 & JNI Hooking
description: Best practices for hooking native .so libraries, JNI RegisterNatives, and avoiding ARM64 crashes in Frida.
category: Reverse Engineering
platform: Android
tags: native, arm64, jni, interceptor, ghidra, so, elf
---
# Native ARM64 & JNI Hooking Playbook

## Context First
- If Ghidra MCP is available, call `get_ghidra_context` to inspect target function names, offsets, and strings before guessing addresses.

## Safe Native Hooking Patterns
- Wait for library load by hooking `android_dlopen_ext` / `dlopen` when the target `.so` is not yet mapped at spawn time.
- Use `Module.findBaseAddress("libtarget.so")` and verify non-null before computing `base.add(offset)`.
- Prefer `Module.findExportByName("libtarget.so", "symbol")` for exported functions.
- Always check `args[i].isNull()` before calling `args[i].readUtf8String()` or `hexdump(args[i])`.
- In `onLeave(retval)`, verify `retval` is valid before reading or replacing with `retval.replace(ptr(0))` / `ptr(1)`.
- Avoid heavy synchronous work inside high-frequency libc hooks (`strcmp`, `memcpy`) to prevent ANR or watchdog kills.
