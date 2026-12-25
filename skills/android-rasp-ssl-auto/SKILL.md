---
name: Android RASP + SSL Pinning Auto Bypass
description: End-to-end playbook for combining RASP/anti-tamper bypass, SSL pinning bypass, MCP evidence (REA, Ghidra, Craft Anything, Android MCP, Lightpanda/Chrome DevTools) and gate verification.
category: Evasion
platform: Android
tags: rasp, ssl, pinning, frida, mcp, rea, ghidra, craft-anything, android-mcp
---

# Android RASP + SSL Pinning Auto Bypass

## One-shot flow
1. Prefer `auto_ssl_bypass` (or `run_rasp_pipeline` with `include_ssl=true`, `use_mcp=true`, `engine="smart"`).
2. The pipeline runs:
   - smali scan for RASP layers + the `SSL Pinning` layer (OkHttp/TrustKit/Conscrypt/network security config);
   - native analysis via REA / Ghidra MCP / Craft Anything;
   - Craft Anything APK evidence (`android-package-show`) merged into the layer findings;
   - **dynamic hook plan** generated from the detected indicators/evidence (`dynamic_<id>.js`, only relevant modules; no native libc hooks in the dynamic script) + `ssl-pinning-bypass.js`, crash-safe bundle build;
   - AI match + on-device run + `RASP-BYPASS` gate verification; on failure the self-verify loop tries minimal dynamic hooks, script order/isolation, then AI gap hooks.
3. If the app needs interaction to trigger pinning checks, pass Android MCP trigger steps, for example:
   `{"steps": [{"action": "click_text", "text": "Login"}, {"action": "wait_for_text", "text": "Home"}]}`.

## MCP servers used
- **REA MCP** (`rea`): inspect-artifact, strings, decompile, xrefs (free provider; Ghidra provider optional).
- **Ghidra MCP** (`ghidra`): live strings/functions when the Ghidra bridge is reachable.
- **Craft Anything MCP** (`craft-anything`): 320+ deep RE tools, APK/DEX/native evidence ledger.
- **Android MCP** (`android-mcp`): `Snapshot`, `ClickBySelector`, `WaitForElement`, `Press`, `Type`.
- **Lightpanda MCP** (`lightpanda`) / **Chrome DevTools MCP** (`chrome-devtools`): optional web targets / WebView endpoint checks.

## Evidence contract
- Dynamic/static RASP bypass emits `[RASP-BYPASS] hook <Layer> :: ...`; the gate needs hook/hit evidence for every detected layer (the dynamic planner includes at least one baseline module per layer).
- SSL bypass emits `[RASP-BYPASS] hook SSL Pinning :: ...` and `hit SSL Pinning :: ...`.
- Gate passes only when the bundle loads without crash, every detected layer has hook/hit evidence, and the target stays alive.
