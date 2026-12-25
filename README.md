<p align="center">
  <img src="https://raw.githubusercontent.com/z3n70/Frida-Script-Runner/refs/heads/develop/static/img/fsr_logo.png" width="450">
</p>

# Frida Script Runner

> **Powerful web-based for mobile Android & iOS penetration testing toolkit**

[![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)](https://github.com/z3n70/Frida-Script-Runner)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE) ![platform](https://img.shields.io/badge/OS-osx%2Flinux%2Fwindows-green.svg)
[![Platform](https://img.shields.io/badge/platform-Android%20%7C%20iOS-orange.svg)](https://github.com/z3n70/Frida-Script-Runner) [![python](https://img.shields.io/badge/python-3.x.x-blue.svg?logo=python&labelColor=yellow)](https://www.python.org/downloads/)

**[View Complete Documentation →](http://fsr.pwn.so/index.html)**

---

## Quick Start

Frida Script Runner is a powerful plug & play web-based toolkit designed for Android and iOS penetration testing and mobile application security analysis.
This tool simplifies the process of interacting with Frida by providing a user-friendly Flask-based interface, significantly improving the efficiency of penetration testing workflows.

It features AI-powered script generation through Codex CLI integration with MCP (Model Context Protocol) servers, enabling advanced binary analysis using Ghidra MCP and JADX MCP with minimal manual configuration.

A comprehensive toolkit for analyzing, manipulating, and interacting with mobile applications (Android & iOS), including APK/IPA dumping and automated Frida script generation.

## Tech Graph
<p align="center">
  <img src="https://raw.githubusercontent.com/z3n70/Frida-Script-Runner/refs/heads/main/FSR_Tech_Graph.png" width="800">
</p>

---

## Feature Overview

| Feature Category | Key Features | Status |
|-----------------|--------------|--------|
| **Core Frida** | Script execution, REPL, real-time output, auto-fix | ✅ |
| **AI Generation** | Codex CLI, MCP integration (Ghidra & JADX), prompt engineering | ✅ |
| **Server Management** | Version control, start/stop, auto-detect | ✅ |
| **Frida Gadget Injector** | APK modification, script embedding, multi-arch | ✅ |
| **SSL Detection** | Static analysis, pattern recognition, code preview | ✅ |
| **Mobile Proxy** | HTTP proxy setup, auto IP detection | ✅ |
| **ADB GUI** | Package management, device control, monitoring | ✅ |
| **Codeshare** | Script search, browse, import | ✅ |
| **App Management** | Dump APK/IPA, install, split APK support | ✅ |
| **Device Monitoring** | Real-time status, multi-device support | ✅ |

---
##  Video Tutorials

### FSR - New Version and Other Features
[![Video Thumbnail](https://img.youtube.com/vi/oSC3LPBSi8k/0.jpg)](https://www.youtube.com/watch?v=oSC3LPBSi8k)

### FSR - AI
[![Video Thumbnail](https://img.youtube.com/vi/T0spn-H2qvo/0.jpg)](https://www.youtube.com/watch?v=T0spn-H2qvo)

### Server Manager & Inject Frida Gadget
[![Video Thumbnail](https://img.youtube.com/vi/4I7O6kNDIPk/0.jpg)](https://www.youtube.com/watch?v=4I7O6kNDIPk)

### Android & Custom Script
[![Video Thumbnail](https://img.youtube.com/vi/LGx0L_uQQDY/0.jpg)](https://www.youtube.com/watch?v=LGx0L_uQQDY)

### iOS
[![Video Thumbnail](https://img.youtube.com/vi/kTp5RTjR5uA/0.jpg)](https://www.youtube.com/watch?v=kTp5RTjR5uA)

---

## Prerequisites

### Required Software
- **Python 3.11.x** (required)
- **Flask** (web framework)
- **Frida** (instrumentation toolkit)
- **ADB** (for Android - [installation guide](https://beebom.com/how-to-install-adb-windows-mac/))
- **ideviceinfo** (for iOS - [installation guide](https://command-not-found.com/ideviceinfo))

### AI Features (Optional)
- **Codex CLI** (for AI-powered script generation - [setup guide](https://platform.openai.com/docs/quickstart))
- **Ghidra MCP Server** (for binary analysis integration)
- **JADX MCP Server** (for Android APK analysis)

### Device Requirements
- **Android:** Root access required for Frida server installation
- **iOS:** Jailbroken device with Frida installed via Cydia/Sileo/Zebra

---

## Installation

### Method 1: Native Installation

```bash
1. Clone the repository:
git clone https://github.com/z3n70/Frida-Script-Runner.git
cd Frida-Script-Runner

2. Install Dependencies:
pip3 install -r requirements.lock

3. Run The Application:
python3.11 frida_script.py

4. Access the Web Interface:
http://127.0.0.1:5000
```

### Method 2: Docker Installation

```bash
1. Build and run with Docker Compose:
docker-compose up --build

2. Start Codex Bridge (for AI features):
# On host machine (Windows/Linux/macOS)
python codex-bridge.py

3. Access the Applications:
Frida Script Runner: http://localhost:5000
Codex Bridge Tester: http://localhost:8091
```

### Method 3: Auto Installation

```bash
1. Clone repository
git clone https://github.com/z3n70/Frida-Script-Runner.git
cd Frida-Script-Runner

2. Run Command
chmod +x install.sh

3. And Run
./install.sh
```

---

## AI Setup (Optional)

If you want to use AI-powered script generation:

1. **Install Codex CLI:**
   - Follow the [Codex CLI setup guide](https://platform.openai.com/docs/quickstart)
   - Authenticate with your OpenAI account and ensure the `codex` command is available
2. **Configure MCP Servers (MUST):**
   - Set up Ghidra MCP server for binary analysis
   - Configure JADX MCP server for APK analysis
   - Update paths in `codex-bridge.py` if needed
   - Copy `.config.toml.example` to `.config.toml` and adjust MCP server paths for your setup

---

## MCP Reverse-Engineering & Auto RASP/SSL Bypass

FSR ships built-in MCP presets (MCP Servers page → `/mcp`) and an MCP-assisted
RASP + SSL Pinning pipeline:

| MCP Server | Repo | Install / command |
| --- | --- | --- |
| **REA** | `morluto/rea` (`rea-agents`) | needs Node 22.23.4+/24.22.1+; `npm i -g rea-agents@latest` |
| **Ghidra MCP** | GhidraMCP bridge | set `GHIDRA_SERVER_URL` (default `http://127.0.0.1:8080/`) or configure stdio bridge |
| **Android MCP** | `CursorTouch/Android-MCP` | `uv tool install --python 3.13 android-mcp` (ADB-only device automation) |
| **Chrome DevTools MCP** | `ChromeDevTools/chrome-devtools-mcp` | `npm i -g chrome-devtools-mcp@latest` (needs local Chrome for live calls) |
| **Craft Anything MCP** | `storytold/craft-anything` | release CLI at `tools/craft-anything/bin/craft-anything-cli` (`mcp --deep --all-tools`) |
| **Lightpanda MCP** | `lightpanda-io/browser` | binary at `tools/lightpanda/lightpanda` (`mcp`) |

One-shot install/update (Linux & macOS, auto-detects x86_64/arm64):

```bash
./scripts/setup_mcp_tools.sh
```

Then restart FSR and open **MCP Servers** (`/mcp`) — the six servers are
auto-detected and enabled when their binaries are present.

### Sidebar & RASP page (flow-first)

- The sidebar is organized around the bypass flow: **Bypass Flow** (RASP
  Bypass → Live Traffic → Mobile Pentest → Pentest Agent) is always first and
  expanded on the RASP page; **Analyze**, **Device**, **Workbench** and
  **AI & Config** groups are collapsible so the rail stays short. In compact
  (rail) mode all groups show icons only.
- `GET /rasp` is a 5-step wizard (Target → Layer → Analisis → Bypass →
  Verifikasi) with clickable step tabs, Back/Next controls, collapsible history
  and indicator reference, and the Live traffic panel next to the gate/run
  output instead of stacking every card down the page.

### RASP + SSL Pinning flow

- `GET /rasp` → layer scan now includes the **SSL Pinning** layer
  (OkHttp `CertificatePinner`, TrustKit, Conscrypt, Network Security Config,
  Flutter/native TLS).
- **Deep analysis pass** (`fsr/rasp_deep.py`, engine `deep`, included in
  `smart` and in MCP-enabled scans):
  - Craft `android-package-show` / `android-app-graph-build` read the binary
    manifest + runtimes without apktool; `android-resources-read` decodes
    compiled `res/xml` to extract `network-security-config` pin-sets, pinned
    domains and trust anchors (falls back to apktool-decoded XML when present).
  - REA scans every `classes*.dex` string table (paged, min-length 5) for
    RASP/SSL indicators and `identify-flutter-build` confirms Flutter ABIs.
  - Craft `android-classes-find` + `android-class-show` + `android-method-show`
    confirm candidate security methods, scalar return types and embedded check
    strings; decoded smali is also parsed for `X509TrustManager`,
    `HostnameVerifier` and `WebViewClient` subclasses.
  - Ghidra MCP `list_imports` maps native TLS verification symbols.
  - Confirmed `[class, method, return, layer]` targets are stored in
    `analysis["deep"]` and merged into the dynamic hook plan (scalar returns
    only; SSL boolean `verify()` is forced to `true`, root checks to `false`).
- **DexProtector unpack (marker-gated, `fsr/dex_protect.py`)**:
  - Deep analysis checks the base + split APKs for DexProtector markers
    (`libdexprotector.so`, `assets/se.dat`, `assets/classes.dex.dat`,
    `assets/dp.arm-v7.so.dat`, `assets/dp.mp3`, `assets/dp_db.mp3`, or
    `assets/assets.dat` with a `dexprotector` DEX marker).
  - Only when markers are present, FSR runs
    [karjok/dexunprotector](https://github.com/karjok/dexunprotector) offline
    (or optional `FSR_DEXUNPROTECTOR_RUNTIME=1` for rooted arm64 runtime
    capture) and consumes its `decrypted_*.dex`, `strings.tsv`, and
    `access.tsv`.
  - Decrypted DEX are scanned first by REA/Craft (class inventory, class-show,
    method-show) and resolved literals are mapped onto RASP/SSL indicators, so
    real app checks hidden behind DexProtector become hook targets. APKs without
    DexProtector markers skip the tool entirely.
  - Install once with `./scripts/setup_dexunprotector.sh` (or set
    `FSR_DEXUNPROTECTOR_BIN=/path/to/dexunprotector`). The integration reports
    detection/unpack status in the deep summary card on the RASP page.
  - Split APKs (base + `split_config.*.apk`) are pulled together when scanning
    an installed package, so native libs and DexProtector markers in config
    splits are analyzed too.
- **Dynamic bypass layer**: for the RASP layers (`Root / Tamper`, `Hooking /
  Instrumentation`, `Debugger`, `Emulator`, `Integrity / Signature`) the pipeline
  generates a per-analysis script (`dynamic_<id>.js`) from the detected
  indicators/evidence via [fsr/rasp_dynamic.py](/home/ubuntu/Frida-Script-Runner/fsr/rasp_dynamic.py).
  It only installs the modules that match the findings (e.g. RootBeer hooks only
  when RootBeer is present, `SystemProperties` only spoofs known keys,
  Runtime.exec/ProcessBuilder only replace root-probe commands, optional app
  check methods with scalar returns are hooked when found in smali/deep
  evidence), and it never hooks native libc in the dynamic script. SSL Pinning
  is also handled by the dynamic plan (OkHttp/TrustKit/Conscrypt/WebView/app
  TrustManager hooks, NSC-driven WebView/hostname hooks, and native
  `SSL_get_verify_result` / `ssl_crypto_x509_session_verify_cert_chain` /
  `X509_verify_cert` / `SSL_CTX_set_custom_verify` for Flutter/BoringSSL) without
  replacing `SSLContext.init` TrustManagers. Static `rasp-bypass.js` /
  `ssl-pinning-bypass.js` remain manual fallbacks.
  If verification fails, `_self_verify` tries: minimal dynamic plan (baseline
  hooks only) → reversed order → single-script isolation → fresh AI match.
- **Auto (full)** / `POST /rasp/auto` and `POST /rasp/auto-ssl` accept:
  `include_ssl=true`, `use_mcp=true`, `dynamic_mode=default|minimal`,
  `auto_capture=true` (default), optional `web_targets` and `scope`, and an
  optional Android MCP `trigger` such as
  `{"steps":[{"action":"click_text","text":"Login"}]}`.
  When the gate passes, FSR automatically installs the proxy CA, starts the
  recording MITM proxy, routes the device, and relaunches the app under a
  persistent bypass session; the RASP page shows a **Live traffic (MITM proxy)**
  panel that polls `/rasp/analyze/<id>/traffic`. Manual endpoints:
  `POST /rasp/analyze/<id>/capture` and `GET /rasp/analyze/<id>/traffic`.
  `GET /rasp/analyze/<id>/hook-plan` previews the dynamic hook plan.
- Pipeline stages: acquire APK → smali scan (RASP + SSL; apktool optional —
  without it the APK-level deep pass still runs) → native analysis
  (`rea` / `ghidra` / `craft` / `both` / `smart` / `all` / `deep`; native `.so`
  for the selected ABI, auto-falls back to another available ABI, and
  REA/Craft/deep also run APK-level manifest/resources/DEX analysis when the
  APK has no native libs) → deep REA/Craft/Ghidra evidence merge →
  dynamic hook plan + build crash-safe bundle (`dynamic`, covering RASP + SSL
  layers) → AI match + gap hooks → run on device via Android MCP trigger →
  verify `RASP-BYPASS` gate.
- Pentest Agent: new preset **RASP + SSL Pinning Auto** (`rasp_ssl_auto`) and
  agent tools `run_rasp_pipeline` / `auto_ssl_bypass` / `list_mcp_tools` /
  `call_mcp_tool`; Pentest engine adds `ssl_bypass_auto` and `mcp_call` tools.

---

## Usage

### Basic Usage

1. **Device Setup:**
   - Connect your USB device and run Frida Server (root/jailbreak required)
   - For iPhone: Ensure Frida is installed via Cydia, Sileo, Zebra, or another package manager
2. **Run Scripts:**
   - Open the web interface and select the target package and script
   - Click "Run Frida" to start the Frida process
   - View real-time output in the output container
3. **Script Management:**
   - Android scripts: Place in `Script Directory 1`
   - iOS scripts: Place in `Script Directory 2`
   - See `script.json` for structure and naming conventions

### AI-Powered Script Generation

**Using the Web Interface:**
1. Navigate to the "AI Generate" tab
2. Enter your request (e.g., "Hook the login function and log parameters")
3. Click "Generate Script" to create a custom Frida script

**Using the Codex Bridge Tester:**
1. Access [http://localhost:8091](http://localhost:8091) (when bridge is running)
2. Test different prompts and refine your requests
3. Generated scripts are optimized for ARM Android devices

**Example Prompts:**
- *"Intercept SSL pinning bypass for Android app"*
- *"Hook Java method com.example.App.authenticate and modify return value"*
- *"Monitor file operations and log file paths"*
- *"Hook the main function and log all parameters"*

### Advanced Features

- **Binary Analysis:** AI can access Ghidra/JADX data for accurate function names and addresses
- **Auto-Fix:** Scripts automatically include ARM stability patterns and error handling
- **Real-time Analysis:** MCP servers provide live binary analysis during script generation

---
##  Contributing

Contributions welcome! Please read our [Contributing Guidelines](.github/CONTRIBUTING.md).

1. Fork the repository
2. Create feature branch
3. Test on Android & iOS
4. Submit pull request

**Contact:** [@zenalarifin_](https://x.com/zenalarifin_)

---

##  Contributors

- [Karjok](https://github.com/karjok) - [Yudha](https://github.com/Yudha-ard)
- [Hasyim](https://github.com/xcapri) - [Alfan](https://github.com/alfanilham)
- [Irvan W](https://github.com/IrvanWijayaSardam) - [Yudha](https://github.com/Yudha-ard)
- [Revan](https://github.com/revan-ar) - [Leyoh](https://github.com/leoferaderonugraha)

---

##  Acknowledgments

- **[Frida Project](https://frida.re/)** - Instrumentation toolkit
- **[Frida-ios-dump](https://github.com/AloneMonkey/frida-ios-dump)** - IPA decryption
- **[OpenAI](https://openai.com/)** - Codex-powered generation
- **[Claude](https://claude.ai/)** - Claude is a next generation AI
- **[MCP Servers](https://modelcontextprotocol.io/)** - Binary analysis
- **[GhidraMCP](https://github.com/LaurieWired/GhidraMCP)** - allowing LLMs to autonomously reverse engineer applications.
- **[JadxMCP](https://github.com/zinja-coder/jadx-mcp-server)** - It lets LLMs communicate with the decompiled Android app
- **[Apktool](https://apktool.org/)** - A tool for reverse engineering Android apk files


---

<p align="center">
  <strong>Made with ❤️ <a href="https://secrash.com">Secrash</a> © 2025</strong><br>
</p>

### Development checks

Use Python 3.11 and install the pinned dependencies with `python -m pip install -r requirements.lock`.
Run the device-independent navigation tests with `python -m unittest test_fsr_layout`.
GitHub Actions runs these tests and checks application Python syntax on pushes and pull requests.
Other integration tests may require connected devices and additional tools.

Initialize optional tool repositories with `git submodule update --init --recursive`.

After changing `requirements.txt`, regenerate the lock file with
`uv pip compile requirements.txt --python-version 3.11 --output-file requirements.lock --no-header`.
Docker installs dependencies from this lock file. Local environment files, runtime configuration,
databases, temporary uploads and private key files are excluded from the Docker build context.
