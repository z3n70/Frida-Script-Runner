"""Sidebar labels and icons for the shared web layout."""

SIDEBAR_GROUPS = (
    ("Workbench", (
        ("index", "code-square", "Script Runner"),
        ("frida_server_manager_page", "hdd-network", "Frida Server"),
    )),
    ("Pentest", (
        ("pentest_page", "diagram-3", "Mobile Pentest"),
        ("live_capture_page", "broadcast", "Live Capture / MITM"),
        ("rasp_page", "shield-exclamation", "RASP Bypass"),
        ("agent_page", "robot", "Pentest Agent"),
    )),
    ("App Analysis", (
        ("features", "layer-forward", "APK/IPA Dump"),
        ("apk_downloader", "cloud-download", "APK Downloader"),
        ("frida_gadget_injector_page", "plug", "Gadget Injector"),
        ("frida_gadget_manager_page", "hdd", "Gadget Manager"),
        ("sslpindetect_page", "shield-lock", "SSL Pinning Detector"),
        ("re_tools_page", "tools", "RE Toolkit"),
    )),
    ("Device Tools", (
        ("inspector_page", "binoculars", "Logcat & Storage"),
        ("mobile_proxy_page", "globe2", "Mobile Proxy"),
        ("adb_gui_page", "gear-wide-connected", "ADB GUI"),
    )),
    ("AI & Config", (
        ("skills_page", "journal-code", "Skills"),
        ("mcp_page", "plug", "MCP Servers"),
        ("llm_page", "cpu", "LLM Studio"),
    )),
)
