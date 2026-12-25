"""Sidebar labels and icons for the shared web layout.

Groups follow the working flow: the RASP Bypass -> Live Traffic -> Mobile
Pentest path comes first, the remaining tools are grouped behind collapsible
sections so the rail stays short and readable.
"""

SIDEBAR_GROUPS = (
    ("Bypass Flow", (
        ("rasp_page", "shield-exclamation", "RASP Bypass"),
        ("live_capture_page", "broadcast", "Live Traffic"),
        ("pentest_page", "diagram-3", "Mobile Pentest"),
        ("agent_page", "robot", "Pentest Agent"),
    )),
    ("Analyze", (
        ("apk_downloader", "cloud-download", "APK Downloader"),
        ("features", "layer-forward", "APK/IPA Dump"),
        ("sslpindetect_page", "shield-lock", "SSL Pinning Detector"),
        ("re_tools_page", "tools", "RE Toolkit"),
    )),
    ("Device", (
        ("frida_server_manager_page", "hdd-network", "Frida Server"),
        ("frida_gadget_injector_page", "plug", "Gadget Injector"),
        ("frida_gadget_manager_page", "hdd", "Gadget Manager"),
        ("inspector_page", "binoculars", "Logcat & Storage"),
        ("mobile_proxy_page", "globe2", "Mobile Proxy"),
        ("adb_gui_page", "gear-wide-connected", "ADB GUI"),
    )),
    ("Workbench", (
        ("index", "code-square", "Script Runner"),
    )),
    ("AI & Config", (
        ("skills_page", "journal-code", "Skills"),
        ("mcp_page", "plug", "MCP Servers"),
        ("llm_page", "cpu", "LLM Studio"),
    )),
)
