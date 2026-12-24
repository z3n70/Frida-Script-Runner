"""Sidebar labels and icons for the shared web layout."""

SIDEBAR_GROUPS = (
    ("Workspace", (
        ("index", "code-square", "Script Runner"),
        ("frida_server_manager_page", "hdd-network", "Frida Server"),
    )),
    ("AI & Agents", (
        ("pentest_page", "diagram-3", "Mobile Pentest"),
        ("agent_page", "robot", "Pentest Agent"),
        ("skills_page", "journal-code", "Skills"),
        ("mcp_page", "plug", "MCP Servers"),
        ("llm_page", "cpu", "LLM Studio"),
    )),
    ("Applications", (
        ("features", "layer-forward", "APK/IPA Dump"),
        ("frida_gadget_injector_page", "plug", "Gadget Injector"),
        ("sslpindetect_page", "shield-lock", "SSL Detector"),
        ("rasp_page", "shield-exclamation", "RASP Bypass"),
        ("re_tools_page", "tools", "RE Toolkit"),
    )),
    ("Device tools", (
        ("inspector_page", "binoculars", "Logcat & Storage"),
        ("mobile_proxy_page", "globe2", "Mobile Proxy"),
        ("adb_gui_page", "gear-wide-connected", "ADB GUI"),
    )),
)
