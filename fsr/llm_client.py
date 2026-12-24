"""Multi-provider LLM client and persistent configuration store.

Supports:
- openai      (OpenAI Chat Completions API)
- openrouter  (OpenRouter OpenAI-compatible API)
- gemini      (Google Gemini generateContent API)
- anthropic   (Anthropic Messages API)
- ollama      (Local Ollama /api/chat)
- codex_bridge (Existing local Codex CLI HTTP bridge)
"""
import copy
import json
import os
import requests

from fsr.state import BASE_DIR, CODEX_BRIDGE_URL

CONFIG_DIR = os.path.join(BASE_DIR, "config")
LLM_CONFIG_PATH = os.path.join(CONFIG_DIR, "llm_config.json")

PROVIDER_PRESETS = {
    "openai": {
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
        "models": ["gpt-4o", "gpt-4o-mini", "gpt-4.1", "gpt-4.1-mini", "o3-mini"],
        "requires_key": True,
        "env_key": "OPENAI_API_KEY",
    },
    "openrouter": {
        "label": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "anthropic/claude-3.5-sonnet",
        "models": [
            "anthropic/claude-3.5-sonnet",
            "openai/gpt-4o-mini",
            "google/gemini-2.5-flash",
            "deepseek/deepseek-chat",
        ],
        "requires_key": True,
        "env_key": "OPENROUTER_API_KEY",
    },
    "gemini": {
        "label": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta",
        "default_model": "gemini-2.5-flash",
        "models": ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],
        "requires_key": True,
        "env_key": "GEMINI_API_KEY",
    },
    "anthropic": {
        "label": "Anthropic Claude",
        "base_url": "https://api.anthropic.com/v1",
        "default_model": "claude-3-5-sonnet-latest",
        "models": ["claude-3-5-sonnet-latest", "claude-3-5-haiku-latest", "claude-3-7-sonnet-latest"],
        "requires_key": True,
        "env_key": "ANTHROPIC_API_KEY",
    },
    "ollama": {
        "label": "Ollama (Local)",
        "base_url": "http://127.0.0.1:11434",
        "default_model": "qwen2.5-coder:7b",
        "models": ["qwen2.5-coder:7b", "llama3.1:8b", "deepseek-r1:8b", "mistral:7b"],
        "requires_key": False,
        "env_key": "",
    },
    "codex_bridge": {
        "label": "Codex Bridge (Local)",
        "base_url": CODEX_BRIDGE_URL,
        "default_model": "codex-cli",
        "models": ["codex-cli"],
        "requires_key": False,
        "env_key": "",
    },
}

DEFAULT_CONFIG = {
    "active_provider": "openai",
    "temperature": 0.2,
    "max_tokens": 2048,
    "timeout": 90,
    "system_prompt": (
        "You are an expert mobile security researcher and Frida instrumentation specialist. "
        "Provide concise, accurate, actionable guidance and production-ready Frida JavaScript code "
        "for Android and iOS penetration testing."
    ),
    "providers": {
        pid: {
            "base_url": meta["base_url"],
            "model": meta["default_model"],
            "api_key": "",
        }
        for pid, meta in PROVIDER_PRESETS.items()
    },
}


def load_llm_config():
    """Load persisted LLM config merged with defaults."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if os.path.exists(LLM_CONFIG_PATH):
        try:
            with open(LLM_CONFIG_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                for key in ("active_provider", "temperature", "max_tokens", "timeout", "system_prompt"):
                    if key in saved:
                        cfg[key] = saved[key]
                saved_providers = saved.get("providers", {})
                if isinstance(saved_providers, dict):
                    for pid, pdata in saved_providers.items():
                        if pid in cfg["providers"] and isinstance(pdata, dict):
                            cfg["providers"][pid].update(pdata)
        except Exception:
            pass
    return cfg


def save_llm_config(new_data):
    """Merge and persist LLM configuration to config/llm_config.json."""
    cfg = load_llm_config()
    if "active_provider" in new_data and new_data["active_provider"] in PROVIDER_PRESETS:
        cfg["active_provider"] = new_data["active_provider"]
    if "temperature" in new_data:
        cfg["temperature"] = max(0.0, min(2.0, float(new_data["temperature"])))
    if "max_tokens" in new_data:
        cfg["max_tokens"] = max(128, min(32768, int(new_data["max_tokens"])))
    if "timeout" in new_data:
        cfg["timeout"] = max(10, min(600, int(new_data["timeout"])))
    if "system_prompt" in new_data and isinstance(new_data["system_prompt"], str):
        cfg["system_prompt"] = new_data["system_prompt"].strip()

    if isinstance(new_data.get("providers"), dict):
        for pid, pdata in new_data["providers"].items():
            if pid not in cfg["providers"] or not isinstance(pdata, dict):
                continue
            if "base_url" in pdata and isinstance(pdata["base_url"], str):
                cfg["providers"][pid]["base_url"] = pdata["base_url"].strip().rstrip("/")
            if "model" in pdata and isinstance(pdata["model"], str):
                cfg["providers"][pid]["model"] = pdata["model"].strip()
            # Only overwrite API key if user actually typed a new non-masked value
            if "api_key" in pdata and isinstance(pdata["api_key"], str):
                key_val = pdata["api_key"].strip()
                if key_val and not key_val.startswith("••••"):
                    cfg["providers"][pid]["api_key"] = key_val
                elif pdata.get("clear_api_key"):
                    cfg["providers"][pid]["api_key"] = ""

    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(LLM_CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    return cfg


def _resolve_api_key(provider_id, provider_cfg):
    key = (provider_cfg.get("api_key") or "").strip()
    if key:
        return key
    env_var = PROVIDER_PRESETS.get(provider_id, {}).get("env_key", "")
    return os.environ.get(env_var, "").strip() if env_var else ""


def get_public_llm_config():
    """Return config safe for sending to the browser (API keys masked)."""
    cfg = load_llm_config()
    public = copy.deepcopy(cfg)
    for pid, pdata in public["providers"].items():
        resolved = _resolve_api_key(pid, pdata)
        pdata["has_key"] = bool(resolved)
        pdata["api_key_masked"] = ("••••" + resolved[-4:]) if len(resolved) >= 4 else ("••••" if resolved else "")
        pdata["api_key"] = ""
    public["presets"] = PROVIDER_PRESETS
    return public


def llm_chat(messages, system_prompt=None, provider=None, model=None, temperature=None, max_tokens=None, timeout=None):
    """Send a chat completion request to the active or specified LLM provider.

    Returns dict: {"success": bool, "content": str, "provider": str, "model": str, "error": str?}
    """
    cfg = load_llm_config()
    pid = provider or cfg["active_provider"]
    if pid not in PROVIDER_PRESETS:
        return {"success": False, "error": f"Unknown LLM provider: {pid}"}

    pcfg = cfg["providers"][pid]
    chosen_model = (model or pcfg.get("model") or PROVIDER_PRESETS[pid]["default_model"]).strip()
    base_url = (pcfg.get("base_url") or PROVIDER_PRESETS[pid]["base_url"]).rstrip("/")
    api_key = _resolve_api_key(pid, pcfg)
    temp = cfg["temperature"] if temperature is None else float(temperature)
    tokens = cfg["max_tokens"] if max_tokens is None else int(max_tokens)
    timeout = int(timeout if timeout is not None else cfg.get("timeout", 90))
    sys_prompt = cfg["system_prompt"] if system_prompt is None else system_prompt

    if PROVIDER_PRESETS[pid]["requires_key"] and not api_key:
        env_hint = PROVIDER_PRESETS[pid]["env_key"]
        return {
            "success": False,
            "provider": pid,
            "model": chosen_model,
            "error": f"API key for {PROVIDER_PRESETS[pid]['label']} is not configured. Set it in LLM Studio or env {env_hint}.",
        }

    try:
        if pid in ("openai", "openrouter"):
            url = f"{base_url}/chat/completions"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }
            if pid == "openrouter":
                headers["HTTP-Referer"] = "https://github.com/z3n70/Frida-Script-Runner"
                headers["X-Title"] = "Frida Script Runner"
            payload_msgs = []
            if sys_prompt:
                payload_msgs.append({"role": "system", "content": sys_prompt})
            payload_msgs.extend(messages)
            payload = {
                "model": chosen_model,
                "messages": payload_msgs,
                "temperature": temp,
                "max_tokens": tokens,
            }
            resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
            if resp.status_code != 200:
                return {"success": False, "provider": pid, "model": chosen_model, "error": f"HTTP {resp.status_code}: {resp.text[:300]}"}
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            return {"success": True, "content": content, "provider": pid, "model": chosen_model}

        if pid == "gemini":
            url = f"{base_url}/models/{chosen_model}:generateContent?key={api_key}"
            contents = []
            for m in messages:
                role = "model" if m.get("role") == "assistant" else "user"
                contents.append({"role": role, "parts": [{"text": m.get("content", "")}]})
            payload = {
                "contents": contents,
                "generationConfig": {"temperature": temp, "maxOutputTokens": tokens},
            }
            if sys_prompt:
                payload["systemInstruction"] = {"parts": [{"text": sys_prompt}]}
            resp = requests.post(url, json=payload, timeout=timeout)
            if resp.status_code != 200:
                return {"success": False, "provider": pid, "model": chosen_model, "error": f"HTTP {resp.status_code}: {resp.text[:300]}"}
            data = resp.json()
            parts = data["candidates"][0]["content"]["parts"]
            content = "".join(p.get("text", "") for p in parts)
            return {"success": True, "content": content, "provider": pid, "model": chosen_model}

        if pid == "anthropic":
            url = f"{base_url}/messages"
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
            }
            payload = {
                "model": chosen_model,
                "max_tokens": tokens,
                "temperature": temp,
                "messages": [
                    {"role": ("assistant" if m.get("role") == "assistant" else "user"), "content": m.get("content", "")}
                    for m in messages
                ],
            }
            if sys_prompt:
                payload["system"] = sys_prompt
            resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
            if resp.status_code != 200:
                return {"success": False, "provider": pid, "model": chosen_model, "error": f"HTTP {resp.status_code}: {resp.text[:300]}"}
            data = resp.json()
            content = "".join(block.get("text", "") for block in data.get("content", []) if block.get("type") == "text")
            return {"success": True, "content": content, "provider": pid, "model": chosen_model}

        if pid == "ollama":
            url = f"{base_url}/api/chat"
            payload_msgs = []
            if sys_prompt:
                payload_msgs.append({"role": "system", "content": sys_prompt})
            payload_msgs.extend(messages)
            payload = {
                "model": chosen_model,
                "messages": payload_msgs,
                "stream": False,
                "options": {"temperature": temp, "num_predict": tokens},
            }
            resp = requests.post(url, json=payload, timeout=timeout)
            if resp.status_code != 200:
                return {"success": False, "provider": pid, "model": chosen_model, "error": f"HTTP {resp.status_code}: {resp.text[:300]}"}
            data = resp.json()
            content = data.get("message", {}).get("content", "")
            return {"success": True, "content": content, "provider": pid, "model": chosen_model}

        if pid == "codex_bridge":
            combined = []
            if sys_prompt:
                combined.append(f"System instructions:\n{sys_prompt}")
            for m in messages:
                combined.append(f"{m.get('role', 'user').upper()}:\n{m.get('content', '')}")
            resp = requests.post(
                f"{base_url}/generate-script",
                json={"prompt": "\n\n".join(combined)},
                timeout=timeout,
            )
            if resp.status_code != 200:
                return {"success": False, "provider": pid, "model": chosen_model, "error": f"HTTP {resp.status_code}: {resp.text[:300]}"}
            data = resp.json()
            if data.get("success"):
                return {"success": True, "content": data.get("script", ""), "provider": pid, "model": chosen_model}
            return {"success": False, "provider": pid, "model": chosen_model, "error": data.get("error", "Codex bridge failed")}

    except requests.exceptions.ConnectionError:
        return {"success": False, "provider": pid, "model": chosen_model, "error": f"Cannot connect to {base_url}"}
    except requests.exceptions.Timeout:
        return {"success": False, "provider": pid, "model": chosen_model, "error": f"Request timed out after {timeout}s"}
    except Exception as exc:
        return {"success": False, "provider": pid, "model": chosen_model, "error": str(exc)}

    return {"success": False, "provider": pid, "model": chosen_model, "error": "Unsupported provider"}


def is_llm_configured():
    """Return True if the active provider is ready to accept requests."""
    cfg = load_llm_config()
    pid = cfg["active_provider"]
    if pid not in PROVIDER_PRESETS:
        return False
    if not PROVIDER_PRESETS[pid]["requires_key"]:
        return True
    return bool(_resolve_api_key(pid, cfg["providers"][pid]))


def list_ollama_models(base_url=None):
    """Fetch installed local Ollama models from /api/tags."""
    cfg = load_llm_config()
    url = (base_url or cfg["providers"]["ollama"]["base_url"]).rstrip("/")
    try:
        resp = requests.get(f"{url}/api/tags", timeout=5)
        if resp.status_code == 200:
            models = [m.get("name") for m in resp.json().get("models", []) if m.get("name")]
            return {"success": True, "models": models}
        return {"success": False, "error": f"HTTP {resp.status_code}", "models": []}
    except Exception as exc:
        return {"success": False, "error": str(exc), "models": []}
