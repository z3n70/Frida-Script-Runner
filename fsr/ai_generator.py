"""AI Frida script generation (Codex bridge, Ghidra MCP context, auto-fix, fallbacks)."""
import json
import os
import re
import requests
from flask import jsonify, request

from fsr.llm_client import is_llm_configured, llm_chat, load_llm_config
from fsr.state import (
    CODEX_BRIDGE_URL,
    TEMP_SCRIPT_PATH,
    app,
    get_ghidra_server_url,
    log_to_fsr_logs,
)


@app.route('/generate-frida-script', methods=['POST'])
def generate_frida_script():
    """Generate Frida script using Codex bridge with Ghidra MCP integration"""
    try:
        data = request.json
        if not data or 'prompt' not in data:
            return jsonify({'error': 'No prompt provided'}), 400
        
        prompt = data['prompt'].strip()
        if not prompt:
            return jsonify({'error': 'Empty prompt provided'}), 400
            
        log_to_fsr_logs(f"[DEBUG] Generating AI-powered Frida script for prompt: {prompt}")
        
        # Generate Frida script using Codex bridge
        result = generate_frida_script_from_prompt(prompt)
        
        if result.get("success"):
            log_to_fsr_logs(f"[DEBUG] Successfully generated AI-powered Frida script")
        else:
            log_to_fsr_logs(f"[WARNING] AI generation encountered an issue, returned fallback script.")

        return jsonify({
            'success': result.get('success', False),
            'script': result.get('script', ''),
            'error': result.get('error', ''),
            'powered_by': 'Codex Bridge + Ghidra MCP'
        })
        
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Failed to generate Frida script: {str(e)}")
        return jsonify({
            'success': False,
            'error': f'Failed to generate script: {str(e)}'
        }), 500

@app.route('/get-ghidra-context', methods=['GET'])
def get_ghidra_context():
    """Get Ghidra analysis context to enrich AI prompt"""
    try:
        context = get_ghidra_analysis_context()
        return jsonify({
            'success': True,
            'context': context
        })
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Failed to get Ghidra context: {str(e)}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

def write_temp_generated_script(content: str) -> bool:
    """Persist provided script content to temp_generated.js."""
    if not content:
        return False
    try:
        with open(TEMP_SCRIPT_PATH, 'w', encoding='utf-8') as temp_file:
            temp_file.write(content if content.endswith('\n') else f"{content}\n")
        log_to_fsr_logs(f"[DEBUG] Wrote {TEMP_SCRIPT_PATH} ({len(content)} chars)")
        return True
    except Exception as exc:
        log_to_fsr_logs(f"[ERROR] Failed to write {TEMP_SCRIPT_PATH}: {exc}")
        return False

def read_temp_generated_script() -> str:
    """Read the generated script from temp_generated.js when available."""
    try:
        if os.path.exists(TEMP_SCRIPT_PATH):
            with open(TEMP_SCRIPT_PATH, 'r', encoding='utf-8') as temp_file:
                content = temp_file.read().strip()
                if content:
                    return content
    except Exception as exc:
        log_to_fsr_logs(f"[ERROR] Failed to read {TEMP_SCRIPT_PATH}: {exc}")
    return ''

def generate_frida_script_from_prompt(prompt):
    """Generate Frida script using configured LLM provider, Codex bridge, or fallback templates."""

    try:
        llm_cfg = load_llm_config()
        active_provider = llm_cfg.get("active_provider", "codex_bridge")
        if active_provider != "codex_bridge" and is_llm_configured():
            log_to_fsr_logs(f"[LLM] Generating Frida script via {active_provider}...")
            llm_resp = llm_chat(
                messages=[{"role": "user", "content": prompt}],
                system_prompt=(
                    "You are an expert mobile security researcher and Frida specialist. "
                    "Return a single production-ready Frida JavaScript script inside a fenced ```javascript code block. "
                    "Include defensive null checks and clear console.log output."
                ),
            )
            if llm_resp.get("success"):
                cleaned = clean_codex_output(llm_resp.get("content", ""))
                if cleaned:
                    write_temp_generated_script(cleaned)
                    return {"success": True, "script": cleaned, "error": ""}
            log_to_fsr_logs(f"[LLM] Direct provider failed ({llm_resp.get('error', 'unknown')}), checking Codex bridge...")

        if not is_codex_bridge_available():
            log_to_fsr_logs("[WARNING] Neither configured LLM nor Codex bridge is available, using fallback templates")
            fallback_script = generate_fallback_script(prompt)
            write_temp_generated_script(fallback_script)
            return {"success": False, "script": fallback_script, "error": "LLM / Codex bridge unavailable"}

        log_to_fsr_logs("[DEBUG] Calling Codex bridge for script generation...")

        response = call_codex_via_bridge(prompt)

        if response.get("success"):
            log_to_fsr_logs("[DEBUG] Codex bridge returned Frida script successfully")

            raw_script = (response.get("script") or "").strip()
            cleaned_script = clean_codex_output(raw_script) if raw_script else ""

            if cleaned_script:
                stored = write_temp_generated_script(cleaned_script)
                if stored:
                    script_from_file = read_temp_generated_script()
                    if script_from_file:
                        return {"success": True, "script": script_from_file, "error": ""}

                    log_to_fsr_logs("[WARNING] temp_generated.js missing or empty after write; returning cleaned Codex output")
                else:
                    log_to_fsr_logs("[WARNING] Failed to persist cleaned Codex output; returning in-memory copy")
                return {"success": True, "script": cleaned_script, "error": ""}

            log_to_fsr_logs("[ERROR] Codex response did not yield a usable script block")
            fallback_script = generate_fallback_script(prompt)
            write_temp_generated_script(fallback_script)
            return {"success": False, "script": fallback_script, "error": "No usable JS block found in AI response"}

        error_msg = response.get("error", "Unknown bridge error")
        log_to_fsr_logs(f"[ERROR] Codex bridge returned no script: {error_msg}")
        fallback_script = generate_fallback_script(prompt)
        write_temp_generated_script(fallback_script)
        return {"success": False, "script": fallback_script, "error": error_msg}

    except Exception as exc:
        log_to_fsr_logs(f"[ERROR] Codex bridge generation failed: {exc}")
        log_to_fsr_logs("[DEBUG] Falling back to template-based generation")
        fallback_script = generate_fallback_script(prompt)
        write_temp_generated_script(fallback_script)
        return {"success": False, "script": fallback_script, "error": str(exc)}

def is_codex_bridge_available():
    """Check if Codex bridge is available on the system"""
    try:
        response = requests.get(f"{CODEX_BRIDGE_URL}/health", timeout=5)
        if response.status_code != 200:
            return False
        data = response.json()
        return data.get("status") == "healthy"
    except Exception:
        return False

def clean_codex_output(output):
    """Clean Codex bridge output to extract just the JavaScript code"""
    lines = output.splitlines()

    cleaned_lines = []
    in_code_block = False
    javascript_started = False

    for line in lines:
        if line.strip().startswith("```"):
            in_code_block = not in_code_block
            continue

        if not javascript_started:
            if any(indicator in line for indicator in ["Java.perform", "setTimeout", "console.log", "Interceptor.", "Module.", "Process.", "Java.use"]):
                javascript_started = True
            elif line.strip().startswith("//") or line.strip().startswith("/*"):
                javascript_started = True
            elif line.strip() and not any(skip_word in line.lower() for skip_word in ["perfect", "here", "script", "analysis", "findings", "features", "usage", "based on"]):
                javascript_started = True

        if javascript_started:
            if any(skip_phrase in line.lower() for skip_phrase in [
                "perfect!", "here's what", "script does:", "key findings", "script features:",
                "usage:", "## ", "# ", "frida -u", "the script will", "based on"
            ]):
                continue

            if not cleaned_lines and not line.strip():
                continue

            cleaned_lines.append(line)

    while cleaned_lines and not cleaned_lines[-1].strip():
        cleaned_lines.pop()

    result = "\n".join(cleaned_lines).strip()
    if not result:
        return None

    allowed_markers = ("Java.perform", "setImmediate(", "setTimeout(", "void function", "(function", "Interceptor.attach", "Module.", "rpc.exports")

    start_index = None
    for marker in allowed_markers:
        idx = result.find(marker)
        if idx != -1 and (start_index is None or idx < start_index):
            start_index = idx

    if start_index is not None:
        trimmed = result[start_index:].strip()
        return trimmed if trimmed else None

    return None

def call_codex_via_bridge(prompt):
    """Call Codex bridge for Frida script generation"""
    try:
        response = requests.post(
            f"{CODEX_BRIDGE_URL}/generate-script",
            json={"prompt": prompt},
            timeout=600
        )
        if response.status_code == 200:
            result_data = response.json()
            return {
                "success": result_data.get("success", False),
                "script": result_data.get("script", ""),
                "error": result_data.get("error", "")
            }
        return {
            "success": False,
            "script": "",
            "error": f"Bridge failed with status {response.status_code}"
        }
    except Exception as exc:
        return {
            "success": False,
            "script": "",
            "error": f"Bridge request failed: {exc}"
        }

def attempt_script_autofix(script_path, error_messages, output_log):
    """Attempt to fix Frida script errors using the active LLM Studio provider or Codex Bridge."""

    try:
        temp_script_path = TEMP_SCRIPT_PATH
        original_script = ""

        if script_path and os.path.exists(script_path):
            with open(script_path, 'r', encoding='utf-8') as f:
                original_script = f.read()
            log_to_fsr_logs(f"[AUTO-FIX] Reading active script from {script_path} ({len(original_script)} chars)")
        elif os.path.exists(temp_script_path):
            with open(temp_script_path, 'r', encoding='utf-8') as f:
                original_script = f.read()
            log_to_fsr_logs(f"[AUTO-FIX] Reading from {temp_script_path} ({len(original_script)} chars)")

        error_summary = "\n".join(error_messages) if error_messages else "No specific errors detected"
        output_summary = "\n".join(output_log) if output_log else "No additional output"

        # 1. Try configured LLM Studio provider directly when active
        llm_cfg = load_llm_config()
        active_provider = llm_cfg.get("active_provider", "codex_bridge")
        if active_provider != "codex_bridge" and is_llm_configured():
            log_to_fsr_logs(f"[AUTO-FIX] Fixing script via LLM Studio ({active_provider})...")
            direct_prompt = (
                "Fix the following Frida JavaScript script based on the runtime errors below.\n"
                "Ensure compatibility with modern Frida 16+ APIs and include defensive null/try-catch checks.\n"
                "Return ONLY the complete corrected script inside a fenced ```javascript code block.\n\n"
                f"=== ERROR MESSAGES ===\n{error_summary}\n\n"
                f"=== RECENT OUTPUT ===\n{output_summary}\n\n"
                f"=== CURRENT SCRIPT ===\n```javascript\n{original_script}\n```"
            )
            llm_resp = llm_chat(
                messages=[{"role": "user", "content": direct_prompt}],
                system_prompt="You are an expert Frida JavaScript debugger. Return only the fixed script inside a fenced ```javascript code block.",
            )
            if llm_resp.get("success"):
                fixed = clean_codex_output(llm_resp.get("content", ""))
                if fixed:
                    write_temp_generated_script(fixed)
                    log_to_fsr_logs(f"[AUTO-FIX] Fixed script via {active_provider} ({len(fixed)} chars)")
                    return fixed
            log_to_fsr_logs(f"[AUTO-FIX] Direct LLM autofix failed ({llm_resp.get('error', 'unknown')}), falling back to Codex bridge...")

        # 2. Fallback to Codex Bridge
        log_to_fsr_logs("[AUTO-FIX] Attempting to fix script using AI via Codex bridge...")
        fix_prompt = f"""Fix the Frida script errors in temp_generated.js based on these error logs:

Error Messages: {error_summary}

Recent Output: {output_summary}

IMPORTANT: Many errors are caused by using outdated Frida syntax with newer Frida versions. Ensure the updated script is fully compatible with the latest Frida API.

Please read the current script from temp_generated.js, fix the errors, and update the file with the corrected version."""

        try:
            response = call_codex_via_bridge(fix_prompt)

            if response and response.get('success'):
                script_from_file = read_temp_generated_script()
                if script_from_file:
                    write_temp_generated_script(script_from_file)
                    log_to_fsr_logs(f"[AUTO-FIX] Successfully updated {temp_script_path}")
                    log_to_fsr_logs(f"[AUTO-FIX] Fixed script length: {len(script_from_file)} chars")
                    return script_from_file

                fallback_script = response.get('script', '').strip()
                if fallback_script:
                    write_temp_generated_script(fallback_script)
                    log_to_fsr_logs("[AUTO-FIX] temp_generated.js missing; using Codex response body")
                    return fallback_script

                log_to_fsr_logs("[AUTO-FIX] Codex bridge returned success but no script found")
                return None
            else:
                error_msg = response.get('error', 'Unknown bridge error') if response else 'No response from bridge'
                log_to_fsr_logs(f"[AUTO-FIX] Codex bridge failed: {error_msg}")
                return None

        except Exception as e:
            log_to_fsr_logs(f"[AUTO-FIX] Exception during Codex bridge call: {str(e)}")
            return None

    except Exception as e:
        log_to_fsr_logs(f"[AUTO-FIX] Exception in script autofix: {str(e)}")
        return None

def get_ghidra_analysis_context():
    """Get real analysis context by executing Ghidra MCP commands directly against HTTP server"""
    
    try:
        import requests
        from urllib.parse import urljoin
        
        log_to_fsr_logs("[DEBUG] Connecting to Ghidra server to get real analysis context...")
        
        base_url = get_ghidra_server_url()
        context_parts = []
        
        try:
            strings_url = urljoin(base_url, "list_strings")
            params = {"limit": 100}  
            response = requests.get(strings_url, params=params, timeout=10)
            if response.ok:
                strings_data = response.text.strip().split('\n')
                
                library_names = []
                jni_functions = []
                interesting_strings = []
                
                for string_line in strings_data:
                    if string_line.strip():
                        if '.so' in string_line and 'lib' in string_line:
                            parts = string_line.split(': ')
                            if len(parts) > 1:
                                lib_name = parts[1].strip('"')
                                if lib_name.endswith('.so') and lib_name not in library_names:
                                    library_names.append(lib_name)
                        elif 'Java_' in string_line:
                            parts = string_line.split(': ')
                            if len(parts) > 1:
                                jni_func = parts[1].strip('"')
                                if jni_func not in jni_functions:
                                    jni_functions.append(jni_func)
                        elif any(keyword in string_line.lower() for keyword in ['password', 'key', 'secret', 'token', 'flag']):
                            parts = string_line.split(': ')
                            if len(parts) > 1:
                                interesting_strings.append(parts[1].strip('"'))
                
                if library_names:
                    context_parts.append(f"Native Libraries Found:\n" + '\n'.join(f"- {lib}" for lib in library_names))
                
                if jni_functions:
                    context_parts.append(f"JNI Functions Found:\n" + '\n'.join(f"- {func}" for func in jni_functions))
                
                if interesting_strings:
                    context_parts.append(f"Interesting Strings:\n" + '\n'.join(f"- {s}" for s in interesting_strings[:10]))
                
                log_to_fsr_logs(f"[DEBUG] Found {len(library_names)} libraries, {len(jni_functions)} JNI functions")
                
        except Exception as e:
            log_to_fsr_logs(f"[WARNING] Error getting strings: {str(e)}")
        
        try:
            functions_url = urljoin(base_url, "list_functions")
            response = requests.get(functions_url, timeout=10)
            if response.ok:
                functions = response.text.strip().split('\n')
                if functions and functions[0]:
                    native_functions = []
                    for func in functions[:20]:  
                        if func.strip() and not any(sys_func in func.lower() for sys_func in ['__', '_init', '_fini', 'frame_dummy']):
                            native_functions.append(func.strip())
                    
                    if native_functions:
                        context_parts.append(f"Native Functions Found:\n" + '\n'.join(f"- {func}" for func in native_functions[:10]))
                    log_to_fsr_logs(f"[DEBUG] Found {len(native_functions)} interesting native functions")
        except Exception as e:
            log_to_fsr_logs(f"[WARNING] Error getting functions: {str(e)}")
        
        try:
            current_func_url = urljoin(base_url, "get_current_function")
            response = requests.get(current_func_url, timeout=5)
            if response.ok:
                current_func = response.text.strip()
                if current_func and "Error" not in current_func and current_func != "No function selected":
                    context_parts.append(f"Currently Selected Function:\n{current_func}")
                    
                    addr_response = requests.get(urljoin(base_url, "get_current_address"), timeout=5)
                    if addr_response.ok:
                        current_addr = addr_response.text.strip()
                        if current_addr and "Error" not in current_addr:
                            decompile_url = urljoin(base_url, "decompile_function")
                            decompile_response = requests.get(decompile_url, 
                                                            params={"address": current_addr}, 
                                                            timeout=10)
                            if decompile_response.ok:
                                decompiled = decompile_response.text.strip()
                                if decompiled and "Error" not in decompiled:
                                    context_parts.append(f"Decompiled Code at {current_addr}:\n```c\n{decompiled[:800]}{'...(truncated)' if len(decompiled) > 800 else ''}\n```")
                                    log_to_fsr_logs("[DEBUG] Retrieved decompiled code from current selection")
        except Exception as e:
            log_to_fsr_logs(f"[WARNING] Error getting current function: {str(e)}")
        
        try:
            imports_url = urljoin(base_url, "list_imports")
            response = requests.get(imports_url, timeout=5)
            if response.ok:
                imports_data = response.text.strip().split('\n')
                if imports_data and imports_data[0]:
                    interesting_imports = [imp.strip() for imp in imports_data[:15] if imp.strip()]
                    if interesting_imports:
                        context_parts.append(f"Imported Functions (potential hook points):\n" + '\n'.join(f"- {imp}" for imp in interesting_imports))
                        log_to_fsr_logs(f"[DEBUG] Found {len(interesting_imports)} imported functions")
        except Exception as e:
            log_to_fsr_logs(f"[WARNING] Error getting imports: {str(e)}")
        
        if context_parts:
            full_context = "=== REAL GHIDRA ANALYSIS CONTEXT ===\n\n" + "\n\n".join(context_parts)
            full_context += "\n\n=== INSTRUCTIONS ===\nUse the above REAL data from Ghidra analysis. Hook the actual library names, function names, and addresses found above."
            log_to_fsr_logs("[DEBUG] Successfully retrieved comprehensive Ghidra analysis context")
            return full_context
        else:
            log_to_fsr_logs("[WARNING] No analysis data retrieved from Ghidra")
            return "Ghidra server is accessible but no meaningful binary analysis data was retrieved. Please ensure a binary is open and analyzed in Ghidra."
            
    except ImportError:
        log_to_fsr_logs("[ERROR] requests library not available for Ghidra integration")
        return "Cannot connect to Ghidra server - requests library not available."
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Failed to get real Ghidra context: {str(e)}")
        server_url = get_ghidra_server_url()
        return f"Failed to connect to Ghidra server at {server_url}. Error: {str(e)}\nEnsure Ghidra server is running and a binary is loaded."

def generate_fallback_script(prompt):
    """Fallback template-based generation when Codex AI is unavailable"""
    prompt_lower = prompt.lower()
    
    if any(keyword in prompt_lower for keyword in ['ssl', 'pinning', 'certificate', 'okhttp']):
        return generate_ssl_bypass_script_template()
    elif any(keyword in prompt_lower for keyword in ['root', 'detection', 'rootbeer']):
        return generate_root_bypass_script_template()
    elif any(keyword in prompt_lower for keyword in ['oncreate', 'activity', 'mainactivity']):
        return generate_activity_hook_script_template(prompt)
    elif any(keyword in prompt_lower for keyword in ['native', 'strcmp', 'libc', '.so']):
        return generate_native_hook_script_template(prompt)
    else:
        return generate_generic_hook_script_template(prompt)

def generate_ssl_bypass_script_template():
    """Generate SSL pinning bypass script template"""
    return """Java.perform(function() {
    console.log("[+] SSL Pinning Bypass Script Loaded (Template)");
    
    // OkHttp3 SSL Pinning Bypass
    try {
        var CertificatePinner = Java.use("okhttp3.CertificatePinner");
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function(hostname, peerCertificates) {
            console.log("[+] SSL Pinning bypassed for: " + hostname);
            return;
        };
        console.log("[+] OkHttp3 CertificatePinner bypass enabled");
    } catch (e) {
        console.log("[!] OkHttp3 not found: " + e.message);
    }
    
    // Android SSL Pinning Bypass
    try {
        var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
        X509TrustManager.checkServerTrusted.implementation = function(chain, authType) {
            console.log("[+] X509TrustManager checkServerTrusted bypassed");
            return;
        };
        console.log("[+] X509TrustManager bypass enabled");
    } catch (e) {
        console.log("[!] X509TrustManager bypass failed: " + e.message);
    }
    
    console.log("[+] SSL Pinning bypass complete");
});"""

def generate_root_bypass_script_template():
    """Generate root detection bypass script template"""
    return """Java.perform(function() {
    console.log("[+] Root Detection Bypass Script Loaded (Template)");
    
    // RootBeer library bypass
    try {
        var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
        RootBeer.isRooted.implementation = function() {
            console.log("[+] RootBeer.isRooted() bypassed");
            return false;
        };
        console.log("[+] RootBeer bypass enabled");
    } catch (e) {
        console.log("[!] RootBeer not found: " + e.message);
    }
    
    // Generic root detection bypass
    try {
        var File = Java.use("java.io.File");
        File.exists.implementation = function() {
            var filename = this.getAbsolutePath();
            if (filename.indexOf("/system/bin/su") !== -1 ||
                filename.indexOf("/system/xbin/su") !== -1 ||
                filename.indexOf("/sbin/su") !== -1 ||
                filename.indexOf("/system/app/Superuser.apk") !== -1) {
                console.log("[+] File.exists() bypassed for: " + filename);
                return false;
            }
            return this.exists();
        };
        console.log("[+] Generic root file detection bypass enabled");
    } catch (e) {
        console.log("[!] File bypass failed: " + e.message);
    }
    
    console.log("[+] Root detection bypass complete");
});"""

def generate_activity_hook_script_template(prompt):
    """Generate Activity lifecycle hook script"""
    class_name = "MainActivity"
    if "." in prompt:
        words = prompt.split()
        for word in words:
            if "." in word and ("activity" in word.lower() or "Activity" in word):
                class_name = word.split(".")[0] + "." + word.split(".")[1]
                break
    
    return f"""Java.perform(function() {{
    console.log("[+] Activity Hook Script Loaded");
    
    try {{
        var {class_name.split('.')[-1]} = Java.use("{class_name}");
        
        {class_name.split('.')[-1]}.onCreate.overload('android.os.Bundle').implementation = function(savedInstanceState) {{
            console.log("[+] {class_name}.onCreate() called");
            console.log("[+] SavedInstanceState: " + savedInstanceState);
            
            // Call original onCreate
            var result = this.onCreate(savedInstanceState);
            
            console.log("[+] {class_name}.onCreate() completed");
            return result;
        }};
        
        {class_name.split('.')[-1]}.onResume.implementation = function() {{
            console.log("[+] {class_name}.onResume() called");
            return this.onResume();
        }};
        
        {class_name.split('.')[-1]}.onPause.implementation = function() {{
            console.log("[+] {class_name}.onPause() called");
            return this.onPause();
        }};
        
        console.log("[+] {class_name} hooks installed successfully");
    }} catch (e) {{
        console.log("[!] Failed to hook {class_name}: " + e.message);
    }}
}});"""

def generate_native_hook_script_template(prompt):
    """Generate native function hook script"""
    func_name = "strcmp"
    lib_name = "libc.so"
    
    if "strcmp" in prompt.lower():
        func_name = "strcmp"
    elif "strncmp" in prompt.lower():
        func_name = "strncmp"
    elif "memcmp" in prompt.lower():
        func_name = "memcmp"
    
    if ".so" in prompt:
        words = prompt.split()
        for word in words:
            if ".so" in word:
                lib_name = word
                break
                
    return f"""Java.perform(function() {{
    console.log("[+] Native Hook Script Loaded");
    
    try {{
        var {func_name}_ptr = Module.findExportByName("{lib_name}", "{func_name}");
        if ({func_name}_ptr) {{
            console.log("[+] Found {func_name} at: " + {func_name}_ptr);
            
            Interceptor.attach({func_name}_ptr, {{
                onEnter: function(args) {{
                    console.log("[+] {func_name} called");
                    console.log("[+] arg0: " + Memory.readUtf8String(args[0]));
                    console.log("[+] arg1: " + Memory.readUtf8String(args[1]));
                    this.arg0 = Memory.readUtf8String(args[0]);
                    this.arg1 = Memory.readUtf8String(args[1]);
                }},
                onLeave: function(retval) {{
                    console.log("[+] {func_name} returned: " + retval);
                    console.log("[+] Comparing: '" + this.arg0 + "' vs '" + this.arg1 + "'");
                    
                    // retval.replace(0);
                }}
            }});
            console.log("[+] {func_name} hook installed successfully");
        }} else {{
            console.log("[!] {func_name} not found in {lib_name}");
        }}
    }} catch (e) {{
        console.log("[!] Failed to hook {func_name}: " + e.message);
    }}
}});"""

def generate_generic_hook_script_template(prompt):
    """Generate generic hook script based on prompt"""
    return f"""Java.perform(function() {{
    console.log("[+] Generic Hook Script Loaded");
    console.log("[+] Based on prompt: {prompt}");
    
    // TODO: Implement specific hooks based on your requirements
    // This is a template script - customize it for your needs
    
    try {{
        // Example: Hook a specific class method
        // var TargetClass = Java.use("com.example.TargetClass");
        // TargetClass.targetMethod.implementation = function() {{
        //     console.log("[+] targetMethod called");
        //     var result = this.targetMethod();
        //     console.log("[+] Result: " + result);
        //     return result;
        // }};
        
        console.log("[+] Please customize this script for your specific needs");
        console.log("[+] Refer to Frida documentation for more examples");
        
    }} catch (e) {{
        console.log("[!] Hook failed: " + e.message);
    }}
    
    console.log("[+] Generic hook script loaded - customize as needed");
}});"""
