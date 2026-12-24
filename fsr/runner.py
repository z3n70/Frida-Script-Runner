"""Script Runner workbench routes, SocketIO Frida execution, REPL, and auto-fix."""
import hashlib
import os
import subprocess
import time
from flask import jsonify, render_template, request

from fsr import state
from fsr.state import (
    SCRIPTS_DIRECTORY,
    TEMP_SCRIPT_PATH,
    app,
    log_to_fsr_logs,
    process_input_lock,
    socketio,
)
from fsr.devices import (
    check_frida_versions,
    frida_server_installed,
    get_bypass_scripts,
    get_device_type,
    get_package_identifiers,
    get_script_content,
    is_frida_server_running,
    run_adb_command,
    suggest_frida_fixes,
    there_is_adb_and_devices,
)
from fsr.ai_generator import attempt_script_autofix, write_temp_generated_script


@app.route('/get-script-content')
def get_script_content_route():
    script_name = request.args.get('script')
    script_path = os.path.join(SCRIPTS_DIRECTORY, script_name)
    content = get_script_content(script_path)
    return content

@app.route('/')
def index():
    device_type = get_device_type()
    try:
        adb_check = there_is_adb_and_devices()
    except Exception as e:
        return render_template('no-usb.html')
    
    if adb_check["is_true"] and adb_check.get("available_devices"):
        try:
            bypass_scripts_1, bypass_scripts_2 = get_bypass_scripts()
            
            frida_status = {}
            if adb_check["available_devices"]:
                for device in adb_check["available_devices"]:
                    if "device_id" in device: 
                        device_id = device["device_id"]
                        installed_status = frida_server_installed(device_id)
                        frida_status[device_id] = {
                            "installed": bool(installed_status),
                            "frida_server_name": installed_status if installed_status else None,
                            "running": is_frida_server_running(device_id),
                            "device_info": device
                        }
                    elif "UDID" in device:  # iOS device
                        frida_status[device["UDID"]] = {
                            "installed": True,  
                            "frida_server_name": None,
                            "running": True,    
                            "device_info": device
                        }
            
            return render_template('index.html', 
                                identifiers=[], 
                                bypass_scripts_android=bypass_scripts_1, 
                                bypass_scripts_ios=bypass_scripts_2,
                                devices=adb_check,
                                connected_device=adb_check["available_devices"],
                                frida_status=frida_status)

        except Exception as e:
            return render_template('index.html', error=f"Error: {e}")
    else:
        return render_template('no-usb.html')

@app.route('/get-device-packages')
def get_device_packages():
    devices = there_is_adb_and_devices()
    android_packages = []
    ios_identifiers = []
    
    if devices["is_true"]:
        for device in devices["available_devices"]:
            if "serial_number" in device:
                android_packages = subprocess.check_output(
                    ['adb', 'shell', 'pm', 'list', 'packages']
                ).decode('utf-8').splitlines()
                android_packages = [pkg.split(':')[1] for pkg in android_packages]
            else: 
                ios_identifiers = get_package_identifiers()
    
    return jsonify({
        "android_packages": android_packages,
        "ios_identifiers": ios_identifiers,
        "connected_devices": devices["available_devices"]
    })

@app.route('/get-packages')
def get_packages():
    """Get packages when Frida server is running"""
    try:
        adb_check = there_is_adb_and_devices()
        if not adb_check["is_true"]:
            return jsonify({"error": "No devices connected"}), 400
        
        client_version, server_version = check_frida_versions()
        
        log_to_fsr_logs(f"[DEBUG] Attempting to get packages...")
        identifiers = get_package_identifiers()
        
        if identifiers and len(identifiers) > 0:
            return jsonify({
                "success": True,
                "packages": identifiers
            })
        else:
            frida_running = False
            device_type = "unknown"
            
            for device in adb_check["available_devices"]:
                if "device_id" in device:  # Android device
                    device_type = "android"
                    if is_frida_server_running(device["device_id"]):
                        frida_running = True
                        break
                elif "UDID" in device:  # iOS device
                    device_type = "ios"
                    frida_running = True
                    break
            
            if not frida_running:
                if device_type == "android":
                    return jsonify({"error": "Frida server is not running. Please start Frida server first."}), 400
                else:
                    return jsonify({"error": "Unable to connect to device. Please check device connection."}), 400
            else:
                if device_type == "android":
                    device_info = adb_check["available_devices"][0]
                    if "device_id" in device_info:
                        architecture = run_adb_command(["adb", "-s", device_info["device_id"], "shell", "getprop", "ro.product.cpu.abi"])
                        clean_arch = architecture.strip().split('-')[0]
                        suggest_frida_fixes(device_info["device_id"], clean_arch)
                    return jsonify({"error": "Frida server is running but no packages found. Check FSR Logs for troubleshooting tips."}), 400
                else:
                    return jsonify({"error": "iOS device connected but no packages found. Make sure device is properly connected."}), 400
        
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Exception in get_packages: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route('/run-frida', methods=['POST'])
def run_frida():
    try:
        package = request.form['package']
        if not 'use_custom_script' in request.form.keys():
            use_custom_script = False
        else:
                use_custom_script = int(request.form['use_custom_script']) == 1

        selected_script = request.form['selected_script']
        script_content = request.form['script_content']
        # Optional extra CLI parameters for frida
        frida_extra_args = request.form.get('frida_args', '').strip()

        is_auto_generated = (selected_script == "auto_generate")
        
        if use_custom_script or is_auto_generated:
            script_name = hashlib.sha256(script_content.encode()).hexdigest() + ".js"
            script_path = os.path.join("tmp", script_name)
            
            with open(script_path, 'w') as file:
                file.write(script_content)
            
            if is_auto_generated:
                log_to_fsr_logs(f"[DEBUG] Using AI-generated script: {script_name}")
                selected_script = f"AI-Generated-{script_name}"
            else:
                log_to_fsr_logs(f"[DEBUG] Using custom script: {script_name}")
                selected_script = script_name
        else:
            script_path = os.path.join(SCRIPTS_DIRECTORY, selected_script)

        state.current_script_path = os.path.abspath(script_path)

        # stop a previous user/agent run, but never a RASP pipeline run
        if state.process_running() and state.process_owner in ("runner", "agent", None):
            state.stop_process(owner="runner") or state.stop_process(owner="agent")

        socketio.start_background_task(run_frida_with_socketio, script_path, package, frida_extra_args, "runner")


        return jsonify({"result": f'Successfully started Frida on {package} using {selected_script}'}), 200
    except KeyboardInterrupt:
        return jsonify({"error": "Frida process interrupted by user."}), 500
    except Exception as e:
        return jsonify({"error": f"Error: {e}"}), 500

def run_frida_with_socketio(script_path, package, frida_extra_args:str = "", owner:str = "runner"):
    try:
        # RASP runs use a private buffer so concurrent UI output does not mix in
        if owner == "rasp":
            buffer = state.rasp_output_buffer
        elif owner == "pentest":
            buffer = state.pentest_output_buffer
        else:
            buffer = state.frida_output_buffer
        buffer.clear()
        if state.selected_device_id:
            command = ["frida", "-D", state.selected_device_id, "-l", script_path, "-f", package]
        else:
            command = ["frida", "-l", script_path, "-U", "-f", package]

        extra_args_list = []
        if frida_extra_args:
            try:
                import shlex
                extra_args_list = shlex.split(frida_extra_args)
            except Exception:
                extra_args_list = [arg for arg in frida_extra_args.split(" ") if arg]
        if extra_args_list:
            command.extend(extra_args_list)

        state.last_frida_command = " ".join(
            [
                (f'"{c}"' if (" " in c and not c.startswith("\"")) else c)
                for c in command
            ]
        )
        socketio.emit("output", {"data": f"[COMMAND] {state.last_frida_command}\n"})

        state.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE,
            universal_newlines=True,
            bufsize=1,
        )
        state.process_owner = owner

        while True:
            output = state.process.stdout.readline()
            if output == "" and state.process.poll() is not None:
                break
            if output:
                output_clean = output.replace('\n','')
                buffer.append(output_clean)

                if len(buffer) > 100:
                    del buffer[:-100]

                if state.verbose:
                    print(output_clean)
                socketio.emit("output", {"data": output})
                time.sleep(0.010)

        socketio.emit("output", {"data": "Frida process finished."})
    except KeyboardInterrupt:
        socketio.emit("output", {"data": "Frida process interrupted by user."})
    except Exception as e:
        socketio.emit("output", {"data": f"Error: {e}"})

@app.route('/send-frida-input', methods=['POST'])
def send_frida_input():
    """Send interactive input to the running Frida CLI process."""
    try:
        if not state.process or state.process.poll() is not None:
            return jsonify({"success": False, "error": "Frida process is not running"}), 400
        if state.process_owner == "rasp":
            return jsonify({"success": False, "error": "Process is owned by the RASP pipeline"}), 409

        data = request.get_json(silent=True) or {}
        user_input = data.get('input', '')
        if user_input is None:
            user_input = ''

        with process_input_lock:
            try:
                state.process.stdin.write(user_input + "\n")
                state.process.stdin.flush()
            except Exception as e:
                return jsonify({"success": False, "error": f"Failed to send input: {e}"}), 500

        socketio.emit("output", {"data": f"[INPUT] {user_input}\n"})
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@socketio.on("connect")
def handle_connect():
    socketio.emit('connected', 'connected')

@app.route('/stop-frida')
def stop_frida():
    if state.process_owner == "rasp":
        return 'Frida process belongs to the RASP pipeline', 409
    if state.process_running():
        state.stop_process(force=True)
        state.process.wait()
        return 'Frida process stopped', 200
    else:
        return 'Frida process is not running', 200

@app.route('/fix-script', methods=['POST'])
def fix_script():
    """Manually fix the currently running script using AI"""
    try:
        if state.current_script_path and os.path.exists(state.current_script_path):
            script_path_to_fix = state.current_script_path
        elif os.path.exists(TEMP_SCRIPT_PATH):
            script_path_to_fix = os.path.abspath(TEMP_SCRIPT_PATH)
        else:
            return jsonify({"error": "No script available to fix. Generate a script first."}), 400

        if not state.process or state.process.poll() is not None:
            log_to_fsr_logs("[MANUAL-FIX] No active Frida process detected; proceeding with offline fix using saved script.")
        else:
            log_to_fsr_logs("[MANUAL-FIX] Active Frida process detected; will terminate after fix.")

        log_to_fsr_logs("[MANUAL-FIX] Manual script fix requested")
        socketio.emit("output", {"data": "\n[MANUAL-FIX] Manual script fix requested, analyzing errors...\n"})

        error_messages = []
        for line in state.frida_output_buffer:
            if any(error_keyword in line.lower() for error_keyword in [
                'error:', 'exception', 'failed', 'invalid instruction', 'segmentation fault',
                'rpc error', 'unable to load script', 'syntax error', 'reference error',
                'type error', 'range error'
            ]):
                error_messages.append(line)
        
        if not error_messages:
            error_messages = ["No specific errors detected - general script fixing requested"]
        
        fixed_script = attempt_script_autofix(script_path_to_fix, error_messages, state.frida_output_buffer[-20:])
        
        if fixed_script:
            if state.process and state.process.poll() is None:
                state.process.terminate()
                try:
                    state.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    state.process.kill()

            with open(script_path_to_fix, 'w', encoding='utf-8') as f:
                f.write(fixed_script)

            if script_path_to_fix == os.path.abspath(TEMP_SCRIPT_PATH):
                state.current_script_path = script_path_to_fix

            write_temp_generated_script(fixed_script)

            socketio.emit("output", {"data": "[MANUAL-FIX] Generated fixed script, updating UI...\n"})
            log_to_fsr_logs("[MANUAL-FIX] Successfully generated and applied fixed script")

            return jsonify({
                "success": True, 
                "message": "Script fixed successfully. Updated script content - please restart manually.",
                "fixed_script": fixed_script
            }), 200
        else:
            socketio.emit("output", {"data": "[MANUAL-FIX] Could not generate fixed script. Please check manually.\n"})
            return jsonify({"error": "Could not generate fixed script"}), 500
            
    except Exception as e:
        log_to_fsr_logs(f"[MANUAL-FIX] Exception in manual fix: {str(e)}")
        return jsonify({"error": f"Fix failed: {str(e)}"}), 500
