"""Frida Server Manager, device status polling, and server lifecycle routes."""
import lzma
import os
import re
import shutil
import subprocess
import sys
import time
import requests
import wget
from flask import jsonify, render_template, request

from fsr import state
from fsr.state import app, log_to_fsr_logs
from fsr.devices import (
    check_frida_versions,
    clean_frida_server_files,
    download_and_push_frida,
    export_address_port_win,
    frida_server_installed,
    get_device_platform,
    get_device_type,
    get_frida_server_url,
    get_ios_devices,
    is_frida_server_running,
    push_and_run_fs,
    run_adb_command,
    run_adb_push_command,
    there_is_adb_and_devices,
)


@app.route('/api/devices/active', methods=['GET', 'POST'])
def api_active_device():
    """Get or set the globally selected target device ID (serial/UDID)."""
    if request.method == 'POST':
        data = request.get_json(silent=True) or {}
        dev_id = (data.get('device_id') or '').strip()
        state.selected_device_id = dev_id or None
        return jsonify({'success': True, 'device_id': state.selected_device_id})
    return jsonify({'success': True, 'device_id': state.selected_device_id})


@app.route('/frida-server-manager')
def frida_server_manager_page():
    """Render the Frida Server Manager page."""
    try:
        devices = there_is_adb_and_devices()
        return render_template('frida_server_manager.html', devices=devices.get('available_devices', []))
    except Exception as e:
        return render_template('frida_server_manager.html', devices=[], error=str(e))

@app.route('/api/adb/devices')
def api_adb_devices():
    """Return connected devices with Android architecture info where applicable."""
    try:
        info = there_is_adb_and_devices()
        devices = []
        for dev in info.get('available_devices', []):
            dev_copy = dict(dev)
            if 'device_id' in dev_copy:
                try:
                    arch = run_adb_command(["adb", "-s", dev_copy['device_id'], "shell", "getprop", "ro.product.cpu.abi"]) or ''
                    dev_copy['architecture'] = arch.strip()
                except Exception:
                    dev_copy['architecture'] = 'unknown'
            devices.append(dev_copy)
        return jsonify({
            'success': True,
            'devices': devices,
            'message': info.get('message', '')
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/frida/releases')
def api_frida_releases():
    """Fetch Frida releases from GitHub and return a list of tag names."""
    try:
        releases_url = 'https://api.github.com/repos/frida/frida/releases'
        resp = requests.get(releases_url, timeout=30)
        tags = []
        if resp.status_code == 200:
            data = resp.json()
            tags = [r.get('tag_name') for r in data if r.get('tag_name')]
        else:
            tags_url = 'https://api.github.com/repos/frida/frida/tags'
            r2 = requests.get(tags_url, timeout=30)
            if r2.status_code == 200:
                data = r2.json()
                tags = [t.get('name') for t in data if t.get('name')]
        tags = [t.replace('refs/tags/', '') for t in tags]
        return jsonify({'success': True, 'releases': tags[:50]})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/frida/local')
def api_frida_local():
    """Return local Frida client and tools versions inside the environment."""
    try:
        client_version = 'Unknown'
        tools_version = 'Unknown'
        py_core_version = 'Unknown'

        try:
            r = subprocess.run(['frida', '--version'], capture_output=True, text=True, timeout=30)
            if r.returncode == 0:
                client_version = r.stdout.strip()
        except Exception:
            pass

        try:
            r = subprocess.run([sys.executable, '-c', 'import pkgutil, pkg_resources;import sys;print(pkg_resources.get_distribution("frida-tools").version) if pkgutil.find_loader("pkg_resources") else sys.stdout.write("")'],
                               capture_output=True, text=True, timeout=30)
            if r.returncode == 0 and r.stdout.strip():
                tools_version = r.stdout.strip()
        except Exception:
            pass

        try:
            r = subprocess.run([sys.executable, '-c', 'import frida,sys;sys.stdout.write(frida.__version__)'],
                               capture_output=True, text=True, timeout=30)
            if r.returncode == 0 and r.stdout.strip():
                py_core_version = r.stdout.strip()
        except Exception:
            pass

        return jsonify({
            'success': True,
            'client_version': client_version,
            'frida_tools_version': tools_version,
            'frida_py_version': py_core_version,
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/frida/set-client-version', methods=['POST'])
def api_set_frida_client_version():
    """Install a specific Frida client (Python frida) version and upgrade frida-tools."""
    try:
        data = request.get_json(force=True)
        version = (data.get('version') or '').strip()
        if not version:
            return jsonify({'success': False, 'error': 'version is required'}), 400

        cmd1 = [sys.executable, '-m', 'pip', 'install', '--no-cache-dir', '--upgrade', f'frida=={version}']
        r1 = subprocess.run(cmd1, capture_output=True, text=True, timeout=600)
        if r1.returncode != 0:
            return jsonify({'success': False, 'error': f'pip error (frida=={version}): {r1.stderr or r1.stdout}'}), 500

        cmd2 = [sys.executable, '-m', 'pip', 'install', '--no-cache-dir', '--upgrade', 'frida-tools']
        r2 = subprocess.run(cmd2, capture_output=True, text=True, timeout=600)
        if r2.returncode != 0:
            log_to_fsr_logs(f"[FSM] Warning: upgrading frida-tools failed: {r2.stderr or r2.stdout}")

        r3 = subprocess.run(['frida', '--version'], capture_output=True, text=True, timeout=60)
        ver = r3.stdout.strip() if r3.returncode == 0 else 'Unknown'
        return jsonify({'success': True, 'client_version': ver})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/start-frida-server-version', methods=['POST'])
def start_frida_server_version():
    """Start Frida server on a device using a specific version tag."""
    try:
        data = request.get_json(force=True)
        device_id = data.get('device_id')
        version = data.get('version')
        if not device_id or not version:
            return jsonify({'success': False, 'error': 'device_id and version are required'}), 400

        adb_check = there_is_adb_and_devices()
        if not adb_check.get('is_true'):
            return jsonify({'success': False, 'error': 'No devices connected'}), 400

        target = None
        for d in adb_check.get('available_devices', []):
            if d.get('device_id') == device_id:
                target = d
                break
        if not target:
            return jsonify({'success': False, 'error': 'Device not found'}), 404

        if 'device_id' not in target:
            return jsonify({'success': False, 'error': 'Only Android devices require frida-server binary'}), 400

        arch_raw = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.product.cpu.abi"]) or ''
        clean_arch = arch_raw.strip().split('-')[0]
        log_to_fsr_logs(f"[FSM] Device {device_id} arch: {arch_raw} -> {clean_arch}")

        os.makedirs('./frida-server/android', exist_ok=True)
        frida_server_path = os.path.join('./frida-server/android', 'frida-server')
        download_path = os.path.join('frida-server/android', 'frida-server-download.xz')

        url = get_frida_server_url(clean_arch, version)
        if not url:
            return jsonify({'success': False, 'error': f'No asset found for version {version} arch {clean_arch}'}), 404

        log_to_fsr_logs(f"[FSM] Downloading frida-server {version} for {clean_arch}")
        wget.download(url, download_path)
        with lzma.open(download_path) as src, open(frida_server_path, 'wb') as dst:
            shutil.copyfileobj(src, dst)
        if os.path.exists(download_path):
            os.remove(download_path)

        run_adb_command(["adb", "-s", device_id, "root"])
        run_adb_push_command(device_id, frida_server_path, "/data/local/tmp/frida-server")
        run_adb_command(["adb", "-s", device_id, "shell", "chmod", "755", "/data/local/tmp/frida-server"]) 

        try:
            run_adb_command(["adb", "-s", device_id, "shell", "pkill", "-f", "frida-server"])
        except Exception:
            pass

        try:
            subprocess.run(["adb", "-s", device_id, "shell", "su", "-c", "/data/local/tmp/frida-server &"], timeout=10, capture_output=True)
        except subprocess.TimeoutExpired:
            try:
                subprocess.run(["adb", "-s", device_id, "shell", "su", "root", "/data/local/tmp/frida-server &"], timeout=10, capture_output=True)
            except subprocess.TimeoutExpired:
                subprocess.run(["adb", "-s", device_id, "shell", "/data/local/tmp/frida-server &"], timeout=10, capture_output=True)

        time.sleep(3)
        running = is_frida_server_running(device_id)
        return jsonify({'success': True, 'running': running, 'device_id': device_id, 'version': version})
    except Exception as e:
        log_to_fsr_logs(f"[FSM] Error starting frida-server with version: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/frida-server-status')
def frida_server_status():
    """Get Frida server status for all connected devices"""
    try:
        adb_check = there_is_adb_and_devices()
        if not adb_check["is_true"]:
            return jsonify({"error": "No devices connected"}), 400
        
        status_info = {}
        for device in adb_check["available_devices"]:
            if "device_id" in device:  # Android device
                device_id = device["device_id"]
                log_to_fsr_logs(f"[DEBUG] Checking status for Android device: {device_id}")
                installed_status = frida_server_installed(device_id)
                running_status = is_frida_server_running(device_id)
                
                status_info[device_id] = {
                    "installed": bool(installed_status),  
                    "frida_server_name": installed_status if installed_status else None,
                    "running": running_status,
                    "device_info": device
                }
                
                log_to_fsr_logs(f"[DEBUG] Device {device_id} status - Installed: {bool(installed_status)}, Running: {running_status}")
                
            elif "UDID" in device:  # iOS device
                log_to_fsr_logs(f"[DEBUG] Checking status for iOS device: {device['UDID']}")
                status_info[device["UDID"]] = {
                    "installed": True,
                    "frida_server_name": None,
                    "running": True,
                    "device_info": device
                }
        
        log_to_fsr_logs(f"[DEBUG] Final status info: {status_info}")
        return jsonify(status_info)
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Exception in frida_server_status: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route('/force-refresh-status', methods=['POST'])
def force_refresh_status():
    """Force refresh Frida server status"""
    try:
        log_to_fsr_logs(f"[DEBUG] Force refresh status requested")
        return frida_server_status()
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Exception in force_refresh_status: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route('/check-device-status')
def check_device_status():
    """Check USB/device connection status for dynamic scanning"""
    try:
        adb_check = there_is_adb_and_devices()
        devices_info = []
        
        if adb_check["is_true"] and adb_check["available_devices"]:
            for device in adb_check["available_devices"]:
                device_info = {
                    "connected": True,
                    "type": "Android" if "device_id" in device else "iOS"
                }
                
                if "device_id" in device:
                    device_info.update({
                        "model": device.get("model", "Unknown"),
                        "serial_number": device.get("serial_number", "N/A"),
                        "android_version": device.get("versi_andro", "N/A"),
                        "device_id": device.get("device_id", "")
                    })
                elif "UDID" in device:
                    device_info.update({
                        "model": device.get("model", "Unknown"),
                        "udid": device.get("UDID", ""),
                    })
                
                devices_info.append(device_info)
        
        return jsonify({
            "connected": adb_check["is_true"],
            "device_count": len(devices_info),
            "devices": devices_info,
            "message": adb_check.get("message", "")
        })
    except Exception as e:
        return jsonify({
            "connected": False,
            "device_count": 0,
            "devices": [],
            "message": f"Error checking device status: {str(e)}"
        }), 500

@app.route('/api/devices/list')
def api_devices_list():
    """Get list of all connected devices (Android and iOS)"""
    try:
        all_devices = []
        
        try:
            result = run_adb_command(["adb", "devices", "-l"], timeout=5)
            if result and not result.strip().startswith("Error:"):
                lines = result.strip().split('\n') if result else []
                connected_devices = lines[1:] if len(lines) > 1 else []
                
                for line in connected_devices:
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 2:
                            device_id = parts[0].strip()
                            state = parts[1].strip()
                            if state == "device":
                                try:
                                    model = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.product.model"], timeout=3)
                                    serial_number = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.serialno"], timeout=3)
                                    android_version = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.build.version.release"], timeout=3)
                                    
                                    model_val = model.strip() if model and not model.strip().startswith("Error:") else "Unknown"
                                    serial_val = serial_number.strip() if serial_number and not serial_number.strip().startswith("Error:") else device_id
                                    versi_val = android_version.strip() if android_version and not android_version.strip().startswith("Error:") else "N/A"
                                    
                                    all_devices.append({
                                        "device_id": device_id,
                                        "identifier": device_id,
                                        "type": "Android",
                                        "model": model_val,
                                        "serial_number": serial_val,
                                        "android_version": versi_val,
                                        "display_name": f"{model_val} ({device_id})"
                                    })
                                except Exception:
                                    all_devices.append({
                                        "device_id": device_id,
                                        "identifier": device_id,
                                        "type": "Android",
                                        "model": "Unknown",
                                        "serial_number": device_id,
                                        "android_version": "N/A",
                                        "display_name": f"Android Device ({device_id})"
                                    })
        except Exception:
            pass
        
        ios_devices = get_ios_devices()
        for ios_device in ios_devices:
            display_name = ios_device.get("device_name", ios_device.get("model", "iOS Device"))
            if ios_device.get("ios_version"):
                display_name += f" (iOS {ios_device['ios_version']})"
            all_devices.append({
                "udid": ios_device.get("UDID", ""),
                "identifier": ios_device.get("UDID", ""),
                "type": "iOS",
                "model": ios_device.get("model", "Unknown"),
                "device_name": ios_device.get("device_name", "Unknown"),
                "ios_version": ios_device.get("ios_version", "N/A"),
                "display_name": f"{display_name} ({ios_device.get('UDID', '')[:8]}...)"
            })
        
        return jsonify({
            "success": True,
            "devices": all_devices,
            "count": len(all_devices)
        })
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e),
            "devices": [],
            "count": 0
        }), 500

@app.route('/start-frida-server', methods=['POST'])
def start_frida_server():
    """Start Frida server on connected devices"""
    try:
        data = request.get_json()
        device_id = data.get('device_id')
        force_download = data.get('force_download', False)
        
        log_to_fsr_logs(f"[DEBUG] Starting Frida server for device: {device_id}")
        log_to_fsr_logs(f"[DEBUG] Force download: {force_download}")
        
        if not device_id:
            return jsonify({"error": "Device ID is required"}), 400
        
        adb_check = there_is_adb_and_devices()
        if not adb_check["is_true"]:
            return jsonify({"error": "No devices connected"}), 400
        
        target_device = None
        for device in adb_check["available_devices"]:
            if device.get("device_id") == device_id or device.get("UDID") == device_id:
                target_device = device
                break
        
        if not target_device:
            return jsonify({"error": "Device not found"}), 400
        
        log_to_fsr_logs(f"[DEBUG] Target device: {target_device}")
        
        platform = get_device_platform(target_device)
        log_to_fsr_logs(f"[DEBUG] Device platform: {platform}")

        if "device_id" in target_device:
            device_id = target_device["device_id"]
            architecture = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.product.cpu.abi"])
            
            clean_arch = architecture.strip().split('-')[0]
            log_to_fsr_logs(f"[DEBUG] Device architecture: {architecture}")
            log_to_fsr_logs(f"[DEBUG] Cleaned architecture: {clean_arch}")
            
            log_to_fsr_logs(f"[DEBUG] Checking for existing Frida server on device...")
            existing_frida = frida_server_installed(device_id)
            
            if existing_frida:
                log_to_fsr_logs(f"[DEBUG] Found existing Frida server: {existing_frida}")
                frida_server_name = existing_frida
                should_download = False
            else:
                log_to_fsr_logs(f"[DEBUG] No existing Frida server found on device, will download")
                frida_server_name = "frida-server"
                should_download = True
                
                frida_server_path = os.path.join(f"./frida-server/android", "frida-server")
                if os.path.isfile(frida_server_path) and not force_download:
                    try:
                        latest_url = get_frida_server_url(clean_arch, None)
                        if latest_url:
                            import re
                            version_match = re.search(r'frida-server-(\d+\.\d+\.\d+)', latest_url)
                            if version_match:
                                latest_version = version_match.group(1)
                                import time
                                file_age = time.time() - os.path.getmtime(frida_server_path)
                                if file_age < 86400:  
                                    should_download = False
                                    log_to_fsr_logs(f"[DEBUG] Using existing local Frida server (less than 24h old)")
                    except Exception as e:
                        should_download = True
            
            if should_download:
                log_to_fsr_logs(f"[DEBUG] Downloading Frida server for architecture: {clean_arch}")
                os.makedirs(f"./frida-server/android", exist_ok=True)
                frida_url = get_frida_server_url(clean_arch, None)
                
                if frida_url is None:
                    return jsonify({"error": f"No Frida server URL found for architecture: {clean_arch}"}), 500

                download_path = os.path.join(f"frida-server/android", "frida-server-download.xz")
                log_to_fsr_logs(f"[DEBUG] Downloading from: {frida_url}")
                log_to_fsr_logs(f"[DEBUG] Saving to: {download_path}")
                wget.download(frida_url, download_path)
                
                with lzma.open(download_path) as src, open(frida_server_path, 'wb') as dst:
                    shutil.copyfileobj(src, dst)
                
                if os.path.exists(download_path):
                    os.remove(download_path)
                
                log_to_fsr_logs(f"[DEBUG] Pushing Frida server to device...")
                run_adb_command(["adb", "-s", device_id, "root"])
                
                try:
                    run_adb_push_command(device_id, frida_server_path, f"/data/local/tmp/{frida_server_name}")
                    run_adb_command(["adb", "-s", device_id, "shell", "chmod", "755", f"/data/local/tmp/{frida_server_name}"])
                    log_to_fsr_logs(f"[DEBUG] Frida server pushed and chmod successfully")
                except Exception as e:
                    log_to_fsr_logs(f"[ERROR] Failed to push Frida server: {e}")
                    return jsonify({"error": f"Failed to push Frida server to device: {str(e)}"}), 500
            else:
                log_to_fsr_logs(f"[DEBUG] Using existing Frida server: {frida_server_name}")
            
            log_to_fsr_logs(f"[DEBUG] Checking if Frida server is running...")
            server_running = is_frida_server_running(device_id)
            
            if server_running:
                try:
                    ps_result = run_adb_command(["adb", "-s", device_id, "shell", "ps", "-A"])
                    if ps_result:
                        lines = ps_result.strip().split('\n')
                        for line in lines:
                            if 'frida-server' in line and 'frida-server' in line.split()[-1]:
                                parts = line.split()
                                if len(parts) >= 2:
                                    pid = parts[1]
                                    if pid.isdigit():
                                        user_result = run_adb_command(["adb", "-s", device_id, "shell", "ps", "-o", "user=", "-p", pid])
                                        user = user_result.strip()
                                        if user == "shell":
                                            log_to_fsr_logs(f"[DEBUG] Server running as shell, restarting as root...")
                                            run_adb_command(["adb", "-s", device_id, "shell", "kill", pid])
                                            time.sleep(2)
                                            server_running = False
                                            break
                except:
                    pass
            
            if not server_running:
                log_to_fsr_logs(f"[DEBUG] Starting Frida server in root shell...")
                run_adb_command(["adb", "-s", device_id, "root"])
                
                try:
                    log_to_fsr_logs(f"[DEBUG] Method 1: Starting with su command...")
                    subprocess.run(["adb", "-s", device_id, "shell", "su", "-c", f"/data/local/tmp/{frida_server_name} &"], 
                                 timeout=10, capture_output=True)
                    log_to_fsr_logs(f"[DEBUG] su command executed")
                    
                    import time
                    time.sleep(3)
                    
                    if is_frida_server_running(device_id):
                        log_to_fsr_logs(f"[DEBUG] [OK] Frida server started successfully as root")
                    else:
                        log_to_fsr_logs(f"[DEBUG] su method failed, trying alternative...")
                        
                        try:
                            log_to_fsr_logs(f"[DEBUG] Method 2: Starting with direct root shell...")
                            subprocess.run(["adb", "-s", device_id, "shell", "su", "root", f"/data/local/tmp/{frida_server_name} &"], 
                                         timeout=10, capture_output=True)
                            log_to_fsr_logs(f"[DEBUG] su root command executed")
                            time.sleep(3)
                            
                            if is_frida_server_running(device_id):
                                log_to_fsr_logs(f"[DEBUG] [OK] Frida server started successfully with su root")
                            else:
                                log_to_fsr_logs(f"[DEBUG] su root method failed, trying basic method...")
                                
                                subprocess.run(["adb", "-s", device_id, "shell", f"/data/local/tmp/{frida_server_name} &"], 
                                             timeout=10, capture_output=True)
                                log_to_fsr_logs(f"[DEBUG] Basic method executed")
                                time.sleep(3)
                                
                                if is_frida_server_running(device_id):
                                    log_to_fsr_logs(f"[DEBUG] [OK] Frida server started with basic method")
                                else:
                                    log_to_fsr_logs(f"[WARNING] All start methods failed")
                                    
                        except subprocess.TimeoutExpired:
                            log_to_fsr_logs(f"[DEBUG] su root method timed out")
                        except Exception as e:
                            log_to_fsr_logs(f"[ERROR] Error with su root method: {e}")
                        
                except subprocess.TimeoutExpired:
                    log_to_fsr_logs(f"[DEBUG] su method timed out")
                except Exception as e:
                    log_to_fsr_logs(f"[ERROR] Error with su method: {e}")
            else:
                log_to_fsr_logs(f"[DEBUG] Frida server already running")
            
            return jsonify({
                "success": True,
                "message": f"Frida server started successfully on {target_device.get('model', 'Android device')}",
                "device_id": device_id,
                "frida_server_name": frida_server_name,
                "platform": "android"
            })
        
        else:
            log_to_fsr_logs(f"[DEBUG] iOS device detected - no Frida server installation needed")
            return jsonify({
                "success": True,
                "message": "iOS devices don't require Frida server installation",
                "device_id": device_id,
                "platform": "ios"
            })
            
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/stop-frida-server', methods=['POST'])
def stop_frida_server():
    """Stop Frida server on connected devices"""
    try:
        data = request.get_json()
        device_id = data.get('device_id')
        
        if not device_id:
            return jsonify({"error": "Device ID is required"}), 400
        
        log_to_fsr_logs(f"[DEBUG] Stopping Frida server for device: {device_id}")
        
        try:
            run_adb_command(["adb", "-s", device_id, "shell", "pkill", "-f", "frida-server"])
            log_to_fsr_logs(f"[DEBUG] pkill command executed")
            
            import time
            time.sleep(2)
            
            if is_frida_server_running(device_id):
                log_to_fsr_logs(f"[DEBUG] Server still running, trying killall")
                run_adb_command(["adb", "-s", device_id, "shell", "killall", "frida-server"])
                time.sleep(1)
            
            if is_frida_server_running(device_id):
                log_to_fsr_logs(f"[DEBUG] Frida server still running, trying PID-based kill in root shell")
                ps_result = run_adb_command(["adb", "-s", device_id, "shell", "ps", "-A"])
                if ps_result:
                    lines = ps_result.strip().split('\n')
                    for line in lines:
                        if 'frida-server' in line and 'frida-server' in line.split()[-1]:  
                            parts = line.split()
                            if len(parts) >= 2:
                                pid = parts[1]
                                if pid.isdigit():
                                    log_to_fsr_logs(f"[DEBUG] Found frida-server PID: {pid}, killing in root shell")
                                    run_adb_command(["adb", "-s", device_id, "root"])
                                    run_adb_command(["adb", "-s", device_id, "shell", "su", "-c", f"kill -9 {pid}"])
                                    log_to_fsr_logs(f"[DEBUG] Sent kill -9 {pid} to frida-server in root shell")
                                    break
            
            if is_frida_server_running(device_id):
                log_to_fsr_logs(f"[WARNING] Frida server may still be running")
                return jsonify({
                    "success": False,
                    "message": "Frida server may still be running",
                    "device_id": device_id
                }), 500
            else:
                log_to_fsr_logs(f"[DEBUG] Frida server stopped successfully")
                return jsonify({
                    "success": True,
                    "message": "Frida server stopped successfully",
                    "device_id": device_id
                })
                
        except Exception as e:
            log_to_fsr_logs(f"[ERROR] Error stopping Frida server: {e}")
            return jsonify({"error": f"Failed to stop Frida server: {str(e)}"}), 500
            
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Exception in stop_frida_server: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route('/restart-frida-server', methods=['POST'])
def restart_frida_server():
    """Restart Frida server with force download"""
    try:
        data = request.get_json()
        device_id = data.get('device_id')
        
        if not device_id:
            return jsonify({"error": "Device ID is required"}), 400
        
        log_to_fsr_logs(f"[DEBUG] Restarting Frida server with force download for device: {device_id}")
        
        try:
            run_adb_command(["adb", "-s", device_id, "shell", "pkill", "-f", "frida-server"])
            run_adb_command(["adb", "-s", device_id, "shell", "pkill", "-f", "frida"])
            log_to_fsr_logs(f"[DEBUG] Stopped existing Frida server processes")
        except:
            pass
        
        import time
        time.sleep(3)
        
        if is_frida_server_running(device_id):
            log_to_fsr_logs(f"[WARNING] Frida server still running, checking user...")
            try:
                ps_result = run_adb_command(["adb", "-s", device_id, "shell", "ps", "-A", "|", "grep", "frida-server"])
                if ps_result:
                    lines = ps_result.strip().split('\n')
                    for line in lines:
                        if 'frida-server' in line:
                            parts = line.split()
                            if len(parts) >= 2:
                                pid = parts[1]
                                user_result = run_adb_command(["adb", "-s", device_id, "shell", "ps", "-o", "user=", "-p", pid])
                                user = user_result.strip()
                                log_to_fsr_logs(f"[DEBUG] Found Frida server PID {pid} running as {user}")
                                
                                if user != "root":
                                    log_to_fsr_logs(f"[DEBUG] Killing non-root Frida server PID {pid}")
                                    run_adb_command(["adb", "-s", device_id, "shell", "kill", "-9", pid])
                                else:
                                    log_to_fsr_logs(f"[DEBUG] Root Frida server PID {pid} will be killed normally")
                                    run_adb_command(["adb", "-s", device_id, "shell", "kill", pid])
            except:
                log_to_fsr_logs(f"[WARNING] Could not check process users, using force kill")
                try:
                    run_adb_command(["adb", "-s", device_id, "shell", "killall", "frida-server"])
                    time.sleep(2)
                except:
                    pass
        
            clean_frida_server_files(device_id)
        
        return start_frida_server_with_force_download(device_id)
        
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Exception in restart_frida_server: {str(e)}")
        return jsonify({"error": str(e)}), 500

def start_frida_server_with_force_download(device_id):
    """Internal function to start Frida server with force download"""
    try:
        adb_check = there_is_adb_and_devices()
        if not adb_check["is_true"]:
            return jsonify({"error": "No devices connected"}), 400
        
        target_device = None
        for device in adb_check["available_devices"]:
            if device.get("device_id") == device_id:
                target_device = device
                break
        
        if not target_device:
            return jsonify({"error": "Device not found"}), 400
        
        if "device_id" in target_device:
            device_id = target_device["device_id"]
            architecture = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.product.cpu.abi"])
            clean_arch = architecture.strip().split('-')[0]
            
            client_version, _ = check_frida_versions()
            if client_version == "Unknown":
                log_to_fsr_logs(f"[WARNING] Could not determine client version, using latest")
                target_version = None
            else:
                target_version = client_version
                log_to_fsr_logs(f"[DEBUG] Downloading Frida server version {target_version} to match client")
            
            log_to_fsr_logs(f"[DEBUG] Force downloading Frida server for architecture: {clean_arch}")
            
            os.makedirs(f"./frida-server/android", exist_ok=True)
            frida_url = get_frida_server_url(clean_arch, target_version)
            
            if frida_url is None:
                return jsonify({"error": f"No Frida server URL found for architecture: {clean_arch} and version: {target_version}"}), 500

            frida_server_path = os.path.join(f"./frida-server/android", "frida-server")
            download_path = os.path.join(f"frida-server/android", "frida-server-download.xz")
            
            log_to_fsr_logs(f"[DEBUG] Force downloading from: {frida_url}")
            wget.download(frida_url, download_path)
            
            with lzma.open(download_path) as src, open(frida_server_path, 'wb') as dst:
                shutil.copyfileobj(src, dst)
            
            if os.path.exists(download_path):
                os.remove(download_path)
            
            log_to_fsr_logs(f"[DEBUG] Pushing new Frida server to device...")
            run_adb_command(["adb", "-s", device_id, "root"])
            
            try:
                run_adb_push_command(device_id, frida_server_path, "/data/local/tmp/frida-server")
                run_adb_command(["adb", "-s", device_id, "shell", "chmod", "755", "/data/local/tmp/frida-server"])
                log_to_fsr_logs(f"[DEBUG] New Frida server pushed and chmod successfully")
            except Exception as e:
                log_to_fsr_logs(f"[ERROR] Failed to push new Frida server: {e}")
                return jsonify({"error": f"Failed to push Frida server to device: {str(e)}"}), 500
            
            log_to_fsr_logs(f"[DEBUG] Starting new Frida server in root shell...")
            run_adb_command(["adb", "-s", device_id, "root"])
            
            try:
                subprocess.run(["adb", "-s", device_id, "shell", "su", "-c", "/data/local/tmp/frida-server &"], 
                             timeout=10, capture_output=True)
                log_to_fsr_logs(f"[DEBUG] Started Frida server with su command")
            except subprocess.TimeoutExpired:
                log_to_fsr_logs(f"[DEBUG] su command timed out, trying alternative method")
                try:
                    subprocess.run(["adb", "-s", device_id, "shell", "su", "root", "/data/local/tmp/frida-server &"], 
                                 timeout=10, capture_output=True)
                    log_to_fsr_logs(f"[DEBUG] Started Frida server with su root command")
                except subprocess.TimeoutExpired:
                    log_to_fsr_logs(f"[DEBUG] Alternative method timed out, trying basic method")
                    subprocess.run(["adb", "-s", device_id, "shell", "/data/local/tmp/frida-server &"], 
                                 timeout=10, capture_output=True)
                    log_to_fsr_logs(f"[DEBUG] Started Frida server with basic method")
            
            time.sleep(3)
            
            if is_frida_server_running(device_id):
                log_to_fsr_logs(f"[DEBUG] Frida server started successfully")
                
                try:
                    server_result = subprocess.run(['frida-ps', '-U'], capture_output=True, text=True, timeout=600)
                    if server_result.returncode == 0:
                        log_to_fsr_logs(f"[DEBUG] Server is responding to frida-ps")
                    else:
                        log_to_fsr_logs(f"[WARNING] Server started but not responding to frida-ps")
                except:
                    log_to_fsr_logs(f"[WARNING] Could not verify server response")
            else:
                log_to_fsr_logs(f"[WARNING] Frida server may not have started properly")
            
            return jsonify({
                "success": True,
                "message": f"Frida server restarted with version {target_version or 'latest'}",
                "device_id": device_id,
                "platform": "android"
            })
        
        return jsonify({"error": "Unsupported device type"}), 400
        
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Exception in start_frida_server_with_force_download: {str(e)}")
        return jsonify({"error": str(e)}), 500
