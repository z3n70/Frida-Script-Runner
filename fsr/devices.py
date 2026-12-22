"""Device detection (Android ADB & iOS), Frida server helpers, and script loading."""
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import time
import requests
import wget

from fsr import state
from fsr.state import OsNotSupportedError, SCRIPTS_DIRECTORY, log_to_fsr_logs


def get_device_type():
    if os.name == 'nt':
        return "Windows"
    elif os.name == 'posix':
        if os.uname().sysname == 'Darwin':
            return "macOS"
        else:
            return "Linux"
    else:
        return "Unknown"

def get_device_platform(device_info):
    """Determine if device is Android or iOS based on device info"""
    if "device_id" in device_info or "serial_number" in device_info:
        return "android"
    elif "UDID" in device_info:
        return "ios"
    else:
        return "unknown"

def check_frida_versions():
    """Check Frida client and server versions for compatibility"""
    try:
        client_result = subprocess.run(['frida', '--version'], capture_output=True, text=True, timeout=600)
        client_version = client_result.stdout.strip() if client_result.returncode == 0 else "Unknown"
        server_result = subprocess.run(['frida-ps', '-U'], capture_output=True, text=True, timeout=600)
        server_version = "Unknown"
        
        if server_result.returncode == 0 and server_result.stdout:
            for line in server_result.stdout.split('\n'):
                if 'Frida' in line and 'version' in line.lower():
                    server_version = line.strip()
                    break
        
        log_to_fsr_logs(f"[DEBUG] Frida client version: {client_version}")
        log_to_fsr_logs(f"[DEBUG] Frida server version: {server_version}")
        
        if client_version != "Unknown" and server_version != "Unknown":
            if client_version != server_version:
                log_to_fsr_logs(f"[WARNING] Version mismatch detected!")
                log_to_fsr_logs(f"[WARNING] Client: {client_version}, Server: {server_version}")
                log_to_fsr_logs(f"[WARNING] This will cause 'system_server' errors")
                
                if client_version != "Unknown":
                    log_to_fsr_logs(f"[DEBUG] Checking if version {client_version} exists on GitHub...")
                    try:
                        check_url = f'https://api.github.com/repos/frida/frida/releases/tags/{client_version}'
                        check_response = requests.get(check_url)
                        if check_response.status_code == 200:
                            log_to_fsr_logs(f"[DEBUG] Version {client_version} is available on GitHub")
                        else:
                            log_to_fsr_logs(f"[WARNING] Version {client_version} not found on GitHub, will use latest")
                    except:
                        log_to_fsr_logs(f"[WARNING] Could not check GitHub for version {client_version}")
        
        return client_version, server_version
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Error checking Frida versions: {e}")
        return "Unknown", "Unknown"

def suggest_frida_fixes(device_id, architecture):
    """Suggest fixes for common Frida issues"""
    client_version, server_version = check_frida_versions()
    
    log_to_fsr_logs(f"[TROUBLESHOOTING] Common Frida fixes to try:")
    log_to_fsr_logs(f"[TROUBLESHOOTING] 1. Restart Frida server with force download (recommended)")
    log_to_fsr_logs(f"[TROUBLESHOOTING] 2. Check if device architecture matches: {architecture}")
    
    if client_version != "Unknown" and server_version != "Unknown":
        if client_version != server_version:
            log_to_fsr_logs(f"[TROUBLESHOOTING] 3. VERSION MISMATCH: Client {client_version} vs Server {server_version}")
            log_to_fsr_logs(f"[TROUBLESHOOTING] 4. Use 'Restart Frida Server' to download matching version")
            
            log_to_fsr_logs(f"[DEBUG] Checking available Frida versions on GitHub...")
            try:
                releases_url = 'https://api.github.com/repos/frida/frida/releases'
                releases_response = requests.get(releases_url)
                if releases_response.status_code == 200:
                    releases = releases_response.json()
                    available_versions = [release['tag_name'] for release in releases[:5]] 
                    log_to_fsr_logs(f"[DEBUG] Recent available versions: {', '.join(available_versions)}")
                    
                    if client_version in available_versions:
                        log_to_fsr_logs(f"[DEBUG] [OK] Version {client_version} is available")
                    else:
                        log_to_fsr_logs(f"[WARNING] [X] Version {client_version} not found in recent releases")
                        log_to_fsr_logs(f"[DEBUG] Will use latest version instead")
            except:
                log_to_fsr_logs(f"[WARNING] Could not check available versions")
        else:
            log_to_fsr_logs(f"[TROUBLESHOOTING] 3. Versions match: {client_version}")
    
    log_to_fsr_logs(f"[TROUBLESHOOTING] 5. Ensure device is rooted and ADB is authorized")
    log_to_fsr_logs(f"[TROUBLESHOOTING] 6. Check if Frida server is running as root user (not shell)")
    log_to_fsr_logs(f"[TROUBLESHOOTING] 7. Try: adb -s {device_id} shell 'pkill -f frida-server'")
    log_to_fsr_logs(f"[TROUBLESHOOTING] 8. Then restart Frida server")

def run_adb_command(command, timeout=5, retries=1):
    """Run ADB command with retry mechanism and configurable timeout"""
    for attempt in range(retries + 1):
        try:
            log_to_fsr_logs(f"[DEBUG] ADB command attempt {attempt + 1}/{retries + 1}: {' '.join(command)}")
            result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=timeout)
            return result.stdout
        except subprocess.TimeoutExpired as e:
            if attempt < retries:
                log_to_fsr_logs(f"[WARNING] ADB command timed out (attempt {attempt + 1}), retrying...")
                import time
                time.sleep(2)  
            else:
                log_to_fsr_logs(f"[ERROR] ADB command timed out after {retries + 1} attempts: {' '.join(command)}")
                raise e
        except subprocess.CalledProcessError as e:
            if attempt < retries:
                log_to_fsr_logs(f"[WARNING] ADB command failed (attempt {attempt + 1}), retrying...")
                import time
                time.sleep(2) 
            else:
                log_to_fsr_logs(f"[ERROR] ADB command failed after {retries + 1} attempts: {' '.join(command)}")
                return f"Error: ADB command failed. {e}"
        except Exception as e:
            log_to_fsr_logs(f"[ERROR] Unexpected error in ADB command: {e}")
            return f"Error: ADB command failed. {e}"
    
    return f"Error: ADB command failed after {retries + 1} attempts"

def run_adb_push_command(device_id, local_path, remote_path, timeout=30, retries=2):
    """Specialized function for ADB push with longer timeout and more retries"""
    command = ["adb", "-s", device_id, "push", local_path, remote_path]
    
    for attempt in range(retries + 1):
        try:
            log_to_fsr_logs(f"[DEBUG] ADB push attempt {attempt + 1}/{retries + 1}: {local_path} -> {remote_path}")
            result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=timeout)
            log_to_fsr_logs(f"[DEBUG] ADB push successful: {result.stdout.strip()}")
            return result.stdout
        except subprocess.TimeoutExpired as e:
            if attempt < retries:
                log_to_fsr_logs(f"[WARNING] ADB push timed out (attempt {attempt + 1}), retrying in 5 seconds...")
                import time
                time.sleep(5)
            else:
                log_to_fsr_logs(f"[ERROR] ADB push timed out after {retries + 1} attempts")
                raise e
        except subprocess.CalledProcessError as e:
            if attempt < retries:
                log_to_fsr_logs(f"[WARNING] ADB push failed (attempt {attempt + 1}), retrying in 5 seconds...")
                import time
                time.sleep(5)
            else:
                log_to_fsr_logs(f"[ERROR] ADB push failed after {retries + 1} attempts: {e.stderr}")
                raise e
        except Exception as e:
            log_to_fsr_logs(f"[ERROR] Unexpected error in ADB push: {e}")
            raise e
    
    raise Exception(f"ADB push failed after {retries + 1} attempts")

def run_ideviceinfo(timeout=2, udid=None):
    try:
        cmd = ["ideviceinfo"]
        if udid:
            cmd.extend(["-u", udid])
        result = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=timeout)
        return result.stdout
    except subprocess.TimeoutExpired:
        return ""
    except Exception:
        return ""

def get_ios_devices():
    """Get list of connected iOS devices using idevice_id"""
    ios_devices = []
    try:
        result = subprocess.run(["idevice_id", "-l"], capture_output=True, text=True, timeout=5)
        if result.returncode == 0 and result.stdout.strip():
            udids = result.stdout.strip().split('\n')
            for udid in udids:
                if udid.strip():
                    device_info_output = run_ideviceinfo(timeout=3, udid=udid.strip())
                    if device_info_output:
                        deviceId = re.search(r'UniqueDeviceID:\s*([a-zA-Z0-9-]+)', device_info_output)
                        model = re.search(r'ProductType:\s*([\w\d,]+)', device_info_output)
                        device_name = re.search(r'DeviceName:\s*(.+)', device_info_output)
                        ios_version = re.search(r'ProductVersion:\s*([\d.]+)', device_info_output)
                        
                        device_data = {
                            "UDID": udid.strip(),
                            "type": "iOS"
                        }
                        
                        if model:
                            device_data["model"] = model.group(1).strip()
                        if device_name:
                            device_data["device_name"] = device_name.group(1).strip()
                        if ios_version:
                            device_data["ios_version"] = ios_version.group(1).strip()
                        
                        ios_devices.append(device_data)
    except FileNotFoundError:
        pass
    except Exception as e:
        pass
    
    return ios_devices

def get_frida_server_url(architecture, version=None):
    if version:
        url = f'https://api.github.com/repos/frida/frida/releases/tags/{version}'
        log_to_fsr_logs(f"[DEBUG] Requesting specific version: {version}")
    else:
        url = 'https://api.github.com/repos/frida/frida/releases/latest'
        log_to_fsr_logs(f"[DEBUG] Requesting latest version")
    
    try:
        response = requests.get(url)
        response.raise_for_status()
        release_data = response.json()
        
        if version:
            log_to_fsr_logs(f"[DEBUG] Using release: {release_data.get('tag_name', 'Unknown')}")
        else:
            log_to_fsr_logs(f"[DEBUG] Using latest release: {release_data.get('tag_name', 'Unknown')}")
        
        clean_arch = architecture.strip().split('-')[0]
        log_to_fsr_logs(f"[DEBUG] Original architecture: {architecture}")
        log_to_fsr_logs(f"[DEBUG] Cleaned architecture: {clean_arch}")
        
        log_to_fsr_logs(f"[DEBUG] Available frida-server assets:")
        frida_assets = []
        for asset in release_data['assets']:
            if 'frida-server' in asset['name'] and 'android' in asset['name']:
                frida_assets.append(asset['name'])
                log_to_fsr_logs(f"[DEBUG]   - {asset['name']}")
        
        for asset in release_data['assets']:
            if 'frida-server' in asset['name'] and f'android-{clean_arch}' in asset['name']:
                log_to_fsr_logs(f"[+] Found frida-server: {asset['browser_download_url']}")
                return asset['browser_download_url']
        
        log_to_fsr_logs(f"[-] Frida server not found for architecture: {clean_arch}")
        log_to_fsr_logs(f"[-] Available architectures: {', '.join([asset.split('android-')[1].split('-')[0] for asset in frida_assets if 'android-' in asset])}")
        return None
        
    except requests.exceptions.HTTPError as e:
        if e.response.status_code == 404:
            log_to_fsr_logs(f"[ERROR] Version {version} not found on GitHub")
            log_to_fsr_logs(f"[DEBUG] Falling back to latest version")
            return get_frida_server_url(architecture, None)
        else:
            log_to_fsr_logs(f"[ERROR] GitHub API error: {e}")
            return None
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Error getting Frida server URL: {e}")
        return None

def frida_server_installed(device_id):
    try:
        timeout = 15 if "emulator" in device_id else 5
        result = run_adb_command(["adb", "-s", device_id, "shell", "ls", "/data/local/tmp/"], timeout=timeout)
        frida_files = [line for line in result.split('\n') if 'frida-server' in line]
        if frida_files:
            log_to_fsr_logs(f"[DEBUG] Found Frida server files on device: {frida_files}")
            return frida_files[0].strip()  
        return False
    except subprocess.CalledProcessError:
        return False

def clean_frida_server_files(device_id):
    """Remove all Frida server files from device"""
    try:
        log_to_fsr_logs(f"[DEBUG] Cleaning all Frida server files from device...")
        
        timeout = 15 if "emulator" in device_id else 5
        result = run_adb_command(["adb", "-s", device_id, "shell", "ls", "/data/local/tmp/"], timeout=timeout)
        frida_files = [line.strip() for line in result.split('\n') if 'frida-server' in line]
        
        if frida_files:
            log_to_fsr_logs(f"[DEBUG] Found {len(frida_files)} Frida server files to remove: {frida_files}")
            
            for file in frida_files:
                try:
                    run_adb_command(["adb", "-s", device_id, "shell", "rm", f"/data/local/tmp/{file}"])
                    log_to_fsr_logs(f"[DEBUG] Removed: {file}")
                except Exception as e:
                    log_to_fsr_logs(f"[WARNING] Failed to remove {file}: {e}")
            
            verify_result = run_adb_command(["adb", "-s", device_id, "shell", "ls", "/data/local/tmp/"])
            remaining_files = [line.strip() for line in verify_result.split('\n') if 'frida-server' in line]
            
            if remaining_files:
                log_to_fsr_logs(f"[WARNING] Some files still remain: {remaining_files}")
            else:
                log_to_fsr_logs(f"[DEBUG] All Frida server files removed successfully")
        else:
            log_to_fsr_logs(f"[DEBUG] No Frida server files found to remove")
            
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Error cleaning Frida server files: {e}")

def is_frida_server_running(device_id):
    try:
        log_to_fsr_logs(f"[DEBUG] Checking if Frida server is running on device: {device_id}")
        
        timeout = 15 if "emulator" in device_id else 5
        
        result = run_adb_command(["adb", "-s", device_id, "shell", "ps", "-A"], timeout=timeout)
        if "frida-server" in result:
            log_to_fsr_logs(f"[DEBUG] [OK] Frida server found in process list")
            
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
                                    log_to_fsr_logs(f"[DEBUG] Frida server PID {pid} running as user: {user}")
                                    if user == "root":
                                        log_to_fsr_logs(f"[DEBUG] [OK] Frida server running as root (correct)")
                                        return True
                                    elif user == "shell":
                                        log_to_fsr_logs(f"[WARNING] [WARN] Frida server running as shell (not ideal but functional)")
                                        return True
                                    else:
                                        log_to_fsr_logs(f"[WARNING] [X] Frida server running as {user} (should be root)")
                                        return False
                                else:
                                    log_to_fsr_logs(f"[WARNING] Invalid PID format: {pid}")
                                    return True  
            except Exception as e:
                log_to_fsr_logs(f"[DEBUG] Could not verify user: {e}, assuming running")
                return True
        else:
            log_to_fsr_logs(f"[DEBUG] [X] Frida server not found in process list")
        
        port_check_commands = [
            ["adb", "-s", device_id, "shell", "netstat", "-tunlp"],
            ["adb", "-s", device_id, "shell", "ss", "-tunlp"],
            ["adb", "-s", device_id, "shell", "cat", "/proc/net/tcp"],
            ["adb", "-s", device_id, "shell", "cat", "/proc/net/tcp6"]
        ]
        
        for cmd in port_check_commands:
            try:
                result = run_adb_command(cmd, timeout=timeout)
                if "27042" in result and "frida" in result:
                    log_to_fsr_logs(f"[DEBUG] [OK] Frida server found listening on port 27042 using {cmd[-1]}")
                    return True
            except:
                continue
        
        log_to_fsr_logs(f"[DEBUG] [X] Frida server not listening on port 27042")
        
        log_to_fsr_logs(f"[DEBUG] [X] Frida server not detected by process list or port check")
        log_to_fsr_logs(f"[DEBUG] [X] Server is NOT running (ignoring frida-ps results)")
        return False
        
    except subprocess.CalledProcessError as e:
        log_to_fsr_logs(f"[ERROR] Error checking Frida server status: {e}")
        return False
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Unexpected error checking Frida server status: {e}")
        return False

def download_and_push_frida(architecture, os_type, version=None):
    frida_server_path = os.path.join(f"./frida-server/{os_type}", "frida-server")
    
    should_download = True
    if os.path.isfile(frida_server_path) and version is None:
        try:
            latest_url = get_frida_server_url(architecture, None)
            if latest_url:
                import re
                version_match = re.search(r'frida-server-(\d+\.\d+\.\d+)', latest_url)
                if version_match:
                    latest_version = version_match.group(1)
                    print(f"[i] Latest Frida version available: {latest_version}")
                    
                    import time
                    file_age = time.time() - os.path.getmtime(frida_server_path)
                    if file_age < 86400:  
                        print(f"[=] Frida server for {os_type} exists and is recent (< 24h), skipping download.")
                        print(f"[i] To force download latest version, use: --runw {os_type} {latest_version} or --runw {os_type} --force-download")
                        should_download = False
                    else:
                        print(f"[i] Frida server for {os_type} is older than 24h, downloading latest version...")
        except Exception as e:
            print(f"[w] Could not check latest version: {e}")
            should_download = True
    
    if should_download:
        os.makedirs(f"./frida-server/{os_type}", exist_ok=True)
        frida_url = get_frida_server_url(architecture, version)
        
        if frida_url is None:
            print(f"Error: No Frida server URL found for architecture: {architecture}")
            return

        download_path = os.path.join(f"frida-server/{os_type}", "frida-server-download.xz")
        print(f"[+] Downloading Frida server from: {frida_url}")
        wget.download(frida_url, download_path)
        
        with lzma.open(download_path) as src, open(frida_server_path, 'wb') as dst:
            shutil.copyfileobj(src, dst)
        
        if os.path.exists(download_path):
            os.remove(download_path)
        
        print(f"\n[+] Downloaded and extracted frida-server for {os_type}")
    else:
        print(f"[=] Using existing Frida server for {os_type}")

    adb_check = there_is_adb_and_devices()
    if adb_check["is_true"]:
        device_id = f"{adb_check['available_devices'][0].get('device_id')}" 

        if not frida_server_installed(device_id):
            rootboot = run_adb_command(["adb", "-s", device_id, "root"])
            run_adb_command(["adb", "-s", device_id, "push", frida_server_path, "/data/local/tmp"])
            run_adb_command(["adb", "-s", device_id, "shell", "chmod", "755", "/data/local/tmp/frida-server"])
        
        if not is_frida_server_running(device_id):
            rootboot = run_adb_command(["adb", "-s", device_id, "root"])
            run_adb_command(["adb", "-s", device_id, "shell", "/data/local/tmp/frida-server", "&"])
        
        print(f"Started frida-server for {os_type}")

def export_address_port_win(version=None):
    current_ip = os.getenv('ANDROID_ADB_SERVER_ADDRESS')
    current_port = os.getenv('ANDROID_ADB_SERVER_PORT')

    if current_ip and current_port:
        print(f"Environment variables already set:\n"
              f"ANDROID_ADB_SERVER_ADDRESS: {current_ip}\n"
              f"ANDROID_ADB_SERVER_PORT: {current_port}")
        return

    print(f"\n[WARNING] You are running in WSL, setting up ADB over network...\n")

    ip = input("Enter the IP address: ")
    port = input("Enter the port number: ")

    os.environ['ANDROID_ADB_SERVER_PORT'] = port
    os.environ['ANDROID_ADB_SERVER_ADDRESS'] = ip

    print(f"\nANDROID_ADB_SERVER_PORT: {os.getenv('ANDROID_ADB_SERVER_PORT')}")
    print(f"ANDROID_ADB_SERVER_ADDRESS: {os.getenv('ANDROID_ADB_SERVER_ADDRESS')}")

    verify_command = 'echo $ANDROID_ADB_SERVER_PORT && echo $ANDROID_ADB_SERVER_ADDRESS'
    result = subprocess.run(verify_command, shell=True, text=True, capture_output=True)
    print("\nVerification Output:\n", result.stdout)

    result2 = run_adb_command(["adb", "devices"])
    print("\nVerification Output:\n", result2)

    adb_check = there_is_adb_and_devices()
    if adb_check["is_true"] and adb_check['available_devices']:
        device_id = adb_check['available_devices'][0].get('device_id') 
        if device_id:
            architecture = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.product.cpu.abi"])
            download_and_push_frida(architecture, "wsl", version)
        else:
            print(f"[-] No device ID found for WSL")
    else:
        print(f"[-] No Android devices connected for WSL")

def push_and_run_fs(runw_args):
    os_type = runw_args[0]
    version = None
    
    if len(runw_args) > 1:
        if runw_args[1] == "--force-download":
            version = None  
        else:
            version = runw_args[1]

    if os_type == "wsl":
        export_address_port_win(version)
    else:
        adb_check = there_is_adb_and_devices()
        if adb_check["is_true"] and adb_check['available_devices']:
            device_id = adb_check['available_devices'][0].get('device_id') 
            if device_id:
                architecture = run_adb_command(["adb","-s", device_id, "shell", "getprop", "ro.product.cpu.abi"])
                download_and_push_frida(architecture, os_type, version)
            else:
                print(f"[-] No device ID found for {os_type}")
        else:
            print(f"[-] No Android devices connected for {os_type}")

def there_is_adb_and_devices():
    adb_is_active = False
    available_devices = []
    message = ""

    try:
        result = run_adb_command(["adb", "devices"], timeout=5)
        
        if result and result.strip().startswith("Error:"):
            log_to_fsr_logs(f"[DEBUG] ADB devices command returned error: {result}")
            message = f"ADB command failed: {result}"
        else:
            lines = result.strip().split('\n') if result else []
            connected_devices = lines[1:] if len(lines) > 1 else []
            device_ids = []
            
            for line in connected_devices:
                if line.strip():
                    parts = line.split('\t')
                    if len(parts) >= 2:
                        device_id = parts[0].strip()
                        state = parts[1].strip()
                        if state == "device":
                            device_ids.append(device_id)

            if device_ids:
                for device_id in device_ids:
                    device_added = False
                    try:
                        quick_check = run_adb_command(["adb", "-s", device_id, "shell", "echo", "test"], timeout=5)
                        if quick_check and not quick_check.strip().startswith("Error:") and "test" in quick_check:
                            try:
                                model = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.product.model"], timeout=5)
                            except:
                                model = None
                            
                            try:
                                serial_number = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.serialno"], timeout=5)
                            except:
                                serial_number = None
                            
                            try:
                                versi_andro = run_adb_command(["adb", "-s", device_id, "shell", "getprop", "ro.build.version.release"], timeout=5)
                            except:
                                versi_andro = None
                            
                            model_val = model.strip() if model and not model.strip().startswith("Error:") else "Unknown"
                            serial_val = serial_number.strip() if serial_number and not serial_number.strip().startswith("Error:") else device_id
                            versi_val = versi_andro.strip() if versi_andro and not versi_andro.strip().startswith("Error:") else "N/A"
                            
                            available_devices.append({
                                "device_id": device_id, 
                                "model": model_val, 
                                "serial_number": serial_val, 
                                "versi_andro": versi_val
                            })
                            device_added = True
                        else:
                            log_to_fsr_logs(f"[DEBUG] Device {device_id} quick check failed, but adding with minimal info")
                            available_devices.append({
                                "device_id": device_id, 
                                "model": "Unknown", 
                                "serial_number": device_id, 
                                "versi_andro": "N/A"
                            })
                            device_added = True
                    except Exception as e:
                        log_to_fsr_logs(f"[DEBUG] Error processing device {device_id}: {e}, adding with minimal info")
                        if not device_added:
                            available_devices.append({
                                "device_id": device_id, 
                                "model": "Unknown", 
                                "serial_number": device_id, 
                                "versi_andro": "N/A"
                            })
                
                if available_devices:
                    adb_is_active = True
                    message = f"{len(available_devices)} device(s) available"
                else:
                    message = "Devices detected but failed to get device info"
            else:
                message = "No devices in 'device' state found"
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Exception in there_is_adb_and_devices: {e}")
        message = f"Error checking Android device connectivity: {e}"
    
    if not adb_is_active:
        try:
            ideviceinfo_output = run_ideviceinfo()
            if ideviceinfo_output:
                adb_is_active = True

                deviceId = re.search(r'UniqueDeviceID:\s*([a-zA-Z0-9]+)', ideviceinfo_output)
                model = re.search(r'ProductType:\s*([\w\d,]+)', ideviceinfo_output)
                if deviceId and model:
                    available_devices.append({"model": model.group(1).strip(),  "UDID": deviceId.group(1).strip()})
                    message = "iOS device is available"
        except Exception as e:
            message = f"Error checking iOS device connectivity: {e}"

    return {"is_true": adb_is_active, "available_devices": available_devices, "message": message}

def get_package_identifiers(device_id=None):
    try:
        target_id = device_id or state.selected_device_id
        cmd = ['frida-ps', '-D', target_id, '-ai'] if target_id else ['frida-ps', '-Uai']
        log_to_fsr_logs(f"[DEBUG] Getting package identifiers using {' '.join(cmd)}...")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        
        if result.stderr:
            log_to_fsr_logs(f"[DEBUG] frida-ps stderr: {result.stderr.strip()}")
        
        if result.stderr and "system_server" in result.stderr:
            log_to_fsr_logs(f"[ERROR] Frida system_server error: {result.stderr.strip()}")
            log_to_fsr_logs(f"[DEBUG] This usually indicates version mismatch or architecture issues")
            return []
        
        if result.stderr and "Failed to enumerate" in result.stderr:
            log_to_fsr_logs(f"[ERROR] Frida enumeration failed: {result.stderr.strip()}")
            return []
        
        if result.returncode != 0:
            log_to_fsr_logs(f"[ERROR] frida-ps failed with return code {result.returncode}")
            if result.stderr:
                log_to_fsr_logs(f"[ERROR] Full stderr: {result.stderr}")
            return []
        
        lines = result.stdout.strip().split('\n')[1:]
        identifiers = [line.split()[1] + " - " + line.split()[-1]  for line in lines if len(line.split()) >= 3]
        log_to_fsr_logs(f"[DEBUG] Found {len(identifiers)} packages")
        return identifiers
    except subprocess.TimeoutExpired:
        log_to_fsr_logs(f"[ERROR] frida-ps command timed out")
        return []
    except Exception as e:
        log_to_fsr_logs(f"[ERROR] Error getting package identifiers: {e}")
        return []

def get_bypass_scripts():
    list_script = json.load(open("static/data/script.json","r"))["scripts"]
    IOS = []
    ANDROID = []
    for item in list_script:
        k = [i for i in item.keys()][0]
        if item[k]["category"] == "IOS":
            IOS.append(item[k])
        else:
            ANDROID.append(item[k])
    return ANDROID, IOS

def get_script_content(script_path):
    try:
        with open(script_path, 'r') as file:
            content = file.read()
        return content
    except Exception as e:
        return str(e), 500
