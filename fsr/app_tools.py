"""APK/IPA dump, APK install, and APK downloader routes."""
import os
import re
import shutil
import subprocess
import time
from flask import jsonify, render_template, request, send_file
from werkzeug.utils import secure_filename

from fsr.state import UPLOAD_FOLDER, app, log_to_fsr_logs
from fsr.devices import (
    get_device_type,
    get_ios_devices,
    get_package_identifiers,
    run_adb_command,
    there_is_adb_and_devices,
)


@app.route('/features', methods=['GET'])
def features():
    search_query = request.args.get('search', '').strip().lower()
    device_info = there_is_adb_and_devices()
    packages = []
    identifiers = []
    message = None

    if not device_info['is_true']:
        return render_template('no-usb.html', message=device_info['message'])

    if device_info['available_devices'] and any('versi_andro' in dev for dev in device_info['available_devices']):
        try:
            packages_output = subprocess.check_output(['adb', 'shell', 'pm', 'list', 'packages']).decode('utf-8')
            packages = [pkg.split(':')[1].strip() for pkg in packages_output.split('\n') if pkg]
        except subprocess.CalledProcessError as e:
            message = f"Failed to get Android packages: {e}"
            
    if device_info['available_devices'] and any('UDID' in dev for dev in device_info['available_devices']):
        try:
            identifiers = get_package_identifiers()
        except Exception as e:
            message = f"Error getting iOS packages: {e}"

    if search_query:
        packages = [pkg for pkg in packages if search_query in pkg.lower()]
        identifiers = [idf for idf in identifiers if search_query in idf.lower()]

    return render_template('features.html',packages=packages,identifiers=identifiers,message=message,devices=device_info['available_devices'])

@app.route('/apk-download', methods=['POST'])
def apk_download():
    package_name = request.form.get('package')
    custom_name = request.form.get('custom_name', '').strip()

    if not package_name:
        return "No package selected", 400

    try:
        os.makedirs('tmp', exist_ok=True)

        raw_output = subprocess.check_output(
            f"adb shell pm path {package_name}",
            shell=True,
            stderr=subprocess.STDOUT,
            universal_newlines=True
        )

        lines = [ln.strip() for ln in (raw_output or '').split('\n') if ln.strip()]
        apk_remote_paths = []
        for ln in lines:
            if ':' in ln:
                path = ln.split(':', 1)[1].strip()
                if path:
                    apk_remote_paths.append(path)

        if not apk_remote_paths:
            return "Failed to get APK path(s)", 500

        safe_package = re.sub(r'[^a-zA-Z0-9_.-]', '_', package_name)

        if len(apk_remote_paths) == 1:
            apk_path = apk_remote_paths[0]
            if custom_name:
                base_name = re.sub(r'\.apk$', '', custom_name, flags=re.IGNORECASE)
                apk_filename = f"{base_name}.apk"
            else:
                apk_filename = f"{safe_package}.apk"

            local_apk = os.path.join('tmp', apk_filename)

            pr = subprocess.run(
                f"adb pull \"{apk_path}\" \"{local_apk}\"",
                shell=True,
                capture_output=True,
                text=True
            )
            if pr.returncode != 0:
                return f"Failed to pull APK: {pr.stderr or pr.stdout}", 500
            try:
                if not os.path.exists(local_apk) or os.path.getsize(local_apk) == 0:
                    return "Pulled APK is empty or missing", 500
            except Exception:
                pass

            resp = send_file(
                local_apk,
                as_attachment=True,
                download_name=apk_filename
            )
            def _cleanup_single():
                try:
                    if os.path.exists(local_apk):
                        os.remove(local_apk)
                except Exception:
                    pass
            try:
                resp.call_on_close(_cleanup_single)
            except Exception:
                _cleanup_single()
            return resp

        timestamp = int(time.time())
        work_dir = os.path.join('tmp', f"{safe_package}_{timestamp}")
        os.makedirs(work_dir, exist_ok=True)

        pulled_files = []
        for remote in apk_remote_paths:
            name = os.path.basename(remote) or 'unknown.apk'
            local_path = os.path.join(work_dir, name)
            pr = subprocess.run(
                f"adb pull \"{remote}\" \"{local_path}\"",
                shell=True,
                capture_output=True,
                text=True
            )
            if pr.returncode != 0 or not os.path.exists(local_path) or (os.path.exists(local_path) and os.path.getsize(local_path) == 0):
                shutil.rmtree(work_dir, ignore_errors=True)
                return f"Failed to pull split APK '{name}': {pr.stderr or pr.stdout}", 500
            pulled_files.append(local_path)

        if custom_name:
            zip_name_root = re.sub(r'\.(apk|zip)$', '', custom_name, flags=re.IGNORECASE)
        else:
            zip_name_root = safe_package

        zip_filename = f"{zip_name_root}.zip"
        zip_path = os.path.join('tmp', zip_filename)

        import zipfile
        with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            for f in pulled_files:
                zf.write(f, arcname=os.path.basename(f))

        resp = send_file(
            zip_path,
            as_attachment=True,
            download_name=zip_filename,
            mimetype='application/zip'
        )
        def _cleanup_zip():
            try:
                if os.path.exists(zip_path):
                    os.remove(zip_path)
            except Exception:
                pass
            try:
                shutil.rmtree(work_dir, ignore_errors=True)
            except Exception:
                pass
        try:
            resp.call_on_close(_cleanup_zip)
        except Exception:
            _cleanup_zip()
        return resp

    except Exception as e:
        return f"Error: {str(e)}", 500

@app.route('/install-apk', methods=['POST'])
def install_apk():
    if 'apkFile' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    
    file = request.files['apkFile']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400
    
    if not file.filename.endswith('.apk'):
        return jsonify({'error': 'Only APK files are allowed'}), 400
    
    try:
        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_FOLDER, filename)
        file.save(filepath)
        
        try:
            subprocess.run(['adb', 'version'], check=True, capture_output=True)
        except subprocess.CalledProcessError:
            return jsonify({'error': 'ADB is not available or not working'}), 500
        
        result = subprocess.run(
            ['adb', 'install', '-r', filepath],
            capture_output=True,
            text=True,
            timeout=300 
        )
        
        if 'Success' in result.stdout:
            return jsonify({
                'success': True,
                'message': 'Installation successful',
                'output': result.stdout
            }), 200
        else:
            return jsonify({
                'success': False,
                'message': 'Installation failed',
                'error': result.stderr or result.stdout
            }), 500
            
    except Exception as e:
        return jsonify({'error': f'Error: {str(e)}'}), 500
    finally:
        if 'filepath' in locals() and os.path.exists(filepath):
            os.remove(filepath)

@app.route('/dump-ipa', methods=['POST'])
def dump_ipa():
    ipa_name = request.form.get('ipa_name')
    password = request.form.get('password')
    host = request.form.get('host')
    port = request.form.get('port')
    package = request.form.get('package')

    if not all([ipa_name, password, host, port, package]):
        return "Missing required fields!", 400

    try:
        tmp_dir = f"{os.getcwd()}/tmp"
        os.makedirs(tmp_dir, exist_ok=True)

        command = [
            "python3", "dump.py",
            "-o", f"{os.getcwd()}/tmp/{ipa_name}.ipa",
            "-P", password,
            "-H", host,
            "-p", port, package
        ]
        print(f"Running command: {' '.join(command)}")
        subprocess.run(command, check=True)

        ipa_file_path = f"{ipa_name}.ipa"

        if os.path.exists(ipa_file_path):
            return send_file(ipa_file_path, as_attachment=True)
        else:
            sukses = f"IPA berhasil diunduh di path: {os.getcwd()}/tmp/{ipa_file_path}"
            return jsonify({"message": sukses}), 200

    except subprocess.CalledProcessError as e:
        return f"Dump process failed: {e}", 500
    except Exception as e:
        return f"Unexpected error: {e}", 500

@app.route('/apk-downloader', methods=['GET'])
def apk_downloader():
    return render_template('apk-downloader.html')

@app.route('/api/apk-downloader/search')
def apk_search():
    search_query = request.args.get('keywords', '').strip().lower()
    # Imported lazily: androidkit pulls selectolax, which must not break app startup.
    try:
        import selectolax.parser as _sp  # noqa: F401
    except Exception:
        # selectolax>=1.0 removed the legacy "selectolax.parser" (modest engine);
        # expose the lexbor parser under that name for androidkit.
        try:
            import sys
            import types
            from selectolax.lexbor import LexborHTMLParser as _Lx
            _mod = types.ModuleType("selectolax.parser")
            _mod.HTMLParser = _Lx
            _mod.LexborHTMLParser = _Lx
            sys.modules["selectolax.parser"] = _mod
        except Exception as exc:
            return jsonify({"success": False, "error": f"androidkit/selectolax backend unavailable: {exc}"}), 500
    try:
        from androidkit.apk.sources import ApkPure
    except Exception as exc:
        return jsonify({"success": False, "error": f"androidkit unavailable: {exc}"}), 500
    source = ApkPure()
    items = source.search(search_query, limit=100)

    for item in items:
        item['download_url'] = source.get_download_url(item['package_name'])

    return jsonify(items)
