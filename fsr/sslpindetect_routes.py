"""SSL Pinning Detector Flask routes."""
import os
import re
import subprocess
from flask import jsonify, render_template, request
from werkzeug.utils import secure_filename

from adb_gui import get_packages as get_adb_packages
from fsr.state import UPLOAD_FOLDER, app, log_to_fsr_logs
from fsr.devices import run_adb_command, there_is_adb_and_devices


@app.route('/sslpindec', methods=['GET'])
def sslpindetect_page():
    """Render SSL Pinning Detection page"""
    return render_template('sslpindetect.html')

@app.route('/sslpindec/packages', methods=['GET'])
def sslpindetect_packages():
    """Get list of installed Android packages for SSL pinning detection"""
    try:
        adb_check = there_is_adb_and_devices()
        if not adb_check["is_true"]:
            return jsonify({
                'success': False,
                'error': 'No Android devices connected',
                'packages': []
            }), 400
        
        android_devices = [d for d in adb_check.get('available_devices', []) if 'device_id' in d]
        if not android_devices:
            return jsonify({
                'success': False,
                'error': 'No Android devices found',
                'packages': []
            }), 400
        
        device_id = android_devices[0].get('device_id')
        result = get_adb_packages(device_id)
        
        if result.get('success'):
            return jsonify({
                'success': True,
                'packages': result.get('packages', []),
                'device_id': device_id
            })
        else:
            return jsonify({
                'success': False,
                'error': result.get('error', 'Failed to get packages'),
                'packages': []
            }), 500
            
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Error getting packages: {str(e)}',
            'packages': []
        }), 500

@app.route('/sslpindec/analyze', methods=['POST'])
def sslpindetect_analyze():
    """Analyze APK for SSL pinning - supports both upload and package selection"""
    try:
        from sslpindetect import SSLPinDetector
        
        apktool_path = request.form.get('apktool_path', '').strip()
        if not apktool_path:
            detector_temp = SSLPinDetector()
            apktool_path = detector_temp._find_apktool()
        
        if not apktool_path or not os.path.exists(apktool_path):
            return jsonify({
                'success': False, 
                'error': 'Apktool not found. Please specify the path to apktool (supports .jar, .exe, or binary).\n\nCommon locations:\n- apktool.jar (requires Java)\n- apktool.exe (Windows)\n- apktool (Linux/Mac binary)\n\nYou can download apktool from: https://ibotpeaches.github.io/Apktool/'
            }), 400
        
        verbose = request.form.get('verbose', 'false').lower() == 'true'
        apk_path = None
        downloaded_apk = False
        
        package_name = request.form.get('package_name', '').strip()
        
        if package_name:
            try:
                adb_check = there_is_adb_and_devices()
                if not adb_check["is_true"]:
                    return jsonify({
                        'success': False,
                        'error': 'No Android devices connected'
                    }), 400
                
                android_devices = [d for d in adb_check.get('available_devices', []) if 'device_id' in d]
                if not android_devices:
                    return jsonify({
                        'success': False,
                        'error': 'No Android devices found'
                    }), 400
                
                device_id = android_devices[0].get('device_id')
                
                detector = SSLPinDetector(apktool_path=apktool_path)
                
                safe_package = re.sub(r'[^a-zA-Z0-9_.-]', '_', package_name)
                apk_path = os.path.join(UPLOAD_FOLDER, f'{safe_package}_sslpindetect.apk')
                os.makedirs(UPLOAD_FOLDER, exist_ok=True)
                
                log_to_fsr_logs(f"[SSLPINDETECT] Downloading APK for package: {package_name}")
                downloaded_path = detector.download_apk_from_package(package_name, device_id, apk_path)
                apk_path = downloaded_path
                downloaded_apk = True
                log_to_fsr_logs(f"[SSLPINDETECT] APK downloaded to: {apk_path}")
                
            except Exception as e:
                return jsonify({
                    'success': False,
                    'error': f'Failed to download APK from package: {str(e)}'
                }), 500
        
        else:
            if 'apkFile' not in request.files:
                return jsonify({'success': False, 'error': 'No APK file uploaded and no package selected'}), 400
            
            file = request.files['apkFile']
            if file.filename == '':
                return jsonify({'success': False, 'error': 'No file selected'}), 400
            
            if not file.filename.endswith('.apk'):
                return jsonify({'success': False, 'error': 'Only APK files are allowed'}), 400
            
            filename = secure_filename(file.filename)
            apk_path = os.path.join(UPLOAD_FOLDER, filename)
            file.save(apk_path)
        
        try:
            detector = SSLPinDetector(apktool_path=apktool_path)
            result = detector.detect_ssl_pinning(apk_path, verbose=verbose)
            
            if downloaded_apk and os.path.exists(apk_path):
                try:
                    os.remove(apk_path)
                except Exception:
                    pass
            
            return jsonify(result)
            
        except Exception as e:
            if downloaded_apk and os.path.exists(apk_path):
                try:
                    os.remove(apk_path)
                except Exception:
                    pass
            return jsonify({
                'success': False,
                'error': f'Analysis failed: {str(e)}'
            }), 500
            
    except ImportError as e:
        return jsonify({
            'success': False,
            'error': f'Module import error: {str(e)}'
        }), 500
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Unexpected error: {str(e)}'
        }), 500
