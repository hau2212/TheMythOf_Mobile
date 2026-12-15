"""patch.py - patch-apk / unpatch-apk: patch tĩnh libflutter.so trong APK để đọc HTTPS app Flutter mà không cần Frida.

Dùng khi Frida không hook được app Flutter, điển hình: app chỉ có libflutter.so arm64 trên máy ảo x86_64
(lib chạy qua lớp dịch ARM, Frida không thấy). Phần patch nằm ở helpers/patch_apk.py (dùng chung Windows/Linux).
"""
import json
import os
import re
import shutil
import sys
import time

from . import app as A
from . import common as C
from . import device as D
from . import frida as F
from . import sdk as K

BUILD_TOOLS = 'build-tools;35.0.0'
SUPPORTED = ('arm64-v8a', 'x86_64')


def keystore():
    return os.path.join(C.TOOLS, 'tmm-patch.keystore')


def helper():
    return os.path.join(C.ROOT, 'helpers', 'patch_apk.py')


def _ver_key(v):
    return [int(x) if x.isdigit() else 0 for x in re.split(r'[.\-]', v)]


def apksigner_jar():
    root = os.path.join(K.sdk_root(), 'build-tools')
    if not os.path.isdir(root):
        return None
    for v in sorted(os.listdir(root), key=_ver_key, reverse=True):
        jar = os.path.join(root, v, 'lib', 'apksigner.jar')
        if os.path.exists(jar):
            return jar
    return None


def ensure_tools():
    """java + keytool (JDK của Android Studio hoặc hệ thống) và apksigner.jar (SDK build-tools)."""
    jh = K.java_home()
    if not jh:
        C.bad('Không thấy Java 17+ (cần để chạy apksigner)')
        C.hint('Chạy ./start.sh setup (giai đoạn Java) hoặc cài openjdk-17.')
        return None
    java, keytool = os.path.join(jh, 'bin', 'java'), os.path.join(jh, 'bin', 'keytool')
    if not os.path.exists(keytool):
        keytool = C.which('keytool') or keytool
    jar = apksigner_jar()
    if not jar:
        C.warn('Chưa có Android SDK Build-Tools (chứa apksigner để ký lại APK).')
        if os.path.exists(K.sdkmanager()) and C.confirm('Cài %s bằng sdkmanager?' % BUILD_TOOLS):
            K.sdk_install([BUILD_TOOLS])
        jar = apksigner_jar()
        if not jar:
            C.wait_user('Cài Build-Tools: Android Studio > Settings > Languages & Frameworks > Android SDK > SDK Tools '
                        '> tick "Android SDK Build-Tools" > Apply')
            jar = apksigner_jar()
    if not jar:
        C.bad('Vẫn chưa có build-tools/<ver>/lib/apksigner.jar trong %s' % K.sdk_root())
        return None
    C.ok('Java: %s | apksigner: %s' % (java, os.path.relpath(jar, K.sdk_root())))
    return {'java': java, 'keytool': keytool, 'apksigner': jar}


def choose_abi(prof):
    """ABI sẽ patch + cài. Có libflutter.so đúng ABI máy -> dùng luôn; không thì arm64 (chạy qua lớp dịch)."""
    dev_abi = (D.S['dev'] or {}).get('abi', '')
    engines = prof.get('EngineAbis') or []
    if dev_abi in engines and dev_abi in SUPPORTED:
        return dev_abi
    for a in SUPPORTED:
        if a in engines:
            return a
    return None


def is_patched(prof):
    return bool(prof and prof.get('Patched'))


def original_dir(pkg, vc):
    return os.path.join(C.WORK, 'apps', pkg, 'original-%s' % vc)


def save_originals(prof, apks):
    d = original_dir(prof['Package'], prof['VersionCode'])
    os.makedirs(d, exist_ok=True)
    for a in apks:
        dst = os.path.join(d, os.path.basename(a))
        if not (os.path.exists(dst) and os.path.getsize(dst) == os.path.getsize(a)):
            shutil.copy2(a, dst)
    with open(os.path.join(d, 'info.json'), 'w', encoding='utf-8') as f:
        json.dump({k: prof.get(k) for k in ('Package', 'VersionName', 'VersionCode', 'PrimaryAbi', 'EngineAbis',
                                            'Abis', 'Signature')}, f, indent=2)
    C.ok('Đã lưu APK gốc vào %s (dùng cho unpatch-apk)' % os.path.relpath(d, C.ROOT))
    return d


def list_apks(d):
    return sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith('.apk')) if os.path.isdir(d) else []


def install_set(apks, abi, replace=False):
    flags = ['-r', '-g'] if replace else ['-g']
    if len(apks) == 1:
        out = D.adb('install', *flags, '--abi', abi, apks[0], timeout=600, status='Cài app')
    else:
        out = D.adb('install-multiple', *flags, '--abi', abi, *apks, timeout=900, status='Cài app')
    txt = ' '.join(out)
    if 'Success' not in txt:
        m = re.search(r'(INSTALL_[A-Z_]+[^\]]*)', txt)
        C.bad('Cài thất bại: %s' % (m.group(1) if m else txt[-300:]))
        return False
    return True


def explain():
    C.say('  patch-apk làm gì:', 'white')
    C.hint('1. Lấy libflutter.so trong APK, tìm hàm ssl_verify_peer_cert (BoringSSL của Flutter) và thay đầu hàm bằng')
    C.hint('   "return 0" = ssl_verify_ok: Flutter chấp nhận mọi chứng chỉ, kể cả chứng chỉ Burp tự ký.')
    C.hint('2. Đóng gói lại APK, ký lại bằng khoá riêng (tools/tmm-patch.keystore), gỡ app gốc, cài bản patch.')
    C.hint('Sau đó không cần Frida nữa: chỉ cần DNAT (iptables) ép traffic sang Burp.')
    C.say('  Lưu ý:', 'white')
    C.hint('- Chữ ký đổi nên phải GỠ app trước khi cài: mất dữ liệu app (đăng nhập, cache). APK gốc được lưu để khôi phục.')
    C.hint('- App có kiểm tra chữ ký / chống sửa đổi (anti-tamper) có thể từ chối chạy bản patch.')
    C.hint('- Chỉ bỏ kiểm tra TLS của Dart. Request đi qua Java (WebView, Firebase, OkHttp của plugin) vẫn dùng CA hệ thống.')
    C.hint('- Đây là kỹ thuật đóng gói lại (OWASP MASTG-TECH-0026): ghi rõ trong báo cáo là kiểm thử trên bản đã patch.')


def patch_app(prof):
    """Trả về profile mới nếu đã cài bản patch, None nếu không làm/không được."""
    pkg = prof['Package']
    C.CUR_STAGE[0] = 'patch-apk'
    C.title('patch-apk: %s %s' % (pkg, prof.get('VersionName', '')))
    if prof.get('Framework') != 'Flutter':
        C.warn('patch-apk chỉ dành cho app Flutter (app này: %s). App Java/Kotlin dùng hook Frida hoặc CA hệ thống.'
               % prof.get('Framework'))
        return None
    repatch = None
    if is_patched(prof):
        C.ok('App đang cài đã là bản patch (%s, hàm %s, Impeller %s).' % (
            prof['Patched'].get('Abi'), prof['Patched'].get('Addr'), 'tắt' if prof['Patched'].get('ImpellerOff') else 'bật'))
        if not C.ask_yes_no('Patch lại từ APK gốc (ví dụ để tắt/bật Impeller)?', False):
            return prof
        repatch = find_original(prof)
        if not repatch:
            C.bad('Không thấy APK gốc đã lưu (work/apps/%s/original-*): chạy unpatch-apk hoặc cài lại bản gốc trước.' % pkg)
            return None
    abi = (prof.get('Patched') or {}).get('Abi') if repatch else choose_abi(prof)
    if not abi:
        C.bad('libflutter.so chỉ có bản %s: chưa hỗ trợ patch tĩnh (chỉ arm64-v8a và x86_64).'
              % ', '.join(prof.get('EngineAbis') or ['?']))
        return None
    explain()
    build_only = False
    if not repatch:
        # patch-apk chỉ có ích khi app MỞ ĐƯỢC (chỉ có Frida là không hook được). Crash thì patch không cứu được.
        t = A.test_launch(pkg)
        A.show_launch_diagnosis(t)
        D.adb('shell', 'am', 'force-stop', pkg)
        if not t['running']:
            if t['kind'] == 'translation':
                C.bad('Dừng patch-apk: app chết trong lớp dịch ARM, bản patch cũng sẽ chết y như vậy.')
                if not C.ask_yes_no('Vẫn muốn tạo file APK đã patch (vd để cài lên điện thoại thật arm64)?', False):
                    return None
                build_only = True
            elif not C.ask_yes_no('App đang crash. Vẫn tiếp tục patch?', False):
                return None
    C.info('Sẽ patch lib/%s/libflutter.so%s' % (abi, ' (app chạy qua lớp dịch ARM)' if abi != (D.S['dev'] or {}).get('abi') else ''))
    tools = ensure_tools()
    if not tools:
        return None
    if repatch:
        orig = repatch
        C.info('Patch lại từ APK gốc: %s' % os.path.relpath(orig, C.ROOT))
    else:
        apks = A.pull_apks(pkg)
        if not apks:
            C.bad('Không kéo được APK của %s' % pkg)
            return None
        orig = save_originals(prof, apks)
    nv = os.path.join(F.hooks_dir(), 'nviso-disable-flutter-tls.js')
    if not os.path.exists(nv):
        F.update_hook_sources()
    out_dir = os.path.join(C.WORK, 'apps', pkg, 'patched-%s' % os.path.basename(orig).replace('original-', ''))
    args = [sys.executable, '-I', helper(), '--abi', abi, '--out', out_dir, '--java', tools['java'],
            '--keytool', tools['keytool'], '--apksigner', tools['apksigner'], '--keystore', keystore(),
            '--extra', F.extra_patterns_file()]
    if os.path.exists(nv):
        args += ['--js', nv]
    C.hint('Tuỳ chọn: tắt Impeller (bộ vẽ mới của Flutter) để Flutter vẽ bằng Skia. Thường KHÔNG cần;')
    C.hint('chỉ thử khi bản patch crash ngay sau dòng logcat "Using the Impeller rendering backend".')
    no_imp = C.ask_yes_no('Tắt Impeller trong AndroidManifest.xml?', False)
    if no_imp:
        args.append('--disable-impeller')
    args += list_apks(orig)
    out = C.run(args, display='python3 helpers/patch_apk.py --abi %s --out %s --apksigner <build-tools>/lib/apksigner.jar '
                '--keystore tools/tmm-patch.keystore --js nviso-disable-flutter-tls.js --extra hooks/flutter/extra-patterns.json%s %s/*.apk'
                % (abi, os.path.relpath(out_dir, C.ROOT), ' --disable-impeller' if no_imp else '', os.path.relpath(orig, C.ROOT)), timeout=1800,
                status_msg='Patch libflutter.so, đóng gói + ký lại APK')
    rc = C.LAST_EXIT[0]
    result = {}
    for l in out:
        if l.startswith('TMM_RESULT '):
            try:
                result = json.loads(l[len('TMM_RESULT '):])
            except ValueError:
                pass
        else:
            C.say('     ' + l)
    result['impeller_off'] = no_imp
    if rc == 2 and result.get('error') == 'already':
        C.ok('libflutter.so của app đang cài đã được patch sẵn: ghi nhận vào profile.')
        return mark_patched(pkg, abi, result, orig)
    if rc != 0 or not result.get('ok'):
        C.bad('patch_apk.py thất bại (%s)' % (result.get('error') or 'exit %s' % rc))
        if result.get('error') == 'locate':
            C.hint('Không tìm được ssl_verify_peer_cert: gửi libflutter.so (work/apps/%s/) để thêm pattern.' % pkg)
        return None
    C.ok('Đã patch %s tại %s (%s) và ký lại %d APK' % (result['lib_apk'], result['addr'], result['how'], len(result['apks'])))
    if build_only:
        C.info('Chỉ tạo file, KHÔNG cài lên máy ảo này. APK đã patch: %s' % os.path.relpath(out_dir, C.ROOT))
        C.hint('Cài lên điện thoại thật arm64: adb -s <serial> install-multiple -g %s/*.apk' % os.path.relpath(out_dir, C.ROOT))
        C.hint('Trên điện thoại vẫn cần ép traffic sang Burp (root + iptables, hoặc app VPN chuyển traffic).')
        return None
    if repatch:
        C.info('Bản đang cài cũng ký bằng khoá patch: cài đè (-r), giữ dữ liệu app.')
        if install_set(result['apks'], abi, replace=True):
            C.ok('Đã cài đè bản patch mới.')
            return mark_patched(pkg, abi, result, orig)
        C.warn('Cài đè không được, phải gỡ rồi cài lại.')
    C.warn('Bước tiếp theo GỠ app %s: mất dữ liệu app (đăng nhập, cache, file đã tải).' % pkg)
    if not C.ask_yes_no('Gỡ app gốc và cài bản patch?', False):
        C.info('Chưa cài. APK đã patch nằm ở %s, cài tay:' % os.path.relpath(out_dir, C.ROOT))
        C.say('     adb uninstall %s' % pkg, 'yellow')
        C.say('     adb install-multiple -g --abi %s %s/*.apk' % (abi, os.path.relpath(out_dir, C.ROOT)), 'yellow')
        return None
    D.adb('shell', 'am', 'force-stop', pkg)
    D.adb('uninstall', pkg, timeout=300)
    if not install_set(result['apks'], abi):
        C.warn('Cài lại bản gốc để không mất app...')
        if not restore(orig, abi):
            C.bad('Cài lại bản gốc cũng thất bại: app đang KHÔNG được cài. Cài tay:')
            C.say('     adb install-multiple -g --abi %s %s/*.apk' % (abi, os.path.relpath(orig, C.ROOT)), 'yellow')
        else:
            C.ok('Đã cài lại bản gốc.')
        C.hint('Lỗi INSTALL_PARSE_FAILED_NO_CERTIFICATES / INVALID_APK: thử build-tools mới hơn; '
               'INSTALL_FAILED_INVALID_APK về .so: báo lại kèm log.')
        if no_imp:
            C.hint('Lỗi INSTALL_PARSE_FAILED_* về manifest: chạy lại patch-apk và trả lời "n" ở câu tắt Impeller.')
        return None
    C.ok('Đã cài bản patch.')
    return mark_patched(pkg, abi, result, orig)


def mark_patched(pkg, abi, result, orig):
    prof = A.update_profile(pkg, force=True)
    if not prof:
        return None
    prof['Patched'] = {'Abi': abi, 'Addr': result.get('addr'), 'How': result.get('how'),
                       'ImpellerOff': bool(result.get('impeller_off')),
                       'Signature': prof.get('Signature', ''), 'VersionCode': prof.get('VersionCode'),
                       'Original': os.path.relpath(orig, C.ROOT), 'Date': time.strftime('%Y-%m-%dT%H:%M:%S')}
    prof['HookMode'] = 'none'
    A.save_profile(prof)
    C.info('UID mới của app: %s (cài lại nên UID đổi: rule iptables phải đặt lại).' % prof['Uid'])
    return prof


def restore(orig, abi):
    keep = []
    for a in list_apks(orig):
        m = re.match(r'^split_config\.(arm64_v8a|armeabi_v7a|armeabi|x86_64|x86)\.apk$', os.path.basename(a))
        if m and A.SPLIT_ABI[m.group(1)] != abi:
            continue
        keep.append(a)
    return bool(keep) and install_set(keep, abi)


def find_original(prof):
    rel = (prof.get('Patched') or {}).get('Original')
    if rel and list_apks(os.path.join(C.ROOT, rel)):
        return os.path.join(C.ROOT, rel)
    base = os.path.join(C.WORK, 'apps', prof['Package'])
    cands = sorted((d for d in os.listdir(base) if d.startswith('original-')), key=_ver_key, reverse=True) \
        if os.path.isdir(base) else []
    for d in cands:
        if list_apks(os.path.join(base, d)):
            return os.path.join(base, d)
    return None


def unpatch_app(prof):
    pkg = prof['Package']
    C.CUR_STAGE[0] = 'unpatch-apk'
    C.title('unpatch-apk: cài lại bản gốc của %s' % pkg)
    orig = find_original(prof)
    if not orig:
        C.bad('Không thấy APK gốc trong work/apps/%s/original-*/' % pkg)
        C.hint('Cài lại app từ file gốc (thư mục apps/) bằng menu App.')
        return None
    abi = (prof.get('Patched') or {}).get('Abi') or choose_abi(prof) or (D.S['dev'] or {}).get('abi', '')
    C.info('APK gốc: %s (cài với --abi %s)' % (os.path.relpath(orig, C.ROOT), abi))
    if not is_patched(prof):
        C.warn('Profile không ghi nhận app đang cài là bản patch.')
    C.warn('Chữ ký khác nhau nên phải GỠ bản đang cài: mất dữ liệu app.')
    if not C.ask_yes_no('Gỡ bản đang cài và cài lại bản gốc?', False):
        return None
    D.adb('shell', 'am', 'force-stop', pkg)
    D.adb('uninstall', pkg, timeout=300)
    if not restore(orig, abi):
        return None
    prof = A.update_profile(pkg, force=True)
    if prof:
        prof.pop('Patched', None)
        A.save_profile(prof)
        C.ok('Đã cài lại bản gốc (uid %s).' % prof['Uid'])
    return prof
