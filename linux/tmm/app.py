"""app.py - liệt kê / cài / chọn app, nhận diện framework + kiến trúc, profile theo từng app."""
import json
import os
import re
import time

from . import common as C
from . import device as D

APP = {}


def third_party_apps():
    res = []
    for l in D.adbq('shell', 'pm', 'list', 'packages', '-3', '-U'):
        m = re.match(r'^package:(\S+)\s+uid:(\d+)', l)
        if m:
            res.append((m.group(1), m.group(2)))
    return sorted(res)


def app_uid(pkg):
    for l in D.adbq('shell', 'pm', 'list', 'packages', '-U', pkg):
        m = re.match(r'^package:(\S+)\s+uid:(\d+)', l)
        if m and m.group(1) == pkg:
            return m.group(2)
    return None


def dump_info(pkg):
    txt = '\n'.join(D.adbq('shell', 'dumpsys', 'package', pkg))
    g = lambda rx: (re.search(rx, txt).group(1) if re.search(rx, txt) else '')  # noqa: E731
    abi = g(r'primaryCpuAbi=(\S+)')
    # signatures:[e8cbe5d6] = mã băm chứng chỉ ký: đổi khi cài bản patch / cài lại bản gốc
    return {'version_name': g(r'versionName=(\S+)'), 'version_code': g(r'versionCode=(\d+)'),
            'primary_abi': '' if abi == 'null' else abi, 'signature': g(r'signatures:\[([0-9a-fA-F, ]+)\]')}


def profile_path(pkg):
    return os.path.join(C.PROFILES, pkg + '.json')


def load_profile(pkg):
    p = profile_path(pkg)
    if os.path.exists(p):
        try:
            with open(p, encoding='utf-8') as f:
                return json.load(f)
        except (OSError, ValueError):
            pass
    return None


def save_profile(prof):
    with open(profile_path(prof['Package']), 'w', encoding='utf-8') as f:
        json.dump(prof, f, indent=2, ensure_ascii=False)


def pull_apks(pkg):
    d = os.path.join(C.WORK, 'apps', pkg)
    os.makedirs(d, exist_ok=True)
    files = []
    for l in D.adb('shell', 'pm', 'path', pkg):
        m = re.match(r'^package:(.+\.apk)\s*$', l)
        if not m:
            continue
        remote = m.group(1)
        local = os.path.join(d, os.path.basename(remote))
        size = ''.join(D.adbq('shell', 'stat', '-c', '%s', remote)).strip()
        if not (os.path.exists(local) and str(os.path.getsize(local)) == size):
            D.adb('pull', remote, local, timeout=600, status='Kéo %s về máy tính (%s)' % (
                os.path.basename(local), C.fmt_size(int(size) if size.isdigit() else 0)))
        if os.path.exists(local):
            files.append(local)
    return files


def detect_framework(apks):
    entries = []
    for a in apks:
        entries += C.zip_entries(a)
    abis = sorted({e.split('/')[1] for e in entries if re.match(r'^lib/[^/]+/[^/]+\.so$', e)})
    has = lambda rx: any(re.match(rx, e) for e in entries)  # noqa: E731
    fw = 'Native (Java/Kotlin)'
    if has(r'^lib/[^/]+/libflutter\.so$'):
        fw = 'Flutter'
    elif has(r'^lib/[^/]+/libreactnativejni\.so$') or has(r'^lib/[^/]+/libhermes\.so$') or has(r'^assets/index\.android\.bundle$'):
        fw = 'React Native'
    elif has(r'^lib/[^/]+/libmonodroid\.so$') or has(r'^lib/[^/]+/libmonosgen') or has(r'^assemblies/'):
        fw = 'Xamarin/.NET MAUI'
    elif has(r'^lib/[^/]+/libunity\.so$') or has(r'^lib/[^/]+/libil2cpp\.so$'):
        fw = 'Unity'
    elif has(r'^assets/(www|public)/cordova\.js$') or has(r'^assets/capacitor\.config\.json$'):
        fw = 'Cordova/Capacitor (WebView)'
    # ABI nào THỰC SỰ có libflutter.so (APK có thể có lib x86_64 của plugin nhưng engine Flutter chỉ có arm64)
    engine = sorted({e.split('/')[1] for e in entries if re.match(r'^lib/[^/]+/libflutter\.so$', e)})
    return fw, abis, engine


def abi_family(abi):
    if abi.startswith('arm'):
        return 'arm'
    if abi.startswith('x86'):
        return 'x86'
    return ''


def frida_arch(abi):
    return {'arm64-v8a': 'arm64', 'armeabi-v7a': 'arm', 'armeabi': 'arm', 'x86_64': 'x86_64', 'x86': 'x86'}.get(abi or '', '')


def abi_plan(primary_abi, app_abis, engine_abis=()):
    """ABI mà Android thật sự chạy app bằng, và có phải chạy qua lớp dịch ARM không.
    So với ro.product.cpu.abi (kiến trúc thật), KHÔNG so với abilist: emulator có lớp dịch liệt kê cả arm64."""
    dev_abi = (D.S['dev'] or {}).get('abi', '')
    # LibMismatch: Android chạy app bằng primary_abi (vì APK có vài lib ABI đó) nhưng libflutter.so không có bản
    # cho ABI đó -> app crash ngay khi mở, kể cả không có Frida. Sửa: cài đè với --abi <ABI có libflutter.so>.
    engine = [a for a in engine_abis if a]
    mismatch = bool(engine and primary_abi and primary_abi not in engine)
    fix_abi = ('arm64-v8a' if 'arm64-v8a' in engine else engine[0]) if mismatch else ''
    app_abi = primary_abi
    if not app_abi:
        if dev_abi in app_abis:
            app_abi = dev_abi
        elif app_abis:
            app_abi = app_abis[0]
    if not app_abi:
        app_abi = dev_abi                   # app thuần Java, không có lib native
    translated = bool(app_abi and dev_abi and abi_family(app_abi) != abi_family(dev_abi))
    return {'AppAbi': app_abi, 'Translated': translated, 'FridaArch': frida_arch(app_abi) or frida_arch(dev_abi),
            'LibMismatch': mismatch, 'FixAbi': fix_abi}


SPLIT_ABI = {'arm64_v8a': 'arm64-v8a', 'armeabi_v7a': 'armeabi-v7a', 'armeabi': 'armeabi', 'x86_64': 'x86_64', 'x86': 'x86'}


def repair_abi(prof):
    """Cài đè app với --abi để Android chạy app bằng ABI có libflutter.so. -r giữ dữ liệu (cùng chữ ký).
    Bỏ các split_config.<abi>.apk của ABI khác để pm không từ chối."""
    abi = prof['FixAbi']
    keep = []
    for a in pull_apks(prof['Package']):
        m = re.match(r'^split_config\.(arm64_v8a|armeabi_v7a|armeabi|x86_64|x86)\.apk$', os.path.basename(a))
        if m and SPLIT_ABI[m.group(1)] != abi:
            C.info('Bỏ %s (khác ABI %s)' % (os.path.basename(a), abi))
            continue
        keep.append(a)
    if not keep:
        C.bad('Không có file APK để cài lại')
        return False
    if len(keep) == 1:
        out = D.adb('install', '-r', '--abi', abi, keep[0], timeout=600, status='Cài lại app')
    else:
        out = D.adb('install-multiple', '-r', '--abi', abi, *keep, timeout=900, status='Cài lại app')
    return 'Success' in ' '.join(out)


def update_profile(pkg, force=False):
    uid = app_uid(pkg)
    if not uid:
        return None
    di = dump_info(pkg)
    prof = load_profile(pkg)
    # Bản patch (patch-apk): còn đúng chữ ký lúc patch thì giữ; chữ ký đổi = app đã được cài lại -> bỏ.
    patched = (prof or {}).get('Patched')
    if patched and patched.get('Signature') and di['signature'] and patched['Signature'] != di['signature']:
        patched = None
    if force or not prof or str(prof.get('VersionCode')) != str(di['version_code']) or 'EngineAbis' not in prof:
        C.info('Phân tích %s (kéo APK về work/apps/%s/ ...)' % (pkg, pkg))
        fw, abis, engine = detect_framework(pull_apks(pkg))
        prof = {'Package': pkg, 'VersionName': di['version_name'], 'VersionCode': di['version_code'],
                'Framework': fw, 'Abis': abis, 'EngineAbis': engine, 'Hook': 'flutter' if fw == 'Flutter' else 'android',
                'Analyzed': time.strftime('%Y-%m-%dT%H:%M:%S')}
    prof['Uid'] = uid
    prof['PrimaryAbi'] = di['primary_abi']
    prof['Signature'] = di['signature']
    if patched:
        prof['Patched'] = patched
    else:
        prof.pop('Patched', None)
    prof.update(abi_plan(di['primary_abi'], prof.get('Abis') or [], prof.get('EngineAbis') or []))
    # HookMode: 'frida' = chạy Frida; 'none' = không Frida (chỉ DNAT + CA hệ thống).
    # -force (chọn lại app từ menu) = xét lại từ đầu.
    if force or not prof.get('HookMode'):
        prof['HookMode'] = 'frida'
    # Flutter chỉ có lib ARM trên máy x86: libflutter.so nạp qua lớp dịch ARM (linker riêng), Frida bản máy không
    # thấy/hook được, spawn thì làm app crash. Không thử Frida nữa, khỏi làm app crash.
    # Bản patch: libflutter.so đã bỏ kiểm tra chứng chỉ, không cần (và không được) chạy Frida.
    if (prof.get('Framework') == 'Flutter' and prof.get('Translated')) or prof.get('Patched'):
        prof['HookMode'] = 'none'
    save_profile(prof)
    return prof


def set_hook_mode(prof, mode):
    prof['HookMode'] = mode
    save_profile(prof)


def clear_native_libs(pkg):
    """Sau khi Frida spawn hỏng app arm64 trên máy x86_64, thư mục lib đã giải nén còn kẹt -> xoá."""
    C.info('Dọn thư mục lib đã giải nén của %s (app sẽ tự tạo lại khi mở)' % pkg)
    D.adb('shell', 'am', 'force-stop', pkg)
    D.root_cmd('rm -rf /data/data/%s/app_lib' % pkg)
    D.root_cmd('rm -rf /data/data/%s/code_cache' % pkg)


def start_normally(pkg):
    D.adb('shell', 'am', 'force-stop', pkg)
    D.adb('shell', 'monkey', '-p', pkg, '-c', 'android.intent.category.LAUNCHER', '1')


def show_warnings(prof):
    dev_abi = (D.S['dev'] or {}).get('abi', '')
    if prof.get('Patched'):
        p = prof['Patched']
        C.ok('App đang cài là bản patch (patch-apk %s, ssl_verify_peer_cert tại %s): không cần Frida.' % (p.get('Abi'), p.get('Addr')))
        C.hint('Chỉ cần DNAT ép traffic sang Burp. Muốn về bản gốc: ./start.sh unpatch-apk')
        return
    if prof.get('LibMismatch'):
        C.bad('Android đang chạy app bằng %s, nhưng libflutter.so chỉ có bản %s.' % (prof['PrimaryAbi'], ', '.join(prof['EngineAbis'])))
        C.hint('App sẽ crash ngay khi mở (kể cả không có Frida): dlopen ... is for EM_AARCH64 instead of EM_X86_64.')
        C.hint('Nguyên nhân: APK có vài lib %s của plugin nên Android chọn %s, nhưng engine Flutter thì không có bản đó.'
               % (prof['PrimaryAbi'], prof['PrimaryAbi']))
        C.hint('Sửa: cài đè app với --abi %s (giữ nguyên dữ liệu) để app chạy qua lớp dịch ARM.' % prof['FixAbi'])
        return
    if prof.get('Translated') and prof.get('Framework') == 'Flutter':
        C.bad('App Flutter chỉ có lib %s, máy ảo là %s: app chạy qua lớp dịch ARM.' % (prof['AppAbi'], dev_abi))
        C.hint('Frida KHÔNG hook được libflutter.so trong trường hợp này (lib nạp bằng linker riêng của lớp dịch), spawn còn làm app crash.')
        C.hint('Script sẽ ép traffic sang Burp và KHÔNG chạy Frida. Dart đọc CA hệ thống (đã bind), nên app không pin cert '
               'thì vẫn đọc được HTTPS.')
        C.hint('Nếu Burp báo lỗi TLS (app có pin) và app vẫn MỞ ĐƯỢC qua lớp dịch: patch-apk (menu 12) - patch libflutter.so arm64 trong APK,')
        C.hint('hoặc xin bản APK có lib x86_64 (universal), hoặc dùng máy Android thật arm64.')
        return
    if prof.get('Translated'):
        C.warn('App dùng thư viện %s trên máy %s — nó đang chạy qua lớp dịch ARM.' % (prof['AppAbi'], dev_abi))
        C.hint('Frida bản %s spawn app này sẽ làm app crash (dlopen từ chối lib khác kiến trúc).' % dev_abi)
        C.hint('Script sẽ dùng frida-server bản %s chạy qua lớp dịch; hỏng thì tự chuyển sang chế độ không Frida.' % prof['FridaArch'])
        if prof.get('HookMode') == 'none':
            C.info('App này đang đặt ở chế độ không Frida: chỉ DNAT + CA hệ thống.')
            if prof.get('Framework') == 'Flutter':
                C.info('Flutter: chế độ này đọc được HTTPS nếu app không pin cert (Dart đọc CA hệ thống đã bind).')
    fw = prof.get('Framework', '')
    if fw.startswith('Xamarin'):
        C.warn('Xamarin/.NET dùng TLS riêng (Mono/BoringSSL). Script unpinning Java có thể chưa đủ.')
    elif fw == 'Unity':
        C.warn('Unity (il2cpp) thường dùng UnityWebRequest/BoringSSL riêng. Script unpinning Java có thể chưa đủ.')
    elif fw == 'React Native':
        C.info('React Native dùng OkHttp phía Java: script unpinning Android thường bắt được.')


# ------------------------------------------------------------------ cài app
def install_file(path):
    ext = os.path.splitext(path)[1].lower()
    if ext == '.apk':
        return 'Success' in ' '.join(D.adb('install', '-r', '-g', path, timeout=600, status='Cài app'))
    if ext in ('.apks', '.xapk', '.zip'):
        tmp = os.path.join(C.WORK, 'split-' + os.path.splitext(os.path.basename(path))[0])
        if os.path.exists(tmp):
            import shutil
            shutil.rmtree(tmp)
        C.unzip(path, tmp)
        apks = []
        obb = False
        for dp, _, files in os.walk(tmp):
            for f in files:
                if f.endswith('.apk'):
                    apks.append(os.path.join(dp, f))
                if f.endswith('.obb'):
                    obb = True
        if not apks:
            C.bad('Không thấy file .apk nào bên trong')
            return False
        if obb:
            C.warn('Gói có file OBB: script không tự chép OBB.')
        return 'Success' in ' '.join(D.adb('install-multiple', '-r', '-g', *apks, timeout=900, status='Cài app'))
    C.bad('Không hỗ trợ định dạng %s (.apkm bị mã hoá: dùng APKMirror Installer trên máy ảo)' % ext)
    return False


def new_package(before):
    old = {p for p, _ in before}
    new = [p for p, _ in third_party_apps() if p not in old]
    return new[0] if new else None


def select_app():
    """Menu chọn app: app đã cài / cài từ apps/ / mở Play Store / lọc theo tên."""
    apps_dir = os.path.join(C.ROOT, 'apps')
    while True:
        lst = third_party_apps()
        C.say()
        C.say('     Chọn app để bắt traffic:', 'white')
        for i, (p, uid) in enumerate(lst, 1):
            prof = load_profile(p)
            tag = '  [%s%s]' % (prof['Framework'], ', qua lớp dịch ARM' if prof.get('Translated') else '') if prof else ''
            C.say('     %3d. %s  (uid %s)%s' % (i, p, uid, tag))
        n = len(lst)
        C.say('     %3d. Cài APK từ thư mục apps/' % (n + 1), 'cyan')
        C.say('     %3d. Mở Google Play trên máy ảo để cài app' % (n + 2), 'cyan')
        C.say('     %3d. Lọc theo tên' % (n + 3), 'cyan')
        c = C.read_choice('Nhập số', n + 3)
        if c <= n:
            return lst[c - 1][0]
        if c == n + 1:
            files = sorted(f for f in os.listdir(apps_dir)
                           if os.path.splitext(f)[1].lower() in ('.apk', '.apks', '.xapk', '.zip')) if os.path.isdir(apps_dir) else []
            if not files:
                C.warn('Thư mục %s chưa có file .apk/.apks/.xapk. Chép file vào rồi chọn lại.' % apps_dir)
                continue
            for i, f in enumerate(files, 1):
                C.say('     %d. %s' % (i, f))
            k = C.read_choice('Chọn file', len(files))
            if install_file(os.path.join(apps_dir, files[k - 1])):
                C.ok('Cài xong')
                np = new_package(lst)
                if np:
                    return np
            else:
                C.bad('Cài thất bại (xem log)')
            continue
        if c == n + 2:
            if not D.has_playstore():
                C.warn('Máy ảo này không có Play Store (image Google APIs / AOSP). Dùng cách cài từ apps/.')
                continue
            q = C.read_text('Nhập package id (vd com.example.app) hoặc từ khoá tìm kiếm')
            if not q:
                continue
            uri = 'market://details?id=' + q if re.match(r'^[a-zA-Z][\w]*(\.[\w]+)+$', q) else 'market://search?q=' + q
            D.adb('shell', 'am', 'start', '-a', 'android.intent.action.VIEW', '-d', uri)
            C.wait_user('Trên máy ảo: đăng nhập Google (nếu cần) và bấm Install, đợi cài xong')
            np = new_package(lst)
            if np:
                C.ok('Đã cài: ' + np)
                return np
            if '.' in q and app_uid(q):
                return q
            C.warn('Chưa thấy app mới. Chọn lại trong danh sách.')
            continue
        f = C.read_text('Từ khoá')
        m = [p for p, _ in lst if f.lower() in p.lower()]
        if len(m) == 1:
            return m[0]
        C.warn('%d app khớp %r' % (len(m), f))


# ------------------------------------------------------------------ thử mở app, đọc logcat đoán lý do crash
def test_launch(pkg, wait=8):
    """Mở app bình thường (không Frida), đợi vài giây. Trả về dict running/kind/lines/pid.
    kind: running | java | translation | native | missinglib | frida | unknown"""
    C.info('Thử mở %s (không Frida) rồi đợi %d giây xem app có tự tắt không...' % (pkg, wait))
    D.adb('shell', 'am', 'force-stop', pkg)
    D.adb('logcat', '-c')
    D.adb('shell', 'monkey', '-p', pkg, '-c', 'android.intent.category.LAUNCHER', '1')
    C.countdown('Đợi %s mở (tự tắt trong lúc này = crash)' % pkg, wait)
    pid = ' '.join(D.adbq('shell', 'pidof', pkg)).strip()
    if pid:
        return {'running': True, 'kind': 'running', 'lines': [], 'pid': pid}
    log = D.adbq('logcat', '-d', timeout=60)
    rx = re.compile(r'FATAL EXCEPTION|AndroidRuntime: |Fatal signal|ndk_translation|dlopen failed|UnsatisfiedLinkError|'
                    r'EM_AARCH64|Impeller|backtrace:|#0[0-3] pc|Abort message|has died')
    keep = [l for l in log if rx.search(l)][-25:]
    txt = '\n'.join(keep)
    if 'EM_AARCH64' in txt:
        kind = 'frida'
    elif 'dlopen failed' in txt or 'UnsatisfiedLinkError' in txt:
        kind = 'missinglib'
    elif 'FATAL EXCEPTION' in txt:
        kind = 'java'
    elif 'Fatal signal' in txt and 'ndk_translation' in txt:
        kind = 'translation'
    elif 'Fatal signal' in txt:
        kind = 'native'
    else:
        kind = 'unknown'
    return {'running': False, 'kind': kind, 'lines': keep, 'pid': ''}


def show_launch_diagnosis(t):
    if t['running']:
        C.ok('App đang chạy (pid %s).' % t['pid'])
        return
    C.bad('App đã tự tắt (crash) sau khi mở.')
    for l in t['lines'][-12:]:
        C.say('       ' + l, 'dgray')
    k = t['kind']
    if k == 'translation':
        C.warn('Crash xảy ra trong lớp dịch ARM (ndk_translation) của máy ảo: lib arm64 của app không chạy được trên máy ảo này.')
        C.hint('patch-apk / Frida đều KHÔNG cứu được vì app chết trước khi kịp làm gì.')
        C.hint('Hướng xử lý: xin bản APK có lib x86_64 (universal), dùng điện thoại thật arm64, hoặc thử image máy ảo mới hơn.')
    elif k == 'missinglib':
        C.warn('Thiếu thư viện .so cho kiến trúc Android đang chọn (lệch kiến trúc).')
        C.hint('Chạy auto/hook: giai đoạn app sẽ đề nghị cài đè với --abi arm64-v8a.')
    elif k == 'frida':
        C.warn('Còn Frida (sai kiến trúc) bám vào app.')
        C.hint('Chạy hook: script tự đổi frida-server hoặc chuyển chế độ không Frida.')
    elif k == 'java':
        C.warn('App crash ở tầng Java (FATAL EXCEPTION). Đọc dòng "Caused by" ở trên: có thể app phát hiện root/emulator '
               'hoặc thiếu Google Play services.')
    elif k == 'native':
        C.warn('App crash trong thư viện native (không phải lớp dịch).')
        C.hint('Có thể app phát hiện root / sửa đổi (anti-tamper), hoặc bản patch hỏng: thử unpatch-apk.')
    else:
        C.warn('Không đọc được lý do trong logcat. Xem toàn bộ: adb logcat -d > crash.txt')
