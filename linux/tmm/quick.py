"""quick.py - "chạy nhanh": chỉ cần APK + CA Burp + địa chỉ proxy, script tự làm hết phần còn lại.

  1. Đọc APK: chọn ABI có ĐỦ lib (x86_64 chạy thẳng, không thì arm64-v8a chạy qua lớp dịch ARM).
  2. Java, Android SDK, KVM (dùng lại các giai đoạn java/sdk/kvm của toolkit) + image Android 16 (API 36).
  3. Máy ảo riêng TMM_Lab_API36 (tạo một lần, giữ dữ liệu; --fresh để xoá sạch khi bật).
  4. sni_shim (helpers/sni_shim.py) đứng trước Burp; emulator chạy với -http-proxy trỏ vào shim:
     MỌI kết nối TCP của máy ảo đi qua Burp, không cần iptables, app bỏ qua proxy Wi-Fi cũng không thoát.
  5. adb root, CA Burp bind-mount vào /system/etc/security/cacerts (Dart/Flutter đọc chỗ này) và
     /apex/com.android.conscrypt/cacerts (Java, Android 14+), cho zygote và mọi app (helpers/device_ca.sh).
  6. Cài app (--abi), frida-server tên ngẫu nhiên ở cổng 27142, mở app (kèm script Frida nếu có).
Ý tưởng luồng lấy từ frt-emulator-run; đây là bản viết lại dùng chung helper với bản Windows (lib/Quick.ps1).
"""
import json
import os
import random
import re
import signal
import subprocess
import sys
import time

from . import app as A
from . import burp as B
from . import common as C
from . import device as D
from . import frida as F
from . import sdk as K
from . import stages as S

AVD = 'TMM_Lab_API36'
API = '36'
IMAGE = 'system-images;android-%s;google_apis;x86_64' % API
FRIDA_PORT = 27142
HELPERS = os.path.join(C.ROOT, 'helpers')


def quick_dir():
    d = os.path.join(C.WORK, 'quick')
    os.makedirs(d, exist_ok=True)
    return d


def has_display():
    return bool(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'))


# ------------------------------------------------------------------ dừng phiên
def stop_session(quiet=False):
    ser = C.sget('QuickSerial')
    if ser:
        old = D.S['serial']
        D.S['serial'] = ser
        st = ''.join(D.adbq('get-state', timeout=10)).strip()
        if st == 'device':
            if not quiet:
                C.info('Tắt máy ảo %s (phiên chạy nhanh)' % ser)
            D.adbq('emu', 'kill', timeout=20)
            time.sleep(3)
        D.adbq('forward', '--remove', 'tcp:%d' % FRIDA_PORT, timeout=10)
        D.S['serial'] = old
    for key, what in (('QuickShimPid', 'sni_shim'), ('QuickFridaPid', 'frida')):
        pid = C.sget(key)
        if pid:
            try:
                os.kill(int(pid), signal.SIGTERM)
                if not quiet:
                    C.info('Tắt %s (pid %s)' % (what, pid))
            except (ProcessLookupError, PermissionError, ValueError):
                pass
    for key in ('QuickSerial', 'QuickShimPid', 'QuickFridaPid'):
        C.sset(key, None)


# ------------------------------------------------------------------ SDK + máy ảo
def ensure_sdk():
    """java, sdk (cmdline-tools + điều khoản + platform-tools + emulator), kvm, rồi image API 36."""
    for sid in ('java', 'sdk', 'kvm'):
        if not S.invoke(S.STAGES[sid], 'auto'):
            return False
    C.CUR_STAGE[0] = 'run'
    if K.sdk_installed(IMAGE):
        C.ok('Image đã có: ' + IMAGE)
        return True
    C.info('Tải %s (Android 16 Google APIs, có lớp dịch ARM; khoảng 1,5 GB, lần đầu mất vài phút).' % IMAGE)
    if not C.confirm('Tải image Android 16 về %s?' % K.sdk_root().replace(K.HOME, '~')):
        return False
    if not K.sdk_install([IMAGE]):
        C.bad('sdkmanager chưa cài được ' + IMAGE)
        return False
    C.ok('Đã cài ' + IMAGE)
    return True


def ensure_avd():
    if AVD in K.list_avds():
        C.ok('Máy ảo %s đã có (dùng lại, giữ dữ liệu)' % AVD)
        return True
    C.info('Tạo máy ảo %s: Pixel 6, Android 16 Google APIs x86_64' % AVD)
    if not K.create_avd(AVD, API, 'google_apis', 'x86_64', 'pixel_6'):
        C.bad('avdmanager không tạo được máy ảo')
        return False
    # create_avd đã chỉnh RAM / data / bàn phím; thêm số nhân CPU
    p = os.path.join(K.avd_config(AVD)['_dir'], 'config.ini')
    if os.path.exists(p):
        lines = [l for l in open(p, encoding='utf-8', errors='replace').read().splitlines()
                 if not l.startswith('hw.cpu.ncore=')]
        C.write_lf(p, '\n'.join(lines + ['hw.cpu.ncore=4']) + '\n')
    C.ok('Đã tạo máy ảo ' + AVD)
    return True


def free_port():
    for p in range(5584, 5682, 2):
        if not B.tcp_open('127.0.0.1', p, 0.3) and not B.tcp_open('127.0.0.1', p + 1, 0.3):
            return p
    return 5584


# ------------------------------------------------------------------ CA + shim
def load_cert(ca_path, host, port):
    if not ca_path:
        C.info('Không đưa file CA: tải CA trực tiếp từ Burp (http://%s:%d/cert).' % (host, port))
        oh, op = C.CFG['BurpHost'], C.CFG['ProxyPort']
        C.CFG['BurpHost'], C.CFG['ProxyPort'] = host, port
        try:
            c = B.fetch_ca()
        finally:
            C.CFG['BurpHost'], C.CFG['ProxyPort'] = oh, op
        if not c:
            C.bad('Không tải được CA từ Burp. Xuất CA: Burp > Proxy > Proxy settings > '
                  'Import / export CA certificate > Certificate in DER format.')
            return None
        return {'hash': c['hash'], 'pem': c['pem']}
    if not os.path.isfile(ca_path):
        C.bad('Không thấy file CA: ' + ca_path)
        return None
    raw = open(ca_path, 'rb').read()
    m = re.search(rb'-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', raw, re.S)
    if m:
        import base64
        raw = base64.b64decode(re.sub(rb'\s', b'', m.group(1)))
    try:
        h = B.subject_hash_old(raw)
        _, not_after = B.cert_fields(raw)
    except (IndexError, ValueError):
        C.bad('File CA không đọc được (cần DER hoặc PEM): ' + ca_path)
        return None
    d = os.path.join(C.TOOLS, 'burp')
    os.makedirs(d, exist_ok=True)
    pem = os.path.join(d, h + '.0')
    C.write_lf(pem, B.to_pem(raw))
    C.ok('CA %s -> %s.0%s' % (os.path.basename(ca_path), h, ' (hết hạn %s)' % not_after.date() if not_after else ''))
    return {'hash': h, 'pem': pem}


def start_shim(host, port):
    pf = os.path.join(quick_dir(), 'shim.port')
    if os.path.exists(pf):
        os.remove(pf)
    log = os.path.join(C.LOGS, 'quick-shim.log')
    args = [sys.executable, '-u', '-I', os.path.join(HELPERS, 'sni_shim.py'), '--listen', '127.0.0.1:0',
            '--upstream', '%s:%d' % (host, port), '--port-file', pf]
    C.show_cmd('python3 helpers/sni_shim.py --upstream %s:%d --port-file work/quick/shim.port &   '
               '(chạy nền, log: logs/quick-shim.log)' % (host, port))
    with open(log, 'ab') as lf:
        p = subprocess.Popen(args, stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
    for _ in range(50):
        if os.path.exists(pf) and open(pf).read().strip():
            break
        if p.poll() is not None:
            break
        time.sleep(0.1)
    if not os.path.exists(pf):
        C.bad('sni_shim không chạy, xem logs/quick-shim.log')
        return None
    sp = int(open(pf).read().split()[0])
    C.sset('QuickShimPid', p.pid)
    C.ok('sni_shim 127.0.0.1:%d -> Burp %s:%d (pid %d)' % (sp, host, port, p.pid))
    return sp


def install_ca(cert):
    C.info('Đưa CA Burp vào kho CA hệ thống (bind-mount, cho cả Flutter/Dart lẫn Java):')
    D.adbq('shell', 'rm -rf /data/local/tmp/tmm-certs; mkdir -p /data/local/tmp/tmm-certs')
    D.adb('push', cert['pem'], '/data/local/tmp/tmm-certs/%s.0' % cert['hash'])
    D.adb('push', os.path.join(HELPERS, 'device_ca.sh'), '/data/local/tmp/tmm-ca.sh')
    out = ' '.join(D.adb('shell', 'sh', '/data/local/tmp/tmm-ca.sh'))
    if 'TMM_CA_OK' in out:
        C.ok('CA %s.0 có trong /system/etc/security/cacerts và /apex/.../cacerts (nhìn từ zygote)' % cert['hash'])
        return True
    C.bad('Cài CA chưa được: ' + out)
    return False


# ------------------------------------------------------------------ app + frida
def install_app(info):
    files = list(info['files'])
    args = ['install-multiple' if len(files) > 1 else 'install', '-r', '-t', '-g']
    if info.get('install_abi'):
        args += ['--abi', info['install_abi']]
    for attempt in range(2):
        size = sum(os.path.getsize(f) for f in files)
        out = D.adb(*(args + files), timeout=600, status='Cài app (%s)' % C.fmt_size(size))
        txt = ' '.join(out)
        if 'Success' in txt:
            return True
        if attempt == 0 and info.get('package') and re.search(r'INSTALL_FAILED_UPDATE_INCOMPATIBLE|signatures do not match', txt):
            C.warn('Trên máy ảo đã có %s ký bằng khoá khác (vd bản patch): phải gỡ trước (mất dữ liệu app).' % info['package'])
            if C.confirm('Gỡ %s rồi cài lại?' % info['package']):
                D.adb('uninstall', info['package'])
                continue
        m = re.search(r'(INSTALL_[A-Z_]+[^\]]*)', txt)
        C.bad('Cài app thất bại: ' + (m.group(1) if m else txt))
        return False
    return False


def start_frida():
    ver = F.client_version()
    if not ver:
        C.warn('Chưa có frida trong venv: bỏ qua frida-server.')
        return False
    abi = ''.join(D.adbq('shell', 'getprop', 'ro.product.cpu.abi')).strip()
    arch = {'arm64-v8a': 'arm64', 'x86_64': 'x86_64', 'x86': 'x86'}.get(abi, 'arm')
    # Đồng nhất trước: dừng + xoá mọi frida-server lệch version (kể cả fsNNNNN của lần trước), có đúng bản ver
    if not F.sync_server(arch, ver, start=False, remove_random=True):
        C.bad('Không chuẩn bị được frida-server %s (%s)' % (ver, arch))
        return False
    name = 'fs%d' % random.randint(10000, 99999)
    D.adb('shell', 'cp', '/data/local/tmp/frida-server-' + arch, '/data/local/tmp/' + name)
    cmd = 'chmod 755 /data/local/tmp/%s; /data/local/tmp/%s -l 127.0.0.1:%d -D' % (name, name, FRIDA_PORT)
    C.show_cmd('adb shell "%s"   (tên ngẫu nhiên, cổng %d: app hay dò tên frida-server và cổng 27042)' % (cmd, FRIDA_PORT))
    subprocess.Popen(D._base() + ['shell', cmd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     stdin=subprocess.DEVNULL, start_new_session=True)
    C.wait_until('Đợi frida-server chạy', lambda: bool(''.join(D.adbq('shell', 'pidof', name)).strip()), 15, 1)
    D.adb('forward', 'tcp:%d' % FRIDA_PORT, 'tcp:%d' % FRIDA_PORT)
    inv = F.inventory()
    run = next((p for p in inv['procs'] if p['bin'] == '/data/local/tmp/' + name), None)
    if not run or any(p['version'] != ver for p in inv['procs']):
        C.warn('frida-server trên máy ảo chưa khớp frida %s trên máy tính:' % ver)
        F.show_inventory(inv, ver)
        return False
    C.ok('máy tính frida %s = máy ảo frida-server %s (%s, %s, pid %s), cổng 127.0.0.1:%d (đã forward)'
         % (ver, ver, arch, name, run['pid'], FRIDA_PORT))
    return True


def launch_with_frida(pkg, scripts):
    log = os.path.join(C.LOGS, 'quick-frida-%s.log' % time.strftime('%H%M%S'))
    args = [F.venv_bin('frida'), '-H', '127.0.0.1:%d' % FRIDA_PORT, '-f', pkg]
    for s in scripts:
        args += ['-l', os.path.abspath(s)]
    term = None
    if has_display():
        term = next(((C.which(n), fl) for n, fl in F.TERMINALS if C.which(n)), None)
    if term:
        C.show_cmd(C.fmt(['frida'] + args[1:]) + '   (cửa sổ terminal riêng, có prompt frida)')
        subprocess.Popen([term[0]] + term[1] + args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
        C.ok('Đã mở %s qua Frida (cửa sổ terminal riêng)' % pkg)
        return
    full = args + ['-q', '-t', 'inf', '-o', log]
    C.show_cmd(C.fmt(['frida'] + full[1:]) + ' &')
    with open(os.devnull, 'rb') as dn:
        p = subprocess.Popen(full, stdin=dn, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    C.sset('QuickFridaPid', p.pid)
    C.ok('Đã mở %s qua Frida (chạy nền). Log: tail -f %s' % (pkg, os.path.relpath(log, C.ROOT)))


# ------------------------------------------------------------------ hỏi đầu vào
def read_inputs(apk, ca, proxy, ca_given):
    ni = C.OPTS['noninteractive']
    if not apk and not ni:
        d = os.path.join(C.ROOT, 'apps')
        cands = []
        if os.path.isdir(d):
            cands = sorted((os.path.join(d, f) for f in os.listdir(d) if re.search(r'\.(apk|apks|xapk|apkm)$', f, re.I)),
                           key=os.path.getmtime, reverse=True)
        last = C.sget('QuickApk')
        C.say('  File APK của app (.apk / .apks / .xapk / thư mục split APK):', 'white')
        for i, f in enumerate(cands, 1):
            C.say('   %d. %s' % (i, os.path.basename(f)))
        if last:
            C.say('   Enter = dùng lại: ' + last, 'dgray')
        a = C._read('  Chọn số hoặc dán đường dẫn: ').strip().strip('"\'')
        if not a and last:
            apk = last
        elif a.isdigit() and 1 <= int(a) <= len(cands):
            apk = cands[int(a) - 1]
        else:
            apk = os.path.expanduser(a)
    if not ca_given and not ni:
        last = C.sget('QuickCa')
        C.say('  File CA của Burp (.der / .crt / .pem). Enter = tự tải từ Burp đang chạy.', 'white')
        if last:
            C.say('   (lần trước: %s, gõ l để dùng lại)' % last, 'dgray')
        c = C._read('  Đường dẫn CA: ').strip().strip('"\'')
        ca = last if (c == 'l' and last) else os.path.expanduser(c)
    if not proxy:
        default = C.sget('QuickProxy') or 'http://%s:%s' % (C.CFG['BurpHost'], C.CFG['ProxyPort'])
        if ni:
            proxy = default
        else:
            p = C._read('  Địa chỉ proxy Burp (Enter = %s): ' % default).strip()
            proxy = p or default
    return apk, ca, proxy


# ------------------------------------------------------------------ luồng chính
def run(apk=None, ca=None, proxy=None, scripts=(), fresh=False, gpu=None, headless=None, ca_given=False):
    C.CUR_STAGE[0] = 'run'
    C.title('Chạy nhanh: APK + CA + proxy -> máy ảo Android 16 có app, traffic qua Burp, Frida sẵn sàng')
    C.hint('Script tự lo: SDK, image Android 16, máy ảo riêng, CA hệ thống, đẩy traffic qua Burp, cài app, frida-server.')
    apk, ca, proxy = read_inputs(apk, ca, proxy, ca_given)
    if not apk:
        C.bad('Chưa có file APK.')
        return False
    if not os.path.exists(apk):
        C.bad('Không thấy APK: ' + apk)
        return False
    m = re.match(r'^(?:https?://)?([^/:]+):(\d+)/?$', proxy or '')
    if not m:
        C.bad('Proxy phải có dạng http://host:port (nhận: %s)' % proxy)
        return False
    bh, bp = m.group(1), int(m.group(2))
    apk = os.path.abspath(apk)
    C.sset('QuickApk', apk)
    C.sset('QuickProxy', proxy)
    if ca:
        C.sset('QuickCa', os.path.abspath(ca))
    if headless is None:
        headless = not has_display()
    if not gpu:
        gpu = 'auto' if has_display() else 'swiftshader_indirect'

    C.title('Bước 1/7 - Công cụ trên máy tính')
    if not S.invoke(S.STAGES['host'], 'auto'):
        return False
    C.CUR_STAGE[0] = 'run'

    C.title('Bước 2/7 - Đọc APK')
    ex = os.path.join(quick_dir(), 'apk')
    out = C.run([sys.executable, '-I', os.path.join(HELPERS, 'apk_info.py'), apk, ex],
                display='python3 helpers/apk_info.py "%s" work/quick/apk' % os.path.basename(apk), timeout=300,
                status_msg='Giải nén + đọc APK')
    info = None
    try:
        info = json.loads([l for l in out if l.lstrip().startswith('{')][-1])
    except (IndexError, ValueError):
        pass
    if not info:
        C.bad('apk_info.py lỗi: ' + ' '.join(out[-5:]))
        return False
    if info.get('error'):
        C.bad(info['error'])
        return False
    C.ok('%s %s (%s) | lib: %s | Flutter: %s' % (info.get('package'), info.get('version_name'), info.get('version_code'),
                                               ', '.join(info.get('abis') or []), info.get('flutter')))
    C.info('Cách cài: ' + (info.get('note') or ''))
    if info.get('translated'):
        C.hint('Lib arm64 chạy qua lớp dịch ARM của máy ảo: Frida hook được tầng Java, KHÔNG hook được code native ARM.')

    C.title('Bước 3/7 - Java, Android SDK, KVM, image Android 16, máy ảo riêng')
    if not ensure_sdk() or not ensure_avd():
        return False
    D.S['adb'] = K.adb_bin()

    C.title('Bước 4/7 - Burp, CA, sni_shim')
    if not B.tcp_open(bh, bp):
        C.bad('Không kết nối được Burp ở %s:%d. Mở Burp, kiểm tra Proxy > Proxy settings > listener.' % (bh, bp))
        return False
    C.ok('Burp đang nghe %s:%d (chế độ thường là được, không cần invisible proxying)' % (bh, bp))
    cert = load_cert(ca, bh, bp)
    if not cert:
        return False
    stop_session(quiet=True)
    shim_port = start_shim(bh, bp)
    if not shim_port:
        return False

    C.title('Bước 5/7 - Bật máy ảo')
    port = free_port()
    D.S['serial'] = 'emulator-%d' % port
    eargs = ['-avd', AVD, '-port', str(port), '-no-snapshot', '-no-boot-anim', '-no-metrics', '-gpu', gpu,
             '-http-proxy', 'http://127.0.0.1:%d' % shim_port]
    if fresh:
        eargs.append('-wipe-data')
    if headless:
        eargs += ['-no-window', '-no-audio']
    elog = os.path.join(C.LOGS, 'quick-emulator.log')
    C.show_cmd('emulator %s > logs/quick-emulator.log 2>&1 &' % C.fmt(eargs))
    env = dict(os.environ)
    env.update(K.sdk_env())
    with open(elog, 'ab') as lf:
        ep = subprocess.Popen([K.emulator_bin()] + eargs, stdout=lf, stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL, env=env, start_new_session=True)
    C.sset('QuickSerial', D.S['serial'])
    C.info('Lần đầu (hoặc --fresh) mất 1-3 phút, các lần sau nhanh hơn.')

    def boot_check():
        if ep.poll() is not None:
            return True
        if ''.join(D.adbq('get-state', timeout=10)).strip() != 'device':
            C.WAIT_NOTE[0] = 'emulator đang mở, adb chưa thấy máy'
            return False
        C.WAIT_NOTE[0] = 'Android đang khởi động'
        return ''.join(D.adbq('shell', 'getprop', 'sys.boot_completed', timeout=10)).strip() == '1'
    booted = C.wait_until('Đợi %s khởi động' % D.S['serial'], boot_check, 360, 3)
    if ep.poll() is not None:
        C.bad('Emulator đã tắt khi đang khởi động. Cuối logs/quick-emulator.log:')
        for l in open(elog, encoding='utf-8', errors='replace').read().splitlines()[-15:]:
            C.say('     ' + l, 'dgray')
        return False
    if not booted:
        C.bad('Máy ảo khởi động quá lâu (6 phút). Xem logs/quick-emulator.log')
        return False
    rel = ''.join(D.adbq('shell', 'getprop', 'ro.build.version.release')).strip()
    abil = ''.join(D.adbq('shell', 'getprop', 'ro.product.cpu.abilist')).strip()
    C.ok('Đã khởi động: Android %s | abilist %s' % (rel, abil))

    C.title('Bước 6/7 - Root, CA hệ thống, cài app')
    D.adb('root')
    time.sleep(2)
    D.adb('wait-for-device')
    C.wait_until('Đợi adbd chạy lại bằng root', lambda: 'uid=0' in ''.join(D.adbq('shell', 'id')), 30, 1)
    D.S['root'] = 'adbd'
    if not install_ca(cert):
        return False
    D.adb('shell', 'setenforce', '0')
    C.info('Tắt SELinux enforcing (setenforce 0) cho máy ảo lab: frida-server và bind-mount chạy ổn định hơn.')
    if not install_app(info):
        return False
    pkg = info.get('package')
    if not pkg:
        pkg = next((l.replace('package:', '').strip() for l in D.adbq('shell', 'pm', 'list', 'packages', '-3')), '')
    pabi = next((l.split('primaryCpuAbi=')[1].strip() for l in D.adbq('shell', 'dumpsys', 'package', pkg)
                 if 'primaryCpuAbi=' in l), '?')
    C.ok('Đã cài %s (primaryCpuAbi=%s)' % (pkg, pabi))
    C.sset('QuickPackage', pkg)

    C.title('Bước 7/7 - frida-server, mở app')
    frida_ok = start_frida()
    if scripts and frida_ok:
        launch_with_frida(pkg, scripts)
    else:
        D.adb('shell', 'monkey', '-p', pkg, '-c', 'android.intent.category.LAUNCHER', '1')
        C.ok('Đã mở ' + pkg)
    C.countdown('Đợi %s mở xong (app tự tắt trong lúc này = crash)' % pkg, 8)
    pid = ''.join(D.adbq('shell', 'pidof', pkg)).strip()
    if pid:
        C.ok('App đang chạy (pid %s).' % pid)
    else:
        C.warn('App đã tắt sau khi mở. Đọc logcat để đoán lý do:')
        A.show_launch_diagnosis(A.test_launch(pkg, 8))

    C.say()
    C.say('=' * 80, 'green')
    C.say(' PHIÊN ĐÃ SẴN SÀNG', 'green')
    C.say('   máy ảo : %s (%s, Android %s)' % (D.S['serial'], AVD, rel))
    C.say('   app    : %s  abi=%s  qua lớp dịch=%s  Flutter=%s' % (pkg, info.get('install_abi'), info.get('translated'),
                                                                    info.get('flutter')))
    C.say('   traffic: mọi TCP của máy ảo -> sni_shim -> Burp %s:%d   (từng kết nối ghi ở logs/quick-shim.log)' % (bh, bp))
    C.say('   adb    : adb -s %s shell' % D.S['serial'])
    C.say('   frida  : tools/venv-linux/bin/frida -H 127.0.0.1:%d -n %s   (hoặc -f %s -l hook.js)' % (FRIDA_PORT, pkg, pkg))
    C.say('   Xem request: Burp > Proxy > HTTP history. Lỗi TLS ở mọi host của app = app có pin chứng chỉ riêng.', 'yellow')
    C.say('=' * 80, 'green')
    C.add_report('run', 'Chạy nhanh', 'OK', '%s trên %s' % (pkg, D.S['serial']))
    if C.OPTS['noninteractive']:
        return True
    a = C._read('  [Enter] = để máy ảo chạy tiếp, về menu | x = dừng phiên (tắt máy ảo + shim): ').strip().lower()
    if a == 'x':
        stop_session()
    return True
