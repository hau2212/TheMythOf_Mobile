"""frida.py - venv frida trên host, frida-server trên máy ảo, script hook, chạy + theo dõi hook."""
import json
import lzma
import os
import re
import shutil
import signal
import subprocess
import sys
import time

from . import common as C
from . import device as D

VENV = os.path.join(C.TOOLS, 'venv-linux')
FV = {'client': None}


# ------------------------------------------------------------------ venv
def venv_bin(name):
    return os.path.join(VENV, 'bin', name)


def client_version():
    f = venv_bin('frida')
    if not os.path.exists(f):
        return None
    for l in reversed(C.run([f, '--version'], quiet=True, timeout=60)):
        if re.match(r'^\d+\.\d+\.\d+', l.strip()):
            return l.strip()
    return None


def venv_supported():
    """Debian/Ubuntu tách ensurepip ra gói python3-venv."""
    out = ' '.join(C.run([sys.executable, '-c', 'import ensurepip, venv'], quiet=True))
    return C.LAST_EXIT[0] == 0 and 'Error' not in out


def venv_pkg():
    v = '%d.%d' % sys.version_info[:2]
    pm = C.pkg_manager()
    if pm == 'apt-get':
        return ['python%s-venv' % v]
    return {'dnf': ['python3'], 'pacman': ['python'], 'zypper': ['python3']}.get(pm, ['python3-venv'])


def install_venv():
    if not os.path.exists(venv_bin('python')):
        C.info('Tạo môi trường Python riêng cho toolkit (tools/venv-linux) để không đụng Python hệ thống')
        C.run([sys.executable, '-m', 'venv', VENV], display='python3 -m venv tools/venv-linux', timeout=300, status_msg='Tạo Python venv')
    if not os.path.exists(venv_bin('python')):
        C.bad('Tạo venv thất bại')
        return False
    C.run([venv_bin('python'), '-m', 'pip', 'install', '--upgrade', 'pip'],
          display='tools/venv-linux/bin/python -m pip install --upgrade pip', timeout=600, status_msg='Cập nhật pip')
    spec = 'frida==%s' % C.CFG['FridaVersion'] if C.CFG.get('FridaVersion') else 'frida'
    out = C.run([venv_bin('python'), '-m', 'pip', 'install', '--upgrade', spec, 'frida-tools'],
                display='tools/venv-linux/bin/python -m pip install --upgrade %s frida-tools' % spec, timeout=1200,
                status_msg='Tải + cài frida, frida-tools (pip)')
    for l in out[-3:]:
        C.say('       ' + l, 'dgray')
    return bool(client_version())


# ------------------------------------------------------------------ frida-server
def server_file(version, arch):
    """Tải frida-server đúng version + kiến trúc, giải nén .xz bằng lzma."""
    d = os.path.join(C.TOOLS, 'frida')
    b = os.path.join(d, 'frida-server-%s-android-%s' % (version, arch))
    if os.path.exists(b):
        return b
    xz = b + '.xz'
    url = '%s/%s/frida-server-%s-android-%s.xz' % (C.CFG['Urls']['FridaRelease'], version, version, arch)
    if not C.download(url, xz):
        return None
    C.show_cmd('xz -d %s' % os.path.relpath(xz, C.ROOT))
    with lzma.open(xz) as src, open(b, 'wb') as dst:
        shutil.copyfileobj(src, dst)
    os.remove(xz)
    return b


def remote_arch():
    """Kiến trúc của /data/local/tmp/frida-server. File thật (không phải symlink) -> coi như kiến trúc của máy."""
    l = ''.join(D.adbq('shell', 'readlink', '/data/local/tmp/frida-server')).strip()
    m = re.search(r'frida-server-(\S+)$', l)
    if m:
        return m.group(1)
    if 'No such file' in ''.join(D.adbq('shell', 'ls', '/data/local/tmp/frida-server')):
        return ''
    from .app import frida_arch
    return frida_arch((D.S['dev'] or {}).get('abi', ''))


def server_state():
    ver = ' '.join(D.adbq('shell', '/data/local/tmp/frida-server', '--version')).strip()
    if not re.match(r'^\d+\.\d+\.\d+', ver):
        ver = ''
    pid = ' '.join(D.root_cmd('pidof frida-server', quiet=True)).strip()
    return {'version': ver, 'running': bool(re.match(r'^\d+', pid)), 'arch': remote_arch()}


def set_server_arch(arch, version):
    """Giữ mỗi bản ở /data/local/tmp/frida-server-<arch>, symlink /data/local/tmp/frida-server sang bản cần dùng."""
    from .app import frida_arch
    remote = '/data/local/tmp/frida-server-' + arch
    missing = 'No such file' in ''.join(D.adbq('shell', 'ls', remote))
    if not missing:
        # Bản cũ trên máy ảo (vd 17.31.0) mà frida trên host đã lên 17.31.1 -> xoá để đẩy bản khớp
        old = ' '.join(D.adbq('shell', remote, '--version')).strip()
        if old != version:
            C.info('frida-server-%s trên máy ảo là bản %r, cần %s -> tải + đẩy bản mới' % (arch, old, version))
            D.root_cmd('pkill -f frida-server')
            D.root_cmd('rm -f ' + remote)
            missing = True
    if missing:
        dev_arch = frida_arch((D.S['dev'] or {}).get('abi', ''))
        plain = not ''.join(D.adbq('shell', 'readlink', '/data/local/tmp/frida-server')).strip()
        cur_ver = ' '.join(D.adbq('shell', '/data/local/tmp/frida-server', '--version')).strip()
        if plain and arch == dev_arch and remote_arch() == arch and cur_ver == version:
            C.info('Giữ lại frida-server %s đã có sẵn trên máy ảo' % arch)
            D.root_cmd('mv /data/local/tmp/frida-server ' + remote)
        else:
            b = server_file(version, arch)
            if not b:
                C.wait_user('Tải frida-server-%s-android-%s.xz (github.com/frida/frida/releases), giải nén vào '
                            'tools/frida/ với tên frida-server-%s-android-%s' % (version, arch, version, arch))
                b = server_file(version, arch)
                if not b:
                    return False
            D.adb('push', b, remote, timeout=600)
    D.root_cmd('chmod 755 ' + remote)
    D.root_cmd('ln -sf %s /data/local/tmp/frida-server' % remote)
    return True


def start_server():
    if D.S['root'] == 'magisk':
        args = D._base() + ['shell', 'su -c "/data/local/tmp/frida-server -D"']
        C.show_cmd('adb shell su -c "/data/local/tmp/frida-server -D" &   (chạy nền)')
    else:
        args = D._base() + ['shell', '/data/local/tmp/frida-server -D']
        C.show_cmd('adb shell /data/local/tmp/frida-server -D &   (chạy nền)')
    subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                     start_new_session=True)
    C.countdown('Đợi frida-server khởi động', 3)


def frida_ps_ok():
    out = C.run([venv_bin('frida-ps'), '-D', D.S['serial']], display='frida-ps -D %s' % D.S['serial'], timeout=60)
    return bool(re.search(r'PID\s+Name', '\n'.join(out)))


# ------------------------------------------------------------------ script hook
HTTPTOOLKIT_FILES = ['config.js', 'native-tls-hook.js', 'android/android-system-certificate-injection.js',
                     'android/android-certificate-unpinning.js', 'android/android-certificate-unpinning-fallback.js']


def hooks_dir():
    d = os.path.join(C.TOOLS, 'hooks')
    os.makedirs(d, exist_ok=True)
    return d


def update_hook_sources(force=False):
    d = hooks_dir()
    good = True
    nv = os.path.join(d, 'nviso-disable-flutter-tls.js')
    if force or not os.path.exists(nv):
        good = C.download(C.CFG['Urls']['NvisoFlutter'], nv) and good
    for f in HTTPTOOLKIT_FILES:
        local = os.path.join(d, 'httptoolkit', f)
        if force or not os.path.exists(local):
            good = C.download(C.CFG['Urls']['HttpToolkitBase'] + f, local) and good
    return good


def extra_patterns_file():
    return os.path.join(C.ROOT, 'hooks', 'flutter', 'extra-patterns.json')


def merge_patterns(js, extra):
    """Chèn pattern trong hooks/flutter/extra-patterns.json vào cuối mảng tương ứng của script NVISO."""
    added = 0
    start = js.find('"android"')
    if start < 0 or not extra or not extra.get('android'):
        return js, 0
    for arch, pats in extra['android'].items():
        m = re.compile(r'"%s"\s*:\s*\[' % re.escape(arch)).search(js, start)
        if not m:
            C.warn("Không thấy mảng '%s' trong script NVISO" % arch)
            continue
        i, depth = m.end(), 1
        while i < len(js) and depth:
            if js[i] == '[':
                depth += 1
            elif js[i] == ']':
                depth -= 1
            i += 1
        close = i - 1
        ins = ''
        for p in pats:
            if '"%s"' % p['pattern'] in js:
                continue
            note = str(p.get('note', '')).replace('\n', ' ')
            ins += '\n                { pattern: "%s", retval: %d }, // TheMythOf_Mobile: %s' % (p['pattern'], int(p.get('retval', 0)), note)
            added += 1
        if not ins:
            continue
        before = js[:close].rstrip()
        if not (before.endswith(',') or before.endswith('[')):
            ins = ',' + ins
        js = before + ins + '\n            ' + js[close:]
    return js, added


def flutter_hook():
    nv = os.path.join(hooks_dir(), 'nviso-disable-flutter-tls.js')
    if not os.path.exists(nv):
        update_hook_sources()
    if not os.path.exists(nv):
        return None
    extra = None
    if os.path.exists(extra_patterns_file()):
        with open(extra_patterns_file(), encoding='utf-8-sig') as f:
            extra = json.load(f)
    js, n = merge_patterns(open(nv, encoding='utf-8', errors='replace').read(), extra)
    out = os.path.join(hooks_dir(), 'flutter-tls.patched.js')
    C.write_lf(out, "console.log('[+] TheMythOf_Mobile: them %d pattern tu hooks/flutter/extra-patterns.json');\n" % n + js)
    return out


def android_hooks(cert):
    d = os.path.join(hooks_dir(), 'httptoolkit')
    if not os.path.exists(os.path.join(d, 'config.js')):
        update_hook_sources()
    src = os.path.join(d, 'config.js')
    if not os.path.exists(src):
        return []
    txt = open(src, encoding='utf-8', errors='replace').read()
    a = txt.find('const CERT_PEM = `')
    if a >= 0:
        b = txt.find('`;', a + 18)
        txt = txt[:a] + 'const CERT_PEM = `' + cert['pem_text'].strip() + '`;' + txt[b + 2:]
    else:
        C.warn('config.js của HTTP Toolkit đã đổi định dạng: không chèn được CERT_PEM')
    txt = re.sub(r"const PROXY_HOST = '[^']*';", "const PROXY_HOST = '%s';" % C.CFG['ProxyHostFromDevice'], txt)
    txt = re.sub(r'const PROXY_PORT = \d+;', 'const PROXY_PORT = %d;' % int(C.CFG['ProxyPort']), txt)
    gen = os.path.join(d, 'config.generated.js')
    C.write_lf(gen, txt)
    res = [gen]
    for f in HTTPTOOLKIT_FILES[1:]:
        p = os.path.join(d, f)
        if os.path.exists(p):
            res.append(p)
    return res


def hook_scripts(prof, cert):
    res = []
    if prof['Hook'] == 'flutter':
        f = flutter_hook()
        if f:
            res.append(f)
        if C.CFG.get('FlutterAlsoJavaHooks'):
            res += android_hooks(cert)
    else:
        res += android_hooks(cert)
    custom = os.path.join(C.ROOT, 'hooks', 'custom')
    for d in (custom, os.path.join(custom, prof['Package'])):
        if os.path.isdir(d):
            res += [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith('.js')]
    return res


# ------------------------------------------------------------------ chạy hook
TERMINALS = [
    ('x-terminal-emulator', ['-e']), ('gnome-terminal', ['--']), ('konsole', ['-e']),
    ('xfce4-terminal', ['-x']), ('kitty', []), ('alacritty', ['-e']), ('tilix', ['-e']), ('xterm', ['-e']),
]


def stop_old_hook():
    pid = C.sget('HookPid')
    if not pid:
        return
    try:
        os.kill(int(pid), signal.SIGTERM)
        C.info('Dừng frida cũ (pid %s)' % pid)
        time.sleep(1)
    except (ProcessLookupError, PermissionError, ValueError):
        pass
    C.sset('HookPid', None)


def open_log_window(log):
    if not C.CFG.get('HookTerminal') or not (os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY')):
        return False
    for name, flag in TERMINALS:
        exe = C.which(name)
        if exe:
            subprocess.Popen([exe] + flag + ['bash', '-c', 'echo "== log frida: %s"; tail -n +1 -f %s' % (log, log)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            return True
    return False


def start_hook(prof, scripts, attach=False):
    """Frida chạy nền (-q -t inf = không prompt, chạy mãi), ghi log ra logs/frida-*.log.
    Lệnh cũng lưu thành logs/hook-<package>.sh để tự chạy lại bằng tay."""
    stop_old_hook()
    pkg = prof['Package']
    log = os.path.join(C.LOGS, 'frida-%s-%s.log' % (pkg, time.strftime('%H%M%S')))
    mode = ['-n', pkg] if attach else ['-f', pkg]
    args = [venv_bin('frida'), '-D', D.S['serial']] + mode
    for s in scripts:
        args += ['-l', s]
    args += ['-q', '-t', 'inf', '-o', log]
    runner = os.path.join(C.LOGS, 'hook-%s.sh' % pkg)
    C.write_lf(runner, '#!/usr/bin/env bash\n# Chạy lại hook bằng tay (bỏ "-q -t inf" nếu muốn có prompt frida)\n%s\n' % C.fmt(args))
    os.chmod(runner, 0o755)
    C.show_cmd('frida -D %s %s %s %s -q -t inf -o logs/%s' % (D.S['serial'], mode[0], pkg,
               ' '.join('-l ' + os.path.basename(s) for s in scripts), os.path.basename(log)))
    C.info('Lệnh đầy đủ lưu ở: ' + runner)
    if attach:
        C.info('Chế độ attach: mở app trước rồi Frida bám vào tiến trình đang chạy.')
        from .app import start_normally
        start_normally(pkg)
        time.sleep(1)
    else:
        D.adb('shell', 'am', 'force-stop', pkg)
    with open(os.devnull, 'rb') as devnull:
        p = subprocess.Popen(args, stdin=devnull, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
    C.sset('HookPid', p.pid)
    if open_log_window(log):
        C.info('Đã mở cửa sổ terminal hiện log frida.')
    else:
        C.info('Xem log frida trực tiếp: tail -f ' + os.path.relpath(log, C.ROOT))
    return log


def read_log(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return ''


def watch_log(log, kind):
    """Đọc log frida để biết hook có thành công không."""
    sec = int(C.CFG['HookWaitSec'])
    C.info('Đang đọc log frida (%ss): %s' % (sec, os.path.relpath(log, C.ROOT)))
    end = time.time() + sec
    warned = False
    while time.time() < end:
        t = read_log(log)
        if re.search(r'is for EM_|UnsatisfiedLinkError|has unexpected e_machine', t):
            C.bad('App crash do lệch kiến trúc: tiến trình chạy khác kiến trúc với thư viện của app')
            return 'archmismatch'
        if re.search(r'unable to find process with name|Failed to attach', t):
            C.bad('Không attach được vào tiến trình (app chưa chạy hoặc đã thoát)')
            return 'noprocess'
        if re.search(r'Failed to spawn|unable to (find|connect)|need Gadget|server terminated|Process crashed|Process terminated', t):
            C.bad('Frida báo lỗi khi spawn/attach (xem log frida)')
            return 'error'
        if kind == 'flutter':
            if 'ssl_verify_peer_cert has been patched' in t:
                C.ok('Flutter: ssl_verify_peer_cert has been patched')
                return 'patched'
            if 'could not be located' in t:
                C.bad('Flutter: libflutter.so có, nhưng không pattern nào khớp ssl_verify_peer_cert')
                return 'nopattern'
            if not warned and 'Flutter library not found' in t:
                C.warn('Chưa thấy libflutter.so (app chưa nạp Flutter, hoặc không phải Flutter)')
                warned = True
        elif 'Certificate unpinning completed' in t:
            C.ok('Android: unpinning đã nạp xong')
            return 'patched'
        for _ in range(8):
            C.status('Đợi Frida nạp script vào app  còn %ds' % max(0, int(end - time.time())))
            time.sleep(0.25)
    C.clear_status()
    C.warn('Hết thời gian chờ mà log chưa có kết quả. Xem trực tiếp log frida.')
    return 'timeout'
