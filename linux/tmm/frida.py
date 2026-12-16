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


def diag():
    """Chẩn đoán frida trong venv khi `frida --version` không ra version. kind:
    ok | novenv | brokenvenv (python của venv không chạy) | nofrida | importerror (có frida nhưng import lỗi)
    | launcher (import được nhưng script bin/frida hỏng: hay gặp khi chép / đổi tên thư mục toolkit, dòng #!
    vẫn trỏ python ở đường dẫn cũ)."""
    r = {'kind': 'ok', 'version': None, 'error': '', 'pyver': ''}
    py = venv_bin('python')
    if not os.path.exists(py):
        r['kind'] = 'novenv'
        if os.path.lexists(py) or os.path.exists(os.path.join(VENV, 'pyvenv.cfg')):
            r['kind'], r['error'] = 'brokenvenv', 'bin/python không chạy'
        return r
    o = C.run([py, '-c', 'import sys; print("TMM_PY=%d.%d.%d" % sys.version_info[:3]); import frida; '
               'print("TMM_FRIDA=" + frida.__version__)'], quiet=True, timeout=60)
    pyl = [l for l in o if l.startswith('TMM_PY=')]
    fr = [l for l in o if l.startswith('TMM_FRIDA=')]
    errs = [l for l in o if l.strip() and not l.startswith('TMM_') and not re.match(r'^\s*\^+\s*$', l)]
    r['error'] = errs[-1] if errs else ''
    if not pyl:
        r['kind'] = 'brokenvenv'
        return r
    r['pyver'] = pyl[0].split('TMM_PY=')[1].strip()
    if not fr:
        r['kind'] = 'nofrida' if re.search(r"No module named '?frida'?", ' '.join(o)) else 'importerror'
        return r
    r['version'] = fr[0].split('TMM_FRIDA=')[1].strip()
    r['error'] = ''
    exe = venv_bin('frida')
    if not os.path.exists(exe):
        r['kind'], r['error'] = 'launcher', 'không có bin/frida trong venv'
        return r
    v = C.run([exe, '--version'], quiet=True, timeout=60)
    if not any(re.match(r'^\s*\d+\.\d+\.\d+', l) for l in v):
        r['kind'] = 'launcher'
        r['error'] = ([l for l in v if l.strip()] or [''])[-1]
    return r


def diag_text(d):
    d = dict(d)
    e = (d.get('error') or '').splitlines()[0] if d.get('error') else ''
    d['error'] = e if len(e) <= 160 else e[:160] + '...'
    return {
        'novenv': 'Chưa có tools/venv-linux',
        'brokenvenv': 'Python trong tools/venv-linux không chạy (%s): Python hệ thống đã đổi bản hoặc gỡ' % d['error'],
        'nofrida': 'tools/venv-linux chưa cài frida',
        'importerror': 'Có frida nhưng import lỗi: %s' % d['error'],
        'launcher': 'frida %s cài rồi nhưng bin/frida không chạy (%s). Hay gặp khi chép / đổi tên thư mục toolkit'
                    % (d['version'], d['error']),
    }.get(d['kind'], '')


def diag_fix_hint(d):
    return {
        'launcher': 'Script sẽ cài lại frida-tools để tạo lại bin/frida (không tải lại frida)',
        'brokenvenv': 'Script sẽ xoá tools/venv-linux rồi tạo lại',
        'importerror': 'Script sẽ tải lại frida (bỏ cache pip)',
    }.get(d['kind'], 'Script sẽ tạo venv và pip install frida frida-tools')


def _make_venv():
    C.info('Tạo môi trường Python riêng cho toolkit (tools/venv-linux) để không đụng Python hệ thống')
    C.run([sys.executable, '-m', 'venv', VENV], display='python3 -m venv tools/venv-linux', timeout=300, status_msg='Tạo Python venv')


def install_venv():
    import shutil
    pip = 'tools/venv-linux/bin/python -m pip install'
    d = diag()
    if d['kind'] == 'brokenvenv':
        C.warn(diag_text(d))
        C.info('Xoá tools/venv-linux cũ rồi tạo lại (chỉ là môi trường Python của toolkit).')
        shutil.rmtree(VENV, ignore_errors=True)
    if not os.path.exists(venv_bin('python')):
        _make_venv()
    if not os.path.exists(venv_bin('python')):
        C.bad('Tạo venv thất bại')
        return False
    py = venv_bin('python')
    spec = 'frida==%s' % C.CFG['FridaVersion'] if C.CFG.get('FridaVersion') else 'frida'
    d = diag()
    if d['kind'] in ('novenv', 'nofrida') or (C.CFG.get('FridaVersion') and d['version'] and d['version'] != C.CFG['FridaVersion']):
        C.run([py, '-m', 'pip', 'install', '--upgrade', 'pip'], display=pip + ' --upgrade pip', timeout=600, status_msg='Cập nhật pip')
        out = C.run([py, '-m', 'pip', 'install', '--upgrade', spec, 'frida-tools'], display='%s --upgrade %s frida-tools' % (pip, spec),
                    timeout=1200, status_msg='Tải + cài frida, frida-tools (pip)')
        for l in out[-3:]:
            C.say('       ' + l, 'dgray')
        d = diag()
    if d['kind'] == 'launcher':
        C.warn(diag_text(d))
        C.info('Cài lại frida-tools để tạo lại bin/frida, bin/frida-ps trỏ đúng thư mục hiện tại:')
        C.run([py, '-m', 'pip', 'install', '--force-reinstall', '--no-deps', 'frida-tools'],
              display=pip + ' --force-reinstall --no-deps frida-tools', timeout=600, status_msg='Tạo lại bin/frida')
        d = diag()
    if d['kind'] == 'importerror':
        C.warn(diag_text(d))
        C.info('Tải lại frida (bỏ cache pip) phòng trường hợp file _frida bị hỏng:')
        C.run([py, '-m', 'pip', 'install', '--force-reinstall', '--no-cache-dir', spec, 'frida-tools'],
              display='%s --force-reinstall --no-cache-dir %s frida-tools' % (pip, spec), timeout=1200, status_msg='Tải lại frida')
        d = diag()
    if d['kind'] not in ('ok', 'novenv') and C.confirm('Vẫn chưa được. Xoá hẳn tools/venv-linux và cài lại từ đầu?'):
        shutil.rmtree(VENV, ignore_errors=True)
        _make_venv()
        if os.path.exists(py):
            C.run([py, '-m', 'pip', 'install', '--upgrade', 'pip'], display=pip + ' --upgrade pip', timeout=600, status_msg='Cập nhật pip')
            C.run([py, '-m', 'pip', 'install', '--no-cache-dir', spec, 'frida-tools'], display='%s --no-cache-dir %s frida-tools' % (pip, spec),
                  timeout=1200, status_msg='Tải + cài frida, frida-tools (pip)')
        d = diag()
    if d['kind'] == 'ok':
        C.ok('frida %s chạy được (Python %s)' % (d['version'], d['pyver']))
        return True
    C.bad(diag_text(d))
    if d['kind'] == 'importerror':
        C.hint('Python của venv: %s. Frida chưa có bản cho Python quá mới thì cài python3.12 rồi xoá tools/venv-linux.' % d['pyver'])
    return False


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


# ------------------------------------------------------------------ đồng nhất frida hai bên
# Kiểm kê mọi frida-server trên máy ảo trong MỘT lần chạy root: từng file (version + sha256), symlink, và
# từng tiến trình đang chạy (file nào sinh ra nó). Version của file xác định bằng sha256 so với file ở
# tools/frida trên máy tính (chắc chắn, kể cả bản arm64 không chạy được --version từ shell), không có thì
# dùng --version. Như vậy bắt được cả trường hợp file đã thay mà tiến trình cũ vẫn chạy.
INV_LINES = [
    'for f in /data/local/tmp/frida-server* /data/local/tmp/fs[0-9]*; do',
    '  [ -e "$f" ] || [ -L "$f" ] || continue',
    '  if [ -L "$f" ]; then echo "LINK|$f|$(readlink "$f")"; continue; fi',
    '  v=$("$f" --version 2>/dev/null | head -n 1)',
    '  h=$(sha256sum "$f" 2>/dev/null | cut -d " " -f 1)',
    '  echo "FILE|$f|$v|$h"',
    'done',
    'for d in /proc/[0-9]*; do',
    "  c=$(tr '\\000' ' ' < $d/cmdline 2>/dev/null)",
    '  case "$c" in */data/local/tmp/frida-server*|*/data/local/tmp/fs[0-9]*) ;; *) continue ;; esac',
    '  case "$c" in *tmm_fridainv*|su\\ *|sh\\ *) continue ;; esac',
    '  echo "PROC|${d#/proc/}|$(readlink $d/exe 2>/dev/null)|$c"',
    'done',
    'echo TMM_INV_END',
]


def host_hashes():
    """sha256 -> version của các frida-server đã tải về tools/frida."""
    import hashlib
    m = {}
    d = os.path.join(C.TOOLS, 'frida')
    if not os.path.isdir(d):
        return m
    for n in os.listdir(d):
        mm = re.match(r'^frida-server-(\d+\.\d+\.\d+)-android-(\S+)$', n)
        if not mm or n.endswith('.xz'):
            continue
        with open(os.path.join(d, n), 'rb') as f:
            m[hashlib.sha256(f.read()).hexdigest()] = mm.group(1)
    return m


def inventory():
    out = D.root_script('fridainv', INV_LINES, quiet=True)
    hashes = host_hashes()
    files, links, procs = [], {}, []
    for l in out:
        p = l.strip().split('|')
        if p[0] == 'FILE' and len(p) >= 2:
            v = ''
            if len(p) >= 3:
                mv = re.match(r'^\s*(\d+\.\d+\.\d+)', p[2])
                v = mv.group(1) if mv else ''
            h = p[3].strip().lower() if len(p) >= 4 else ''
            src = 'chạy --version'
            if h and h in hashes:
                v, src = hashes[h], 'sha256 khớp file trên máy tính'
            elif not v:
                src = 'không đọc được version'
            files.append({'path': p[1], 'version': v, 'hash': h, 'source': src})
        elif p[0] == 'LINK' and len(p) >= 3:
            t = p[2].strip()
            links[p[1]] = t if t.startswith('/') else '/data/local/tmp/' + t
        elif p[0] == 'PROC' and len(p) >= 4:
            exe = p[2].strip()
            deleted = '(deleted)' in exe
            b = re.sub(r'\s*\(deleted\)$', '', exe)
            if not b.startswith('/data/local/tmp/'):
                # chạy qua lớp dịch ARM: exe là trình dịch, file thật là tham số đầu của dòng lệnh
                b = next((t for t in p[3].split() if t.startswith('/data/local/tmp/')), '')
                b = links.get(b, b)
            procs.append({'pid': p[1], 'bin': b, 'deleted': deleted, 'version': '', 'cmd': p[3].strip()})
    for pr in procs:
        f = next((x for x in files if x['path'] == pr['bin']), None)
        if f and not pr['deleted']:
            pr['version'] = f['version']
    return {'files': files, 'links': links, 'procs': procs, 'ok': any('TMM_INV_END' in l for l in out)}


def show_inventory(inv, want):
    C.say('     máy tính : frida %s (tools/venv-linux)' % want, 'dgray')
    if not inv['files'] and not inv['procs']:
        C.say('     máy ảo   : chưa có frida-server nào trong /data/local/tmp', 'dgray')
    for f in inv['files']:
        ok = f['version'] == want
        C.say('     máy ảo   : %-40s %-9s %s (%s)' % (f['path'], f['version'] or '?', 'KHỚP' if ok else 'LỆCH', f['source']),
              'dgray' if ok else 'yellow')
    for k, v in inv['links'].items():
        C.say('     máy ảo   : %s -> %s' % (k, v), 'dgray')
    for p in inv['procs']:
        ok = p['version'] == want
        tag = 'LỆCH (file đã bị xoá/thay, tiến trình cũ vẫn chạy)' if p['deleted'] else ('KHỚP' if ok else 'LỆCH')
        C.say('     đang chạy: pid %-6s %-33s %-9s %s' % (p['pid'], p['bin'], p['version'] or '?', tag), 'dgray' if ok else 'yellow')


def mismatch(inv, want, arch):
    """Chuỗi lỗi đầu tiên khiến hai bên chưa đồng nhất, rỗng = khớp."""
    if not inv['ok']:
        return 'Không kiểm kê được frida-server trên máy ảo (chưa có root?)'
    target = '/data/local/tmp/frida-server-' + arch
    tf = next((f for f in inv['files'] if f['path'] == target), None)
    if not tf:
        return 'Chưa có %s trên máy ảo' % target
    if tf['version'] != want:
        return 'frida-server-%s trên máy ảo là bản %s, máy tính là frida %s' % (arch, tf['version'] or 'không rõ', want)
    if inv['links'].get('/data/local/tmp/frida-server') != target:
        return '/data/local/tmp/frida-server chưa trỏ tới frida-server-' + arch
    bad = next((p for p in inv['procs'] if p['version'] != want), None)
    if bad:
        if bad['deleted']:
            return 'Tiến trình frida-server cũ (pid %s) vẫn chạy dù file đã bị thay' % bad['pid']
        return 'Đang chạy frida-server bản %s (pid %s, %s), máy tính là frida %s' % (bad['version'] or 'không rõ', bad['pid'], bad['bin'], want)
    old = next((f for f in inv['files'] if f['version'] != want), None)
    if old:
        return 'Còn file frida-server cũ: %s (bản %s)' % (old['path'], old['version'] or 'không rõ')
    if not any(p['bin'] == target for p in inv['procs']):
        return 'frida-server %s (%s) chưa chạy' % (want, arch)
    return ''


def sync_server(arch, version, start=True, remove_random=False):
    """Đưa máy ảo về đúng MỘT bản frida-server = frida trên máy tính: dừng mọi tiến trình frida-server, xoá
    mọi file lệch version (cả bản tên ngẫu nhiên fsNNNNN của chế độ chạy nhanh), đẩy bản đúng nếu thiếu,
    trỏ symlink. Trả về True nếu file + symlink đã đúng."""
    if not version or not arch:
        C.bad('Chưa biết version frida trên máy tính / kiến trúc cần dùng: không đồng nhất được.')
        return False
    inv = inventory()
    if not inv['ok']:
        C.bad('Không kiểm kê được frida-server trên máy ảo (cần root).')
        return False
    target = '/data/local/tmp/frida-server-' + arch
    pids = [p['pid'] for p in inv['procs']]
    if pids:
        C.info('Dừng frida-server đang chạy (pid %s)' % ', '.join(pids))
        D.root_cmd('kill -9 %s 2>/dev/null; pkill -f /data/local/tmp/frida-server' % ' '.join(pids))
        C.wait_until('Đợi frida-server cũ dừng hẳn', lambda: not inventory()['procs'], 15, 1)
    rm = [f['path'] for f in inv['files']
          if f['version'] != version or (remove_random and re.search(r'/fs\d+$', f['path'])) or f['path'] == '/data/local/tmp/frida-server']
    if rm:
        C.info('Xoá frida-server lệch version / bản tên ngẫu nhiên cũ trên máy ảo: ' + ', '.join(rm))
        D.root_cmd('rm -f ' + ' '.join(rm))
    if not any(f['path'] == target and f['version'] == version for f in inv['files']):
        b = server_file(version, arch)
        if not b:
            C.wait_user('Tải frida-server-%s-android-%s.xz (github.com/frida/frida/releases), giải nén vào '
                        'tools/frida/ với tên frida-server-%s-android-%s' % (version, arch, version, arch))
            b = server_file(version, arch)
            if not b:
                return False
        D.adb('push', b, target, timeout=600, display='adb push tools/frida/%s %s' % (os.path.basename(b), target),
              status='Đẩy frida-server %s (%s, %s) lên máy ảo' % (version, arch, C.fmt_size(os.path.getsize(b))))
    D.root_cmd('chmod 755 %s; ln -sf %s /data/local/tmp/frida-server' % (target, target))
    if start:
        start_server()
    return True


def set_server_arch(arch, version):
    """Giữ tên cũ cho chỗ khác gọi (đổi kiến trúc khi app crash...): giờ là đồng nhất đầy đủ, không chạy."""
    return sync_server(arch, version, start=False)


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
