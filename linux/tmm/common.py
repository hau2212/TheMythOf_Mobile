"""common.py - cấu hình, trạng thái, log, in lệnh, chạy lệnh ngoài, hỏi người dùng, tải file, report."""
import datetime
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS = os.path.join(ROOT, 'tools')
LOGS = os.path.join(ROOT, 'logs')
WORK = os.path.join(ROOT, 'work')
PROFILES = os.path.join(ROOT, 'profiles')
STATE_FILE = os.path.join(ROOT, 'state.json')
CONFIG_FILE = os.path.join(ROOT, 'config.json')
for _d in (TOOLS, LOGS, WORK, PROFILES):
    os.makedirs(_d, exist_ok=True)


class Quit(Exception):
    """Người dùng chọn q."""


class Skip(Exception):
    """Bỏ qua giai đoạn hiện tại."""


# ------------------------------------------------------------------ cấu hình
DEFAULT_CONFIG = {
    'ProxyHostFromDevice': '10.0.2.2',
    'BurpHost': '127.0.0.1',
    'ProxyPort': 8080,
    'FridaVersion': '',
    'BlockQuic': True,
    'BlockIPv6': True,
    'HookWaitSec': 90,
    'TrafficWaitSec': 90,
    'FlutterAlsoJavaHooks': False,
    # --- chỉ dùng trên Linux
    'SdkRoot': '',                # '' = $ANDROID_HOME hoặc ~/Android/Sdk (chỗ Android Studio mặc định)
    'AvdApi': 33,
    'AvdTag': 'google_apis',      # google_apis | google_apis_playstore | default
    'AvdDevice': 'pixel_5',
    'AvdRamMb': 4096,
    'AvdDataSize': '8G',
    'EmulatorArgs': ['-no-boot-anim', '-netdelay', 'none', '-netspeed', 'full'],
    'HookTerminal': True,         # mở cửa sổ terminal tail -f log frida nếu có màn hình
    'CmdlineToolsFallback': '14742923',
    'Urls': {
        'SdkRepo': 'https://dl.google.com/android/repository/repository2-3.xml',
        'SdkBase': 'https://dl.google.com/android/repository/',
        'RootAVD': 'https://gitlab.com/newbit/rootAVD/-/archive/master/rootAVD-master.zip',
        'FridaRelease': 'https://github.com/frida/frida/releases/download',
        'NvisoFlutter': 'https://raw.githubusercontent.com/NVISOsecurity/disable-flutter-tls-verification/main/disable-flutter-tls.js',
        'HttpToolkitBase': 'https://raw.githubusercontent.com/httptoolkit/frida-interception-and-unpinning/main/',
    },
}

CFG = {}


def load_config():
    CFG.clear()
    CFG.update(json.loads(json.dumps(DEFAULT_CONFIG)))
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, encoding='utf-8-sig') as f:
                user = json.load(f)
            for k, v in user.items():
                if k == 'Urls' and isinstance(v, dict):
                    CFG['Urls'].update(v)
                else:
                    CFG[k] = v
        except Exception as e:  # noqa: BLE001
            warn('config.json lỗi cú pháp, dùng cấu hình mặc định: %s' % e)
    return CFG


# ------------------------------------------------------------------ trạng thái
STATE = {}


def load_state():
    STATE.clear()
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, encoding='utf-8') as f:
                STATE.update(json.load(f))
        except Exception:  # noqa: BLE001
            pass


def sget(name, default=None):
    return STATE.get(name, default)


def sset(name, value):
    STATE[name] = value
    with open(STATE_FILE, 'w', encoding='utf-8') as f:
        json.dump(STATE, f, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ log + hiển thị
LOG_FILE = os.path.join(LOGS, 'session-%s.log' % datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
CUR_STAGE = ['main']
STAGE_CMDS = {}
REPORT = []

_COLORS = {'gray': '0;37', 'green': '0;32', 'red': '0;31', 'cyan': '0;36', 'yellow': '0;33',
           'white': '1;37', 'dgray': '0;90', 'dyellow': '0;33', 'magenta': '0;35', 'dcyan': '0;36'}
_USE_COLOR = sys.stdout.isatty() and os.environ.get('NO_COLOR') is None


def log(text):
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(text + '\n')
    except OSError:
        pass


SILENT = [False]


def say(msg='', color='gray'):
    if _ST['shown']:
        clear_status()   # xoá dòng trạng thái đang vẽ dở trước khi in dòng mới
    if SILENT[0]:
        log(msg)
        return
    if _USE_COLOR and color in _COLORS:
        print('\033[%sm%s\033[0m' % (_COLORS[color], msg), flush=True)
    else:
        print(msg, flush=True)
    log(msg)


def ok(m):
    say('  [ OK ] ' + m, 'green')


def bad(m):
    say('  [FAIL] ' + m, 'red')


def info(m):
    say('  [ .. ] ' + m, 'cyan')


def warn(m):
    say('  [ !! ] ' + m, 'yellow')


def hint(m):
    say('         -> ' + m, 'dyellow')


def title(m):
    say()
    say('=' * 72, 'white')
    say('  ' + m, 'white')
    say('=' * 72, 'white')


def show_cmd(cmd):
    """In lệnh ra màn hình (để học) và ghi lại theo giai đoạn (để xuất report)."""
    say('     $ ' + cmd, 'dgray')
    STAGE_CMDS.setdefault(CUR_STAGE[0], []).append(cmd)


def fmt(args):
    return ' '.join(shlex.quote(str(a)) for a in args)


# ------------------------------------------------------------------ trạng thái đang chạy (tải / chờ / lệnh lâu)
# Mỗi việc mất hơn vài giây đều hiện 1 dòng trạng thái tự cập nhật: thanh % khi biết tổng (tải, giải nén,
# sdkmanager), còn không thì vòng quay + thời gian đã chờ. Không phải terminal (output bị chuyển hướng)
# thì in 1 dòng mỗi 15 giây thay vì vẽ lại dòng.
_SPIN = '|/-\\'
_ST = {'i': 0, 'shown': False, 'plain': 0.0}
WAIT_NOTE = ['']


def live_console():
    return not SILENT[0] and sys.stdout.isatty()


def fmt_size(b):
    b = float(b)
    for unit, n in (('GB', 1 << 30), ('MB', 1 << 20), ('KB', 1 << 10)):
        if b >= n:
            return ('%.2f %s' if unit == 'GB' else '%.1f %s' if unit == 'MB' else '%.0f %s') % (b / n, unit)
    return '%d B' % b


def fmt_elapsed(sec):
    s = int(max(0, sec))
    if s >= 3600:
        return '%d:%02d:%02d' % (s // 3600, s % 3600 // 60, s % 60)
    return '%02d:%02d' % (s // 60, s % 60)


def _bar(pct, width=24):
    n = int(round(max(0, min(100, pct)) * width / 100))
    return '[' + '#' * n + '.' * (width - n) + ']'


def status(text, pct=None):
    """Vẽ lại dòng trạng thái. pct=None: không biết tổng, dùng vòng quay."""
    if pct is not None:
        head = '%s %3d%%' % (_bar(pct), int(pct))
    else:
        _ST['i'] = (_ST['i'] + 1) % 4
        head = '[ %s ]' % _SPIN[_ST['i']]
    line = '  %s %s' % (head, text)
    if live_console():
        w = max(40, shutil.get_terminal_size((100, 20)).columns - 1)
        line = line[:w].ljust(w)
        sys.stdout.write('\r' + ('\033[0;36m%s\033[0m' % line if _USE_COLOR else line))
        sys.stdout.flush()
        _ST['shown'] = True
    elif not SILENT[0] and time.time() - _ST['plain'] >= 15:
        print(line, flush=True)
        _ST['plain'] = time.time()


def clear_status():
    if _ST['shown'] and live_console():
        w = max(40, shutil.get_terminal_size((100, 20)).columns - 1)
        sys.stdout.write('\r' + ' ' * w + '\r')
        sys.stdout.flush()
    _ST['shown'] = False
    _ST['plain'] = 0.0


def wait_until(message, check, timeout=180, interval=3):
    """Gọi check() mỗi interval giây tới khi trả True; vòng quay cập nhật 4 lần/giây.
    Trong check() có thể đặt WAIT_NOTE[0] = '...' để ghi rõ đang chờ gì."""
    WAIT_NOTE[0] = ''
    start = time.time()
    nxt = start
    done = False
    while True:
        now = time.time()
        if now >= nxt:
            if check():
                done = True
                break
            nxt = time.time() + interval
        el = time.time() - start
        if el >= timeout:
            break
        note = ' - ' + WAIT_NOTE[0] if WAIT_NOTE[0] else ''
        status('%s%s  %s / tối đa %s' % (message, note, fmt_elapsed(el), fmt_elapsed(timeout)))
        time.sleep(0.25)
    clear_status()
    log('     (%s: %s sau %s)' % (message, 'xong' if done else 'hết giờ', fmt_elapsed(time.time() - start)))
    return done


def countdown(message, sec):
    end = time.time() + sec
    while time.time() < end:
        left = end - time.time()
        status('%s  còn %ds' % (message, int(left + 0.99)), (1 - left / sec) * 100)
        time.sleep(0.25)
    clear_status()


def run_status(args, message, display=None, env=None, input_text=None, timeout=3600, cwd=None, pct_rx=None):
    """Như run() nhưng hiện dòng trạng thái trong lúc lệnh chạy. pct_rx: regex bắt % (nhóm 1) và tên việc
    (nhóm 2, tuỳ chọn) từ output, vd thanh tiến độ của sdkmanager."""
    import re as _re
    import threading
    args = [str(a) for a in args]
    show_cmd(display or fmt([os.path.basename(args[0])] + args[1:]))
    full_env = None
    if env:
        full_env = dict(os.environ)
        full_env.update(env)
    buf = []
    try:
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                             env=full_env, cwd=cwd)
    except FileNotFoundError:
        LAST_EXIT[0] = 127
        return ['không tìm thấy chương trình: %s' % args[0]]

    def pump():
        if input_text is not None:
            try:
                p.stdin.write(input_text.encode())
                p.stdin.close()
            except (BrokenPipeError, OSError):
                pass
        while True:
            chunk = p.stdout.read1(4096) if hasattr(p.stdout, 'read1') else p.stdout.read(4096)
            if not chunk:
                break
            buf.append(chunk)
    t = threading.Thread(target=pump, daemon=True)
    t.start()
    start = time.time()
    rx = _re.compile(pct_rx) if pct_rx else None
    pct, what = None, ''
    while p.poll() is None:
        el = time.time() - start
        if el > timeout:
            p.kill()
            break
        if rx:
            tail = b''.join(buf[-8:]).decode('utf-8', 'replace')
            ms = list(rx.finditer(tail))
            if ms:
                pct = float(ms[-1].group(1))
                if ms[-1].lastindex and ms[-1].lastindex >= 2:
                    what = ms[-1].group(2).strip()
        status('%s  %s%s' % (message, fmt_elapsed(el), '  (%s)' % what if what else ''), pct)
        time.sleep(0.3)
    p.wait()
    t.join(5)
    clear_status()
    LAST_EXIT[0] = p.returncode if p.returncode is not None else 124
    out = [l for l in _re.split(r'[\r\n]+', b''.join(buf).decode('utf-8', 'replace')) if l]
    log('     (%s: xong sau %s, exit %s)' % (message, fmt_elapsed(time.time() - start), LAST_EXIT[0]))
    if out:
        log('\n'.join(out[-200:]))
    return out


def run(args, display=None, quiet=False, env=None, input_text=None, timeout=None, cwd=None, status_msg=None):
    """Chạy lệnh ngoài, trả về list dòng output (stdout+stderr). Không ném lỗi khi exit code != 0.
    status_msg: hiện dòng trạng thái (vòng quay + thời gian) trong lúc chờ lệnh chạy."""
    if status_msg and not quiet:
        return run_status(args, status_msg, display=display, env=env, input_text=input_text,
                          timeout=timeout or 3600, cwd=cwd)
    args = [str(a) for a in args]
    if display is None:
        display = fmt([os.path.basename(args[0])] + args[1:])
    if quiet:
        log('     (quiet) ' + display)
    else:
        show_cmd(display)
    full_env = None
    if env:
        full_env = dict(os.environ)
        full_env.update(env)
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, input=input_text,
                           text=True, errors='replace', env=full_env, timeout=timeout, cwd=cwd)
        out = p.stdout.splitlines()
        LAST_EXIT[0] = p.returncode
    except FileNotFoundError:
        out = ['không tìm thấy chương trình: %s' % args[0]]
        LAST_EXIT[0] = 127
    except subprocess.TimeoutExpired:
        out = ['hết thời gian chờ (%ss)' % timeout]
        LAST_EXIT[0] = 124
    if out:
        log('\n'.join(out[:200]))
    return out


def run_live(args, display=None, env=None, cwd=None, input_text=None):
    """Chạy lệnh tương tác: output hiện thẳng ra terminal, người dùng gõ được (vd điều khoản SDK, sudo)."""
    args = [str(a) for a in args]
    show_cmd(display or fmt([os.path.basename(args[0])] + args[1:]))
    full_env = None
    if env:
        full_env = dict(os.environ)
        full_env.update(env)
    try:
        if input_text is not None:
            p = subprocess.run(args, env=full_env, cwd=cwd, input=input_text, text=True)
        else:
            p = subprocess.run(args, env=full_env, cwd=cwd)
        LAST_EXIT[0] = p.returncode
    except FileNotFoundError:
        bad('không tìm thấy chương trình: %s' % args[0])
        LAST_EXIT[0] = 127
    return LAST_EXIT[0]


LAST_EXIT = [0]


def which(name):
    return shutil.which(name)


# ------------------------------------------------------------------ tương tác
OPTS = {'yes': False, 'noninteractive': False}
MANUAL_USED = [False]


def _read(prompt):
    try:
        a = input(prompt)
    except EOFError:
        a = ''
    log('  (user) %r' % a)
    return a


def confirm(question, default=True):
    """Hỏi xin phép làm 1 việc. -y tự đồng ý; -n (noninteractive) dùng mặc định."""
    if OPTS['yes']:
        return True
    if OPTS['noninteractive']:
        return default
    suffix = '[Y/n]' if default else '[y/N]'
    a = _read('  %s %s ' % (question, suffix)).strip().lower()
    if not a:
        return default
    return a.startswith(('y', 'c'))


def ask_yes_no(question, default=False):
    """Hỏi một sự thật (không bị -y tự trả lời)."""
    if OPTS['noninteractive']:
        return default
    suffix = '[Y/n]' if default else '[y/N]'
    a = _read('  %s %s ' % (question, suffix)).strip().lower()
    if not a:
        return default
    return a.startswith(('y', 'c'))


def wait_user(what):
    """Dừng chờ người dùng làm tay. Enter = xong; s = bỏ qua giai đoạn; q = thoát."""
    if OPTS['noninteractive']:
        raise Skip()
    MANUAL_USED[0] = True
    say()
    say('  >>> CẦN BẠN LÀM: ' + what, 'magenta')
    a = _read('  Làm xong bấm [Enter] để kiểm tra lại | s = bỏ qua bước này | q = thoát: ').strip().lower()
    if a == 'q':
        raise Quit()
    if a == 's':
        raise Skip()


def read_choice(prompt, maximum, default=0):
    if OPTS['noninteractive']:
        if default:
            return default
        raise Skip()
    for _ in range(20):
        a = _read('  %s: ' % prompt).strip()
        if not a and default:
            return default
        if a == 'q':
            raise Quit()
        if a.isdigit() and 1 <= int(a) <= maximum:
            return int(a)
        warn('Nhập số từ 1 đến %d (q = thoát)' % maximum)
    raise Skip()


def read_text(prompt, default=''):
    if OPTS['noninteractive']:
        return default
    a = _read('  %s%s: ' % (prompt, ' [%s]' % default if default else '')).strip()
    return a or default


# ------------------------------------------------------------------ sudo / gói hệ thống
def pkg_manager():
    for pm in ('apt-get', 'dnf', 'pacman', 'zypper'):
        if which(pm):
            return pm
    return None


def pkg_install_cmd(pkgs):
    pm = pkg_manager()
    if pm == 'apt-get':
        return ['sudo', 'apt-get', 'install', '-y'] + pkgs
    if pm == 'dnf':
        return ['sudo', 'dnf', 'install', '-y'] + pkgs
    if pm == 'pacman':
        return ['sudo', 'pacman', '-S', '--needed', '--noconfirm'] + pkgs
    if pm == 'zypper':
        return ['sudo', 'zypper', 'install', '-y'] + pkgs
    return None


def run_sudo(args, why):
    """Chạy lệnh có sudo SAU KHI hỏi. Mật khẩu sudo do bạn tự gõ trong terminal."""
    info(why)
    say('     Lệnh sẽ chạy: ' + fmt(args), 'white')
    if not confirm('Chạy lệnh trên (cần mật khẩu sudo của bạn)?'):
        return False
    return run_live(args) == 0


# ------------------------------------------------------------------ tải file / giải nén
def download(url, out_file, quiet=False):
    if not quiet:
        show_cmd('curl -L -o %s %s' % (shlex.quote(os.path.relpath(out_file, ROOT)), url))
    os.makedirs(os.path.dirname(out_file), exist_ok=True)
    tmp = out_file + '.part'
    name = os.path.basename(out_file)
    start = time.time()
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'TheMythOf_Mobile'})
        with urllib.request.urlopen(req, timeout=60) as r, open(tmp, 'wb') as f:
            total = int(r.headers.get('Content-Length') or 0)
            done, last = 0, 0.0
            while True:
                chunk = r.read(1 << 18)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                now = time.time()
                if not quiet and now - last >= 0.2:
                    last = now
                    spd = done / max(0.1, now - start)
                    if total:
                        status('Tải %s  %s / %s  %s/s  còn ~%s' % (name, fmt_size(done), fmt_size(total), fmt_size(spd),
                                                                  fmt_elapsed((total - done) / max(1, spd))), done * 100.0 / total)
                    else:
                        status('Tải %s  %s  %s/s' % (name, fmt_size(done), fmt_size(spd)))
        clear_status()
        os.replace(tmp, out_file)
        if not quiet:
            ok('Đã tải %s (%s, %s)' % (name, fmt_size(done), fmt_elapsed(time.time() - start)))
        return True
    except Exception as e:  # noqa: BLE001
        clear_status()
        bad('Tải thất bại: %s (%s)' % (url, e))
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False


def fetch_text(url):
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'TheMythOf_Mobile'})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read().decode('utf-8', 'replace')
    except Exception as e:  # noqa: BLE001
        log('fetch_text %s: %s' % (url, e))
        return ''


def unzip(zip_path, dest, strip_top=False):
    """Giải nén zip, giữ quyền thực thi (zipfile mặc định làm mất bit x)."""
    show_cmd('unzip -q %s -d %s' % (shlex.quote(os.path.relpath(zip_path, ROOT) if zip_path.startswith(ROOT) else zip_path),
                                    shlex.quote(dest)))
    with zipfile.ZipFile(zip_path) as z:
        names = z.namelist()
        top = ''
        if strip_top:
            tops = {n.split('/', 1)[0] for n in names if n}
            if len(tops) == 1:
                top = tops.pop() + '/'
        infos = z.infolist()
        last = 0.0
        for i, zi in enumerate(infos, 1):
            if time.time() - last >= 0.2:
                last = time.time()
                status('Giải nén %s  %d / %d file' % (os.path.basename(zip_path), i, len(infos)), i * 100.0 / max(1, len(infos)))
            name = zi.filename[len(top):] if top and zi.filename.startswith(top) else zi.filename
            if not name or name.startswith('/') or '..' in name.split('/'):
                continue
            target = os.path.join(dest, name)
            if zi.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(zi) as src, open(target, 'wb') as dst:
                shutil.copyfileobj(src, dst)
            mode = (zi.external_attr >> 16) & 0o777
            if mode:
                os.chmod(target, mode)
    clear_status()


def zip_entries(path):
    try:
        with zipfile.ZipFile(path) as z:
            return z.namelist()
    except (zipfile.BadZipFile, OSError):
        return []


def zip_extract_one(path, entry, out_file):
    try:
        with zipfile.ZipFile(path) as z:
            with z.open(entry) as src, open(out_file, 'wb') as dst:
                shutil.copyfileobj(src, dst)
        return True
    except (KeyError, zipfile.BadZipFile, OSError):
        return False


def write_lf(path, text):
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text.replace('\r\n', '\n'))


# ------------------------------------------------------------------ report
def add_report(stage_id, stage_title, status, msg):
    REPORT.append({'id': stage_id, 'title': stage_title, 'status': status, 'msg': msg})


def write_report(mode, serial=None):
    if not REPORT:
        return
    title('TÓM TẮT (%s)' % mode)
    colors = {'OK': 'green', 'FIXED': 'green', 'MANUAL': 'green', 'FAIL': 'red', 'SKIP': 'yellow'}
    for r in REPORT:
        say('  %-7s %-44s %s' % (r['status'], r['title'], r['msg']), colors.get(r['status'], 'gray'))
    path = os.path.join(LOGS, 'report-%s.md' % datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
    lines = ['# TheMythOf_Mobile (Linux) - report %s' % time.strftime('%Y-%m-%d %H:%M:%S'), '',
             '- Chế độ: `%s`' % mode,
             '- Thiết bị: `%s`  App: `%s`  AVD: `%s`' % (serial, sget('Package'), sget('AvdName')),
             '- Log đầy đủ: `%s`' % LOG_FILE, '',
             'OK = đã sẵn sàng, FIXED = script tự sửa, MANUAL = bạn làm tay rồi script kiểm tra lại.', '',
             '| Giai đoạn | Kết quả | Ghi chú |', '|---|---|---|']
    for r in REPORT:
        lines.append('| %s | %s | %s |' % (r['title'], r['status'], r['msg'].replace('|', '/')))
    lines += ['', '## Lệnh đã chạy theo từng giai đoạn (để tự làm lại bằng tay)']
    for r in REPORT:
        lines += ['', '### ' + r['title'], '```bash'] + STAGE_CMDS.get(r['id'], []) + ['```']
    write_lf(path, '\n'.join(lines) + '\n')
    info('Report: ' + path)
