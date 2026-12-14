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


def run(args, display=None, quiet=False, env=None, input_text=None, timeout=None, cwd=None):
    """Chạy lệnh ngoài, trả về list dòng output (stdout+stderr). Không ném lỗi khi exit code != 0."""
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
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'TheMythOf_Mobile'})
        with urllib.request.urlopen(req, timeout=60) as r, open(tmp, 'wb') as f:
            total = int(r.headers.get('Content-Length') or 0)
            done, last = 0, -10
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                if total and not quiet and sys.stdout.isatty():
                    pct = done * 100 // total
                    if pct >= last + 10:
                        last = pct
                        print('\r       %3d%%  %d/%d MB' % (pct, done >> 20, total >> 20), end='', flush=True)
        if total and not quiet and sys.stdout.isatty():
            print()
        os.replace(tmp, out_file)
        return True
    except Exception as e:  # noqa: BLE001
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
        for zi in z.infolist():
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
