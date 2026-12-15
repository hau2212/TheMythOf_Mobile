"""device.py - adb, chọn thiết bị, thông tin máy, quyền root, rootAVD."""
import os
import re
import time

from . import common as C
from . import sdk

S = {'serial': None, 'serial_arg': None, 'root': None, 'dev': None, 'adb': None}


def adb_path():
    if not S['adb']:
        S['adb'] = sdk.adb_bin()
    return S['adb']


def _base():
    a = [adb_path()]
    if S['serial']:
        a += ['-s', S['serial']]
    return a


def adb(*args, quiet=False, timeout=120, status=None, display=None):
    disp = display or 'adb ' + C.fmt(args)
    return C.run(_base() + list(args), display=disp, quiet=quiet, timeout=timeout, status_msg=status)


def adbq(*args, timeout=60):
    return adb(*args, quiet=True, timeout=timeout)


def root_cmd(cmd, quiet=False):
    """Chạy 1 lệnh bằng root. Không chứa dấu nháy đơn; nhiều lệnh -> dùng root_script."""
    if S['root'] == 'magisk':
        args = ['shell', "su -c '%s'" % cmd]
        disp = "adb shell \"su -c '%s'\"" % cmd
    else:
        args = ['shell', cmd]
        disp = 'adb shell "%s"' % cmd
    return C.run(_base() + args, display=disp, quiet=quiet, timeout=120)


def root_script(name, lines, quiet=False):
    """Ghi nhiều lệnh shell ra work/tmm_<name>.sh, push lên máy ảo rồi chạy bằng root 1 lần.
    Cách này tránh bẫy quoting (dấu ; và || trong 'su -c' bị chạy bằng user shell)."""
    local = os.path.join(C.WORK, 'tmm_%s.sh' % name)
    C.write_lf(local, '\n'.join(lines) + '\n')
    remote = '/data/local/tmp/tmm_%s.sh' % name
    if not quiet:
        C.info('Script chạy trên máy ảo (lưu tại work/tmm_%s.sh):' % name)
        for l in lines:
            C.show_cmd('  | ' + l)
        C.show_cmd('adb push work/tmm_%s.sh %s' % (name, remote))
    adbq('push', local, remote)
    return root_cmd('sh ' + remote, quiet=quiet)


# ------------------------------------------------------------------ thiết bị
def devices():
    out = C.run([adb_path(), 'devices'], quiet=True, timeout=30)
    res = []
    for l in out:
        m = re.match(r'^(\S+)\s+(device|unauthorized|offline|authorizing)\s*$', l)
        if m:
            res.append((m.group(1), m.group(2)))
    return res


def select_device(no_prompt=False):
    devs = devices()
    ready = [s for s, st in devs if st == 'device']
    if not ready:
        S['serial'] = None
        if any(st == 'unauthorized' for _, st in devs):
            return 'unauthorized'
        if devs:
            return 'offline'
        return 'none'
    want = S['serial_arg'] or C.sget('Serial')
    pick = want if want in ready else None
    if not pick:
        if len(ready) == 1 or no_prompt or C.OPTS['noninteractive']:
            pick = ready[0]
        else:
            C.info('Có nhiều thiết bị đang kết nối:')
            for i, s in enumerate(ready, 1):
                C.say('     %d. %s  (%s)' % (i, s, avd_name_of(s) or 'máy thật?'))
            pick = ready[C.read_choice('Chọn thiết bị', len(ready), 1) - 1]
    S['serial'] = pick
    return 'ok'


def avd_name_of(serial):
    if not serial.startswith('emulator-'):
        return ''
    out = C.run([adb_path(), '-s', serial, 'emu', 'avd', 'name'], quiet=True, timeout=15)
    if out and not re.search(r'error|unknown|KO', out[0], re.I):
        return out[0].strip()
    return ''


def props():
    h = {}
    for l in adbq('shell', 'getprop'):
        m = re.match(r'^\[([^\]]+)\]: \[(.*)\]$', l)
        if m:
            h[m.group(1)] = m.group(2)
    return h


def wait_boot(timeout=240):
    def check():
        if select_device(no_prompt=True) != 'ok':
            C.WAIT_NOTE[0] = 'adb chưa thấy máy'
            return False
        C.WAIT_NOTE[0] = 'Android đang khởi động'
        return ''.join(adbq('shell', 'getprop', 'sys.boot_completed', timeout=15)).strip() == '1'
    return C.wait_until('Đợi máy ảo khởi động', check, timeout, 3)


def device_info():
    p = props()
    sdk_v = int(p.get('ro.build.version.sdk', '0') or 0)
    is_emu = (S['serial'] or '').startswith('emulator-') or p.get('ro.kernel.qemu') == '1' or p.get('ro.boot.qemu') == '1'
    boot = ''.join(adbq('shell', 'cat', '/proc/sys/kernel/random/boot_id')).strip()
    S['dev'] = {'serial': S['serial'], 'sdk': sdk_v, 'release': p.get('ro.build.version.release', '?'),
                'abi': p.get('ro.product.cpu.abi', ''), 'abilist': p.get('ro.product.cpu.abilist', ''),
                'model': p.get('ro.product.model', ''), 'emulator': is_emu,
                'avd': avd_name_of(S['serial']) if is_emu else '', 'boot': boot,
                'type': p.get('ro.build.type', ''), 'gms': None}
    return S['dev']


def has_gms():
    out = ' '.join(adbq('shell', 'pm', 'list', 'packages', 'com.google.android.gms'))
    return 'package:com.google.android.gms' in out


def has_playstore():
    out = ' '.join(adbq('shell', 'pm', 'list', 'packages', 'com.android.vending'))
    return 'package:com.android.vending' in out


# ------------------------------------------------------------------ root
def root_mode(probe=False):
    """'adbd' (adb root), 'magisk' (su -c), 'none'."""
    if S['root'] and not probe:
        return S['root']
    if 'uid=0(' in ' '.join(adbq('shell', 'id')):
        S['root'] = 'adbd'
    elif 'uid=0(' in ' '.join(adbq('shell', 'su -c id')):
        S['root'] = 'magisk'
    else:
        S['root'] = 'none'
    return S['root']


def su_prefix():
    """Tiền tố đúng quoting cho lệnh root trong chế độ learn."""
    return 'adb shell "su -c \'%s\'"' if S['root'] == 'magisk' else 'adb shell "%s"'


def has_magisk_app():
    return 'com.topjohnwu.magisk' in ' '.join(adbq('shell', 'pm', 'list', 'packages', 'com.topjohnwu.magisk'))


def rootavd_dir():
    base = os.path.join(C.TOOLS, 'rootAVD')
    for d in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        p = os.path.join(base, d)
        if os.path.exists(os.path.join(p, 'rootAVD.sh')):
            return p
    z = os.path.join(C.TOOLS, 'rootAVD.zip')
    if not C.download(C.CFG['Urls']['RootAVD'], z):
        return None
    C.unzip(z, base)
    for d in sorted(os.listdir(base)):
        p = os.path.join(base, d)
        if os.path.exists(os.path.join(p, 'rootAVD.sh')):
            os.chmod(os.path.join(p, 'rootAVD.sh'), 0o755)
            return p
    return None


def run_rootavd():
    d = device_info()
    if not d['emulator']:
        C.bad('Thiết bị không phải emulator: script không tự root máy thật.')
        C.wait_user('Root máy bằng Magisk theo hướng dẫn riêng của dòng máy, mở Magisk và cấp quyền Superuser cho Shell')
        return
    avd = d['avd'] or C.sget('AvdName')
    rel = sdk.avd_ramdisk_rel(avd) if avd else None
    if not rel:
        C.bad("Không đọc được đường dẫn ramdisk.img của AVD '%s'." % avd)
        C.hint('Chạy: ./rootAVD.sh ListAllAVDs  trong tools/rootAVD/... rồi chạy lệnh nó gợi ý.')
        C.wait_user('Chạy rootAVD bằng tay theo gợi ý trên')
        return
    C.info('AVD: %s | Android %s (API %s) | image: %s' % (avd, d['release'], d['sdk'], rel))
    C.warn('rootAVD sẽ patch ramdisk.img trong Android SDK (có tạo bản .backup).')
    C.warn('Mọi AVD dùng chung system image này cũng sẽ có Magisk sau khi cold boot.')
    if not C.confirm('Tải và chạy rootAVD ngay bây giờ?'):
        raise C.Skip()
    rd = rootavd_dir()
    if not rd:
        C.wait_user('Tải rootAVD bằng tay từ https://gitlab.com/newbit/rootAVD rồi giải nén vào tools/rootAVD/')
        return
    env = sdk.sdk_env()
    env['ANDROID_SERIAL'] = S['serial']
    env['PATH'] = os.path.dirname(adb_path()) + os.pathsep + os.environ.get('PATH', '')
    C.info('rootAVD bắt đầu. Nếu nó hỏi chọn phiên bản Magisk: chọn bản stable (thường bấm Enter là được).')
    C.run_live(['./rootAVD.sh', rel], env=env, cwd=rd, display='cd %s && ./rootAVD.sh %s' % (rd.replace(C.ROOT + '/', ''), rel))
    C.info('rootAVD xong. Đợi AVD tắt rồi cold boot lại...')
    end = time.time() + 60
    while time.time() < end and any(s == S['serial'] for s, _ in devices()):
        time.sleep(3)
    if any(s == S['serial'] for s, _ in devices()):
        adb('emu', 'kill')
        time.sleep(5)
    sdk.start_emulator(avd, cold=True)
    C.info('Đang chờ máy ảo boot (cold boot, có thể mất 1-3 phút)...')
    if not wait_boot(300):
        C.wait_user('Máy ảo chưa boot xong. Đợi màn hình chính hiện ra rồi bấm Enter')
    if not has_magisk_app():
        mz = None
        for dp, _, files in os.walk(rd):
            for f in files:
                if f.startswith('Magisk') and f.endswith('.zip'):
                    mz = os.path.join(dp, f)
        if mz:
            apk = os.path.join(C.WORK, 'Magisk.apk')
            import shutil
            shutil.copy(mz, apk)
            C.info('Cài app Magisk (file Magisk.zip của rootAVD chính là APK)')
            adb('install', '-r', apk)
    C.wait_user('Mở app Magisk trên máy ảo. Nếu nó báo "Requires Additional Setup" bấm OK (máy sẽ reboot, đợi boot xong). '
                'Khi bấm Enter, script sẽ gọi su: trên máy ảo hiện popup Superuser Request -> bấm GRANT trong 10 giây.')
