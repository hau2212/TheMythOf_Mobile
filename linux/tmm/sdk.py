"""sdk.py - Java, Android Studio, Android SDK (cmdline-tools/platform-tools/emulator), KVM, AVD, bật emulator."""
import glob
import os
import platform
import re
import subprocess
import tarfile

from . import common as C

HOME = os.path.expanduser('~')

# ------------------------------------------------------------------ đường dẫn SDK
def sdk_root():
    if os.environ.get('TMM_SDK'):
        return os.environ['TMM_SDK']
    if C.CFG.get('SdkRoot'):
        return os.path.expanduser(C.CFG['SdkRoot'])
    for k in ('ANDROID_HOME', 'ANDROID_SDK_ROOT'):
        if os.environ.get(k):
            return os.environ[k]
    return os.path.join(HOME, 'Android', 'Sdk')


def sdk_env():
    """Biến môi trường cho sdkmanager / avdmanager / emulator."""
    env = {'ANDROID_HOME': sdk_root(), 'ANDROID_SDK_ROOT': sdk_root()}
    jh = java_home()
    if jh:
        env['JAVA_HOME'] = jh
        env['PATH'] = os.path.join(jh, 'bin') + os.pathsep + os.environ.get('PATH', '')
    return env


def tool(rel):
    return os.path.join(sdk_root(), rel)


def sdkmanager():
    return tool('cmdline-tools/latest/bin/sdkmanager')


def avdmanager():
    return tool('cmdline-tools/latest/bin/avdmanager')


def emulator_bin():
    if os.environ.get('TMM_EMULATOR'):
        return os.environ['TMM_EMULATOR']
    return tool('emulator/emulator')


def adb_bin():
    if os.environ.get('TMM_ADB'):
        return os.environ['TMM_ADB']
    p = tool('platform-tools/adb')
    if os.path.exists(p):
        return p
    return C.which('adb')


def host_abi():
    m = platform.machine().lower()
    if m in ('x86_64', 'amd64'):
        return 'x86_64'
    if m in ('aarch64', 'arm64'):
        return 'arm64-v8a'
    return m


# ------------------------------------------------------------------ Android Studio + Java
STUDIO_CANDIDATES = ['~/android-studio', '/opt/android-studio', '/usr/local/android-studio',
                     '~/Downloads/android-studio', '~/Tải xuống/android-studio', '~/Desktop/android-studio',
                     '/snap/android-studio/current/android-studio', '~/.local/share/JetBrains/Toolbox/apps/android-studio']


def find_studio():
    """Thư mục Android Studio đã giải nén (có bin/studio.sh)."""
    if os.environ.get('TMM_STUDIO'):
        return os.environ['TMM_STUDIO']
    if C.sget('StudioDir') and os.path.exists(os.path.join(C.sget('StudioDir'), 'bin', 'studio.sh')):
        return C.sget('StudioDir')
    for c in STUDIO_CANDIDATES:
        p = os.path.expanduser(c)
        if os.path.exists(os.path.join(p, 'bin', 'studio.sh')):
            return p
    for p in glob.glob(os.path.join(HOME, '*', 'android-studio*', 'bin', 'studio.sh')) + \
            glob.glob(os.path.join(HOME, 'android-studio*', 'bin', 'studio.sh')):
        return os.path.dirname(os.path.dirname(p))
    return None


def find_studio_tarball():
    pats = ['~/Downloads/android-studio-*-linux.tar.gz', '~/Tải xuống/android-studio-*-linux.tar.gz',
            '~/android-studio-*-linux.tar.gz', '~/Desktop/android-studio-*-linux.tar.gz', '~/*/android-studio-*linux*.tar.gz']
    for pat in pats:
        hits = sorted(glob.glob(os.path.expanduser(pat)))
        if hits:
            return hits[-1]
    return None


def extract_studio(tarball, dest_parent=HOME):
    C.show_cmd('tar -xzf %s -C %s' % (tarball, dest_parent))
    C.info('Đang giải nén Android Studio (~1-2 GB, có thể mất vài phút)...')
    with tarfile.open(tarball) as t:
        try:
            t.extractall(dest_parent, filter='data')
        except TypeError:  # Python < 3.12
            t.extractall(dest_parent)
    p = os.path.join(dest_parent, 'android-studio')
    if os.path.exists(os.path.join(p, 'bin', 'studio.sh')):
        C.sset('StudioDir', p)
        return p
    return None


def java_version(java_exe):
    out = C.run([java_exe, '-version'], quiet=True)
    for line in out:
        m = re.search(r'version "(\d+)(?:\.(\d+))?', line)
        if m:
            major = int(m.group(1))
            if major == 1 and m.group(2):
                major = int(m.group(2))
            return major
    return 0


def java_home():
    """JAVA_HOME dùng cho sdkmanager (cần Java 17+). Ưu tiên Java có sẵn trong Android Studio."""
    cands = []
    if os.environ.get('JAVA_HOME'):
        cands.append(os.environ['JAVA_HOME'])
    st = find_studio()
    if st:
        cands.append(os.path.join(st, 'jbr'))
    j = C.which('java')
    if j:
        cands.append(os.path.dirname(os.path.dirname(os.path.realpath(j))))
    for jh in cands:
        exe = os.path.join(jh, 'bin', 'java')
        if os.path.exists(exe) and java_version(exe) >= 17:
            return jh
    return None


def java_pkg_names():
    pm = C.pkg_manager()
    return {'apt-get': ['openjdk-17-jre-headless'], 'dnf': ['java-17-openjdk-headless'],
            'pacman': ['jre17-openjdk-headless'], 'zypper': ['java-17-openjdk-headless']}.get(pm, [])


# ------------------------------------------------------------------ cmdline-tools / sdkmanager
def cmdline_tools_url():
    """Đọc repository2-3.xml để lấy link cmdline-tools mới nhất; lỗi thì dùng build dự phòng."""
    xml = C.fetch_text(C.CFG['Urls']['SdkRepo'])
    m = re.search(r'<remotePackage path="cmdline-tools;latest">(.*?)</remotePackage>', xml, re.S)
    if m:
        for arc in re.findall(r'<archive>(.*?)</archive>', m.group(1), re.S):
            if '<host-os>linux</host-os>' in arc:
                u = re.search(r'<url>([^<]+)</url>', arc)
                if u:
                    return C.CFG['Urls']['SdkBase'] + u.group(1).strip()
    return C.CFG['Urls']['SdkBase'] + 'commandlinetools-linux-%s_latest.zip' % C.CFG['CmdlineToolsFallback']


def install_cmdline_tools():
    url = cmdline_tools_url()
    z = os.path.join(C.TOOLS, 'sdk-dl', os.path.basename(url))
    if not os.path.exists(z) and not C.download(url, z):
        return False
    dest = tool('cmdline-tools/latest')
    if os.path.exists(dest):
        import shutil
        shutil.rmtree(dest)
    os.makedirs(dest, exist_ok=True)
    # zip có thư mục gốc 'cmdline-tools/', bỏ đi để thành cmdline-tools/latest/{bin,lib,...}
    C.unzip(z, dest, strip_top=True)
    return os.path.exists(sdkmanager())


def sdk_installed(pkg_path):
    """pkg_path dạng 'platform-tools', 'emulator', 'system-images;android-33;google_apis;x86_64'."""
    return os.path.exists(os.path.join(sdk_root(), pkg_path.replace(';', '/'), 'package.xml')) or \
        os.path.exists(os.path.join(sdk_root(), pkg_path.replace(';', '/'), 'source.properties'))


def licenses_accepted():
    return os.path.exists(os.path.join(sdk_root(), 'licenses', 'android-sdk-license'))


def accept_licenses():
    """Hiện điều khoản Android SDK để BẠN đọc và gõ y. Script không tự đồng ý thay bạn."""
    C.info('sdkmanager sẽ lần lượt hiện từng điều khoản Android SDK. Đọc rồi gõ y để đồng ý, n để từ chối.')
    C.hint('Đây là điều khoản pháp lý của Google: script không tự đồng ý thay bạn.')
    C.run_live([sdkmanager(), '--sdk_root=' + sdk_root(), '--licenses'], env=sdk_env(),
               display='sdkmanager --sdk_root=%s --licenses' % sdk_root())
    return licenses_accepted()


def sdk_install(pkgs):
    """Cài gói SDK, output hiện thẳng ra terminal (thanh tiến độ, câu hỏi điều khoản nếu có)."""
    args = [sdkmanager(), '--sdk_root=' + sdk_root()] + list(pkgs)
    disp = 'sdkmanager --sdk_root=%s %s' % (sdk_root(), ' '.join('"%s"' % p for p in pkgs))
    rc = C.run_live(args, env=sdk_env(), display=disp)
    return rc == 0 and all(sdk_installed(p) for p in pkgs)


# ------------------------------------------------------------------ KVM + emulator
def kvm_status():
    if os.environ.get('TMM_ASSUME_KVM'):   # CI / máy đặc biệt: coi như KVM đã ổn
        return {'arch': platform.machine(), 'cpu_virt': True, 'dev': True, 'access': True,
                'in_group': True, 'group_exists': True, 'accel': ''}
    st = {'arch': platform.machine(), 'cpu_virt': None, 'dev': os.path.exists('/dev/kvm'),
          'access': False, 'in_group': False, 'group_exists': False, 'accel': ''}
    try:
        with open('/proc/cpuinfo') as f:
            flags = f.read()
        st['cpu_virt'] = bool(re.search(r'\b(vmx|svm)\b', flags))
    except OSError:
        pass
    if st['dev']:
        st['access'] = os.access('/dev/kvm', os.R_OK | os.W_OK)
    try:
        import grp
        g = grp.getgrnam('kvm')
        st['group_exists'] = True
        user = os.environ.get('USER') or os.getlogin()
        st['in_group'] = user in g.gr_mem or os.getgid() == g.gr_gid
    except (KeyError, OSError, ImportError):
        pass
    return st


def emulator_accel_check():
    out = C.run([emulator_bin(), '-accel-check'], env=sdk_env(), timeout=60,
                display='emulator -accel-check')
    return '\n'.join(out)


# Thư viện hay thiếu khi chạy emulator trên distro mới cài -> tên gói apt.
MISSING_LIB_PKGS = {
    'libpulse.so.0': 'libpulse0', 'libnss3.so': 'libnss3', 'libxkbfile.so.1': 'libxkbfile1',
    'libxcb-cursor.so.0': 'libxcb-cursor0', 'libGL.so.1': 'libgl1', 'libbsd.so.0': 'libbsd0',
    'libX11-xcb.so.1': 'libx11-xcb1', 'libxkbcommon.so.0': 'libxkbcommon0', 'libdrm.so.2': 'libdrm2',
    'libgbm.so.1': 'libgbm1', 'libasound.so.2': 'libasound2t64', 'libtinfo.so.5': 'libtinfo5',
    'libnsl.so.1': 'libnsl2', 'libxcb-xinerama.so.0': 'libxcb-xinerama0', 'libnspr4.so': 'libnspr4',
}


def emulator_missing_libs():
    out = '\n'.join(C.run([emulator_bin(), '-version'], env=sdk_env(), timeout=60, quiet=True))
    return sorted(set(re.findall(r'(lib[\w.+-]+\.so[\w.]*): cannot open shared object file', out)))


# ------------------------------------------------------------------ AVD
def avd_home():
    if os.environ.get('ANDROID_AVD_HOME'):
        return os.environ['ANDROID_AVD_HOME']
    if os.environ.get('ANDROID_USER_HOME'):
        return os.path.join(os.environ['ANDROID_USER_HOME'], 'avd')
    return os.path.join(HOME, '.android', 'avd')


def list_avds():
    if not os.path.exists(emulator_bin()):
        return []
    out = C.run([emulator_bin(), '-list-avds'], env=sdk_env(), display='emulator -list-avds', timeout=60)
    return [l.strip() for l in out if l.strip() and not re.match(r'^(INFO|WARNING|ERROR)\b', l.strip())]


def avd_config(name):
    """Đọc config.ini của AVD -> dict."""
    avd_dir = os.path.join(avd_home(), name + '.avd')
    ini = os.path.join(avd_home(), name + '.ini')
    if os.path.exists(ini):
        for line in open(ini, encoding='utf-8', errors='replace'):
            if line.startswith('path='):
                avd_dir = line.split('=', 1)[1].strip()
    cfg = {'_dir': avd_dir}
    p = os.path.join(avd_dir, 'config.ini')
    if os.path.exists(p):
        for line in open(p, encoding='utf-8', errors='replace'):
            if '=' in line:
                k, v = line.split('=', 1)
                cfg[k.strip()] = v.strip()
    return cfg


def avd_describe(name):
    c = avd_config(name)
    sysdir = c.get('image.sysdir.1', '').strip('/')
    parts = sysdir.split('/')   # system-images/android-33/google_apis/x86_64
    api = parts[1].replace('android-', '') if len(parts) > 1 else '?'
    tag = parts[2] if len(parts) > 2 else c.get('tag.id', '?')
    abi = parts[3] if len(parts) > 3 else c.get('abi.type', '?')
    dev = c.get('hw.device.name', '?')
    return {'name': name, 'api': api, 'tag': tag, 'abi': abi, 'device': dev, 'sysdir': sysdir}


def avd_ramdisk_rel(name):
    """Đường dẫn ramdisk.img tương đối với SDK - dùng cho rootAVD."""
    d = avd_describe(name)
    if not d['sysdir']:
        return None
    return d['sysdir'].rstrip('/') + '/ramdisk.img'


IMAGE_TAGS = [
    ('google_apis', 'Google APIs', 'có Google Play Services, KHÔNG có Play Store; adb root dùng được -> khỏi Magisk. KHUYÊN DÙNG'),
    ('google_apis_playstore', 'Google Play', 'có Play Store để cài app; KHÔNG adb root -> script root bằng rootAVD + Magisk'),
    ('default', 'AOSP', 'không có Google Play Services; adb root dùng được; app cần Firebase/Maps/đăng nhập Google sẽ lỗi'),
]

API_CHOICES = [
    (33, 'Android 13', 'KHUYÊN DÙNG: cert ở /system/etc/security/cacerts, không dính APEX'),
    (32, 'Android 12L', 'giống 13, ít app đòi Android 13+'),
    (31, 'Android 12', ''),
    (30, 'Android 11', 'app cũ / app đòi API thấp'),
    (34, 'Android 14', 'cert nằm trong APEX conscrypt: script xử lý được nhưng thêm một lớp dễ sai'),
    (35, 'Android 15', 'mới nhất; giống 14 về cert'),
]

DEVICE_CHOICES = ['pixel_5', 'pixel_6', 'pixel_7', 'pixel_4', 'pixel_8']


def sysimg_pkg(api, tag, abi):
    return 'system-images;android-%s;%s;%s' % (api, tag, abi)


def create_avd(name, api, tag, abi, device):
    pkg = sysimg_pkg(api, tag, abi)
    args = [avdmanager(), 'create', 'avd', '-n', name, '-k', pkg, '-d', device, '--force']
    out = C.run(args, env=sdk_env(), input_text='no\n', timeout=180, status_msg='Tạo máy ảo ' + name,
                display='echo no | avdmanager create avd -n %s -k "%s" -d %s --force' % (name, pkg, device))
    for l in out[-5:]:
        C.say('       ' + l, 'dgray')
    if name not in list_avds():
        return False
    tune_avd(name)
    return True


def tune_avd(name):
    """Chỉnh config.ini: bàn phím máy host, RAM, dung lượng data (đủ cài app), GPU tự chọn."""
    c = avd_config(name)
    p = os.path.join(c['_dir'], 'config.ini')
    if not os.path.exists(p):
        return
    want = {'hw.keyboard': 'yes', 'hw.ramSize': str(C.CFG['AvdRamMb']),
            'disk.dataPartition.size': str(C.CFG['AvdDataSize']), 'hw.gpu.enabled': 'yes', 'hw.gpu.mode': 'auto'}
    lines = open(p, encoding='utf-8', errors='replace').read().splitlines()
    seen = set()
    for i, line in enumerate(lines):
        k = line.split('=', 1)[0].strip()
        if k in want:
            lines[i] = '%s=%s' % (k, want[k])
            seen.add(k)
    lines += ['%s=%s' % (k, v) for k, v in want.items() if k not in seen]
    C.write_lf(p, '\n'.join(lines) + '\n')
    C.show_cmd('# sửa %s: %s' % (p.replace(HOME, '~'), ', '.join('%s=%s' % kv for kv in want.items())))


def start_emulator(name, cold=False):
    args = [emulator_bin(), '-avd', name] + list(C.CFG.get('EmulatorArgs') or [])
    if cold:
        args.append('-no-snapshot-load')
    logf = os.path.join(C.LOGS, 'emulator-%s.log' % name)
    C.show_cmd('nohup %s > logs/emulator-%s.log 2>&1 &' % (C.fmt(['emulator'] + args[1:]), name))
    env = dict(os.environ)
    env.update(sdk_env())
    with open(logf, 'ab') as lf:
        subprocess.Popen(args, stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         env=env, start_new_session=True)
    C.sset('AvdName', name)
    return logf
