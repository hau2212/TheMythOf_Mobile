"""stages.py - 13 giai đoạn. Mỗi giai đoạn có:
   why   : giải thích ngắn
   check : kiểm tra -> (ok, msg, hint)
   fix   : tự sửa (hoặc dừng chờ bạn làm tay)
   learn : in các lệnh để bạn tự gõ (chế độ learn)
"""
import os
import re
import sys
import time

from . import app as A
from . import burp as B
from . import common as C
from . import device as D
from . import frida as F
from . import patch as P
from . import redirect as R
from . import sdk as K

CTX = {'app': None, 'hook_result': None, 'rebooted': False}


def res(ok, msg, hint_=''):
    return ok, msg, hint_


def L(cmd, comment=''):
    """In 1 lệnh hướng dẫn (chế độ learn)."""
    line = '     $ ' + cmd
    if comment:
        line = line.ljust(66) + '  # ' + comment
    C.say(line, 'yellow')


def LN(text):
    C.say('     ' + text, 'dcyan')


def PH():
    return '%s:%s' % (C.CFG['ProxyHostFromDevice'], C.CFG['ProxyPort'])


def SU(cmd):
    """Lệnh root viết đúng quoting (adb shell "su -c '...'"), để dán vào bash."""
    return D.su_prefix() % cmd


def want_frida_arch():
    if CTX['app'] and CTX['app'].get('FridaArch'):
        return CTX['app']['FridaArch']
    return A.frida_arch((D.S['dev'] or {}).get('abi', ''))


def device_running():
    return D.select_device(no_prompt=True) == 'ok'


class Stage:
    def __init__(self, sid, title, critical, why, check, fix, learn, retry_runs_fix=False):
        self.id, self.title, self.critical, self.why = sid, title, critical, why
        self.check, self.fix, self.learn, self.retry_runs_fix = check, fix, learn, retry_runs_fix


STAGES = {}


def stage(sid, title, critical, why, retry_runs_fix=False):
    def deco(cls):
        STAGES[sid] = Stage(sid, title, critical, why, cls.check, cls.fix, cls.learn, retry_runs_fix)
        return cls
    return deco


# ==================================================================== 1. HOST
@stage('host', '1. Host: Python venv + Frida', False,
       ['Frida (client) cài trong tools/venv-linux - Python riêng của toolkit, không đụng Python hệ thống.',
        'Debian/Ubuntu thường thiếu gói python3-venv: script hỏi rồi cài bằng sudo.'])
class _Host:
    @staticmethod
    def check():
        fv = F.client_version()
        if not fv:
            if not F.venv_supported():
                return res(False, 'Python thiếu module venv/ensurepip', 'Cần cài gói %s' % ' '.join(F.venv_pkg()))
            d = F.diag()
            return res(False, F.diag_text(d), F.diag_fix_hint(d))
        if C.CFG.get('FridaVersion') and fv != C.CFG['FridaVersion']:
            return res(False, 'frida %s khác bản trong config.json (%s)' % (fv, C.CFG['FridaVersion']))
        F.FV['client'] = fv
        return res(True, 'Python %d.%d | frida %s' % (sys.version_info[0], sys.version_info[1], fv))

    @staticmethod
    def fix():
        if not F.venv_supported():
            cmd = C.pkg_install_cmd(F.venv_pkg())
            if cmd:
                C.run_sudo(cmd, 'Python của distro này tách venv ra gói riêng.')
            else:
                C.wait_user('Cài module venv cho Python 3 (gói %s)' % ' '.join(F.venv_pkg()))
        if F.venv_supported():
            F.install_venv()

    @staticmethod
    def learn():
        L('python3 --version')
        L('python3 -m venv tools/venv-linux', 'lỗi ensurepip -> sudo apt install python3-venv')
        L('tools/venv-linux/bin/python -m pip install frida frida-tools')
        L('tools/venv-linux/bin/frida --version')
        L('export PATH="$PWD/tools/venv-linux/bin:$PATH"', 'để gõ frida / frida-ps cho gọn')


# ==================================================================== 2. JAVA
@stage('java', '2. Java + Android Studio', True,
       ['sdkmanager/avdmanager cần Java 17+. Android Studio có sẵn Java bên trong (thư mục jbr) nên dùng luôn.',
        'Còn là file .tar.gz thì script hỏi rồi giải nén ra ~/android-studio.'])
class _Java:
    @staticmethod
    def check():
        jh = K.java_home()
        if not jh:
            tb = K.find_studio_tarball()
            if tb:
                return res(False, 'Chưa có Java 17+; thấy Android Studio chưa giải nén: %s' % tb, 'Script sẽ hỏi rồi giải nén')
            return res(False, 'Chưa có Java 17+ và chưa thấy Android Studio', 'Script sẽ đề nghị cài JDK bằng trình quản lý gói')
        st = K.find_studio()
        src = 'Android Studio jbr' if st and jh.startswith(st) else 'hệ thống'
        msg = 'Java %d (%s): %s' % (K.java_version(os.path.join(jh, 'bin', 'java')), src, jh.replace(K.HOME, '~'))
        if st:
            C.sset('StudioDir', st)
            msg += ' | Studio: ' + st.replace(K.HOME, '~')
        return res(True, msg)

    @staticmethod
    def fix():
        tb = K.find_studio_tarball()
        if not K.find_studio() and tb:
            C.info('Thấy file Android Studio: ' + tb)
            if C.confirm('Giải nén vào %s/android-studio?' % K.HOME.replace(K.HOME, '~')):
                K.extract_studio(tb)
                if K.java_home():
                    return
        pk = K.java_pkg_names()
        cmd = C.pkg_install_cmd(pk) if pk else None
        if cmd:
            if C.run_sudo(cmd, 'Cài Java 17 (chỉ cần JRE) cho sdkmanager.'):
                return
        C.wait_user('Giải nén Android Studio (tar -xzf android-studio-*-linux.tar.gz -C ~) hoặc cài JDK 17+')

    @staticmethod
    def learn():
        L('tar -xzf ~/Downloads/android-studio-*-linux.tar.gz -C ~', 'ra ~/android-studio')
        L('~/android-studio/jbr/bin/java -version', 'Java có sẵn trong Android Studio')
        L('export JAVA_HOME=~/android-studio/jbr')
        LN('Hoặc cài JDK hệ thống: sudo apt install openjdk-17-jre-headless')
        L('~/android-studio/bin/studio.sh', 'mở Android Studio (không bắt buộc cho toolkit)')


# ==================================================================== 3. SDK
@stage('sdk', '3. Android SDK (cmdline-tools, platform-tools, emulator)', True,
       ['Cài vào %s - đúng chỗ Android Studio mặc định dùng, mở Studio sau sẽ nhận luôn.' % '~/Android/Sdk',
        'Điều khoản SDK hiện ra để BẠN đọc và gõ y: script không tự đồng ý thay bạn.'])
class _Sdk:
    @staticmethod
    def check():
        root = K.sdk_root()
        if not os.path.exists(K.sdkmanager()):
            return res(False, 'Chưa có cmdline-tools (sdkmanager) trong ' + root.replace(K.HOME, '~'), 'Script sẽ tải (~150 MB)')
        if not K.licenses_accepted():
            return res(False, 'Chưa đồng ý điều khoản Android SDK', 'Script sẽ hiện điều khoản để bạn đọc và gõ y')
        miss = [p for p in ('platform-tools', 'emulator') if not K.sdk_installed(p)]
        if miss:
            return res(False, 'Thiếu gói SDK: ' + ', '.join(miss), 'Script sẽ cài bằng sdkmanager')
        D.S['adb'] = K.adb_bin()
        v = C.run([D.adb_path(), 'version'], display='adb version', timeout=30)
        av = next((l.split('version')[-1].strip() for l in v if 'Debug Bridge version' in l), '?')
        os.environ['ANDROID_HOME'] = root
        return res(True, 'SDK %s | adb %s | emulator OK' % (root.replace(K.HOME, '~'), av))

    @staticmethod
    def fix():
        if not os.path.exists(K.sdkmanager()):
            if not C.confirm('Tải Android SDK Command-line Tools (~150 MB) vào %s?' % K.sdk_root().replace(K.HOME, '~')):
                raise C.Skip()
            if not K.install_cmdline_tools():
                C.wait_user('Tải commandlinetools-linux-*_latest.zip ở developer.android.com/studio#command-tools, '
                            'giải nén thành %s/cmdline-tools/latest/bin/sdkmanager' % K.sdk_root())
                return
        if not K.licenses_accepted():
            K.accept_licenses()
        miss = [p for p in ('platform-tools', 'emulator') if not K.sdk_installed(p)]
        if miss:
            K.sdk_install(miss)

    @staticmethod
    def learn():
        L('mkdir -p ~/Android/Sdk/cmdline-tools')
        L('cd /tmp && curl -LO https://dl.google.com/android/repository/commandlinetools-linux-%s_latest.zip' % C.CFG['CmdlineToolsFallback'])
        L('unzip commandlinetools-linux-*_latest.zip && mv cmdline-tools ~/Android/Sdk/cmdline-tools/latest')
        L('export ANDROID_HOME=~/Android/Sdk')
        L('export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"')
        L('sdkmanager --licenses', 'đọc và gõ y')
        L('sdkmanager "platform-tools" "emulator"')
        L('adb version')


# ==================================================================== 4. KVM
@stage('kvm', '4. KVM (tăng tốc phần cứng cho emulator)', True,
       ['Emulator x86_64 trên Linux bắt buộc có KVM: CPU bật VT-x/AMD-V, có /dev/kvm và user được quyền dùng nó.',
        'Thiếu quyền thì script in lệnh sudo, hỏi rồi mới chạy. Cũng kiểm tra emulator có thiếu thư viện .so không.'])
class _Kvm:
    @staticmethod
    def check():
        if device_running():
            return res(True, 'Bỏ qua: đã có thiết bị đang chạy (%s)' % D.S['serial'])
        st = K.kvm_status()
        if st['cpu_virt'] is False:
            return res(False, 'CPU không báo vmx/svm: ảo hoá đang tắt', 'Bật VT-x / AMD-V (SVM) trong BIOS; Linux chạy trong VM thì bật nested virtualization')
        if not st['dev']:
            return res(False, 'Không có /dev/kvm', 'Cần nạp module kvm_intel / kvm_amd')
        if not st['access']:
            return res(False, 'User không có quyền đọc/ghi /dev/kvm', 'Thêm user vào nhóm kvm')
        libs = K.emulator_missing_libs()
        if libs:
            return res(False, 'Emulator thiếu thư viện: ' + ', '.join(libs), 'Script sẽ gợi ý gói cần cài')
        acc = K.emulator_accel_check()
        if 'is installed and usable' not in acc:
            return res(False, 'emulator -accel-check chưa báo usable', acc.strip().splitlines()[-1] if acc.strip() else '')
        line = next((l.strip() for l in acc.splitlines() if 'usable' in l), 'KVM OK')
        return res(True, line)

    @staticmethod
    def fix():
        st = K.kvm_status()
        user = os.environ.get('USER') or 'user'
        if st['cpu_virt'] is False:
            C.wait_user('Bật VT-x (Intel) / SVM (AMD) trong BIOS rồi khởi động lại. Linux chạy trong VMware/VirtualBox thì bật nested virtualization')
            return
        if not st['dev']:
            vendor = 'intel'
            try:
                if 'AuthenticAMD' in open('/proc/cpuinfo').read():
                    vendor = 'amd'
            except OSError:
                pass
            C.run_sudo(['sudo', 'modprobe', 'kvm_' + vendor], 'Nạp module KVM của kernel.')
            if not os.path.exists('/dev/kvm'):
                cmd = C.pkg_install_cmd(['qemu-kvm'] if C.pkg_manager() == 'apt-get' else ['qemu-kvm'])
                if cmd:
                    C.run_sudo(cmd, 'Cài gói qemu-kvm (tạo nhóm kvm + luật udev cho /dev/kvm).')
            return
        if not st['access']:
            if not st['group_exists']:
                C.run_sudo(['sudo', 'groupadd', '-r', 'kvm'], 'Tạo nhóm kvm.')
            if C.run_sudo(['sudo', 'usermod', '-aG', 'kvm', user], 'Thêm %s vào nhóm kvm (có hiệu lực từ lần đăng nhập sau).' % user):
                C.hint('Để dùng được NGAY mà không cần đăng xuất: cấp quyền tạm bằng ACL (mất khi reboot).')
                C.run_sudo(['sudo', 'setfacl', '-m', 'u:%s:rw' % user, '/dev/kvm'], 'Cấp quyền /dev/kvm cho %s ngay bây giờ.' % user)
            return
        libs = K.emulator_missing_libs()
        if libs:
            pk = sorted({K.MISSING_LIB_PKGS[l] for l in libs if l in K.MISSING_LIB_PKGS})
            if pk and C.pkg_manager() == 'apt-get':
                C.run_sudo(C.pkg_install_cmd(pk), 'Cài thư viện emulator đang thiếu.')
            else:
                C.wait_user('Cài các thư viện: %s (tên gói tuỳ distro)' % ', '.join(libs))

    @staticmethod
    def learn():
        L("grep -cE 'vmx|svm' /proc/cpuinfo", '> 0 = CPU có bật ảo hoá')
        L('ls -l /dev/kvm', 'phải có, nhóm kvm')
        L('sudo usermod -aG kvm $USER', 'rồi đăng xuất / đăng nhập lại')
        L('sudo setfacl -m u:$USER:rw /dev/kvm', 'dùng được ngay, mất khi reboot')
        L('~/Android/Sdk/emulator/emulator -accel-check', '"KVM (version 12) is installed and usable."')
        L('~/Android/Sdk/emulator/emulator -version', 'báo thiếu lib*.so thì cài gói tương ứng')


# ==================================================================== 5. AVD
def show_image_table():
    C.say('     Loại image:', 'white')
    for i, (_tag, name, desc) in enumerate(K.IMAGE_TAGS, 1):
        C.say('       %d. %-12s %s' % (i, name, desc))
    C.say('     Mức API:', 'white')
    for i, (api, name, desc) in enumerate(K.API_CHOICES, 1):
        C.say('       %d. API %d  %-12s %s' % (i, api, name, desc))


def create_avd_interactive():
    abi = K.host_abi()
    C.say()
    C.say('     TẠO MÁY ẢO MỚI', 'white')
    C.say('     Gợi ý: API 33 + Google APIs + x86_64. Có Google Play Services (Firebase, Maps chạy được), adb root sẵn,')
    C.say('     cert nằm ở /system nên đơn giản nhất. Chỉ chọn Google Play khi cần cài app từ Play Store.')
    C.say('     Image Google APIs / Google Play có lớp dịch ARM: app chỉ có lib arm64 vẫn mở được (nhưng Frida sẽ khó hơn).')
    show_image_table()
    tags = [t for t, _, _ in K.IMAGE_TAGS]
    t_def = tags.index(C.CFG['AvdTag']) + 1 if C.CFG['AvdTag'] in tags else 1
    tag = tags[C.read_choice('Chọn loại image (Enter = %d)' % t_def, len(tags), t_def) - 1]
    apis = [a for a, _, _ in K.API_CHOICES]
    a_def = apis.index(int(C.CFG['AvdApi'])) + 1 if int(C.CFG['AvdApi']) in apis else 1
    api = apis[C.read_choice('Chọn mức API (Enter = %d)' % a_def, len(apis), a_def) - 1]
    C.say('     Mẫu máy: ' + ', '.join('%d. %s' % (i, d) for i, d in enumerate(K.DEVICE_CHOICES, 1)))
    d_def = K.DEVICE_CHOICES.index(C.CFG['AvdDevice']) + 1 if C.CFG['AvdDevice'] in K.DEVICE_CHOICES else 1
    device = K.DEVICE_CHOICES[C.read_choice('Chọn mẫu máy (Enter = %d)' % d_def, len(K.DEVICE_CHOICES), d_def) - 1]
    name = re.sub(r'[^\w.-]', '_', C.read_text('Tên AVD', 'TMM_API%d_%s' % (api, tag)))
    pkg = K.sysimg_pkg(api, tag, abi)
    if not K.sdk_installed(pkg):
        C.info('Cần tải system image %s (~1-1.5 GB)' % pkg)
        if not C.confirm('Tải system image này?'):
            raise C.Skip()
        if not K.sdk_install([pkg, 'platforms;android-%d' % api]):
            C.bad('Cài system image thất bại (xem output sdkmanager ở trên)')
            return None
    if not K.create_avd(name, api, tag, abi, device):
        C.bad('avdmanager không tạo được AVD (xem log)')
        return None
    C.ok('Đã tạo AVD %s (%s, API %d, %s, %s)' % (name, tag, api, abi, device))
    return name


def choose_avd(force_menu=False):
    avds = K.list_avds()
    if not avds:
        C.info('Chưa có máy ảo nào.')
        return create_avd_interactive()
    if not force_menu and len(avds) == 1:
        return avds[0]
    C.say()
    C.say('     Chọn máy ảo:', 'white')
    for i, n in enumerate(avds, 1):
        d = K.avd_describe(n)
        C.say('     %3d. %-28s API %-3s %-22s %-10s %s' % (i, n, d['api'], d['tag'], d['abi'], d['device']))
    C.say('     %3d. Tạo máy ảo mới' % (len(avds) + 1), 'cyan')
    cur = C.sget('AvdName')
    default = avds.index(cur) + 1 if cur in avds else 1
    c = C.read_choice('Nhập số (Enter = %d)' % default, len(avds) + 1, default)
    if c == len(avds) + 1:
        return create_avd_interactive()
    return avds[c - 1]


@stage('avd', '5. Máy ảo (AVD)', True,
       ['Chọn máy ảo có sẵn, hoặc tạo mới: chọn loại image, mức API, mẫu máy. Script tải system image, tạo AVD,',
        'chỉnh RAM / dung lượng data / bàn phím máy host trong config.ini.'])
class _Avd:
    @staticmethod
    def check():
        if device_running():
            name = D.avd_name_of(D.S['serial'])
            if name:
                C.sset('AvdName', name)
            return res(True, 'Đang chạy: %s (%s)' % (D.S['serial'], name or 'máy thật'))
        avds = K.list_avds()
        if not avds:
            return res(False, 'Chưa có máy ảo nào', 'Script sẽ hỏi loại image / API / mẫu máy rồi tạo')
        cur = C.sget('AvdName')
        if cur not in avds:
            if len(avds) == 1:
                cur = avds[0]
                C.sset('AvdName', cur)
            else:
                return res(False, 'Có %d máy ảo, chưa chọn cái nào' % len(avds), 'Script sẽ hiện danh sách để chọn')
        d = K.avd_describe(cur)
        return res(True, '%s | API %s | %s | %s | %s' % (cur, d['api'], d['tag'], d['abi'], d['device']))

    @staticmethod
    def fix():
        name = choose_avd(force_menu=True)
        if name:
            C.sset('AvdName', name)

    @staticmethod
    def learn():
        abi = K.host_abi()
        L('sdkmanager --list | grep "system-images;android-33;"', 'xem các image có sẵn')
        L('sdkmanager "system-images;android-33;google_apis;%s" "platforms;android-33"' % abi)
        L('avdmanager list device -c', 'tên các mẫu máy (pixel_5, pixel_7...)')
        L('echo no | avdmanager create avd -n TMM_API33 -k "system-images;android-33;google_apis;%s" -d pixel_5' % abi)
        L('emulator -list-avds')
        LN('Nên sửa ~/.android/avd/TMM_API33.avd/config.ini: hw.keyboard=yes, hw.ramSize=4096, disk.dataPartition.size=8G')


# ==================================================================== 6. DEVICE
def image_kind():
    gms, play = D.has_gms(), D.has_playstore()
    D.S['dev']['gms'] = gms
    if play:
        return 'Google Play (có Play Store + GMS)'
    if gms:
        return 'Google APIs (có GMS, không Play Store)'
    return 'AOSP (không GMS)'


@stage('device', '6. Bật máy ảo', True,
       ['Bật AVD đã chọn ở chế độ nền (log ở logs/emulator-<tên>.log), chờ boot xong.',
        'Script nhớ serial + boot_id để biết máy ảo đã khởi động lại hay chưa.'])
class _Device:
    @staticmethod
    def check():
        C.show_cmd('adb devices')
        r = D.select_device()
        if r == 'unauthorized':
            return res(False, 'Thiết bị chưa cho phép adb (unauthorized)', 'Trên máy: bấm Allow USB debugging')
        if r == 'offline':
            return res(False, 'Thiết bị offline', 'Đợi máy ảo boot xong hoặc chạy: adb kill-server')
        if r != 'ok':
            return res(False, 'Chưa có máy ảo nào đang chạy', 'Script sẽ bật AVD %s' % (C.sget('AvdName') or ''))
        if ''.join(D.adbq('shell', 'getprop', 'sys.boot_completed')).strip() != '1':
            C.info('Máy ảo đang boot, đợi...')
            if not D.wait_boot(240):
                return res(False, 'Máy ảo chưa boot xong')
        C.show_cmd('adb shell getprop   (sys.boot_completed, ro.build.version.sdk, ro.product.cpu.abi)')
        C.show_cmd('adb shell cat /proc/sys/kernel/random/boot_id')
        d = D.device_info()
        prev = C.sget('BootId')
        CTX['rebooted'] = bool(prev and d['boot'] and prev != d['boot'])
        C.sset('Serial', d['serial'])
        if d['avd']:
            C.sset('AvdName', d['avd'])
        if CTX['rebooted']:
            C.warn('Máy ảo đã KHỞI ĐỘNG LẠI so với lần cấu hình trước: frida-server, iptables, CA tạm và adb root đã mất.')
            C.hint('Các giai đoạn sau sẽ phát hiện và làm lại (đó chính là chế độ resume).')
        kind = image_kind()
        return res(True, '%s | Android %s (API %s) | %s | %s%s' % (d['serial'], d['release'], d['sdk'], d['abi'], kind,
                                                                  ' | AVD ' + d['avd'] if d['avd'] else ''))

    @staticmethod
    def fix():
        name = C.sget('AvdName')
        if not name or name not in K.list_avds():
            name = choose_avd()
            if not name:
                return
        K.start_emulator(name)
        C.info('Đợi %s boot (tối đa 5 phút; lần đầu lâu hơn)...' % name)
        if not D.wait_boot(300):
            C.hint('Xem lỗi emulator: tail -50 logs/emulator-%s.log' % name)
            C.wait_user('Máy ảo chưa boot xong. Đợi màn hình chính hiện ra rồi bấm Enter')

    @staticmethod
    def learn():
        L('emulator -avd %s -no-boot-anim &' % (C.sget('AvdName') or '<TEN_AVD>'), 'thêm -no-snapshot-load để cold boot')
        L('adb wait-for-device && adb shell getprop sys.boot_completed', '1 = boot xong')
        L('adb shell getprop ro.build.version.sdk', 'API level')
        L('adb shell getprop ro.product.cpu.abi', 'x86_64 / arm64-v8a')
        L('adb shell pm list packages com.google.android.gms com.android.vending', 'có GMS / có Play Store')
        L('adb shell cat /proc/sys/kernel/random/boot_id', 'đổi mỗi lần máy ảo khởi động lại')


# ==================================================================== 7. ROOT
@stage('root', '7. Quyền root', True,
       ['iptables, frida-server và cài CA vào system đều cần root.',
        'Image Google APIs / AOSP: adb root. Image Google Play: Magisk (script root bằng rootAVD.sh). adb root mất sau reboot.'])
class _Root:
    @staticmethod
    def check():
        C.show_cmd('adb shell id   ;   adb shell "su -c id"')
        m = D.root_mode(probe=True)
        if m == 'none':
            return res(False, 'Chưa có quyền root', 'Script sẽ thử adb root, không được thì root bằng rootAVD + Magisk')
        C.sset('RootMode', m)
        return res(True, 'Có root qua ' + ('adb root (adbd chạy bằng root)' if m == 'adbd' else 'Magisk su'))

    @staticmethod
    def fix():
        o = ' '.join(D.adb('root'))
        if 'restarting adbd as root' in o or 'already running as root' in o:
            D.adb('wait-for-device', timeout=120)
            time.sleep(3)
            D.select_device(no_prompt=True)
            return
        C.info('adb root không dùng được trên image này (production build / Google Play).')
        if D.has_magisk_app():
            C.wait_user('Máy ảo đã có Magisk. Mở app Magisk > tab Superuser: cho phép Shell. '
                        'Khi bấm Enter, nếu máy ảo hiện popup Superuser Request thì bấm GRANT')
            return
        D.run_rootavd()

    @staticmethod
    def learn():
        L('adb shell id', 'uid=0(root) => đã root sẵn')
        L('adb root', 'image Google APIs / AOSP')
        L('adb shell "su -c id"', 'Magisk: uid=0(root) (lần đầu phải bấm Grant trên máy)')
        LN('Image Google Play chưa root -> rootAVD (https://gitlab.com/newbit/rootAVD):')
        rel = K.avd_ramdisk_rel(C.sget('AvdName')) if C.sget('AvdName') else None
        L('cd tools/rootAVD/rootAVD-master && ./rootAVD.sh ListAllAVDs')
        L('./rootAVD.sh %s' % (rel or 'system-images/android-33/google_apis_playstore/x86_64/ramdisk.img'), 'AVD phải đang chạy')
        LN('Sau đó: cold boot AVD > mở app Magisk (Additional Setup -> OK) > adb shell "su -c id" > Grant')


# ==================================================================== 8. BURP
@stage('burp', '8. Burp Suite (listener + CA)', False,
       ['Burp phải nghe ở cổng proxy và bật "Support invisible proxying" (traffic bị DNAT tới thẳng, không có CONNECT).',
        'Script tự thử bắt tay TLS như máy ảo sẽ làm, rồi tải CA của Burp và tính hash tên file (<hash>.0).'])
class _Burp:
    @staticmethod
    def check():
        h, p = C.CFG['BurpHost'], C.CFG['ProxyPort']
        if not B.tcp_open(h, p):
            return res(False, 'Burp chưa lắng nghe %s:%s' % (h, p), 'Mở Burp, bật listener cổng proxy')
        okk, issuer, err = B.test_invisible()
        if not okk:
            return res(False, 'Burp không bắt tay TLS trực tiếp được (%s)' % err, 'Chưa tick "Support invisible proxying" cho listener')
        if issuer != 'PortSwigger':
            C.warn('Cert không phải do PortSwigger cấp (có upstream proxy / CA tuỳ chỉnh?)')
        c = B.fetch_ca()
        if not c:
            return res(False, 'Không tải được CA từ http://%s:%s/cert' % (h, p))
        exp = ' (hết hạn %s)' % c['not_after'].strftime('%Y-%m-%d') if c.get('not_after') else ''
        return res(True, '%s:%s | invisible proxying BẬT | CA %s.0%s' % (h, p, c['hash'], exp))

    @staticmethod
    def fix():
        B.burp_manual()
        C.wait_user('Cấu hình Burp như trên rồi bấm Enter')

    @staticmethod
    def learn():
        B.burp_manual()
        h, p = C.CFG['BurpHost'], C.CFG['ProxyPort']
        L('nc -zv %s %s' % (h, p), 'succeeded = Burp đang nghe')
        L('curl -s http://%s:%s/cert -o burp-ca.der' % (h, p), 'tải CA (DER)')
        L('openssl x509 -inform DER -in burp-ca.der -subject_hash_old -noout', 'ra hash, vd 9a5ba575')
        L('openssl x509 -inform DER -in burp-ca.der -out 9a5ba575.0', 'đổi sang PEM, tên = <hash>.0')
        L('echo | openssl s_client -connect %s:%s -servername example.com 2>/dev/null | grep issuer' % (h, p),
          'ra PortSwigger = invisible proxying đã bật')


# ==================================================================== 9. CERT
@stage('cert', '9. CA Burp trong system store', False,
       ['App Java/Kotlin tin CA hệ thống (Android 14+ đọc /apex/com.android.conscrypt/cacerts).',
        'Flutter/Dart trên Android cũng đọc CA từ /system/etc/security/cacerts.',
        'Script bind CA Burp vào CẢ HAI chỗ, trong namespace của zygote và mọi app (không remount). '
        'Mất sau reboot -> resume tự làm lại.'])
class _Cert:
    @staticmethod
    def check():
        c = B.cert_cached()
        if not c:
            return res(False, 'Chưa có CA của Burp', 'Hoàn thành giai đoạn 8 (Burp) trước')
        C.show_cmd(SU('ls <cacerts>/%s.0' % c['hash']) + '   (Android 14+: xem trong namespace của zygote)')
        okk, path = B.system_cert_ok(c['hash'])
        if okk:
            return res(True, '%s.0 có trong %s' % (c['hash'], path))
        return res(False, 'Không thấy %s.0 trong %s' % (c['hash'], path), 'Script sẽ inject CA tạm thời')

    @staticmethod
    def fix():
        c = B.cert_cached()
        if c and B.inject_cert(c):
            C.ok('Đã inject CA (tạm thời tới lần reboot sau)')
            C.hint('App đang mở phải khởi động lại mới nhận CA (giai đoạn hook sẽ force-stop app).')

    @staticmethod
    def learn():
        c = B.cert_cached()
        h = c['hash'] if c else '<hash>'
        L('adb push tools/burp/%s.0 /data/local/tmp/' % h)
        LN('Ghi các dòng sau vào file inject.sh rồi: adb push inject.sh /data/local/tmp/ && ' + SU('sh /data/local/tmp/inject.sh'))
        for l in B.inject_lines(h):
            C.say('       ' + l, 'yellow')
        L(SU('ls /system/etc/security/cacerts/%s.0' % h), 'Android <= 13')


# ==================================================================== 10. APP
@stage('app', '10. Chọn app + nhận diện framework', True,
       ['Lấy UID của app (iptables lọc theo UID), kéo APK về để biết app là Flutter / React Native / Java...',
        'và app chạy bằng lib kiến trúc nào - arm64 trên máy x86_64 là chạy qua lớp dịch, Frida sẽ khác đi.'])
class _App:
    @staticmethod
    def check():
        pkg = CTX.get('package_arg') or C.sget('Package')
        if not pkg:
            return res(False, 'Chưa chọn app', 'Script sẽ hiện danh sách app để chọn')
        C.show_cmd('adb shell pm list packages -U %s   ;   adb shell dumpsys package %s' % (pkg, pkg))
        prof = A.update_profile(pkg)
        if not prof:
            return res(False, 'App %s chưa được cài trên máy ảo' % pkg, 'Chọn app khác hoặc cài app')
        CTX['app'] = prof
        C.sset('Package', pkg)
        A.show_warnings(prof)
        if prof.get('LibMismatch'):
            return res(False, 'App Flutter sẽ crash: chạy bằng %s nhưng libflutter.so chỉ có bản %s'
                       % (prof['PrimaryAbi'], ', '.join(prof['EngineAbis'])),
                       'Script sẽ cài đè với --abi %s (giữ dữ liệu)' % prof['FixAbi'])
        abi = prof['AppAbi'] + (' qua lớp dịch' if prof.get('Translated') else '')
        hk = prof['Hook'] + (' (bản patch-apk, không cần Frida)' if prof.get('Patched') else
                             ' (chế độ không Frida)' if prof.get('HookMode') == 'none' else '')
        return res(True, '%s | uid %s | %s | ABI %s | hook: %s' % (pkg, prof['Uid'], prof['Framework'], abi, hk))

    @staticmethod
    def fix():
        prof = CTX['app']
        if prof and prof.get('LibMismatch'):
            if C.confirm('Cài đè %s với --abi %s (giữ nguyên dữ liệu)?' % (prof['Package'], prof['FixAbi'])):
                if A.repair_abi(prof):
                    C.ok('Đã cài đè, Android sẽ chạy app bằng ' + prof['FixAbi'])
                    A.clear_native_libs(prof['Package'])
                    return
                C.bad('Cài đè thất bại (xem log). Có thể làm tay theo lệnh ở chế độ learn.')
            C.wait_user('Cài đè app bằng tay: adb install-multiple -r --abi %s <các file .apk>' % prof['FixAbi'])
            return
        sel = A.select_app()
        CTX['package_arg'] = sel
        C.sset('Package', sel)

    @staticmethod
    def learn():
        L('adb shell pm list packages -3 -U', 'app bên thứ 3 kèm UID')
        L('adb install -r app.apk')
        L('adb install-multiple -r base.apk split_config.x86_64.apk', 'split APK (.apks/.xapk giải nén ra)')
        L('adb shell pm path <package>')
        L('adb pull <đường_dẫn_base.apk> .')
        L('adb shell dumpsys package <package> | grep -E "userId|primaryCpuAbi|versionName"')
        L('unzip -l base.apk | grep -E "lib/.*\\.so"', 'libflutter.so => Flutter; libhermes.so => React Native...')
        LN('App Flutter crash với "is for EM_AARCH64 instead of EM_X86_64" dù không chạy Frida:')
        LN('  primaryCpuAbi là x86_64 mà libflutter.so chỉ có trong lib/arm64-v8a/ -> cài đè ép ABI:')
        L('adb install-multiple -r --abi arm64-v8a base.apk <split khác, bỏ split_config.x86_64.apk>', 'giữ dữ liệu')


# ==================================================================== 11. FRIDA-SERVER
@stage('frida', '11. frida-server trên máy ảo', False,
       ['frida-server phải CÙNG version với frida trên máy tính, và đúng kiến trúc mà APP chạy.',
        'App arm64 trên máy x86_64 cần frida-server arm64 (chạy qua lớp dịch). Mất sau reboot -> resume chạy lại.'])
class _Frida:
    @staticmethod
    def check():
        if CTX['app'] and CTX['app'].get('HookMode') == 'none':
            if CTX['app'].get('Patched'):
                return res(True, 'Bỏ qua: app là bản patch-apk, không cần Frida')
            return res(True, 'Bỏ qua: app đang ở chế độ không Frida (chỉ DNAT + CA hệ thống)')
        if not F.FV['client']:
            F.FV['client'] = F.client_version()
        want = want_frida_arch()
        cv = F.FV['client']
        if not cv:
            return res(False, 'Không đọc được version frida trên máy tính', 'Chạy lại giai đoạn 1 (Host)')
        C.show_cmd('adb push work/tmm_fridainv.sh + chạy bằng root: liệt kê frida-server* (version + sha256), symlink, tiến trình đang chạy')
        inv = F.inventory()
        mm = F.mismatch(inv, cv, want)
        if mm:
            F.show_inventory(inv, cv)
            return res(False, mm, 'Script sẽ dừng mọi frida-server, xoá bản lệch, đẩy frida-server %s (%s) rồi chạy lại' % (cv, want))
        if not F.frida_ps_ok():
            return res(False, 'frida-ps không kết nối được frida-server')
        p = next((x for x in inv['procs'] if x['bin'] == '/data/local/tmp/frida-server-' + want), {})
        extra = ''
        if CTX['app'] and CTX['app'].get('Translated'):
            extra = ' | bản %s chạy qua lớp dịch, khớp app %s' % (want, CTX['app']['AppAbi'])
        return res(True, 'máy tính frida %s = máy ảo frida-server %s (%s, pid %s), frida-ps OK%s' % (cv, cv, want, p.get('pid'), extra))

    @staticmethod
    def fix():
        want = want_frida_arch()
        if not want:
            C.bad("Không xác định được kiến trúc cần dùng ('%s')" % (D.S['dev'] or {}).get('abi'))
            return
        if not F.FV['client']:
            F.FV['client'] = F.client_version()
        if not F.FV['client']:
            C.bad('Chưa có frida client (giai đoạn 1)')
            return
        if CTX['app'] and CTX['app'].get('Translated'):
            C.info('App chạy %s qua lớp dịch, nên dùng frida-server bản %s thay vì bản của máy ảo.' % (CTX['app']['AppAbi'], want))
        cv = F.FV['client']
        if not F.sync_server(want, cv):
            return
        inv = F.inventory()
        mm = F.mismatch(inv, cv, want)
        if mm:
            C.warn('Sau khi đồng nhất vẫn chưa khớp: ' + mm)
            F.show_inventory(inv, cv)
        else:
            C.ok('Đã đồng nhất: máy tính frida %s = máy ảo frida-server %s (%s)' % (cv, cv, want))
        running = any(p['bin'] == '/data/local/tmp/frida-server-' + want for p in inv['procs'])
        if not running and CTX['app'] and CTX['app'].get('Translated'):
            C.warn('frida-server bản %s không chạy được trên máy ảo này (lớp dịch ARM không chạy binary arm64 từ shell).' % want)
            C.hint('Chuyển app sang chế độ không Frida: chỉ DNAT + CA hệ thống. App Java/Kotlin không pin cert thì vẫn đọc được.')
            if CTX['app'].get('Framework') == 'Flutter':
                C.hint('App Flutter: Dart đọc CA hệ thống đã bind ở giai đoạn cert, nên app không pin cert thì không Frida vẫn '
                       'đọc được. Burp báo lỗi TLS = app có pin: cần patch APK, máy thật arm64, hoặc APK có lib x86_64.')
            A.set_hook_mode(CTX['app'], 'none')

    @staticmethod
    def learn():
        v = F.FV['client'] or '<version>'
        arch = want_frida_arch() or '<arch>'
        L('frida --version', 'client, vd ' + v)
        if CTX['app'] and CTX['app'].get('Translated'):
            LN('App chạy %s qua lớp dịch ARM, nên lấy frida-server bản %s (theo app), không theo máy ảo.' % (CTX['app']['AppAbi'], arch))
        L('curl -LO https://github.com/frida/frida/releases/download/%s/frida-server-%s-android-%s.xz' % (v, v, arch))
        L('xz -d frida-server-%s-android-%s.xz' % (v, arch))
        L('adb push frida-server-%s-android-%s /data/local/tmp/frida-server-%s' % (v, arch, arch))
        L(SU('chmod 755 /data/local/tmp/frida-server-%s' % arch))
        L(SU('ln -sf /data/local/tmp/frida-server-%s /data/local/tmp/frida-server' % arch), 'giữ nhiều bản, đổi qua lại không phải push lại')
        L((SU('/data/local/tmp/frida-server -D')) + ' &', 'chạy nền')
        L('frida-ps -U', 'liệt kê process = kết nối OK')


# ==================================================================== 12. REDIRECT
@stage('redirect', '12. iptables: ép traffic app sang Burp', False,
       ['Flutter (và nhiều app) bỏ qua proxy hệ thống, nên dùng DNAT theo UID của app để ép TCP sang Burp.',
        'Chặn UDP (QUIC) và IPv6 để app phải đi IPv4 TCP. Rule mất sau reboot, và UID đổi khi cài lại app.'])
class _Redirect:
    @staticmethod
    def check():
        if not CTX['app']:
            return res(False, 'Chưa có app')
        uid = str(CTX['app']['Uid'])
        C.show_cmd(SU('iptables -t nat -S TMM_OUT') + '   ;   adb shell settings get global http_proxy')
        st = R.state()
        if not st['jump'] or st['uid'] != uid or st['dest'] != PH():
            extra = ''
            if st['uid'] and st['uid'] != uid:
                extra = ' (đang DNAT UID cũ %s: app đã cài lại nên UID đổi)' % st['uid']
            elif st['uid'] and not st['jump']:
                extra = ' (chain có rule nhưng 0 references: thiếu jump từ OUTPUT)'
            return res(False, 'Chưa có DNAT cho UID %s -> %s%s' % (uid, PH(), extra), 'Script sẽ tạo rule trong chain TMM_OUT / TMM_FLT')
        if C.CFG.get('BlockQuic') and not st['udp']:
            return res(False, 'Thiếu rule chặn QUIC')
        px = R.system_proxy()
        if not R.proxy_harmless(px):
            return res(False, "Proxy hệ thống đang là '%s' (cũ)" % px, 'Script sẽ gỡ (settings put global http_proxy :0)')
        if D.S['dev']:
            C.sset('BootId', D.S['dev']['boot'])
        return res(True, 'DNAT UID %s -> %s | đã chuyển %s gói' % (uid, PH(), st['packets']))

    @staticmethod
    def fix():
        if not R.proxy_harmless(R.system_proxy()):
            D.adb('shell', 'settings', 'put', 'global', 'http_proxy', ':0')
        R.apply(str(CTX['app']['Uid']))

    @staticmethod
    def learn():
        uid = CTX['app']['Uid'] if CTX['app'] else '<UID>'
        LN('Ghi các dòng sau vào rules.sh (UID app = %s, Burp = %s) rồi đẩy lên chạy MỘT lần bằng root:' % (uid, PH()))
        for l in R.lines(uid):
            C.say('       ' + l, 'yellow')
        L('adb push rules.sh /data/local/tmp/ && ' + SU('sh /data/local/tmp/rules.sh'))
        LN('Đừng gõ từng dòng có ; hoặc || theo kiểu adb shell su -c "a; b": nửa sau sẽ chạy bằng user shell.')
        L(SU('iptables -t nat -L TMM_OUT -v -n -x'), '(1 references) + pkts tăng = đã ép được')
        L('adb shell settings put global http_proxy :0', 'gỡ proxy cũ')


# ==================================================================== 13. HOOK
def wait_traffic(before):
    sec = int(C.CFG['TrafficWaitSec'])
    C.info('Thao tác trong app (đăng nhập, kéo để tải lại...) để app gửi request. Đang theo dõi bộ đếm DNAT (%d s)...' % sec)
    b = before or 0
    got = [0]

    def check():
        n = R.dnat_packets()
        if n and n > b:
            got[0] = n - b
            return True
        C.WAIT_NOTE[0] = 'chưa có gói mới'
        return False
    if C.wait_until('Đang theo dõi bộ đếm DNAT (dùng app đi)', check, sec, 3):
        C.ok('DNAT: +%d gói đã bị ép sang Burp' % got[0])
        return got[0]
    return 0


def diagnosis(hs, delta):
    C.say()
    C.say('     CHẨN ĐOÁN THEO 3 MỨC', 'white')
    udp, v6 = R.reject_packets()
    if not delta:
        C.bad('Mức 1 - chưa có gói nào bị DNAT sang Burp:')
        C.hint('app chưa gửi request (thao tác thêm), hoặc UID sai (app cài lại -> chạy resume),')
        C.hint('hoặc app giữ kết nối cũ từ trước khi đặt rule -> chạy lại hook (script force-stop app).')
        if v6:
            C.bad('   ip6tables đã chặn %d gói TCP IPv6 của app: app đi IPv6 và không tự lùi về IPv4.' % v6)
            C.hint('   Bỏ chặn để kiểm chứng: ' + SU('ip6tables -w -F TMM_FLT6') + '   (lúc đó IPv6 đi thẳng, không qua Burp)')
        if udp:
            C.warn('   iptables đã chặn %d gói UDP của app: app đang thử QUIC/HTTP3.' % udp)
            C.hint('   App không lùi về TCP thì bỏ chặn: ' + SU('iptables -w -F TMM_FLT'))
    else:
        C.ok('Mức 1 - DNAT OK (+%d gói tới Burp)' % delta)
    C.say('     Mức 2 - xem Burp > Dashboard > Event log:', 'white')
    C.hint('"violates HTTP protocol"               -> chưa bật Support invisible proxying')
    C.hint('"certificate_unknown" / "Remote host terminated the handshake" -> app từ chối CA: hook chưa patch được')
    C.hint('không có dòng nào                      -> traffic không tới Burp (sai cổng / listener / Mức 1)')
    C.say('     Mức 3 - hook:', 'white')
    msgs = {
        'patched': (C.ok, 'Hook báo đã patch'),
        'archmismatch': (C.bad, 'App và Frida lệch kiến trúc: không spawn/attach được trên máy ảo này. Script đã chuyển sang không Frida.'),
        'noprocess': (C.bad, 'Attach hụt: app chưa kịp chạy hoặc đã thoát. Chạy lại hook.'),
        'nopattern': (C.bad, 'Flutter: pattern không khớp -> chạy flutter-scan'),
        'error': (C.bad, 'Frida lỗi khi spawn: xem log frida, thử chạy lại (frida-server có thể đã chết)'),
    }
    if hs == 'nohook' and CTX['app'] and CTX['app'].get('Patched'):
        C.info('App là bản patch-apk (không Frida). Nếu Event log vẫn báo lỗi TLS:')
        C.hint('- lỗi chỉ ở vài host (Firebase, Google, WebView...): phần đó đi qua Java, dùng CA hệ thống -> kiểm tra giai đoạn cert.')
        C.hint('- lỗi ở mọi host của app: app có pin thêm ở tầng Dart/Java, hoặc patch nhầm hàm -> gửi libflutter.so để kiểm tra.')
        C.hint('App tự thoát / báo "ứng dụng bị sửa đổi" ngay khi mở: app có kiểm tra chữ ký -> ./start.sh unpatch-apk để về bản gốc.')
    elif hs == 'nohook':
        C.warn('Đang chạy KHÔNG Frida (chỉ DNAT + CA hệ thống).')
        if CTX['app'] and CTX['app'].get('Framework') == 'Flutter':
            C.hint('App Flutter: Dart vẫn đọc CA hệ thống đã bind, nên Event log báo lỗi TLS = app pin cert / tự kiểm tra '
                   'chứng chỉ (hoặc giai đoạn cert chưa OK).')
        else:
            C.hint('Event log báo lỗi TLS = app có pin cert.')
        C.hint('Khi đó cần: patch-apk (menu 12), máy Android thật đúng kiến trúc, hoặc xin bản APK có lib khớp máy ảo.')
    elif hs in msgs:
        msgs[hs][0](msgs[hs][1])
    else:
        C.warn('Hook: %s (xem log frida)' % hs)
    C.hint('App báo lỗi ngay lúc mở (vd "-6 Lỗi kiểm tra phân quyền"): request đầu chạy trước khi hook xong -> KHÔNG tắt app, đăng xuất rồi đăng nhập lại.')


def offer_patch(prof):
    """Frida không hook được app Flutter -> đề nghị patch-apk. Trả về profile mới (UID mới, đã đặt lại DNAT)."""
    C.warn('Frida không hook được app Flutter này trên máy ảo hiện tại, nên chế độ không Frida sẽ KHÔNG đọc được HTTPS.')
    C.hint('Giải pháp: patch-apk = patch libflutter.so trong APK, ký lại, cài lại (mất dữ liệu app; APK gốc được lưu lại).')
    if not C.ask_yes_no('Chạy patch-apk cho %s ngay?' % prof['Package'], False):
        C.hint('Để sau: ./start.sh patch-apk (menu 12).')
        return None
    stage_id = C.CUR_STAGE[0]
    newp = P.patch_app(prof)
    C.CUR_STAGE[0] = stage_id
    if not newp or not newp.get('Patched'):
        return None
    CTX['app'] = newp
    C.info('Đặt lại DNAT cho UID mới %s' % newp['Uid'])
    R.apply(str(newp['Uid']))
    return newp


def run_nohook(prof):
    if prof.get('Patched'):
        C.info('Mở app bản patch-apk (không Frida): Dart đã bỏ kiểm tra chứng chỉ, DNAT ép traffic sang Burp.')
        F.stop_old_hook()
        A.start_normally(prof['Package'])
        return 'nohook'
    C.info('Mở app KHÔNG dùng Frida: chỉ dựa vào DNAT + CA Burp trong system store.')
    if prof.get('Framework') == 'Flutter':
        C.info('App Flutter: Dart đọc CA từ /system/etc/security/cacerts (đã bind ở giai đoạn cert), nên app không pin cert '
               'thì Burp đọc được.')
        C.hint('Burp báo lỗi TLS ở mọi host của app = app có pin cert: patch-apk, máy thật arm64, hoặc APK có lib x86_64.')
    else:
        C.hint('App Java/Kotlin đọc CA từ system store, nên cách này đủ khi app không pin cert.')
    F.stop_old_hook()
    A.start_normally(prof['Package'])
    return 'nohook'


@stage('hook', '13. Hook + xác nhận trong Burp', False,
       ['Mở app kèm script tắt kiểm tra TLS theo framework, đọc log xem đã patch chưa, theo dõi bộ đếm DNAT,',
        'rồi hỏi bạn Burp đã hiện request chưa. App lệch kiến trúc: thử spawn -> attach -> không Frida.'],
       retry_runs_fix=True)
class _Hook:
    @staticmethod
    def check():
        if CTX['hook_result']:
            return CTX['hook_result']
        return res(False, 'Chưa chạy hook trong lần này')

    @staticmethod
    def fix():
        CTX['hook_result'] = None
        prof = CTX['app']
        if not prof:
            return
        if prof.get('HookMode') == 'none' and prof.get('Framework') == 'Flutter' and not prof.get('Patched'):
            prof = offer_patch(prof) or prof
        before = R.dnat_packets()
        if prof.get('HookMode') == 'none':
            hs = run_nohook(prof)
        else:
            scripts = F.hook_scripts(prof, B.cert_cached() or {'pem_text': ''})
            if not scripts:
                C.bad('Không có script hook (tải từ GitHub thất bại?)')
                C.wait_user('Kiểm tra mạng, hoặc chép script .js vào hooks/custom/')
                return
            C.info('Script nạp vào app: ' + ', '.join(os.path.basename(s) for s in scripts))
            hs = F.watch_log(F.start_hook(prof, scripts), prof['Hook'])
            if hs == 'archmismatch':
                C.warn('App chạy bằng lib %s, còn tiến trình Frida spawn ra lại khác kiến trúc nên app crash.' % prof['AppAbi'])
                A.clear_native_libs(prof['Package'])
                if C.confirm('Thử lại bằng chế độ attach (mở app bình thường rồi Frida bám vào tiến trình)?'):
                    hs = F.watch_log(F.start_hook(prof, scripts, attach=True), prof['Hook'])
                if hs in ('archmismatch', 'noprocess', 'error', 'timeout'):
                    C.warn('Không hook được app này trên máy ảo hiện tại.')
                    A.set_hook_mode(prof, 'none')
                    A.clear_native_libs(prof['Package'])
                    if prof.get('Framework') == 'Flutter':
                        newp = offer_patch(prof)
                        if newp:
                            prof = newp
                            before = R.dnat_packets()
                    hs = run_nohook(prof)
            elif hs == 'nopattern' and C.confirm('Chạy flutter-scan để tự tìm pattern cho libflutter.so này?'):
                if flutter_scan():
                    CTX['hook_result'] = res(False, 'Đã có pattern mới, cần chạy lại hook', 'Bấm Enter để chạy lại')
                    return
        delta = wait_traffic(before)
        seen = C.ask_yes_no('Burp > Proxy > HTTP history đã thấy request của app (đọc được nội dung) chưa?', False)
        if seen:
            CTX['hook_result'] = res(True, 'Hook: %s | DNAT +%d gói | Burp đã giải mã được' % (hs, delta))
            if hs == 'nohook':
                if prof.get('Patched'):
                    C.hint('Bản patch-apk hoạt động. Sau reboot máy ảo: chạy resume (DNAT mất khi reboot) rồi mở app.')
                else:
                    C.hint('App này không pin cert nên không cần Frida. Lần sau chạy lại là xong.')
            else:
                C.hint('Frida đang chạy nền (pid %s). Đóng app thì chạy lại hook.' % C.sget('HookPid'))
        else:
            diagnosis(hs, delta)
            CTX['hook_result'] = res(False, 'Chưa thấy request trong Burp (hook: %s, DNAT +%d)' % (hs, delta),
                                     'Sửa theo chẩn đoán rồi bấm Enter để chạy lại')

    @staticmethod
    def learn():
        prof = CTX['app'] or {}
        pkg = prof.get('Package', '<package>')
        if prof.get('Translated'):
            LN('App này chạy lib %s qua lớp dịch ARM. frida -f (spawn) sẽ làm app crash với lỗi:' % prof['AppAbi'])
            LN('  dlopen failed: "...libflutter.so" is for EM_AARCH64 (183) instead of EM_X86_64 (62)')
            LN('Dính crash đó thì dọn thư mục lib đã giải nén rồi mới mở lại app:')
            L(SU('rm -rf /data/data/%s/app_lib' % pkg))
            LN('Thứ tự nên thử: 1) frida-server đúng kiến trúc của app  2) attach thay vì spawn  3) bỏ Frida.')
            if prof.get('Framework') == 'Flutter':
                LN('App Flutter qua lớp dịch: Frida không hook được -> patch tĩnh (xem docs/HUONG_DAN_THU_CONG.md, mục patch-apk):')
                L('python3 helpers/patch_apk.py --abi arm64-v8a --out work/patched --apksigner $ANDROID_HOME/build-tools/35.0.0/lib/apksigner.jar '
                  '--keystore tools/tmm-patch.keystore --extra hooks/flutter/extra-patterns.json work/apps/%s/*.apk' % pkg)
                L('adb uninstall %s && adb install-multiple -g --abi arm64-v8a work/patched/*.apk' % pkg, 'MẤT dữ liệu app')
        L('adb shell am force-stop ' + pkg, 'đóng app để kết nối cũ không còn')
        if prof.get('Hook') == 'flutter':
            L('frida -U -f %s -l tools/hooks/flutter-tls.patched.js' % pkg, 'Flutter, spawn')
            L('frida -U -n %s -l tools/hooks/flutter-tls.patched.js' % pkg, 'Flutter, attach vào app đang chạy')
            LN('Đợi dòng: [+] ssl_verify_peer_cert has been patched')
        else:
            L('cd tools/hooks/httptoolkit && frida -U -f %s -l config.generated.js -l native-tls-hook.js '
              '-l android/android-system-certificate-injection.js -l android/android-certificate-unpinning.js '
              '-l android/android-certificate-unpinning-fallback.js' % pkg, 'Java/Kotlin')
            LN('Đợi dòng: == Certificate unpinning completed ==')
        LN('Chạy nền không cần prompt: thêm  -q -t inf -o frida.log  rồi  tail -f frida.log')
        LN('Không hook được thì mở app bình thường, chỉ dựa vào DNAT + CA hệ thống:')
        L('adb shell monkey -p %s -c android.intent.category.LAUNCHER 1' % pkg)
        L(SU('iptables -t nat -L TMM_OUT -v -n -x'), 'pkts tăng khi bạn thao tác trong app')
        L(SU('ip6tables -L TMM_FLT6 -v -n -x'), 'pkts tăng = app đang đi IPv6 và bị chặn')
        LN('Cuối cùng: Burp > Proxy > HTTP history phải có request của app.')


# ==================================================================== engine
def retry_choice():
    if C.OPTS['noninteractive']:
        return 's'
    return C._read('  [Enter] = kiểm tra lại (sau khi bạn sửa) | a = để script tự xử lý lại | s = bỏ qua | q = thoát: ').strip().lower()


def invoke(st, mode):
    C.CUR_STAGE[0] = st.id
    C.MANUAL_USED[0] = False
    C.title(st.title)
    for w in st.why:
        C.say('  ' + w, 'dcyan')
    try:
        if mode == 'learn':
            return invoke_learn(st)
        okk, msg, hn = st.check()
        if okk:
            C.ok(msg)
            C.add_report(st.id, st.title, 'OK', msg)
            return True
        C.bad(msg)
        if hn:
            C.hint(hn)
        if mode == 'check':
            C.add_report(st.id, st.title, 'FAIL', msg)
            return False
        run_fix, tries = True, 0
        while True:
            tries += 1
            if tries > 12:
                C.warn('Thử lại quá nhiều lần mà không đổi gì - bỏ qua giai đoạn này.')
                raise C.Skip()
            if run_fix:
                st.fix()
            okk, msg, hn = st.check()
            if okk:
                C.ok(msg)
                C.add_report(st.id, st.title, 'MANUAL' if C.MANUAL_USED[0] else 'FIXED', msg)
                return True
            C.bad(msg)
            if hn:
                C.hint(hn)
            a = retry_choice()
            if a == 'q':
                raise C.Quit()
            if a == 's':
                raise C.Skip()
            run_fix = a == 'a' or st.retry_runs_fix
            C.MANUAL_USED[0] = True
    except C.Skip:
        C.warn('Bỏ qua giai đoạn này')
        C.add_report(st.id, st.title, 'SKIP', 'bỏ qua')
        return False
    except C.Quit:
        C.add_report(st.id, st.title, 'SKIP', 'thoát giữa chừng')
        raise
    except KeyboardInterrupt:
        raise C.Quit() from None
    except Exception as e:  # noqa: BLE001
        import traceback
        C.bad('Lỗi không mong muốn: %s' % e)
        C.log(traceback.format_exc())
        C.add_report(st.id, st.title, 'FAIL', 'lỗi: %s' % e)
        return False


def invoke_learn(st):
    C.say()
    C.say('  Gõ các lệnh sau trong MỘT TERMINAL KHÁC (đứng ở thư mục toolkit):', 'white')
    st.learn()
    while True:
        if C.OPTS['noninteractive']:
            raise C.Skip()
        a = C._read('  Gõ xong bấm [Enter] để script kiểm tra | a = để script tự làm | s = bỏ qua | q = thoát: ').strip().lower()
        if a == 'q':
            raise C.Quit()
        if a == 's':
            raise C.Skip()
        if a == 'a':
            st.fix()
        okk, msg, hn = st.check()
        if okk:
            C.ok(msg)
            C.add_report(st.id, st.title, 'OK', msg)
            return True
        C.bad(msg)
        if hn:
            C.hint(hn)
        C.info('Chưa đạt, xem lại lệnh ở trên (hoặc a = để script tự làm).')


ENV_STAGES = ['host', 'java', 'sdk', 'kvm', 'avd', 'device', 'root']
CAPTURE = ['burp', 'cert', 'app', 'frida', 'redirect']
PIPELINES = {
    'auto': ENV_STAGES + CAPTURE + ['hook'],
    'setup': ENV_STAGES,
    'resume': ENV_STAGES + CAPTURE,
    'check': ENV_STAGES + CAPTURE,
    'learn': ENV_STAGES + CAPTURE + ['hook'],
    'hook': ENV_STAGES + CAPTURE + ['hook'],
    'base': ['sdk', 'device', 'root'],
}


def pipeline(name, mode):
    all_ok = True
    for sid in PIPELINES[name]:
        st = STAGES[sid]
        if not invoke(st, mode):
            all_ok = False
            if st.critical:
                C.bad('Giai đoạn bắt buộc chưa đạt: dừng tại đây.')
                break
    return all_ok


# ==================================================================== flutter-scan
def flutter_scan():
    prof = CTX['app']
    if not prof:
        C.bad('Chưa chọn app')
        return False
    if prof['Framework'] != 'Flutter':
        C.warn('App %s không phải Flutter (%s)' % (prof['Package'], prof['Framework']))
        return False
    abi = prof.get('AppAbi') or (D.S['dev'] or {}).get('abi', '')
    lib = os.path.join(C.WORK, 'apps', prof['Package'], 'libflutter-%s.so' % abi)
    if not any(C.zip_extract_one(a, 'lib/%s/libflutter.so' % abi, lib) for a in A.pull_apks(prof['Package'])):
        C.bad('Không thấy lib/%s/libflutter.so trong APK' % abi)
        return False
    C.info('Đã lấy ' + os.path.relpath(lib, C.ROOT))
    nv = os.path.join(F.hooks_dir(), 'nviso-disable-flutter-tls.js')
    if not os.path.exists(nv):
        F.update_hook_sources()
    scan = os.path.join(C.ROOT, 'helpers', 'flutter_scan.py')
    out = C.run([sys.executable, scan, lib, '--js', nv, '--extra', F.extra_patterns_file(), '--write'],
                display='python3 helpers/flutter_scan.py %s --js nviso-disable-flutter-tls.js --extra hooks/flutter/extra-patterns.json --write'
                % os.path.basename(lib), timeout=600)
    for l in out:
        C.say('     ' + l)
    return C.LAST_EXIT[0] == 0
