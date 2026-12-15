#!/usr/bin/env python3
"""TheMythOf_Mobile (Linux) - dựng môi trường Android từ con số 0 và bắt HTTPS của app (kể cả Flutter) qua Burp.

  ./start.sh                  menu
  ./start.sh auto             từ đầu đến cuối (dựng SDK, máy ảo, root, Burp, cert, app, frida, iptables, hook)
  ./start.sh setup            chỉ dựng môi trường: Java, SDK, KVM, máy ảo, root
  ./start.sh avd              chọn / tạo máy ảo khác
  ./start.sh resume           sau khi tắt/mở máy ảo: kiểm tra + khôi phục cấu hình bị mất
  ./start.sh check            chỉ kiểm tra, không sửa
  ./start.sh learn            hướng dẫn từng bước, bạn tự gõ lệnh, script kiểm tra
  ./start.sh app              chọn / cài app khác
  ./start.sh hook             chạy hook vào app đang chọn
  ./start.sh flutter-scan     tìm pattern mới cho libflutter.so
  ./start.sh patch-apk        patch libflutter.so trong APK (app Flutter Frida không hook được), cài bản patch
  ./start.sh unpatch-apk      cài lại bản gốc đã lưu khi patch
  ./start.sh clean            gỡ iptables, tắt frida, gỡ proxy hệ thống
  ./start.sh prefetch         tải trước công cụ (frida-server, rootAVD, script hook)
  ./start.sh update-hooks     tải lại script hook mới nhất
  ./start.sh run --apk app.apk --ca burp.der --proxy http://127.0.0.1:8080 [--script hook.js] [--fresh]
                              CHẠY NHANH: tự dựng SDK + image Android 16, máy ảo riêng, CA hệ thống, traffic qua Burp,
                              cài app (đúng ABI), frida-server. Thiếu tham số thì script hỏi.
  ./start.sh run-stop         tắt máy ảo + shim của phiên chạy nhanh

Tuỳ chọn: --package <id>  --serial <emulator-5554>  -y (tự đồng ý)  -n (không hỏi gì)
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from tmm import antidetect as AD,  app as A          # noqa: E402
from tmm import common as C       # noqa: E402
from tmm import device as D       # noqa: E402
from tmm import frida as F        # noqa: E402
from tmm import patch as P        # noqa: E402
from tmm import dashboard as DB    # noqa: E402
from tmm import redirect as R     # noqa: E402
from tmm import quick as Q        # noqa: E402
from tmm import sdk as K          # noqa: E402
from tmm import stages as S       # noqa: E402

ACTIONS = ['menu', 'auto', 'setup', 'avd', 'resume', 'check', 'learn', 'app', 'hook', 'flutter-scan', 'antidetect',
           'clean', 'prefetch', 'update-hooks', 'patch-apk', 'unpatch-apk', 'run', 'run-stop']
QUICK = {}


def reset_run():
    C.REPORT.clear()
    C.STAGE_CMDS.clear()
    S.CTX['hook_result'] = None
    C.CUR_STAGE[0] = 'main'


def action(name):
    reset_run()
    try:
        if name == 'auto':
            S.pipeline('auto', 'auto')
        elif name == 'setup':
            if S.pipeline('setup', 'auto'):
                C.ok('Môi trường đã sẵn sàng. Tiếp theo: ./start.sh auto (hoặc menu 1).')
        elif name == 'avd':
            for sid in ('java', 'sdk', 'kvm'):
                if not S.invoke(S.STAGES[sid], 'auto'):
                    return
            C.CUR_STAGE[0] = 'avd'
            C.title('Chọn / tạo máy ảo')
            name_ = S.choose_avd(force_menu=True)
            if name_:
                C.sset('AvdName', name_)
                C.add_report('avd', 'Máy ảo', 'OK', name_)
                running = D.select_device(no_prompt=True) == 'ok' and D.avd_name_of(D.S['serial']) == name_
                if not running and C.confirm('Bật máy ảo %s ngay?' % name_):
                    S.invoke(S.STAGES['device'], 'auto')
        elif name == 'resume':
            C.info('Resume: kiểm tra lại từng thứ bị mất khi máy ảo khởi động lại (adb root, frida-server, '
                   'iptables, CA tạm, UID app) và làm lại.')
            if S.pipeline('resume', 'auto') and C.confirm('Mọi thứ đã sẵn sàng. Chạy hook vào app ngay?'):
                S.invoke(S.STAGES['hook'], 'auto')
        elif name == 'check':
            S.pipeline('check', 'check')
        elif name == 'learn':
            C.say()
            C.say('  CHẾ ĐỘ LEARN: mỗi giai đoạn script giải thích, in lệnh để bạn tự gõ ở terminal khác,', 'white')
            C.say('  bạn bấm Enter thì script kiểm tra. Gõ a nếu muốn script tự làm bước đó.', 'white')
            S.pipeline('learn', 'learn')
        elif name == 'app':
            if S.pipeline('base', 'auto'):
                C.CUR_STAGE[0] = 'app'
                C.title('Chọn / cài app')
                D.device_info()
                sel = A.select_app()
                prof = A.update_profile(sel, force=True)
                if prof:
                    C.sset('Package', sel)
                    S.CTX['app'] = prof
                    A.show_warnings(prof)
                    C.ok('Đã chọn %s | %s | uid %s | ABI %s | hook: %s' % (sel, prof['Framework'], prof['Uid'],
                                                                          prof['AppAbi'], prof['Hook']))
                    C.add_report('app', 'Chọn app', 'OK', '%s (%s)' % (sel, prof['Framework']))
                    if C.confirm('Cấu hình iptables + chạy hook cho app này luôn?'):
                        S.CTX['package_arg'] = sel
                        S.pipeline('hook', 'auto')
        elif name == 'hook':
            S.pipeline('hook', 'auto')
        elif name == 'run':
            q = dict(QUICK)
            QUICK.clear()
            Q.run(q.get('apk'), q.get('ca'), q.get('proxy'), q.get('scripts') or [], q.get('fresh', False),
                  q.get('gpu'), q.get('headless'), 'ca' in q)
        elif name == 'run-stop':
            C.title('Dừng phiên chạy nhanh')
            Q.stop_session()
            C.ok('Đã dừng (máy ảo %s vẫn giữ dữ liệu, lần sau chạy lại là có).' % Q.AVD)
        elif name == 'flutter-scan':
            if S.pipeline('base', 'auto'):
                D.device_info()
                if S.invoke(S.STAGES['app'], 'auto'):
                    C.CUR_STAGE[0] = 'flutter-scan'
                    C.title('flutter-scan: tìm pattern ssl_verify_peer_cert')
                    okk = S.flutter_scan()
                    C.add_report('flutter-scan', 'flutter-scan', 'OK' if okk else 'FAIL', 'hooks/flutter/extra-patterns.json')
        elif name == 'antidetect':
            if S.pipeline('base', 'auto'):
                D.device_info()
                if S.invoke(S.STAGES['app'], 'auto'):
                    C.CUR_STAGE[0] = 'antidetect'
                    C.title('Anti-detect: tự vượt kiểm tra root / máy ảo')
                    AD.run('all')
        elif name in ('patch-apk', 'unpatch-apk'):
            if S.invoke(S.STAGES['java'], 'auto') and S.pipeline('base', 'auto'):
                D.device_info()
                if S.invoke(S.STAGES['app'], 'auto'):
                    prof = S.CTX['app']
                    if name == 'patch-apk':
                        newp = P.patch_app(prof)
                        okk = bool(newp and newp.get('Patched'))
                        C.add_report('patch-apk', 'patch-apk', 'OK' if okk else 'FAIL',
                                     '%s %s' % (prof['Package'], (newp or {}).get('Patched', {}).get('Addr', '')))
                    else:
                        newp = P.unpatch_app(prof)
                        okk = bool(newp)
                        C.add_report('unpatch-apk', 'unpatch-apk', 'OK' if okk else 'FAIL', prof['Package'])
                    if okk:
                        S.CTX['app'] = newp
                        S.CTX['package_arg'] = newp['Package']
                        C.info('App đã cài lại nên UID đổi: cần đặt lại iptables (giai đoạn redirect).')
                        if C.confirm('Chạy luôn redirect + hook cho app này?'):
                            S.pipeline('hook', 'auto')
        elif name == 'clean':
            if S.pipeline('base', 'auto'):
                C.CUR_STAGE[0] = 'clean'
                C.title('Clean')
                F.stop_old_hook()
                okk = R.clean()
                D.root_cmd('pkill -f frida-server')
                px = R.system_proxy()
                if px and px not in ('null', ':0') and C.confirm("Gỡ proxy hệ thống '%s'?" % px):
                    D.adb('shell', 'settings', 'put', 'global', 'http_proxy', ':0')
                C.info('CA inject tạm sẽ tự mất khi reboot máy ảo (không cần gỡ).')
                C.add_report('clean', 'Clean', 'OK' if okk else 'FAIL', 'gỡ chain TMM_*, rule DNAT/REJECT cũ, tắt frida')
        elif name == 'prefetch':
            if S.invoke(S.STAGES['host'], 'auto'):
                C.CUR_STAGE[0] = 'prefetch'
                C.title('Prefetch: tải trước công cụ vào tools/')
                ok_h = F.update_hook_sources(force=True)
                v = F.client_version()
                for arch in ('x86_64', 'arm64'):
                    F.server_file(v, arch)
                ok_r = bool(D.rootavd_dir())
                C.add_report('prefetch', 'Prefetch', 'OK' if ok_h and ok_r else 'FAIL',
                             'frida-server %s (x86_64, arm64) | rootAVD: %s | script hook: %s' % (v, ok_r, ok_h))
        elif name == 'update-hooks':
            C.CUR_STAGE[0] = 'update-hooks'
            C.title('Tải lại script hook')
            okk = F.update_hook_sources(force=True)
            C.add_report('update-hooks', 'Update hooks', 'OK' if okk else 'FAIL', 'tools/hooks/')
    except C.Quit:
        C.warn('Đã dừng theo yêu cầu.')
    except KeyboardInterrupt:
        C.warn('Đã dừng (Ctrl+C).')
    finally:
        C.write_report(name, D.S['serial'])


def status_line():
    adb = K.adb_bin()
    if not adb:
        C.say('  Trạng thái: chưa có Android SDK (chọn 2 = Setup để script dựng từ đầu)', 'dgray')
        return
    D.S['adb'] = adb
    if D.select_device(no_prompt=True) != 'ok':
        C.say('  Trạng thái: chưa có máy ảo nào đang chạy | AVD đã chọn: %s' % (C.sget('AvdName') or '(chưa)'), 'dgray')
        return
    boot = ''.join(D.adbq('shell', 'cat', '/proc/sys/kernel/random/boot_id')).strip()
    C.say('  Thiết bị: %s (%s)   App: %s' % (D.S['serial'], D.avd_name_of(D.S['serial']) or '?',
                                           C.sget('Package') or '(chưa chọn)'), 'dgray')
    prev = C.sget('BootId')
    if prev and boot and prev != boot:
        C.say('  >> Máy ảo đã khởi động lại từ lần cấu hình trước: chọn 3 (Resume) để khôi phục.', 'yellow')


MENU = [('1', 'auto', 'Auto          từ đầu đến cuối (dừng ở bước cần bạn làm)'),
        ('2', 'setup', 'Setup         chỉ dựng môi trường: Java, SDK, KVM, máy ảo, root'),
        ('3', 'resume', 'Resume        sau khi tắt/mở máy ảo: kiểm tra + khôi phục cấu hình bị mất'),
        ('4', 'check', 'Check         chỉ kiểm tra, không sửa'),
        ('5', 'learn', 'Learn         hướng dẫn từng bước, bạn tự gõ lệnh'),
        ('6', 'avd', 'AVD           chọn / tạo máy ảo khác'),
        ('7', 'app', 'App           chọn / cài app khác'),
        ('8', 'hook', 'Hook          chạy hook vào app đang chọn'),
        ('9', 'flutter-scan', 'Flutter-scan  tìm pattern mới khi Flutter báo "could not be located"'),
        ('10', 'clean', 'Clean         gỡ iptables, tắt frida'),
        ('11', 'prefetch', 'Prefetch      tải trước công cụ'),
        ('12', 'patch-apk', 'Patch-apk     patch libflutter.so trong APK (Flutter mà Frida không hook được)'),
        ('13', 'unpatch-apk', 'Unpatch-apk   cài lại bản gốc của app đã patch'),
        ('14', 'antidetect', 'Anti-detect   tự vượt kiểm tra root / máy ảo (ghi audit)'),
        ('15', 'run', 'Chạy nhanh    chỉ cần APK + CA + proxy: tự làm máy ảo Android 16, CA, Burp, Frida'),
        ('16', 'run-stop', 'Dừng nhanh    tắt máy ảo + shim của chế độ chạy nhanh')]


def menu():
    while True:
        C.title('TheMythOf_Mobile (Linux) - bắt HTTPS app Android qua Burp')
        status_line()
        C.say()
        for k, _, label in MENU:
            C.say('  %3s. %s' % (k, label))
        C.say('    0. Thoát')
        try:
            a = input('  Chọn: ').strip()
        except (EOFError, KeyboardInterrupt):
            return
        if a in ('0', 'q', ''):
            if a == '':
                continue
            return
        hit = [n for k, n, _ in MENU if k == a]
        if hit:
            action(hit[0])
        else:
            C.warn('Chọn 0-%s' % MENU[-1][0])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('action', nargs='?', default='menu', choices=ACTIONS)
    ap.add_argument('--package')
    ap.add_argument('--serial')
    ap.add_argument('-y', '--yes', action='store_true', help='tự đồng ý các câu hỏi xin phép (không áp dụng cho điều khoản SDK)')
    ap.add_argument('-n', '--non-interactive', action='store_true', help='không hỏi gì; bước cần làm tay sẽ bị bỏ qua')
    g = ap.add_argument_group('chạy nhanh (run)')
    g.add_argument('--apk', help='file .apk / .apks / .xapk hoặc thư mục split APK')
    g.add_argument('--ca', help='CA của Burp (.der/.crt/.pem); bỏ trống = tải từ Burp')
    g.add_argument('--proxy', help='địa chỉ Burp, vd http://127.0.0.1:8080')
    g.add_argument('--script', action='append', default=[], help='script Frida nạp khi mở app (lặp lại được)')
    g.add_argument('--fresh', action='store_true', help='xoá sạch dữ liệu máy ảo khi bật (-wipe-data)')
    g.add_argument('--gpu', help='chế độ GPU của emulator (mặc định auto, không có màn hình thì swiftshader_indirect)')
    g.add_argument('--headless', action='store_true', default=None, help='chạy emulator không cửa sổ')
    a = ap.parse_args()
    for k in ('apk', 'ca', 'proxy', 'gpu', 'headless'):
        if getattr(a, k) is not None:
            QUICK[k] = getattr(a, k)
    QUICK['scripts'] = a.script
    QUICK['fresh'] = a.fresh
    C.load_config()
    C.load_state()
    C.OPTS['yes'] = a.yes
    C.OPTS['noninteractive'] = a.non_interactive
    D.S['serial_arg'] = a.serial
    S.CTX['package_arg'] = a.package
    if os.geteuid() == 0 and not os.environ.get('TMM_ALLOW_ROOT'):
        C.warn('Đừng chạy toolkit bằng sudo/root: SDK và máy ảo sẽ thuộc root, Android Studio của bạn không dùng được.')
        C.hint('Chạy lại bằng user thường; script tự hỏi sudo đúng chỗ cần.')
        sys.exit(1)
    C.say('TheMythOf_Mobile (Linux) | log: ' + os.path.relpath(C.LOG_FILE, C.ROOT), 'dgray')
    if a.action == 'menu':
        DB.run(action, reset_run)
    else:
        action(a.action)


if __name__ == '__main__':
    main()
