"""dashboard.py - màn hình chính tương tác (Linux): bảng trạng thái, đề xuất bước tiếp theo, giải thích từng mục,
hỏi đáp khi gặp lỗi. Nội dung giải thích lấy từ docs/help.json (dùng chung với bản Windows và docs/guide.html)."""
import json
import os
import re
import shutil
import subprocess

from . import app as A
from . import common as C
from . import stages as S

BOARD_STAGES = ['host', 'java', 'sdk', 'kvm', 'avd', 'device', 'root', 'burp', 'cert', 'app', 'frida', 'redirect']
NEEDS = {'sdk': ['java'], 'avd': ['sdk'], 'device': ['sdk'], 'root': ['device'], 'cert': ['device', 'root', 'burp'],
         'app': ['device'], 'frida': ['root', 'app'], 'redirect': ['root', 'app']}
GROUPS = [('CHẠY NHANH (APK + CA + proxy)', [('15', 'run'), ('16', 'run-stop')]),
          ('CHẠY', [('1', 'auto'), ('3', 'resume'), ('8', 'hook')]),
          ('APP', [('7', 'app'), ('12', 'patch-apk'), ('13', 'unpatch-apk'), ('14', 'antidetect'), ('9', 'flutter-scan')]),
          ('MÔI TRƯỜNG / MÁY ẢO', [('2', 'setup'), ('6', 'avd')]),
          ('KIỂM TRA / HỌC', [('4', 'check'), ('5', 'learn')]),
          ('DỌN / CHUẨN BỊ', [('10', 'clean'), ('11', 'prefetch')])]
KEYS = {k: n for _, items in GROUPS for k, n in items}

_HELP = {}
BOARD = []
STATE = {'suggest': None}


def lx(text):
    """Văn bản help viết theo Windows -> đổi cho Linux."""
    t = str(text).replace('.\\mobile.ps1', './start.sh').replace('tools\\venv', 'tools/venv-linux')
    t = t.replace('-Serial ', '--serial ').replace('\\', '/')
    return t


def help_data():
    if not _HELP:
        try:
            with open(os.path.join(C.ROOT, 'docs', 'help.json'), encoding='utf-8') as f:
                _HELP.update(json.load(f))
        except (OSError, ValueError):
            _HELP.update({'actions': {}, 'stages': {}, 'problems': [], 'flow': {'lines': [], 'summary': [], 'title': ''}})
    return _HELP


def action_info(name):
    return help_data()['actions'].get(name) or {'name': name, 'short': '', 'what': [], 'when': [], 'you': []}


def stage_name(sid):
    return (help_data()['stages'].get(sid) or {}).get('name', sid)


# ------------------------------------------------------------------ bảng trạng thái
def update_board():
    """Chạy phần KIỂM TRA (không sửa) của từng giai đoạn, im lặng, không hỏi gì."""
    rows, ok = [], {}
    old_ni = C.OPTS['noninteractive']
    C.SILENT[0], C.OPTS['noninteractive'] = True, True
    S.CTX['app'], S.CTX['rebooted'] = None, False
    try:
        for sid in BOARD_STAGES:
            miss = [n for n in NEEDS.get(sid, []) if not ok.get(n)]
            if miss:
                rows.append({'id': sid, 'state': 'WAIT', 'msg': "chờ: cần '%s' trước" % stage_name(miss[0]), 'hint': ''})
                continue
            C.CUR_STAGE[0] = sid
            try:
                r = S.STAGES[sid].check()
            except Exception as e:  # noqa: BLE001 - kiểm tra lỗi gì cũng chỉ hiện lên bảng
                r = S.res(False, 'lỗi khi kiểm tra: %s' % e)
            r_ok, r_msg, r_hint = (tuple(r) + ('', '', ''))[:3]
            ok[sid] = bool(r_ok)
            rows.append({'id': sid, 'state': 'OK' if r_ok else 'FAIL', 'msg': str(r_msg), 'hint': str(r_hint or '')})
    finally:
        C.SILENT[0], C.OPTS['noninteractive'] = False, old_ni
    BOARD[:] = rows
    return rows


def show_board():
    C.say('  TRẠNG THÁI (chỉ kiểm tra, chưa sửa gì):', 'white')
    for i, r in enumerate(BOARD, 1):
        icon, col = {'OK': ('[ OK ]', 'green'), 'FAIL': ('[ XX ]', 'red')}.get(r['state'], ('[ -- ]', 'dgray'))
        msg = r['msg'] if len(r['msg']) <= 78 else r['msg'][:75] + '...'
        C.say('   %s %2d. %-26s %s' % (icon, i, stage_name(r['id']), msg), col)
    if S.CTX.get('rebooted'):
        C.say('   >> Máy ảo đã KHỞI ĐỘNG LẠI từ lần cấu hình trước: CA tạm, frida-server, iptables đã mất.', 'yellow')
    C.say('   (gõ s<số> để xem giai đoạn đó là gì, vd s7)', 'dgray')


# ------------------------------------------------------------------ đề xuất
def suggestion():
    b = {r['id']: r for r in BOARD}
    app = S.CTX.get('app')
    for sid in ('java', 'sdk', 'kvm', 'avd'):
        if b[sid]['state'] != 'OK':
            return {'action': 'setup', 'text': 'Môi trường chưa đủ: %s (%s)' % (stage_name(sid), b[sid]['msg']),
                    'why': 'Setup sẽ cài Java / Android SDK, kiểm tra KVM, tạo máy ảo.'}
    if b['device']['state'] != 'OK':
        return {'action': 'auto', 'text': 'Chưa có máy ảo nào đang chạy.',
                'why': 'Auto sẽ bật máy ảo đã chọn (%s), hoặc chọn 6 = AVD để đổi máy.' % (C.sget('AvdName') or 'chưa có')}
    if b['root']['state'] != 'OK':
        return {'action': 'auto', 'text': 'Máy ảo chưa có root.',
                'why': 'Auto sẽ thử adb root, không được thì root bằng rootAVD + Magisk (có bước bạn bấm Grant trong Magisk).'}
    if b['host']['state'] != 'OK':
        return {'action': 'auto', 'text': 'Công cụ trên máy tính chưa đủ: %s' % b['host']['msg'],
                'why': 'Auto sẽ tạo venv và cài frida.'}
    if b['burp']['state'] != 'OK':
        return {'action': '', 'text': 'Burp chưa sẵn sàng: %s' % b['burp']['msg'],
                'why': 'Mở Burp > Proxy > Proxy settings: listener 127.0.0.1:8080, Edit > Request handling > tick '
                       'Support invisible proxying. Xong gõ r để làm mới.'}
    if S.CTX.get('rebooted'):
        return {'action': 'resume', 'text': 'Máy ảo vừa khởi động lại.', 'why': 'Resume dựng lại CA tạm, frida-server và iptables đã mất.'}
    if b['app']['state'] == 'WAIT' or (b['app']['state'] == 'FAIL' and re.search('Chưa chọn|chưa được cài', b['app']['msg'])):
        return {'action': 'app', 'text': 'Chưa chọn app để test (hoặc app chưa được cài).',
                'why': 'Chọn app trong danh sách, hoặc bỏ file .apk vào thư mục apps/ để script cài.'}
    if app and app.get('LibMismatch'):
        return {'action': 'hook', 'text': 'App Flutter sẽ crash vì Android chọn nhầm kiến trúc lib.',
                'why': 'Giai đoạn app sẽ đề nghị cài đè với --abi %s (giữ dữ liệu).' % app.get('FixAbi')}
    if app and app.get('Framework') == 'Flutter' and app.get('Translated') and not app.get('Patched'):
        return {'action': 'patch-apk', 'text': 'App Flutter chạy lib arm64 qua lớp dịch ARM: Frida KHÔNG hook được.',
                'why': 'Patch-apk sẽ thử mở app trước: mở được thì patch để đọc HTTPS không cần Frida; crash thì script '
                       'giải thích và dừng (khi đó cần APK có lib x86_64 hoặc máy thật arm64).'}
    for sid in ('cert', 'frida', 'redirect'):
        if b[sid]['state'] != 'OK':
            return {'action': 'resume', 'text': 'Chưa xong: %s (%s)' % (stage_name(sid), b[sid]['msg']),
                    'why': 'Resume sẽ tự làm các bước còn thiếu.'}
    return {'action': 'hook', 'text': 'Mọi thứ đã sẵn sàng.', 'why': 'Hook: mở app, thao tác trong app, rồi xem Burp > Proxy > HTTP history.'}


# ------------------------------------------------------------------ giải thích
def show_action_help(name):
    h = action_info(name)
    C.title('%s: %s' % (h['name'], lx(h['short'])))
    C.say('  Làm gì:', 'white')
    for l in h['what']:
        C.say('    - ' + lx(l))
    if h.get('when'):
        C.say('  Khi nào dùng:', 'white')
        for l in h['when']:
            C.say('    - ' + lx(l))
    if h.get('you'):
        C.say('  Bạn cần làm:', 'white')
        for l in h['you']:
            C.say('    - ' + lx(l), 'yellow')
    C.say('  Chạy thẳng không qua menu: ./start.sh %s' % name, 'dgray')


def show_stage_help(n):
    if not 1 <= n <= len(BOARD):
        C.warn('Chọn s1..s%d' % len(BOARD))
        return
    r = BOARD[n - 1]
    h = help_data()['stages'].get(r['id']) or {}
    st = S.STAGES[r['id']]
    C.title(st.title)
    if h:
        C.say('  Là gì : ' + lx(h['what']))
        C.say('  Vì sao: ' + lx(h['why']))
        C.say('  Script tự làm khi thiếu: ' + lx(h['fix']), 'cyan')
    for w in st.why:
        C.say('  ' + w, 'dcyan')
    col = {'OK': 'green', 'FAIL': 'red'}.get(r['state'], 'dgray')
    C.say('  Hiện tại: [%s] %s' % (r['state'], r['msg']), col)
    if r['hint']:
        C.hint(r['hint'])
    cmds = []
    for c in C.STAGE_CMDS.get(r['id'], []):
        if c not in cmds:
            cmds.append(c)
    if cmds:
        C.say('  Lệnh script vừa dùng để kiểm tra (tự gõ lại được):', 'white')
        for c in cmds:
            C.say('     $ ' + c, 'dgray')


def show_flow():
    h = help_data()
    C.title(h['flow']['title'])
    for l in h['flow']['lines']:
        C.say(lx(l), 'cyan')
    C.say()
    C.say('  Thứ tự các giai đoạn:', 'white')
    for i, sid in enumerate(S.PIPELINES['auto'], 1):
        s = h['stages'].get(sid)
        if s:
            C.say('   %2d. %-26s %s' % (i, s['name'], lx(s['what'])))
    C.say()
    C.say('  Bắt đầu: 2. Setup (máy mới) -> 1. Auto (lần đầu) | 3. Resume (mỗi lần bật lại máy ảo) | 8. Hook', 'yellow')


def troubleshoot(run_action):
    probs = help_data()['problems']
    C.title('Bạn đang gặp vấn đề gì?')
    for i, p in enumerate(probs, 1):
        C.say('   %d. %s' % (i, p['title']))
    C.say('   0. Quay lại')
    a = C._read('  Chọn: ').strip()
    if not a.isdigit() or not 1 <= int(a) <= len(probs):
        return
    p = probs[int(a) - 1]
    C.title(p['title'])
    C.say('  Nguyên nhân thường gặp:', 'white')
    for l in p['causes']:
        C.say('    - ' + lx(l))
    if p.get('checks'):
        C.say('  Kiểm tra:', 'white')
        for l in p['checks']:
            C.say('     $ ' + lx(l), 'dgray')
    C.say('  Cách xử lý:', 'white')
    for l in p['fixes']:
        C.say('    - ' + lx(l), 'yellow')
    if p.get('action') == 'diagnose':
        if C.confirm('Để script mở thử app và đọc logcat đoán nguyên nhân?'):
            diagnose_launch()
    elif p.get('action'):
        if C.confirm('Chạy %s ngay?' % action_info(p['action'])['name']):
            run_action(p['action'])


def diagnose_launch():
    if not S.pipeline('base', 'auto'):
        return
    pkg = S.CTX.get('package_arg') or C.sget('Package')
    if not pkg:
        C.warn('Chưa chọn app: chọn 7 = App trước.')
        return
    C.title('Chẩn đoán: mở thử %s' % pkg)
    A.show_launch_diagnosis(A.test_launch(pkg))


def open_guide():
    g = os.path.join(C.ROOT, 'docs', 'guide.html')
    if not os.path.exists(g):
        C.warn('Không thấy ' + g)
        return
    C.info('Mở trang hướng dẫn: ' + g)
    opener = shutil.which('xdg-open')
    if opener:
        subprocess.Popen([opener, g], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        C.hint('Mở tay file này bằng trình duyệt: ' + g)


# ------------------------------------------------------------------ màn hình chính
def show_home(refresh=True):
    C.title('TheMythOf_Mobile (Linux) - bắt HTTPS của app Android qua Burp')
    C.say('  Mục tiêu: app trên máy ảo -> iptables -> Burp đọc được HTTPS. Gõ e để xem toolkit làm gì, h nếu đang gặp lỗi.', 'dcyan')
    C.say()
    if refresh or not BOARD:
        C.info('Đang kiểm tra nhanh trạng thái (vài giây)...')
        update_board()
    show_board()
    sg = suggestion()
    STATE['suggest'] = sg
    C.say()
    C.say('  ĐỀ XUẤT: ' + sg['text'], 'yellow')
    C.say('           ' + sg['why'], 'yellow')
    if sg['action']:
        C.say('           -> bấm Enter để chạy %s' % action_info(sg['action'])['name'], 'yellow')
    C.say()
    for gname, items in GROUPS:
        C.say('  ' + gname, 'white')
        for k, n in items:
            h = action_info(n)
            C.say('   %2s. %-13s %s' % (k, h['name'], lx(h['short'])))
    C.say()
    C.say('  ?<số> giải thích mục (vd ?12) | s<số> giải thích giai đoạn | e toolkit làm gì | h gặp lỗi | g trang hướng dẫn '
          '| r làm mới | 0 thoát', 'dgray')


def pause_back():
    if not C.OPTS['noninteractive']:
        C._read('  [Enter] để về màn hình chính ')


def run(run_action, reset_run):
    redraw, refresh = True, True
    while True:
        if redraw:
            if refresh:
                reset_run()
            show_home(refresh)
        redraw, refresh = True, False
        try:
            a = input('  Chọn: ').strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        C.log('  (user) %r' % a)
        if a in ('0', 'q', 'exit'):
            return
        if a == '':
            sg = STATE['suggest']
            if sg and sg['action']:
                run_action(sg['action'])
                pause_back()
            refresh = True
            continue
        if a == 'r':
            refresh = True
            continue
        if a == 'e':
            show_flow()
            pause_back()
            continue
        if a == 'h':
            troubleshoot(run_action)
            pause_back()
            refresh = True
            continue
        if a == 'g':
            open_guide()
            redraw = False
            continue
        m = re.match(r'^\?\s*(\d+)$', a)
        if m:
            if m.group(1) in KEYS:
                show_action_help(KEYS[m.group(1)])
            else:
                C.warn('Không có mục ' + m.group(1))
            pause_back()
            continue
        m = re.match(r'^s\s*(\d+)$', a)
        if m:
            show_stage_help(int(m.group(1)))
            pause_back()
            continue
        if a in KEYS:
            h = action_info(KEYS[a])
            C.info('%s - %s' % (h['name'], lx(h['short'])))
            run_action(KEYS[a])
            pause_back()
            refresh = True
            continue
        C.warn('Không hiểu lựa chọn. Gõ số mục, ?số, s số, e, h, g, r hoặc 0.')
        redraw = False
