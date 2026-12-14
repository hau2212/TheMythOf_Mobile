"""antidetect.py (Linux wrapper) - goi helpers/antidetect.py de chong phat hien
root/may ao. Chi kiem thu CO UY QUYEN."""
import os
import sys

from . import common as C
from . import device as D
from . import frida as F


def py_runner():
    vpy = F.venv_bin('python')
    if os.path.exists(vpy):
        return [vpy]
    for n in ('python3', 'python'):
        p = C.which(n)
        if p:
            return [p]
    return None


def run(step='all'):
    prof = C.CTX.get('app') if hasattr(C, 'CTX') else None
    # stages giu app profile o S.CTX; nhung common khong co CTX -> lay tu stages
    try:
        from . import stages as S
        prof = S.CTX.get('app')
    except Exception:
        pass
    if not prof:
        C.bad('Chưa chọn app (chạy giai đoạn app trước).')
        return False
    py = py_runner()
    if not py:
        C.bad('Không tìm thấy Python 3.')
        return False
    helper = os.path.join(C.ROOT, 'helpers', 'antidetect.py')
    if not os.path.exists(helper):
        C.bad('Thiếu helpers/antidetect.py')
        return False
    root_mode = D.S.get('root') or 'magisk'
    args = py + [helper, step, '--adb', D.adb_path(), '--package', prof['Package'],
                 '--root', root_mode, '--tmm-root', C.ROOT]
    if D.S.get('serial'):
        args += ['--serial', D.S['serial']]
    frida_bin = F.venv_bin('frida')
    if os.path.exists(frida_bin) and step in ('all', 'verify'):
        args += ['--frida', frida_bin]

    C.info('Giai đoạn chống phát hiện: tự quét APK, ẩn root/máy ảo (Magisk), ghi audit.')
    C.info('App gửi traffic ra SERVER THẬT của FRT (bản production): chỉ làm trong phạm vi THD được phép.')
    out = C.run(args, display='python helpers/antidetect.py %s --package %s' % (step, prof['Package']),
                timeout=180)
    for l in out:
        C.say('  ' + l)
    ws = os.path.join(C.ROOT, 'work', 'antidetect', prof['Package'])
    audit = os.path.join(ws, 'audit-latest.json')
    if os.path.exists(audit):
        C.ok('Audit (JSON, đưa Claude đọc khi thất bại): %s' % audit)
    C.info('Cấu hình theo app lưu ở: %s  (còn nguyên khi bạn xoá & cài lại máy ảo; chạy reattach để áp lại)' % ws)
    C.add_report('antidetect', 'Anti-detect', 'OK', '%s -> work/antidetect/%s/' % (prof['Package'], prof['Package']))
    return True
