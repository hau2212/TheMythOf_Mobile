"""burp.py - kiểm tra Burp listener / invisible proxying, lấy CA, đưa CA vào system store của Android."""
import base64
import datetime
import hashlib
import os
import socket
import ssl
import urllib.request

from . import common as C
from . import device as D

CERT = {}


def tcp_open(host, port, timeout=1.5):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def test_invisible():
    """Gửi thẳng TLS ClientHello (không CONNECT) vào cổng Burp - giống traffic bị DNAT từ máy ảo.
    Burp chỉ bắt tay được khi 'Support invisible proxying' đang bật."""
    host, port = C.CFG['BurpHost'], int(C.CFG['ProxyPort'])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=3) as s:
            s.settimeout(6)
            with ctx.wrap_socket(s, server_hostname='example.com') as t:
                der = t.getpeercert(binary_form=True) or b''
                return True, ('PortSwigger' if b'PortSwigger' in der else 'khác'), ''
    except Exception as e:  # noqa: BLE001
        return False, '', str(e) or e.__class__.__name__


# ------------------------------------------------------------------ DER tối giản (chỉ stdlib)
def _tlv(b, i):
    tag = b[i]
    ln = b[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[j:j + n], 'big')
        j += n
    return tag, j, j + ln       # tag, đầu nội dung, cuối


def cert_fields(der):
    """-> (subject_der, notAfter datetime|None). Đi theo cấu trúc X.509: tbs -> [version] serial sig issuer validity subject."""
    _, c0, _ = _tlv(der, 0)                 # Certificate
    _, t0, _ = _tlv(der, c0)                # tbsCertificate
    i = t0
    tag, s, e = _tlv(der, i)
    if tag == 0xA0:                         # [0] version (tùy chọn)
        i = e
    for _ in range(3):                      # serial, signature, issuer
        _, s, e = _tlv(der, i)
        i = e
    _, vs, ve = _tlv(der, i)                # validity
    not_after = None
    _, s1, e1 = _tlv(der, vs)               # notBefore
    tag2, s2, e2 = _tlv(der, e1)            # notAfter
    raw = der[s2:e2].decode('ascii', 'replace')
    try:
        fmt = '%y%m%d%H%M%SZ' if tag2 == 0x17 else '%Y%m%d%H%M%SZ'
        not_after = datetime.datetime.strptime(raw, fmt)
    except ValueError:
        pass
    i = ve
    _, ss, se = _tlv(der, i)                # subject
    return der[i:se], not_after


def subject_hash_old(der):
    """= openssl x509 -subject_hash_old: 4 byte đầu MD5(DER của Subject), đọc little-endian."""
    subj, _ = cert_fields(der)
    d = hashlib.md5(subj).digest()
    return '%08x' % int.from_bytes(d[:4], 'little')


def to_pem(der):
    b64 = base64.b64encode(der).decode()
    return '-----BEGIN CERTIFICATE-----\n' + '\n'.join(b64[i:i + 64] for i in range(0, len(b64), 64)) + \
        '\n-----END CERTIFICATE-----\n'


def fetch_ca(quiet=False):
    host, port = C.CFG['BurpHost'], int(C.CFG['ProxyPort'])
    d = os.path.join(C.TOOLS, 'burp')
    os.makedirs(d, exist_ok=True)
    if not quiet:
        C.show_cmd('curl -s http://%s:%d/cert -o tools/burp/burp-ca.der' % (host, port))
    data = None
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        data = opener.open('http://%s:%d/cert' % (host, port), timeout=5).read()
    except Exception:  # noqa: BLE001
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': 'http://%s:%d' % (host, port)}))
            data = opener.open('http://burpsuite/cert', timeout=5).read()
        except Exception:  # noqa: BLE001
            data = None
    if not data or len(data) < 100:
        return None
    try:
        h = subject_hash_old(data)
        _, not_after = cert_fields(data)
    except (IndexError, ValueError):
        return None
    pem = to_pem(data)
    with open(os.path.join(d, 'burp-ca.der'), 'wb') as f:
        f.write(data)
    C.write_lf(os.path.join(d, h + '.0'), pem)
    CERT.clear()
    CERT.update({'hash': h, 'pem': os.path.join(d, h + '.0'), 'pem_text': pem, 'not_after': not_after})
    C.sset('CertHash', h)
    return CERT


def cert_cached():
    if CERT:
        return CERT
    c = fetch_ca(quiet=True)
    if c:
        return c
    h = C.sget('CertHash')
    if h:
        p = os.path.join(C.TOOLS, 'burp', h + '.0')
        if os.path.exists(p):
            CERT.update({'hash': h, 'pem': p, 'pem_text': open(p).read(), 'not_after': None})
            return CERT
    return None


def burp_manual():
    p = C.CFG['ProxyPort']
    C.say('     Trong Burp Suite:', 'white')
    C.say('       0. Chưa có Burp: tải Burp Suite Community (portswigger.net/burp/releases), chạy file .sh để cài')
    C.say('       1. Proxy > Proxy settings > Proxy listeners: có listener cổng %s (127.0.0.1 hoặc All interfaces), tick Running' % p)
    C.say('       2. Chọn listener > Edit > tab Request handling > tick "Support invisible proxying" > OK')
    C.say('       3. Proxy > Intercept: để Intercept is off (nếu không app sẽ bị treo chờ bạn Forward)')
    C.say('     Vì sao cần invisible proxying: traffic bị DNAT từ máy ảo đến thẳng Burp dưới dạng TLS, không có')
    C.say('     lệnh CONNECT như khi app tự dùng proxy. Burp phải đọc SNI để biết host đích.')


# ------------------------------------------------------------------ CA trong system store của Android
def check_lines(h):
    """Dart/Flutter đọc /system/etc/security/cacerts, Java Android 14+ đọc APEX: xem cả hai từ namespace của zygote."""
    return [
        'H=%s' % h,
        'S=/system/etc/security/cacerts; A=/apex/com.android.conscrypt/cacerts',
        'Z=$(pidof zygote64 2>/dev/null); [ -z "$Z" ] && Z=$(pidof zygote 2>/dev/null); Z=${Z%% *}',
        'N=""; [ -n "$Z" ] && command -v nsenter >/dev/null 2>&1 && N="nsenter --mount=/proc/$Z/ns/mnt --"',
        'OK=1; $N ls $S/$H.0 >/dev/null 2>&1 || OK=0',
        '[ -d $A ] && { $N ls $A/$H.0 >/dev/null 2>&1 || OK=0; }',
        '[ $OK = 1 ] && echo TMM_CERT_OK || echo TMM_CERT_MISSING',
        'if [ -d $A ]; then echo TMM_PATH=$S,$A; else echo TMM_PATH=$S; fi',
    ]


def system_cert_ok(h):
    out = '\n'.join(D.root_script('certcheck', check_lines(h), quiet=True))
    path = ''
    for l in out.splitlines():
        if l.startswith('TMM_PATH='):
            path = l.split('=', 1)[1]
    return 'TMM_CERT_OK' in out, path


def inject_lines(h):
    """Inject tạm (mất sau reboot), không remount: kho gộp (CA gốc + CA Burp) ở /data/local/tmp/tmm-cacerts được
    bind-mount đè lên /system/etc/security/cacerts (Dart/Flutter + Java <= 13) VÀ /apex/com.android.conscrypt/cacerts
    (Java Android 14+), trong namespace của shell, zygote/zygote64 và mọi app đang chạy. Giống helpers/device_ca.sh."""
    return [
        'H=%s' % h,
        'S=/system/etc/security/cacerts; A=/apex/com.android.conscrypt/cacerts; K=/data/local/tmp/tmm-cacerts; T=/data/local/tmp/tmm-ca-copy',
        'rm -rf $T; mkdir -p $T $K',
        'if [ -d $A ] && [ -n "$(ls $A)" ]; then cp $A/* $T/; else cp $S/* $T/; fi',
        'cp $T/* $K/; rm -rf $T',
        'cp /data/local/tmp/$H.0 $K/',
        'chown -R root:root $K; chmod 755 $K; chmod 644 $K/*; chcon -R u:object_r:system_file:s0 $K',
        'b() { if [ "$1" = self ]; then N=""; else N="nsenter --mount=/proc/$1/ns/mnt --"; fi; $N /bin/mount --bind $K $S; [ -d $A ] && $N /bin/mount --bind $K $A; return 0; }',
        'b self',
        'for Z in $(pidof zygote) $(pidof zygote64); do b $Z; for P in $(ps -o PID -P $Z | grep -v PID); do b $P; done; done',
        'echo TMM_CERT_INJECTED',
    ]


def inject_cert(cert):
    D.adb('push', cert['pem'], '/data/local/tmp/%s.0' % cert['hash'])
    return 'TMM_CERT_INJECTED' in '\n'.join(D.root_script('certinject', inject_lines(cert['hash'])))
