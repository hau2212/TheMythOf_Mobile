"""redirect.py - ép traffic của 1 app (theo UID) sang Burp bằng iptables DNAT.
Chain riêng TMM_OUT / TMM_FLT / TMM_FLT6 nên không đụng rule của Android; dọn chỉ cần xoá các chain này.
Cùng tên chain với bản Windows, nên làm tay hay chạy bản nào cũng nhận ra nhau."""
import re

from . import common as C
from . import device as D


def lines(uid):
    ph, pp = C.CFG['ProxyHostFromDevice'], C.CFG['ProxyPort']
    l = [
        '# NAT: TCP của app -> Burp (trừ loopback để frida/app nội bộ không bị ảnh hưởng)',
        'iptables -w -t nat -N TMM_OUT 2>/dev/null',
        'iptables -w -t nat -F TMM_OUT',
        'iptables -w -t nat -C OUTPUT -j TMM_OUT 2>/dev/null || iptables -w -t nat -A OUTPUT -j TMM_OUT',
        'iptables -w -t nat -A TMM_OUT -m owner --uid-owner %s -p tcp -d 127.0.0.0/8 -j RETURN' % uid,
        'iptables -w -t nat -A TMM_OUT -m owner --uid-owner %s -p tcp -j DNAT --to-destination %s:%s' % (uid, ph, pp),
        '# FILTER: chặn UDP (QUIC/HTTP3) và IPv6 để app phải quay về IPv4 TCP',
        'iptables -w -N TMM_FLT 2>/dev/null',
        'iptables -w -F TMM_FLT',
        'iptables -w -C OUTPUT -j TMM_FLT 2>/dev/null || iptables -w -I OUTPUT 1 -j TMM_FLT',
        'ip6tables -w -N TMM_FLT6 2>/dev/null',
        'ip6tables -w -F TMM_FLT6',
        'ip6tables -w -C OUTPUT -j TMM_FLT6 2>/dev/null || ip6tables -w -I OUTPUT 1 -j TMM_FLT6',
    ]
    if C.CFG.get('BlockQuic'):
        l.append('iptables -w -A TMM_FLT -m owner --uid-owner %s -p udp ! --dport 53 -j REJECT' % uid)
    if C.CFG.get('BlockIPv6'):
        l.append('ip6tables -w -A TMM_FLT6 -m owner --uid-owner %s -p tcp -j REJECT' % uid)
        l.append('ip6tables -w -A TMM_FLT6 -m owner --uid-owner %s -p udp ! --dport 53 -j REJECT' % uid)
    l.append('echo TMM_REDIRECT_DONE')
    return l


def apply(uid):
    return 'TMM_REDIRECT_DONE' in '\n'.join(D.root_script('redirect', lines(uid)))


def dnat_packets():
    for l in D.root_cmd('iptables -w -t nat -L TMM_OUT -v -n -x', quiet=True):
        m = re.match(r'^\s*(\d+)\s+\d+\s+DNAT', l)
        if m:
            return int(m.group(1))
    return None


def reject_packets():
    """Bộ đếm chặn QUIC (TMM_FLT) và IPv6 (TMM_FLT6): cho biết app đang đi đường nào khi không ra Burp."""
    v4 = v6 = None
    for l in D.root_cmd('iptables -w -L TMM_FLT -v -n -x', quiet=True):
        m = re.match(r'^\s*(\d+)\s+\d+\s+REJECT', l)
        if m:
            v4 = int(m.group(1))
    for l in D.root_cmd('ip6tables -w -L TMM_FLT6 -v -n -x', quiet=True):
        m = re.match(r'^\s*(\d+)\s+\d+\s+REJECT\s+tcp', l)
        if m:
            v6 = int(m.group(1))
    return v4, v6


def state():
    nat = '\n'.join(D.root_cmd('iptables -w -t nat -S TMM_OUT', quiet=True))
    jump = '\n'.join(D.root_cmd('iptables -w -t nat -S OUTPUT', quiet=True))
    flt = '\n'.join(D.root_cmd('iptables -w -S TMM_FLT', quiet=True))
    st = {'uid': '', 'dest': '', 'jump': '-j TMM_OUT' in jump, 'udp': 'udp' in flt, 'packets': None}
    for l in nat.splitlines():
        m = re.search(r'uid-owner (\d+).*-j DNAT --to-destination (\S+)', l)
        if m:
            st['uid'], st['dest'] = m.group(1), m.group(2)
    st['packets'] = dnat_packets()
    return st


def system_proxy():
    return ''.join(D.adbq('shell', 'settings', 'get', 'global', 'http_proxy')).strip()


def proxy_harmless(v):
    return v in ('', 'null', ':0', '%s:%s' % (C.CFG['ProxyHostFromDevice'], C.CFG['ProxyPort']))


def clean():
    ph, pp = C.CFG['ProxyHostFromDevice'], C.CFG['ProxyPort']
    l = [
        'iptables -w -t nat -D OUTPUT -j TMM_OUT 2>/dev/null; iptables -w -t nat -F TMM_OUT 2>/dev/null; iptables -w -t nat -X TMM_OUT 2>/dev/null',
        'iptables -w -D OUTPUT -j TMM_FLT 2>/dev/null; iptables -w -F TMM_FLT 2>/dev/null; iptables -w -X TMM_FLT 2>/dev/null',
        'ip6tables -w -D OUTPUT -j TMM_FLT6 2>/dev/null; ip6tables -w -F TMM_FLT6 2>/dev/null; ip6tables -w -X TMM_FLT6 2>/dev/null',
        '# rule cũ tạo bằng tay / script cũ (DNAT thẳng trong OUTPUT, REJECT theo uid)',
        "iptables -w -t nat -S OUTPUT | grep -- '--to-destination %s:%s' | sed 's/^-A /-D /' | while read r; do iptables -w -t nat $r; done" % (ph, pp),
        "iptables -w -S OUTPUT | grep -- '--uid-owner' | grep -- '-j REJECT' | sed 's/^-A /-D /' | while read r; do iptables -w $r; done",
        "ip6tables -w -S OUTPUT | grep -- '--uid-owner' | grep -- '-j REJECT' | sed 's/^-A /-D /' | while read r; do ip6tables -w $r; done",
        'echo TMM_CLEAN_DONE',
    ]
    return 'TMM_CLEAN_DONE' in '\n'.join(D.root_script('clean', l))
