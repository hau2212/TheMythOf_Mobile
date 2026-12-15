#!/usr/bin/env python3
"""sni_shim.py - cầu nối giữa `emulator -http-proxy` và Burp.

Với -http-proxy, emulator gửi MỌI kết nối TCP của máy ảo tới proxy dưới dạng `CONNECT <IP>:<port>`
(DNS đã phân giải sẵn trong máy ảo), nên Burp không biết tên miền để tạo chứng chỉ giả cho đúng.
Shim này:
  - nhận CONNECT từ emulator, tự trả 200,
  - đọc gói TLS ClientHello đầu tiên, lấy tên miền (SNI),
  - mở `CONNECT <sni>:<port>` tới Burp rồi chuyển tiếp dữ liệu hai chiều.
Request HTTP thường (GET http://...) được chuyển nguyên cho Burp. Chỉ dùng thư viện chuẩn.

  python sni_shim.py --upstream 127.0.0.1:8080 [--listen 127.0.0.1:0] [--port-file shim.port]
Mỗi kết nối in một dòng log: TUNNEL <ip:port> -> <tên miền:port> | HTTP ... | FAIL ...
"""
import argparse
import select
import socket
import struct
import sys
import threading
import time

BUF = 65536
_lock = threading.Lock()


def log(msg):
    with _lock:
        print(time.strftime("%H:%M:%S"), msg, flush=True)


def sni_of(data):
    """Tên miền trong TLS ClientHello, hoặc None."""
    try:
        if len(data) < 9 or data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 5 + 4 + 2 + 32                     # record header, handshake header, version, random
        p += 1 + data[p]                       # session id
        p += 2 + struct.unpack(">H", data[p:p + 2])[0]    # cipher suites
        p += 1 + data[p]                       # compression
        end = min(len(data), p + 2 + struct.unpack(">H", data[p:p + 2])[0])
        p += 2
        while p + 4 <= end:
            et, el = struct.unpack(">HH", data[p:p + 4])
            p += 4
            if et == 0:                        # server_name
                q = p + 2
                while q + 3 <= p + el:
                    nt, nl = data[q], struct.unpack(">H", data[q + 1:q + 3])[0]
                    q += 3
                    if nt == 0:
                        return data[q:q + nl].decode("ascii", "ignore") or None
                    q += nl
                return None
            p += el
    except (IndexError, struct.error):
        return None
    return None


def read_head(sock):
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        b = sock.recv(BUF)
        if not b:
            break
        data += b
    return data


def pump(a, b):
    try:
        while True:
            r, _, x = select.select([a, b], [], [a, b], 300)
            if x or not r:
                return
            for s in r:
                d = s.recv(BUF)
                if not d:
                    return
                (b if s is a else a).sendall(d)
    except OSError:
        return
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def first_record(client, data):
    """Đợi tối đa 3 giây cho trọn gói TLS đầu tiên (giao thức server nói trước thì không có)."""
    client.settimeout(3)
    try:
        while len(data) < 5 or (data[0] == 0x16 and len(data) < 5 + struct.unpack(">H", data[3:5])[0]):
            b = client.recv(BUF)
            if not b:
                break
            data += b
            if len(data) > 16384:
                break
    except socket.timeout:
        pass
    client.settimeout(None)
    return data


def handle(client, upstream):
    up = None
    try:
        head = read_head(client)
        if not head:
            client.close()
            return
        line = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = line.split()
        up = socket.create_connection(upstream, timeout=15)
        up.settimeout(None)
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            log("HTTP   " + line[:150])
            up.sendall(head)
            pump(client, up)
            return
        target = parts[1]
        host, _, port = target.rpartition(":")
        host = host.strip("[]")
        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        first = first_record(client, head.split(b"\r\n\r\n", 1)[1])
        sni = sni_of(first)
        dest = "%s:%s" % (sni, port) if sni else ("[%s]:%s" % (host, port) if ":" in host else "%s:%s" % (host, port))
        up.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (dest, dest)).encode())
        resp = read_head(up)
        status = resp.split(b"\r\n", 1)[0].decode("latin1", "ignore")
        if " 200" not in status:
            log("FAIL   %s sni=%s -> Burp: %s" % (target, sni, status or "(không trả lời)"))
            client.close()
            up.close()
            return
        rest = resp.split(b"\r\n\r\n", 1)[1]
        if rest:
            client.sendall(rest)
        log("TUNNEL %s -> %s" % (target, dest))
        if first:
            up.sendall(first)
        pump(client, up)
    except Exception as e:  # noqa: BLE001 - một kết nối lỗi không được làm chết shim
        log("ERR    %s" % e)
        for s in (client, up):
            try:
                if s:
                    s.close()
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:0")
    ap.add_argument("--upstream", required=True, help="host:port của Burp")
    ap.add_argument("--port-file", help="ghi cổng đang nghe vào file này")
    a = ap.parse_args()
    lh, _, lp = a.listen.rpartition(":")
    uh, _, upp = a.upstream.rpartition(":")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lh or "127.0.0.1", int(lp)))
    srv.listen(256)
    port = srv.getsockname()[1]
    if a.port_file:
        with open(a.port_file, "w") as f:
            f.write(str(port))
    log("sni_shim nghe %s:%d -> Burp %s:%s" % (lh, port, uh, upp))
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c, (uh, int(upp))), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
