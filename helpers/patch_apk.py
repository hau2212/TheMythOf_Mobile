#!/usr/bin/env python3
"""patch_apk.py - patch tinh app Flutter de doc duoc HTTPS ma khong can Frida.

Lam gi:
  1. Giu lai cac APK cua app (base + split), bo split_config.<abi>.apk cua ABI khac.
  2. Lay lib/<abi>/libflutter.so, tim ham ssl_verify_peer_cert (pattern NVISO / extra-patterns.json,
     neu khong khop thi tu lan theo chuoi ssl/handshake.cc nhu flutter_scan.py), thay dau ham bang "return 0"
     (ssl_verify_ok): BoringSSL trong Flutter chap nhan moi chung chi, ke ca CA cua Burp.
  3. Dong goi lai tung APK: bo chu ky cu (META-INF/*.SF|RSA|DSA|EC, MANIFEST.MF), bo lib cua ABI khac,
     giu nguyen kieu nen tung file, can le file khong nen (4 byte, .so 16 KB) nhu zipalign.
  4. Ky lai TAT CA APK bang cung mot khoa (apksigner trong Android SDK build-tools), roi verify.

Chi dung thu vien chuan cua Python + java/keytool/apksigner.jar (build-tools).

  python patch_apk.py --abi arm64-v8a --out OUTDIR --java JAVA --keytool KEYTOOL --apksigner APKSIGNER.JAR \
      --keystore tools/tmm-patch.keystore [--js nviso.js] [--extra extra-patterns.json] base.apk [split_*.apk ...]

Dong cuoi cung in ra: TMM_RESULT {json}. Exit code 0 = co APK da patch + ky xong; 2 = lib da patch san; 1 = loi.
Day la ky thuat dong goi lai (repackaging, OWASP MASTG-TECH-0026): chi dung tren app duoc phep kiem thu.
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flutter_scan as FS  # noqa: E402
import axml  # noqa: E402

IMPELLER_KEY = "io.flutter.embedding.android.EnableImpeller"

ABI_ARCH = {"arm64-v8a": "arm64", "x86_64": "x64", "armeabi-v7a": "arm", "x86": "x86"}
SPLIT_ABI = {"arm64_v8a": "arm64-v8a", "armeabi_v7a": "armeabi-v7a", "armeabi": "armeabi", "x86_64": "x86_64", "x86": "x86"}
SIG_RX = re.compile(r"^META-INF/([^/]+\.(SF|RSA|DSA|EC)|MANIFEST\.MF)$", re.I)
ALIGN_SO = 16384          # can le .so theo trang 16 KB (dung cho ca trang 4 KB) - nhu zipalign -P 16
ALIGN_OTHER = 4
KS_ALIAS = KS_PASS = "tmmpatch"


def say(msg):
    print(msg, flush=True)


def show_cmd(args):
    """In lenh de nguoi dung hoc/chep lai (an mat khau keystore)."""
    say("     $ " + " ".join(('"%s"' % a) if " " in a else a for a in args))


def run(args):
    show_cmd(args)
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = p.stdout.decode("utf-8", "replace")
    for l in out.splitlines()[-8:]:
        if l.strip():
            say("       " + l)
    return p.returncode, out


# ------------------------------------------------------------------ chon APK
def classify(apks, abi):
    keep, dropped = [], []
    for a in apks:
        m = re.match(r"^split_config\.(arm64_v8a|armeabi_v7a|armeabi|x86_64|x86)\.apk$", os.path.basename(a))
        if m and SPLIT_ABI[m.group(1)] != abi:
            dropped.append(a)
        else:
            keep.append(a)
    return keep, dropped


def find_lib(apks, abi):
    name = "lib/%s/libflutter.so" % abi
    engines = set()
    found = None
    for a in apks:
        with zipfile.ZipFile(a) as z:
            for n in z.namelist():
                m = re.match(r"^lib/([^/]+)/libflutter\.so$", n)
                if m:
                    engines.add(m.group(1))
                if n == name and not found:
                    found = (a, z.read(n))
    return found, sorted(engines)


def find_base(apks):
    """APK chinh (base): ten base.apk, khong thi APK khong phai split_*; tra ve (duong dan, AndroidManifest.xml)."""
    order = sorted(apks, key=lambda x: (os.path.basename(x) != "base.apk", os.path.basename(x).startswith("split_")))
    with zipfile.ZipFile(order[0]) as z:
        return order[0], z.read("AndroidManifest.xml")


# ------------------------------------------------------------------ tim + patch ham
def locate(data, arch, secs, js, extra):
    pats = []
    if js and os.path.exists(js):
        with open(js, encoding="utf-8", errors="replace") as f:
            pats += FS.load_js_patterns(f.read(), arch)
    seen = {p["pattern"] for p in pats}
    pats += [p for p in FS.load_extra(extra, arch) if p["pattern"] not in seen]
    for i, p in enumerate(pats, 1):
        if p["retval"] != 0:
            continue              # pattern tro toi ham khac (vd verify_cert_chain tra ve 1), khong patch tinh duoc
        hits = FS.find_pattern(data, secs, p["pattern"])
        if len(hits) == 1:
            return hits[0], "pattern #%d (%s)" % (i, p["source"])
    if arch not in ("x64", "arm64"):
        return None, "khong co pattern khop va tu dong tim ham chi ho tro x86_64/arm64"
    func, why = (FS.locate_x64 if arch == "x64" else FS.locate_arm64)(data, secs)
    if not func:
        return None, why
    return func[0], "tu tim: " + why


def patch_lib(data, abi, js, extra):
    arch, secs = FS.parse_elf(data)
    want = ABI_ARCH.get(abi)
    if arch != want:
        raise SystemExit("[!] libflutter.so trong lib/%s la ELF %s, khong phai %s" % (abi, arch, want))
    if arch not in FS.RET0:
        raise SystemExit("[!] Chua ho tro patch tinh cho %s (chi arm64-v8a va x86_64)" % abi)
    ver = re.search(rb"(\d+\.\d+\.\d+) \((stable|beta|dev)\)", data)
    if ver:
        say("[i] Dart trong lib: %s" % ver.group(0).decode())
    start, how = locate(data, arch, secs, js, extra)
    if start is None:
        raise SystemExit("[!] Khong tim duoc ssl_verify_peer_cert: %s" % how)
    off = FS.vaddr_to_off(secs, start)
    patch = FS.RET0[arch]
    old = data[off:off + len(patch)]
    say("[+] ssl_verify_peer_cert tai %#x (file offset %#x) - %s" % (start, off, how))
    if old == patch:
        return None, {"addr": start, "off": off, "how": how, "arch": arch}
    buf = bytearray(data)
    buf[off:off + len(patch)] = patch
    say("[+] Patch: %s -> %s  (%s)" % (old.hex(" "), patch.hex(" "),
                                       "mov w0, wzr ; ret" if arch == "arm64" else "xor eax, eax ; ret"))
    return bytes(buf), {"addr": start, "off": off, "how": how, "arch": arch, "old": old.hex()}


# ------------------------------------------------------------------ dong goi lai
def align_extra(header_offset, name_len, align):
    """Extra field 0xd935 (giong apksigner) de du lieu file bat dau dung boi so cua align."""
    base = header_offset + 30 + name_len + 6        # 6 = header 4 byte + 2 byte gia tri align
    pad = (-base) % align
    return struct.pack("<HHH", 0xD935, 2 + pad, align) + b"\0" * pad


def rebuild(src, dst, abi, replace=None):
    """Chep src -> dst: bo chu ky cu + lib ABI khac, thay file theo replace {ten: bytes}, can le file STORED."""
    replace = replace or {}
    stats = {"sig": 0, "otherabi": 0, "entries": 0}
    with zipfile.ZipFile(src) as zin, open(dst, "wb") as raw:
        with zipfile.ZipFile(raw, "w", allowZip64=False) as zout:
            for zi in zin.infolist():
                n = zi.filename
                if zi.is_dir():
                    continue
                if SIG_RX.match(n):
                    stats["sig"] += 1
                    continue
                m = re.match(r"^lib/([^/]+)/", n)
                if m and m.group(1) != abi:
                    stats["otherabi"] += 1
                    continue
                data = replace[n] if n in replace else zin.read(zi)
                ni = zipfile.ZipInfo(n, date_time=zi.date_time if zi.date_time[0] >= 1980 else (1981, 1, 1, 1, 1, 2))
                ni.compress_type = zi.compress_type
                ni.external_attr = zi.external_attr
                ni.create_system = zi.create_system
                if ni.compress_type == zipfile.ZIP_STORED:
                    align = ALIGN_SO if n.endswith(".so") else ALIGN_OTHER
                    ni.extra = align_extra(raw.tell(), len(n.encode("utf-8")), align)
                zout.writestr(ni, data)
                stats["entries"] += 1
    check_alignment(dst)
    return stats


def check_alignment(path):
    with zipfile.ZipFile(path) as z, open(path, "rb") as f:
        for zi in z.infolist():
            if zi.compress_type != zipfile.ZIP_STORED:
                continue
            f.seek(zi.header_offset)
            h = f.read(30)
            nl, el = struct.unpack("<HH", h[26:30])
            start = zi.header_offset + 30 + nl + el
            need = ALIGN_SO if zi.filename.endswith(".so") else ALIGN_OTHER
            if start % need:
                raise SystemExit("[!] %s: %s chua can le (%d %% %d)" % (os.path.basename(path), zi.filename, start, need))


# ------------------------------------------------------------------ ky
def ensure_keystore(keytool, ks):
    if os.path.exists(ks):
        return True
    os.makedirs(os.path.dirname(os.path.abspath(ks)), exist_ok=True)
    say("[ ] Tao khoa ky rieng cho ban patch: %s" % ks)
    rc, _ = run([keytool, "-genkeypair", "-keystore", ks, "-storetype", "PKCS12", "-alias", KS_ALIAS,
                 "-storepass", KS_PASS, "-keypass", KS_PASS, "-keyalg", "RSA", "-keysize", "2048",
                 "-validity", "10000", "-dname", "CN=TheMythOf_Mobile patched build, O=pentest lab"])
    return rc == 0 and os.path.exists(ks)


def sign(java, jar, ks, apk):
    base = [java, "-jar", jar, "sign", "--ks", ks, "--ks-key-alias", KS_ALIAS,
            "--ks-pass", "pass:" + KS_PASS, "--key-pass", "pass:" + KS_PASS]
    rc, out = run(base + [apk])
    if rc != 0 and re.search(r"min.?sdk|minSdkVersion|AndroidManifest", out, re.I):
        say("[i] apksigner khong doc duoc minSdkVersion trong manifest, thu lai voi --min-sdk-version 24")
        rc, out = run(base + ["--min-sdk-version", "24", apk])
    if rc != 0:
        return False
    rc, out = run([java, "-jar", jar, "verify", "--print-certs", apk])
    return rc == 0


# ------------------------------------------------------------------ main
def main():
    try:   # Windows: duong dan co dau (C:\Users\Hau...) khong lam vo output khi stdout la pipe
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apks", nargs="+")
    ap.add_argument("--abi", required=True, help="ABI se patch va cai: arm64-v8a | x86_64")
    ap.add_argument("--out", required=True, help="thu muc ghi APK da patch")
    ap.add_argument("--java", default="java")
    ap.add_argument("--keytool", default="keytool")
    ap.add_argument("--apksigner", required=True, help="duong dan build-tools/<ver>/lib/apksigner.jar")
    ap.add_argument("--keystore", required=True)
    ap.add_argument("--js")
    ap.add_argument("--extra")
    ap.add_argument("--meta", action="append", default=[], metavar="KEY=true|false",
                    help="them/sua <meta-data> boolean trong AndroidManifest.xml cua base APK (lap lai duoc)")
    ap.add_argument("--disable-impeller", action="store_true",
                    help="= --meta %s=false: Flutter dung Skia thay Impeller (khi app crash luc khoi tao do hoa)" % IMPELLER_KEY)
    a = ap.parse_args()

    result = {"ok": False, "abi": a.abi}

    def done(code, **kw):
        result.update(kw)
        print("TMM_RESULT " + json.dumps(result), flush=True)
        return code

    keep, dropped = classify(a.apks, a.abi)
    for d in dropped:
        say("[i] Bo %s (thu vien cua ABI khac %s)" % (os.path.basename(d), a.abi))
    found, _ = find_lib(keep, a.abi)
    engines = find_lib(a.apks, a.abi)[1]
    if not found:
        say("[!] Khong co lib/%s/libflutter.so. libflutter.so co cho: %s" % (a.abi, ", ".join(engines) or "(khong co - khong phai app Flutter?)"))
        return done(1, error="nolib", engines=engines)
    lib_apk, lib = found
    say("[i] libflutter.so (%s) nam trong %s, %d bytes" % (a.abi, os.path.basename(lib_apk), len(lib)))

    try:
        new_lib, info = patch_lib(lib, a.abi, a.js, a.extra)
    except SystemExit as e:
        say(str(e))
        return done(1, error="locate", detail=str(e))
    metas = list(a.meta) + (["%s=false" % IMPELLER_KEY] if a.disable_impeller else [])
    base_apk, manifest = find_base(keep)
    mf_changes = []
    for kv in metas:
        k, v = kv.split("=", 1)
        try:
            manifest, how = axml.set_meta_bool(manifest, k, v.strip().lower() == "true")
        except axml.AxmlError as e:
            say("[!] Khong sua duoc AndroidManifest.xml (%s): %s" % (k, e))
            return done(1, error="manifest", detail=str(e))
        say("[+] AndroidManifest.xml (%s): meta-data %s = %s -> %s" % (os.path.basename(base_apk), k, v, how))
        if how != "same":
            mf_changes.append("%s=%s" % (k, v))
    if new_lib is None:
        say("[=] libflutter.so nay DA duoc patch san (dau ham da la return 0). App dang cai co the da la ban patch.")
        if not mf_changes:
            return done(2, error="already", **{k: info[k] for k in ("addr", "how", "arch")})
        say("[i] Van dong goi lai vi AndroidManifest.xml thay doi.")

    if not (os.path.exists(a.apksigner) and ensure_keystore(a.keytool, a.keystore)):
        say("[!] Thieu apksigner.jar hoac khong tao duoc keystore")
        return done(1, error="tools")

    os.makedirs(a.out, exist_ok=True)
    for f in os.listdir(a.out):
        if f.endswith(".apk") or f.endswith(".idsig"):
            os.remove(os.path.join(a.out, f))
    outs = []
    for src in keep:
        dst = os.path.join(a.out, os.path.basename(src))
        rep, notes = {}, []
        if src == lib_apk and new_lib is not None:
            rep["lib/%s/libflutter.so" % a.abi] = new_lib
            notes.append("libflutter.so da patch")
        if src == base_apk and mf_changes:
            rep["AndroidManifest.xml"] = manifest
            notes.append("AndroidManifest.xml: " + ", ".join(mf_changes))
        st = rebuild(src, dst, a.abi, rep)
        say("[+] Dong goi lai %s: %d file, bo %d file chu ky cu, bo %d lib ABI khac%s"
            % (os.path.basename(src), st["entries"], st["sig"], st["otherabi"], (" (+ " + "; ".join(notes) + ")") if notes else ""))
        outs.append(dst)
    say("[ ] Ky lai %d APK bang cung mot khoa (Android bat buoc base + split cung chu ky)" % len(outs))
    for o in outs:
        if not sign(a.java, a.apksigner, a.keystore, o):
            say("[!] Ky that bai: %s" % os.path.basename(o))
            return done(1, error="sign", apk=os.path.basename(o))
        idsig = o + ".idsig"
        if os.path.exists(idsig):
            os.remove(idsig)
    say("[+] Xong: %d APK da patch + ky trong %s" % (len(outs), a.out))
    return done(0, ok=True, apks=outs, dropped=[os.path.basename(d) for d in dropped], lib_apk=os.path.basename(lib_apk),
                addr="%#x" % info["addr"], how=info["how"], arch=info["arch"], old=info.get("old", ""), manifest=mf_changes)


if __name__ == "__main__":
    sys.exit(main())
