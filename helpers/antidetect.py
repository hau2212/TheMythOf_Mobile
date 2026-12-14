#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
antidetect.py  (TheMythOf_Mobile) - tu nhan dien va tu vuot kiem tra
root / may ao / ADB / Frida cua app, dung cho kiem thu CO UY QUYEN.

Dung chung Windows & Linux: chi goi `adb` (va `frida` neu co). Khong thu vien ngoai.

  python helpers/antidetect.py all     --adb ADB [--serial S] --package PKG --root ROOT \
                                       [--frida FRIDA_BIN --unpin a.js --unpin b.js]
  python helpers/antidetect.py detect  ...   # chi quet APK + doc thiet bi, ghi audit
  python helpers/antidetect.py harden  ...   # an prop may ao (Magisk), nap antidetect.js
  python helpers/antidetect.py verify  ... [--frida .. --unpin ..]  # chay app, thu, cham diem
  python helpers/antidetect.py reattach ...  # cai lai may ao xong: ap lai cau hinh da luu

ROOT = thu muc goc cua bo (noi co work/, hooks/). Workspace moi app nam o
work/antidetect/<pkg>/ (ngoai may ao, con nguyen khi ban xoa & cai lai may ao).

File audit: work/antidetect/<pkg>/audit-<ts>.json  — JSON, toi uu cho may/Claude doc.
Khi that bai, gui/dinh kem file nay: no ghi day du da phat hien gi, da thu gi, hong o dau.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
import zipfile

# ----- phan quet APK (giong find_protection, rut gon, co the import rieng) -----
SIGNATURES = {
    "rootbeer": [b"com/scottyab/rootbeer", b"scottyab"],
    "freerasp_talsec": [b"aheaditec", b"talsec", b"package:freerasp/", b"com/aheaditec"],
    "play_integrity": [b"com/google/android/play/core/integrity", b"playintegrity", b"StandardIntegrityManager"],
    "safetynet": [b"com/google/android/gms/safetynet"],
    "promon_shield": [b"no/promon", b"promonshield"],
    "appdome": [b"appdome", b"loader_dc"],
    "liapp": [b"lockincomp", b"liapp"],
    "appsealing": [b"com/inka/appsealing", b"appsealing"],
    "dexguard": [b"guardsquare", b"dexguard"],
    "arxan_digitalai": [b"arxan"],
    "zimperium": [b"zimperium", b"zdefend"],
    "verimatrix": [b"verimatrix", b"insidesecure"],
    "str_root": [b"/system/xbin/su", b"/sbin/su", b"magisk", b"superuser", b"busybox", b"test-keys", b"/su/bin"],
    "str_emulator": [b"goldfish", b"ranchu", b"qemu", b"generic_x86", b"sdk_gphone", b"genymotion",
                     b"bluestacks", b"bignox", b"vbox", b"not a phone"],
    "str_frida_hook": [b"frida", b"27042", b"gum-js-loop", b"xposed", b"substrate", b"lsposed"],
    "str_debug_adb": [b"adb_enabled", b"development_settings_enabled", b"TracerPid", b"isDebuggerConnected"],
}
# thu vien kiem tra chu yeu o tang NATIVE -> Frida ban may KHO/khong hook noi tren may ao
NATIVE_HEAVY = {"freerasp_talsec", "promon_shield", "appdome", "liapp", "appsealing",
                "arxan_digitalai", "zimperium", "verimatrix"}
JAVA_BYPASSABLE = {"rootbeer", "safetynet", "str_root", "str_emulator", "str_frida_hook", "str_debug_adb"}
DART_PKG = re.compile(rb"package:([a-z0-9_]*(?:root|jail|safe_device|rasp|integrity|emulat|"
                      rb"secur|tamper|trust|device_info|detect|freerasp)[a-z0-9_]*)/")


def iter_apks(paths):
    for a in paths:
        if os.path.isdir(a):
            for n in sorted(os.listdir(a)):
                if n.lower().endswith(".apk"):
                    yield os.path.join(a, n)
        elif a.lower().endswith(".apk"):
            yield a


def scan_apks(paths):
    hits, dart, libs, abis = {}, set(), set(), set()
    for apk in iter_apks(paths):
        try:
            z = zipfile.ZipFile(apk)
        except Exception as e:
            continue
        for info in z.infolist():
            n = info.filename
            if n.startswith("lib/") and n.endswith(".so"):
                libs.add(n.split("/")[-1])
                abis.add(n.split("/")[1])
            if not (n.endswith(".dex") or n.endswith(".so") or n.startswith("assets/")):
                continue
            if info.file_size > 300 * 1024 * 1024:
                continue
            try:
                data = z.read(n)
            except Exception:
                continue
            low = data.lower()
            for sig, pats in SIGNATURES.items():
                for p in pats:
                    if p.lower() in low:
                        hits.setdefault(sig, []).append(os.path.basename(apk) + ":" + n.split("/")[-1])
                        break
            if n.endswith("libapp.so"):
                for m in DART_PKG.finditer(data):
                    dart.add(m.group(1).decode())
        z.close()
    return {"libs_found": sorted(hits.keys()),
            "where": {k: sorted(set(v))[:4] for k, v in hits.items()},
            "dart_packages": sorted(dart), "native_libs": sorted(libs), "abis": sorted(abis)}


# ------------------------------- adb wrappers --------------------------------
class Adb(object):
    def __init__(self, adb, serial, root_mode):
        self.adb, self.serial, self.rmode = adb, serial, root_mode

    def _base(self):
        a = [self.adb]
        if self.serial:
            a += ["-s", self.serial]
        return a

    def q(self, *args, **kw):
        timeout = kw.get("timeout", 60)
        try:
            p = subprocess.run(self._base() + list(args), capture_output=True, text=True,
                               timeout=timeout, errors="replace")
            return (p.stdout or "") + (p.stderr or "")
        except Exception as e:
            return "ERR:" + str(e)

    def rsh(self, cmd, **kw):
        if self.rmode == "magisk":
            return self.q("shell", "su -c '%s'" % cmd, **kw)
        return self.q("shell", cmd, **kw)

    def push_script(self, work, name, lines):
        local = os.path.join(work, "tmm_%s.sh" % name)
        with open(local, "w", newline="\n", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        remote = "/data/local/tmp/tmm_%s.sh" % name
        self.q("push", local, remote)
        return self.rsh("sh " + remote), local


# ------------------------------- device facts --------------------------------
PROP_KEYS = ["ro.product.model", "ro.product.brand", "ro.product.manufacturer", "ro.product.device",
             "ro.build.tags", "ro.build.type", "ro.debuggable", "ro.secure",
             "ro.boot.verifiedbootstate", "ro.kernel.qemu", "ro.hardware", "ro.product.cpu.abi",
             "ro.build.fingerprint", "ro.boot.hardware"]


def device_facts(A):
    f = {}
    for k in PROP_KEYS:
        f[k] = A.q("shell", "getprop", k).strip()
    f["root_mode"] = A.rmode
    f["magisk_present"] = "topjohnwu" in A.q("shell", "pm", "list", "packages", "topjohnwu")
    f["frida_server"] = bool(re.search(r"\d+\.\d+\.\d+", A.q("shell", "/data/local/tmp/frida-server", "--version")))
    # dau hieu may ao
    f["looks_emulator"] = any(s in (f.get("ro.hardware", "") + f.get("ro.product.device", "") +
                                    f.get("ro.build.fingerprint", "")).lower()
                              for s in ("goldfish", "ranchu", "generic", "sdk_gphone", "emu64", "vbox"))
    return f


# ----------------------------------- plan ------------------------------------
def build_plan(scan, facts):
    native = [s for s in scan["libs_found"] if s in NATIVE_HEAVY]
    java = [s for s in scan["libs_found"] if s in JAVA_BYPASSABLE]
    play = "play_integrity" in scan["libs_found"]
    only_arm = scan["abis"] and all("arm" in a for a in scan["abis"])
    translated = only_arm and facts.get("ro.product.cpu.abi", "").find("x86") >= 0
    tier = "java_only"
    reasons = []
    if native:
        tier = "native_rasp"
        reasons.append("RASP native (%s): phan lon kiem tra o .so, Frida ban may ao kho/khong hook. "
                       "Dung dien thoai that arm64 hoac xin build khong RASP." % ", ".join(native))
    if play:
        reasons.append("Play Integrity: server quyet dinh, may ao khong bao gio dat device integrity. "
                       "Xin FRT whitelist thiet bi test hoac build tat kiem tra.")
    if translated:
        reasons.append("App chi co lib ARM, chay qua lop dich ARM tren may ao x86_64: Frida ban may "
                       "khong hook duoc .so; co the crash. Huong: dien thoai that arm64.")
    if tier == "java_only":
        reasons.append("Chi thay kiem tra tang Java (%s): Magisk hide + antidetect.js thuong du." %
                       (", ".join(java) or "chuoi/so_check"))
    steps = ["harden (Magisk hide prop + nap antidetect.js)", "chay hook (frida + unpin + antidetect)", "verify"]
    if tier != "java_only":
        steps.append("neu van chan: dien thoai that arm64 / xin build khong bao ve")
    return {"tier": tier, "native_libs_detected": native, "play_integrity": play,
            "arm_only": only_arm, "likely_translated": translated, "reasons": reasons, "steps": steps}


# --------------------------------- workspace ---------------------------------
def ws_dir(root, pkg):
    d = os.path.join(root, "work", "antidetect", pkg)
    if not os.path.isdir(d):
        os.makedirs(d)
    return d


def write_audit(root, pkg, stage, payload):
    d = ws_dir(root, pkg)
    rec = {"schema": "tmm-antidetect/1", "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "stage": stage, "package": pkg}
    rec.update(payload)
    fn = os.path.join(d, "audit-%s.json" % time.strftime("%Y%m%d-%H%M%S"))
    with open(fn, "w", encoding="utf-8") as f:
        json.dump(rec, f, ensure_ascii=False, indent=2)
    # con giu audit-latest.json de de tim
    with open(os.path.join(d, "audit-latest.json"), "w", encoding="utf-8") as f:
        json.dump(rec, f, ensure_ascii=False, indent=2)
    return fn


def save_profile(root, pkg, prof):
    d = ws_dir(root, pkg)
    with open(os.path.join(d, "profile.json"), "w", encoding="utf-8") as f:
        json.dump(prof, f, ensure_ascii=False, indent=2)


def load_profile(root, pkg):
    p = os.path.join(ws_dir(root, pkg), "profile.json")
    if os.path.isfile(p):
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


# ----- prop-spoof service cho Magisk (persistent qua reboot, trong service.d) -----
def props_service_lines(fp=""):
    L = ['#!/system/bin/sh',
         '# tmm-antidetect: doi prop may ao -> may that (Magisk resetprop).',
         '# KHONG dong ro.kernel.qemu / ro.hardware: doi la may ao hong.',
         'MODEL="Pixel 7"; BRAND=google; MANU=Google; DEV=panther']
    if fp:
        L.append('FP="%s"' % fp)
    else:
        L.append('FP=""')
    L += ['for part in "" system. vendor. product. odm. system_ext.; do',
          '  resetprop -n "ro.product.${part}model" "$MODEL"',
          '  resetprop -n "ro.product.${part}brand" "$BRAND"',
          '  resetprop -n "ro.product.${part}manufacturer" "$MANU"',
          '  resetprop -n "ro.product.${part}device" "$DEV"',
          '  resetprop -n "ro.product.${part}name" "$DEV"',
          '  [ -n "$FP" ] && resetprop -n "ro.${part}build.fingerprint" "$FP"',
          'done',
          'resetprop -n ro.build.tags release-keys',
          'resetprop -n ro.build.type user',
          'resetprop -n ro.debuggable 0',
          'resetprop -n ro.secure 1',
          'resetprop -n ro.boot.verifiedbootstate green',
          'resetprop -n ro.boot.flash.locked 1',
          'resetprop -n ro.boot.vbmeta.device_state locked']
    return L


def install_props(A, root, fp=""):
    lines = props_service_lines(fp)
    # chay ngay (resetprop song ngay) + dat vao service.d de giu qua reboot
    out, local = A.push_script(ws_dir(root, "_shared"), "props", lines)
    # chep vao service.d (chi Magisk)
    A.rsh("mkdir -p /data/adb/service.d")
    A.rsh("cp /data/local/tmp/tmm_props.sh /data/adb/service.d/tmm-antidetect.sh")
    A.rsh("chmod 755 /data/adb/service.d/tmm-antidetect.sh")
    # chay ngay
    run_now = A.rsh("sh /data/local/tmp/tmm_props.sh")
    model = A.q("shell", "getprop", "ro.product.model").strip()
    return {"service_installed": "/data/adb/service.d/tmm-antidetect.sh",
            "model_after": model, "ran_now": "ERR" not in run_now}


def link_hook(root):
    """Dam bao antidetect.js duoc nap cung hook: copy vao hooks/custom/."""
    src = os.path.join(root, "hooks", "antidetect", "tmm-antidetect.js")
    cust = os.path.join(root, "hooks", "custom")
    if not os.path.isdir(cust):
        os.makedirs(cust)
    dst = os.path.join(cust, "00-tmm-antidetect.js")
    if os.path.isfile(src):
        with open(src, encoding="utf-8") as f:
            data = f.read()
        with open(dst, "w", newline="\n", encoding="utf-8") as f:
            f.write(data)
        return dst
    return None


def denylist_hint(A, pkg):
    """Them app vao Magisk DenyList neu CLI co (magisk --denylist)."""
    out = A.rsh("magisk --denylist add %s 2>&1" % pkg)
    ok = "ERR" not in out and ("added" in out.lower() or out.strip() == "" or "exist" in out.lower())
    return {"denylist_cli": out.strip()[:200], "added": ok}


# ---------------------------------- frida ------------------------------------
def run_frida(frida_bin, serial, pkg, scripts, seconds):
    """Spawn app + nap scripts, bat stdout trong `seconds` giay, tra ve cac dong [TMM-AD]."""
    args = [frida_bin, "-D", serial, "-f", pkg]
    for s in scripts:
        args += ["-l", s]
    lines = []
    try:
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, errors="replace", stdin=subprocess.DEVNULL)
    except Exception as e:
        return {"ran": False, "error": str(e), "events": [], "raw": []}
    raw = []

    def reader():
        for ln in iter(p.stdout.readline, ""):
            raw.append(ln.rstrip("\n"))
    t = threading.Thread(target=reader)
    t.daemon = True
    t.start()
    time.sleep(seconds)
    try:
        p.terminate()
    except Exception:
        pass
    time.sleep(1)
    try:
        p.kill()
    except Exception:
        pass
    events, crash = [], None
    for ln in raw:
        i = ln.find("[TMM-AD] ")
        if i >= 0:
            try:
                events.append(json.loads(ln[i + 9:]))
            except Exception:
                pass
        if re.search(r"is for EM_|UnsatisfiedLinkError|has unexpected e_machine|Process crashed|Failed to spawn", ln):
            crash = ln.strip()
    return {"ran": True, "events": events, "crash": crash, "raw": raw[-60:]}


def logcat_detect(A, pkg, seconds=6):
    """Doc logcat ngan sau khi mo app, tim dau hieu app tu bao phat hien."""
    A.q("logcat", "-c")
    A.q("shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1")
    time.sleep(seconds)
    out = A.q("logcat", "-d", "-t", "400")
    pats = [r"root", r"jailbroken", r"emulator", r"integrity", r"tamper", r"frida",
            r"not\s*allowed", r"security", r"rasp", r"talsec"]
    found = []
    for ln in out.splitlines():
        low = ln.lower()
        if pkg.split(".")[-1] in low or "talsec" in low or "flutter" in low:
            if any(re.search(p, low) for p in pats):
                found.append(ln.strip()[:200])
    crashed = bool(re.search(r"FATAL EXCEPTION|SIGSEGV|e_machine|is for EM_", out))
    return {"suspicious_logcat": found[:25], "crashed": crashed}


# --------------------------------- commands ----------------------------------
def cmd_detect(A, root, pkg):
    apkdir = os.path.join(root, "work", "apps", pkg)
    # keo APK ve neu chua co
    if not (os.path.isdir(apkdir) and any(f.endswith(".apk") for f in os.listdir(apkdir))):
        if not os.path.isdir(apkdir):
            os.makedirs(apkdir)
        for ln in A.q("shell", "pm", "path", pkg).splitlines():
            m = re.match(r"package:(.+\.apk)\s*$", ln.strip())
            if m:
                A.q("pull", m.group(1), apkdir, timeout=180)
    scan = scan_apks([apkdir])
    facts = device_facts(A)
    plan = build_plan(scan, facts)
    prof = load_profile(root, pkg)
    prof.update({"package": pkg, "scan": scan, "device": facts, "plan": plan,
                 "detected_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
    save_profile(root, pkg, prof)
    audit = write_audit(root, pkg, "detect", {"scan": scan, "device": facts, "plan": plan})
    return prof, audit


def cmd_harden(A, root, pkg, fp=""):
    res = {}
    res["props"] = install_props(A, root, fp)
    res["denylist"] = denylist_hint(A, pkg)
    res["hook_linked"] = link_hook(root)
    prof = load_profile(root, pkg)
    prof["harden"] = res
    prof["hardened_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    save_profile(root, pkg, prof)
    write_audit(root, pkg, "harden", {"harden": res})
    return res


def cmd_verify(A, root, pkg, frida_bin, scripts, seconds):
    out = {}
    if frida_bin and scripts:
        out["frida"] = run_frida(frida_bin, serial=A.serial, pkg=pkg, scripts=scripts, seconds=seconds)
    out["logcat"] = logcat_detect(A, pkg)
    # cham diem
    fr = out.get("frida", {})
    detects = [e for e in fr.get("events", []) if e.get("ev") == "detect"]
    channels = [e for e in fr.get("events", []) if e.get("ev") == "channel"]
    verdict = "unknown"
    nxt = []
    prof = load_profile(root, pkg)
    native = prof.get("plan", {}).get("native_libs_detected", [])
    if fr.get("crash") or out["logcat"].get("crashed"):
        verdict = "app_crash"
        nxt.append("App crash (co the lech kien truc / lop dich ARM). Thu dien thoai that arm64.")
    elif out["logcat"].get("suspicious_logcat"):
        verdict = "still_detected"
        if native:
            nxt.append("Van bi chan va app co RASP native (%s): Frida ban may ao khong du. "
                      "Dien thoai that arm64 hoac xin build khong RASP." % ", ".join(native))
        else:
            nxt.append("Van thay log phat hien. Xem suspicious_logcat + detect events, "
                      "them API vao antidetect.js (muc tuong ung).")
    elif detects:
        verdict = "bypassed_java_checks"
        nxt.append("Da chan %d kiem tra tang Java. Kiem tra app con bao khong." % len(detects))
    else:
        verdict = "no_signal"
        nxt.append("Khong thay kiem tra nao qua Java/Flutter. Neu app van chan -> kiem tra o native "
                  "(can dien thoai that) hoac server-side (Play Integrity).")
    out["verdict"] = verdict
    out["next"] = nxt
    out["summary"] = {"java_detects": len(detects), "flutter_channels": len(channels),
                      "native_libs": native, "crash": bool(fr.get("crash") or out["logcat"].get("crashed"))}
    audit = write_audit(root, pkg, "verify", out)
    return out, audit


def cmd_reattach(A, root, pkg):
    """Sau khi xoa & cai lai may ao: ap lai cau hinh da luu (prop service, hook)."""
    prof = load_profile(root, pkg)
    if not prof:
        return {"error": "chua co profile cho %s (chay detect/harden truoc)" % pkg}
    fp = prof.get("device", {}).get("ro.build.fingerprint", "")
    res = cmd_harden(A, root, pkg, fp="")   # fp="" = khong gan FP (an toan hon)
    res["reattached_from"] = os.path.join("work", "antidetect", pkg, "profile.json")
    return res


def pr(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def main():
    ap = argparse.ArgumentParser(description="TheMythOf_Mobile anti-detect (authorized pentest)")
    ap.add_argument("step", choices=["detect", "harden", "verify", "reattach", "all"])
    ap.add_argument("--adb", required=True)
    ap.add_argument("--serial", default=None)
    ap.add_argument("--package", required=True)
    ap.add_argument("--root", default="magisk", help="magisk | adb (che do root)")
    ap.add_argument("--tmm-root", dest="troot", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--frida", default=None, help="duong dan frida (de verify tu chay)")
    ap.add_argument("--unpin", action="append", default=[], help="script unpin them (lap lai)")
    ap.add_argument("--seconds", type=int, default=25)
    ap.add_argument("--fingerprint", default="")
    a = ap.parse_args()
    A = Adb(a.adb, a.serial, a.root)
    root = a.troot
    pkg = a.package

    if a.step in ("detect", "all"):
        prof, audit = cmd_detect(A, root, pkg)
        print("\n=== DETECT ===")
        pr(prof["plan"])
        print("Thu vien tim thay: %s" % (", ".join(prof["scan"]["libs_found"]) or "(khong)"))
        print("ABI: %s | Dart: %s" % (", ".join(prof["scan"]["abis"]),
                                      ", ".join(prof["scan"]["dart_packages"]) or "(khong)"))
        print("Audit: %s" % audit)

    if a.step in ("harden", "all"):
        res = cmd_harden(A, root, pkg, fp=a.fingerprint)
        print("\n=== HARDEN ===")
        pr(res)

    if a.step == "reattach":
        pr(cmd_reattach(A, root, pkg))

    if a.step in ("verify", "all"):
        antidetect = os.path.join(root, "hooks", "antidetect", "tmm-antidetect.js")
        scripts = ([antidetect] if os.path.isfile(antidetect) else []) + list(a.unpin)
        out, audit = cmd_verify(A, root, pkg, a.frida, scripts, a.seconds)
        print("\n=== VERIFY ===")
        print("Verdict: %s" % out["verdict"])
        pr(out["summary"])
        for n in out["next"]:
            print(" -> " + n)
        print("Audit: %s" % audit)


if __name__ == "__main__":
    main()
