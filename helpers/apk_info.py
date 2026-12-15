#!/usr/bin/env python3
"""apk_info.py - đọc một APK / thư mục split APK / .apks / .xapk TRƯỚC khi cài, quyết định cài thế nào.

Một ABI chỉ dùng được khi nó có ĐỦ mọi file .so mà app mang theo (Flutter: libflutter.so + libapp.so ...).
Thư mục lib/x86_64 thiếu (hay gặp ở bản build Flutter chỉ có lib plugin x86_64) bị bỏ qua có chủ ý:
  - x86_64 đủ   -> cài x86_64 (chạy thẳng)
  - arm64-v8a đủ -> cài arm64-v8a (chạy qua lớp dịch ARM của image x86_64)
  - chỉ có 32-bit -> không hỗ trợ (image 64-bit không chạy được)
Bỏ luôn split_config.<abi>.apk của ABI không dùng.

  python apk_info.py <file.apk | thư mục | file.apks | file.xapk> <thư mục giải nén> [--device-abis x86_64,arm64-v8a]
In ra một dòng JSON: files, abis, complete, flutter, install_abi, translated, note, package, version_name, version_code, error.
"""
import argparse
import json
import os
import re
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import axml  # noqa: E402

SPLIT_ABI = {"arm64_v8a": "arm64-v8a", "armeabi_v7a": "armeabi-v7a", "armeabi": "armeabi", "x86_64": "x86_64", "x86": "x86"}
ATTR_VERSION_CODE, ATTR_VERSION_NAME = 0x0101021B, 0x0101021C


def collect(path, extract_dir):
    if os.path.isdir(path):
        return sorted(os.path.join(path, f) for f in os.listdir(path) if f.lower().endswith(".apk"))
    if path.lower().endswith((".apks", ".xapk", ".apkm")):
        os.makedirs(extract_dir, exist_ok=True)
        out = []
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.lower().endswith(".apk"):
                    dst = os.path.join(extract_dir, os.path.basename(n))
                    with z.open(n) as src, open(dst, "wb") as f:
                        while True:
                            b = src.read(1 << 20)
                            if not b:
                                break
                            f.write(b)
                    out.append(dst)
        return sorted(out)
    return [path]


def manifest_info(apks):
    """package / versionName / versionCode từ AndroidManifest.xml của base APK."""
    order = sorted(apks, key=lambda x: (os.path.basename(x) != "base.apk", os.path.basename(x).startswith("split_")))
    for apk in order:
        try:
            with zipfile.ZipFile(apk) as z:
                m = axml.Manifest(z.read("AndroidManifest.xml"))
        except (KeyError, zipfile.BadZipFile, axml.AxmlError, IndexError, ValueError):
            continue
        root = m.elements("manifest")
        if not root:
            continue
        n = m.nodes[root[0]]
        info = {"package": "", "version_name": "", "version_code": ""}
        for a in n.attrs():
            name = m.s(n.u32(a + 4))
            rid = m.resmap[n.u32(a + 4)] if n.u32(a + 4) < len(m.resmap) else None
            typ, val = n.raw[a + 15], n.u32(a + 16)
            sval = m.s(val) if typ == axml.TYPE_STRING else (m.s(n.u32(a + 8)) if n.u32(a + 8) != axml.NONE else str(val))
            if name == "package" and rid is None:
                info["package"] = sval
            elif rid == ATTR_VERSION_NAME:
                info["version_name"] = sval
            elif rid == ATTR_VERSION_CODE:
                info["version_code"] = str(val) if typ != axml.TYPE_STRING else sval
        if info["package"]:
            return info
    return {"package": "", "version_name": "", "version_code": ""}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("extract_dir")
    ap.add_argument("--device-abis", default="x86_64,arm64-v8a")
    a = ap.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    res = {"files": [], "abis": [], "complete": [], "flutter": False, "install_abi": "", "translated": False,
           "note": "", "package": "", "version_name": "", "version_code": "", "error": ""}
    if not os.path.exists(a.path):
        res["error"] = "không thấy file: " + a.path
        print(json.dumps(res))
        return 1
    files = collect(a.path, a.extract_dir)
    if not files:
        res["error"] = "không có file .apk trong " + a.path
        print(json.dumps(res))
        return 1
    libs = {}
    for apk in files:
        try:
            with zipfile.ZipFile(apk) as z:
                for n in z.namelist():
                    p = n.split("/")
                    if len(p) == 3 and p[0] == "lib" and p[2].endswith(".so"):
                        libs.setdefault(p[1], set()).add(p[2])
        except zipfile.BadZipFile:
            res["error"] = "không phải file APK (zip hỏng): " + os.path.basename(apk)
            print(json.dumps(res))
            return 1
    union = set().union(*libs.values()) if libs else set()
    complete = sorted(x for x in libs if libs[x] >= union)
    dev = [x.strip() for x in a.device_abis.split(",") if x.strip()]
    res.update(abis=sorted(libs), complete=complete, flutter=any("libflutter.so" in s for s in libs.values()))
    if not libs:
        res["note"] = "app không có code native: Android tự chọn"
    else:
        pick = next((x for x in dev if x in complete), "")
        if not pick:
            # Không ABI nào đủ: lấy ABI 64-bit có nhiều lib nhất (ưu tiên ABI có libflutter.so + libapp.so)
            cands = [x for x in dev if x in libs]
            if cands:
                pick = max(cands, key=lambda x: ({"libflutter.so", "libapp.so"} <= libs[x], len(libs[x])))
                res["note"] = "cảnh báo: %s thiếu %s; " % (pick, ", ".join(sorted(union - libs[pick])[:4]))
        if not pick:
            res["error"] = ("không có bộ lib đầy đủ cho máy ảo (%s). APK có: %s; đầy đủ: %s"
                            % (", ".join(dev), ", ".join(sorted(libs)), ", ".join(complete) or "không"))
            print(json.dumps(res, ensure_ascii=False))
            return 1
        res["install_abi"] = pick
        res["translated"] = bool(dev) and pick != dev[0]
        res["note"] += "%s %s" % (pick, "(chạy qua lớp dịch ARM)" if res["translated"] else "(chạy thẳng)")
        part = [x for x in libs if x != pick and x not in complete]
        if part:
            res["note"] += "; bỏ qua lib %s vì THIẾU %s" % (", ".join(part), ", ".join(sorted(union - libs[part[0]])[:4]))
    keep = []
    for f in files:
        m = re.match(r"^split_config\.(arm64_v8a|armeabi_v7a|armeabi|x86_64|x86)\.apk$", os.path.basename(f))
        if m and res["install_abi"] and SPLIT_ABI[m.group(1)] != res["install_abi"]:
            continue
        keep.append(os.path.abspath(f))
    res["files"] = keep
    res.update(manifest_info(keep))
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
