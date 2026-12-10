#!/usr/bin/env python3
"""axml.py - sua AndroidManifest.xml dang nhi phan (binary XML) trong APK, chi dung thu vien chuan.

Dung cho patch-apk: them / sua <meta-data android:name="..." android:value="true|false"/> ngay duoi <application>,
vi du tat Impeller cua Flutter:  io.flutter.embedding.android.EnableImpeller = false

  python axml.py AndroidManifest.xml --dump
  python axml.py AndroidManifest.xml --meta io.flutter.embedding.android.EnableImpeller=false -o out.xml
"""
import struct
import sys

RES_XML = 0x0003
RES_STRING_POOL = 0x0001
RES_XML_RESOURCE_MAP = 0x0180
START_NS, END_NS, START_EL, END_EL, CDATA = 0x0100, 0x0101, 0x0102, 0x0103, 0x0104
UTF8_FLAG = 0x100
NONE = 0xFFFFFFFF
ANDROID_NS = "http://schemas.android.com/apk/res/android"
ATTR_ID = {"name": 0x01010003, "value": 0x01010024}
TYPE_STRING, TYPE_BOOL = 0x03, 0x12


class AxmlError(Exception):
    pass


# ------------------------------------------------------------------ string pool
def _len8(b, p):
    n = b[p]
    if n & 0x80:
        return ((n & 0x7F) << 8) | b[p + 1], p + 2
    return n, p + 1


def _len16(b, p):
    n = struct.unpack_from("<H", b, p)[0]
    if n & 0x8000:
        return ((n & 0x7FFF) << 16) | struct.unpack_from("<H", b, p + 2)[0], p + 4
    return n, p + 2


def _enc_len8(n):
    if n > 0x7FFF:
        raise AxmlError("chuoi qua dai")
    return bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])


def _enc_len16(n):
    if n < 0x8000:
        return struct.pack("<H", n)
    return struct.pack("<HH", 0x8000 | (n >> 16), n & 0xFFFF)


class Pool:
    def __init__(self, chunk):
        (_t, self.hsize, _size, count, self.style_count, self.flags, s_start, st_start) = struct.unpack_from("<HHIIIIII", chunk, 0)
        self.utf8 = bool(self.flags & UTF8_FLAG)
        offs = struct.unpack_from("<%dI" % count, chunk, self.hsize)
        self.style_offs = list(struct.unpack_from("<%dI" % self.style_count, chunk, self.hsize + 4 * count))
        self.styles_raw = chunk[st_start:] if self.style_count else b""
        self.strings = []
        for o in offs:
            p = s_start + o
            if self.utf8:
                _, p = _len8(chunk, p)           # so ky tu UTF-16
                n, p = _len8(chunk, p)           # so byte UTF-8
                self.strings.append(chunk[p:p + n].decode("utf-8", "replace"))
            else:
                n, p = _len16(chunk, p)
                self.strings.append(chunk[p:p + 2 * n].decode("utf-16-le", "replace"))

    def build(self):
        data = bytearray()
        offs = []
        for s in self.strings:
            offs.append(len(data))
            if self.utf8:
                u8 = s.encode("utf-8")
                data += _enc_len8(len(s.encode("utf-16-le")) // 2) + _enc_len8(len(u8)) + u8 + b"\0"
            else:
                u16 = s.encode("utf-16-le")
                data += _enc_len16(len(u16) // 2) + u16 + b"\0\0"
        data += b"\0" * ((-len(data)) % 4)
        count = len(self.strings)
        s_start = self.hsize + 4 * count + 4 * self.style_count
        st_start = s_start + len(data) if self.style_count else 0
        body = struct.pack("<%dI" % count, *offs) + struct.pack("<%dI" % self.style_count, *self.style_offs) + bytes(data) + self.styles_raw
        size = self.hsize + len(body)
        hdr = struct.pack("<HHIIIIII", RES_STRING_POOL, self.hsize, size, count, self.style_count,
                          self.flags & ~1, s_start, st_start)          # bo co SORTED vi da them chuoi
        return hdr + b"\0" * (self.hsize - 28) + body


# ------------------------------------------------------------------ chunk XML
class Node:
    def __init__(self, raw):
        self.raw = bytearray(raw)
        self.type, self.hsize, self.size = struct.unpack_from("<HHI", raw, 0)

    def u32(self, off):
        return struct.unpack_from("<I", self.raw, off)[0]

    def set32(self, off, v):
        struct.pack_into("<I", self.raw, off, v)

    def attrs(self):
        """(offset) cua tung attribute trong START_EL."""
        e = self.hsize
        a_start, a_size, a_count = struct.unpack_from("<HHH", self.raw, e + 8)
        return [e + a_start + i * a_size for i in range(a_count)]

    def string_refs(self):
        """Moi offset (trong raw) chua chi so chuoi -> de doi chi so khi chen chuoi."""
        refs = [12]                       # comment
        e = self.hsize
        if self.type in (START_NS, END_NS):
            refs += [e, e + 4]
        elif self.type == END_EL:
            refs += [e, e + 4]
        elif self.type == START_EL:
            refs += [e, e + 4]
            for a in self.attrs():
                refs += [a, a + 4, a + 8]
                if self.raw[a + 15] == TYPE_STRING:
                    refs.append(a + 16)
        elif self.type == CDATA:
            refs += [e]
            if self.raw[e + 7] == TYPE_STRING:
                refs.append(e + 8)
        return refs


class Manifest:
    def __init__(self, data):
        t, hs, size = struct.unpack_from("<HHI", data, 0)
        if t != RES_XML:
            raise AxmlError("khong phai binary XML")
        p = hs
        self.pool = None
        self.resmap = []
        self.nodes = []
        self.other = []                    # chunk la (giu nguyen, dat truoc node)
        while p < min(size, len(data)):
            ct, chs, csize = struct.unpack_from("<HHI", data, p)
            chunk = data[p:p + csize]
            if ct == RES_STRING_POOL and self.pool is None:
                self.pool = Pool(chunk)
            elif ct == RES_XML_RESOURCE_MAP:
                self.resmap = list(struct.unpack_from("<%dI" % ((csize - chs) // 4), chunk, chs))
            elif 0x0100 <= ct <= 0x017F:
                self.nodes.append(Node(chunk))
            else:
                self.other.append(chunk)
            p += csize
        if not self.pool:
            raise AxmlError("khong co string pool")

    # --- chuoi
    def s(self, i):
        return None if i == NONE else self.pool.strings[i]

    def find_string(self, text, res_id=None):
        for i, v in enumerate(self.pool.strings):
            if v != text:
                continue
            if res_id is None and i >= len(self.resmap):
                return i
            if res_id is not None and i < len(self.resmap) and self.resmap[i] == res_id:
                return i
        return None

    def add_string(self, text, res_id=None):
        if res_id is None:
            i = self.find_string(text)
            if i is not None:
                return i
            self.pool.strings.append(text)
            return len(self.pool.strings) - 1
        for i, r in enumerate(self.resmap):
            if r == res_id:
                return i
        # chuoi co resource id phai nam trong phan dau (song song voi resource map): chen + doi chi so
        if self.pool.style_count:
            raise AxmlError("string pool co style, khong chen giua duoc")
        pos = len(self.resmap)
        self.pool.strings.insert(pos, text)
        self.resmap.append(res_id)
        for n in self.nodes:
            for off in n.string_refs():
                v = n.u32(off)
                if v != NONE and v >= pos:
                    n.set32(off, v + 1)
        return pos

    # --- phan tu
    def elements(self, name):
        return [k for k, n in enumerate(self.nodes) if n.type == START_EL and self.s(n.u32(n.hsize + 4)) == name]

    def attr(self, node, res_id):
        for a in node.attrs():
            ni = node.u32(a + 4)
            if ni < len(self.resmap) and self.resmap[ni] == res_id:
                return a
        return None

    def dump(self):
        out, depth = [], 0
        for n in self.nodes:
            if n.type == START_EL:
                parts = []
                for a in n.attrs():
                    nm = self.s(n.u32(a + 4))
                    typ, val = n.raw[a + 15], n.u32(a + 16)
                    v = self.s(val) if typ == TYPE_STRING else ("true" if val else "false") if typ == TYPE_BOOL else "0x%x(t%x)" % (val, typ)
                    parts.append("%s=%r" % (nm, v))
                out.append("  " * depth + "<%s %s>" % (self.s(n.u32(n.hsize + 4)), " ".join(parts)))
                depth += 1
            elif n.type == END_EL:
                depth -= 1
        return "\n".join(out)

    def set_meta_bool(self, key, value):
        """Them hoac sua <meta-data android:name=key android:value=bool> trong <application>.
        Tra ve 'added' | 'changed' | 'same'."""
        apps = self.elements("application")
        if len(apps) != 1:
            raise AxmlError("khong thay dung 1 the <application>")
        for k in self.elements("meta-data"):
            n = self.nodes[k]
            an = self.attr(n, ATTR_ID["name"])
            if an is None or n.raw[an + 15] != TYPE_STRING or self.s(n.u32(an + 16)) != key:
                continue
            av = self.attr(n, ATTR_ID["value"])
            if av is None:
                raise AxmlError("meta-data %s khong co android:value" % key)
            if n.raw[av + 15] == TYPE_BOOL and bool(n.u32(av + 16)) == value:
                return "same"
            n.set32(av + 8, NONE)
            n.raw[av + 15] = TYPE_BOOL
            n.set32(av + 16, 0xFFFFFFFF if value else 0)
            return "changed"
        # them moi: chuoi co resource id truoc (co the doi chi so), sau do chuoi thuong
        i_name = self.add_string("name", ATTR_ID["name"])
        i_value = self.add_string("value", ATTR_ID["value"])
        i_ns = self.find_string(ANDROID_NS)
        if i_ns is None:
            raise AxmlError("khong thay namespace android")
        i_tag = self.add_string("meta-data")
        i_key = self.add_string(key)
        app = self.nodes[self.elements("application")[0]]
        line = app.u32(8)
        attrs = struct.pack("<IIIHBBI", i_ns, i_name, i_key, 8, 0, TYPE_STRING, i_key)
        attrs += struct.pack("<IIIHBBI", i_ns, i_value, NONE, 8, 0, TYPE_BOOL, 0xFFFFFFFF if value else 0)
        ext = struct.pack("<IIHHHHHH", NONE, i_tag, 20, 20, 2, 0, 0, 0)
        start = struct.pack("<HHIII", START_EL, 16, 16 + len(ext) + len(attrs), line, NONE) + ext + attrs
        end = struct.pack("<HHIII", END_EL, 16, 24, line, NONE) + struct.pack("<II", NONE, i_tag)
        k = self.elements("application")[0]
        self.nodes[k + 1:k + 1] = [Node(start), Node(end)]
        return "added"

    def build(self):
        body = self.pool.build()
        if self.resmap:
            body += struct.pack("<HHI", RES_XML_RESOURCE_MAP, 8, 8 + 4 * len(self.resmap)) + struct.pack("<%dI" % len(self.resmap), *self.resmap)
        for c in self.other:
            body += c
        for n in self.nodes:
            body += bytes(n.raw)
        return struct.pack("<HHI", RES_XML, 8, 8 + len(body)) + body


def set_meta_bool(data, key, value):
    m = Manifest(data)
    how = m.set_meta_bool(key, value)
    if how == "same":
        return data, how
    out = m.build()
    chk = Manifest(out)              # doc lai de chac chan file hop le
    k = [i for i in chk.elements("meta-data")
         if chk.s(chk.nodes[i].u32(chk.attr(chk.nodes[i], ATTR_ID["name"]) + 16)) == key]
    if len(k) != 1:
        raise AxmlError("kiem tra lai that bai")
    return out, how


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("xml")
    ap.add_argument("--dump", action="store_true")
    ap.add_argument("--meta", help="key=true|false")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()
    data = open(a.xml, "rb").read()
    if a.meta:
        k, v = a.meta.split("=", 1)
        data, how = set_meta_bool(data, k, v.lower() == "true")
        print("[+] %s: %s" % (k, how))
        if a.out:
            open(a.out, "wb").write(data)
    if a.dump or not a.meta:
        print(Manifest(data).dump())


if __name__ == "__main__":
    sys.exit(main())
