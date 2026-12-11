#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sites.py — 按「符号 / selector / 字符串」反查代码引用点，用于定位业务逻辑。

  python sites.py sym _objc_msgSend
  python sites.py sel generalPasteboard
  python sites.py sel alertControllerWithTitle:message:preferredStyle:
  python sites.py str  verified
  python sites.py syms            # 列出全部导入符号及引用数
  python sites.py sels            # 列出全部 selector 及引用数
"""
import os
import sys
import json
import collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bb

BIN = r"D:\teng\BBTweak-2.2.1.dylib"
_CACHE = {}


def load(bin=BIN):
    if "m" not in _CACHE:
        m = bb.MachO(bin)
        xr = m.build_xrefs()
        _CACHE["m"] = m
        _CACHE["xr"] = xr
        _CACHE["objc"] = m.objc()
        _CACHE["bl"] = m.bl_sites()
    return _CACHE["m"], _CACHE["xr"], _CACHE["objc"]


def sym_sites(m, xr, want):
    out = []
    bl = _CACHE.get("bl", {})
    for slot, s in m.binds.items():
        if s != want:
            continue
        for site in xr.get(slot, []):
            out.append((slot, site, m.func_containing(site)))
    for stub, s in m.stubs.items():
        if s != want:
            continue
        for site in bl.get(stub, []):
            out.append((stub, site, m.func_containing(site)))
    return out


def sel_slots(m, objc, name):
    return [s["slot"] for s in objc["selrefs"] if s["name"] == name]


def sel_sites(m, xr, objc, name):
    out = []
    for slot in sel_slots(m, objc, name):
        for site in xr.get(slot, []):
            out.append((slot, site, m.func_containing(site)))
    return out


def str_sites(m, xr, needle):
    out = []
    idx = m.data.find(needle.encode())
    while idx >= 0:
        va = m.off_to_va(idx)
        if va is not None:
            for site in xr.get(va, []):
                out.append((va, site, m.func_containing(site)))
        idx = m.data.find(needle.encode(), idx + 1)
    return out


def main():
    m, xr, objc = load()
    if len(sys.argv) < 2:
        print(__doc__)
        return
    cmd = sys.argv[1]
    if cmd == "sym":
        for slot, site, f in sym_sites(m, xr, sys.argv[2]):
            print("slot=%#x site=%#x func=%s" % (slot, site, hex(f) if f else "-"))
    elif cmd == "sel":
        for slot, site, f in sel_sites(m, xr, objc, sys.argv[2]):
            print("slot=%#x site=%#x func=%s" % (slot, site, hex(f) if f else "-"))
    elif cmd == "str":
        for va, site, f in str_sites(m, xr, sys.argv[2]):
            print("va=%#x site=%#x func=%s" % (va, site, hex(f) if f else "-"))
    elif cmd == "syms":
        c = collections.Counter()
        names = set(s for s in m.binds.values()) | set(m.stubs.values())
        for s in names:
            c[s] = len(sym_sites(m, xr, s))
        for s, n in c.most_common():
            print("%4d  %s" % (n, s))
    elif cmd == "sels":
        c = collections.Counter()
        for e in objc["selrefs"]:
            c[e["name"]] = len(xr.get(e["slot"], []))
        for s, n in c.most_common():
            print("%4d  %s" % (n, s))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
