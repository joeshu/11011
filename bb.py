#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bb.py — 自包含 Mach-O(arm64) 解析库 + 反混淆辅助。

针对 BBTweak 系列（AIShield 加固）样本编写，不依赖 lief/macholib。

能力：
  * header / load commands / segments / sections
  * LC_SYMTAB 符号表、LC_FUNCTION_STARTS 函数边界
  * LC_DYLD_CHAINED_FIXUPS：bind（导入符号）+ rebase（内部指针）全部解码
  * ObjC 元数据：classlist / class_ro_t / (relative) method list / ivars /
    properties / protocols / selrefs / classrefs / cfstring
  * 指针读取 rd_ptr()（自动走 rebase 表）
  * 字符串读取 cstr(va)、数据段字符串扫描
  * ADRP+ADD / ADRP+LDR 交叉引用扫描（numpy 加速）

用法：
  python bb.py info    [--bin P]
  python bb.py objc    [--bin P] [--out objc.json]
  python bb.py strings [--bin P] [--out strings_raw.txt]
  python bb.py xref    [--bin P] [--out xref.json]
  python bb.py dis  0xADDR [0xEND]        # 反汇编（带符号/字符串注释）
  python bb.py func 0xADDR                # 按函数边界反汇编
  python bb.py find  "needle"             # 在文件里找字符串并列出引用它的函数
"""
import os
import sys
import json
import struct
import argparse
import bisect

import numpy as np

DEFAULT_BIN = r"D:\teng\BBTweak-2.2.1.dylib"

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_FUNCTION_STARTS = 0x26
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_ENCRYPTION_INFO_64 = 0x2C
LC_UUID = 0x1B
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_IPHONEOS = 0x25
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_ID_DYLIB = 0xD

S_ZEROFILL = 0x1
S_TYPE = 0xFF

# ------------------------------------------------------------------ sections


class Section:
    __slots__ = ("sectname", "segname", "addr", "size", "offset", "flags", "align")

    def __init__(self, sectname, segname, addr, size, offset, flags, align):
        self.sectname = sectname
        self.segname = segname
        self.addr = addr
        self.size = size
        self.offset = offset
        self.flags = flags
        self.align = align

    def __repr__(self):
        return "<%s,%s addr=%#x size=%#x off=%#x>" % (
            self.segname, self.sectname, self.addr, self.size, self.offset)


class MachO:
    def __init__(self, path=DEFAULT_BIN):
        self.path = path
        with open(path, "rb") as f:
            self.data = f.read()
        self.sections = []
        self.segments = {}          # name -> (vmaddr, vmsize, fileoff, filesize, maxprot, initprot)
        self.symbols = {}           # name -> value
        self.function_starts = []
        self.binds = {}             # va(location) -> import symbol
        self.rebases = {}           # va(location) -> target va
        self.imports = []
        self.dylibs = []
        self.uuid = None
        self.build_version = None
        self.cryptid = 0
        self._parse_header()
        self._parse_load_commands()
        if self.fs_off is not None:
            self._parse_function_starts()
        self._parse_stubs()
        self._fstarts_np = np.array(self.function_starts, dtype=np.uint64) \
            if self.function_starts else np.zeros(0, dtype=np.uint64)

    # ---------------------------------------------------------------- header
    def _parse_header(self):
        d = self.data
        (magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, res) = \
            struct.unpack_from("<IiiIIIII", d, 0)
        if magic != MH_MAGIC_64:
            raise ValueError("not thin 64-bit Mach-O (magic=%#x)" % magic)
        self.magic = magic
        self.cputype = cputype & 0xFFFFFFFF
        self.cpusubtype = cpusub & 0xFFFFFFFF
        self.filetype = filetype
        self.ncmds = ncmds
        self.sizeofcmds = sizeofcmds
        self.flags = flags
        self.header_size = 32

    def _parse_load_commands(self):
        d = self.data
        off = self.header_size
        self.fs_off = None
        for _ in range(self.ncmds):
            cmd, cmdsize = struct.unpack_from("<II", d, off)
            raw = cmd & 0x7FFFFFFF
            if raw == LC_SEGMENT_64:
                self._parse_segment(off)
            elif raw == LC_SYMTAB:
                self._parse_symtab(off)
            elif raw == LC_FUNCTION_STARTS:
                dataoff, datasize = struct.unpack_from("<II", d, off + 8)
                self.fs_off, self.fs_size = dataoff, datasize
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                dataoff, datasize = struct.unpack_from("<II", d, off + 8)
                self._parse_chained_fixups(dataoff, datasize)
            elif cmd == LC_ENCRYPTION_INFO_64:
                self.cryptid = struct.unpack_from("<I", d, off + 16)[0]
            elif cmd == LC_UUID:
                self.uuid = "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X" \
                    % tuple(d[off + 8:off + 24])
            elif raw == LC_BUILD_VERSION:
                plat, minos, sdk, ntools = struct.unpack_from("<IIII", d, off + 8)
                self.build_version = (plat, minos, sdk, ntools)
            elif raw == LC_VERSION_MIN_IPHONEOS:
                v, s = struct.unpack_from("<II", d, off + 8)
                self.build_version = (2, v, s, 0)
            elif raw in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_ID_DYLIB):
                nameoff = struct.unpack_from("<I", d, off + 8)[0]
                name = d[off + nameoff:off + cmdsize].split(b"\x00")[0].decode("utf8", "replace")
                self.dylibs.append(name)
            off += cmdsize

    def _parse_segment(self, off):
        d = self.data
        segname = d[off + 8:off + 24].split(b"\x00")[0].decode("ascii", "replace")
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off + 24)
        maxprot, initprot = struct.unpack_from("<ii", d, off + 56)
        nsects = struct.unpack_from("<I", d, off + 64)[0]
        self.segments[segname] = (vmaddr, vmsize, fileoff, filesize, maxprot, initprot)
        p = off + 72
        for _ in range(nsects):
            sectname = d[p:p + 16].split(b"\x00")[0].decode("ascii", "replace")
            sg = d[p + 16:p + 32].split(b"\x00")[0].decode("ascii", "replace")
            addr, size = struct.unpack_from("<QQ", d, p + 32)
            offset, align, reloff, nreloc, flags = struct.unpack_from("<IIIII", d, p + 48)
            self.sections.append(Section(sectname, sg, addr, size, offset, flags, align))
            p += 80

    def _parse_symtab(self, off):
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", self.data, off + 8)
        d = self.data
        for i in range(nsyms):
            strx, ntype, nsect, ndesc, nvalue = struct.unpack_from("<IBBHQ", d, symoff + i * 16)
            if strx == 0:
                continue
            end = d.find(b"\x00", stroff + strx)
            name = d[stroff + strx:end].decode("ascii", "replace")
            self.symbols[name] = nvalue

    def _parse_function_starts(self):
        d = self.data
        off, end = self.fs_off, self.fs_off + self.fs_size
        addr = self.base_address
        while off < end:
            val = 0
            shift = 0
            while True:
                b = d[off]
                off += 1
                val |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            if val == 0:
                break
            addr += val
            self.function_starts.append(addr)

    def _parse_stubs(self):
        """__stubs: 每个 12 字节 = adrp x16; ldr x16,[x16,#off]; br x16。"""
        self.stubs = {}
        s = self.sect("__stubs")
        if s is None:
            return
        p = s.addr
        end = s.addr + s.size
        while p + 12 <= end:
            w0, w1, w2 = struct.unpack("<III", self.rd(p, 12))
            if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0xFFC00000) == 0xF9400000:
                immlo = (w0 >> 29) & 3
                immhi = (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm >= (1 << 20):
                    imm -= (1 << 21)
                page = (p & ~0xFFF) + (imm << 12)
                got = page + ((w1 >> 10) & 0xFFF) * 8
                sym = self.binds.get(got)
                if sym:
                    self.stubs[p] = sym
            p += 12

    def bl_sites(self):
        """__text 里所有 bl 指令 → {target: [site...]}（numpy 扫描）。"""
        text = self.sect("__text")
        n = text.size & ~3
        w = np.frombuffer(self.data[text.offset:text.offset + n], dtype="<u4")
        m_bl = (w & 0xFC000000) == 0x94000000
        idx = np.nonzero(m_bl)[0]
        out = {}
        if idx.size == 0:
            return out
        imm = (w[idx] & 0x3FFFFFF).astype(np.int64)
        imm = np.where(imm >= (1 << 25), imm - (1 << 26), imm)
        pc = text.addr + idx.astype(np.int64) * 4
        tgt = pc + imm * 4
        for t, s in zip(tgt.tolist(), pc.tolist()):
            out.setdefault(t, []).append(s)
        return out

    # -------------------------------------------------------- chained fixups
    def _parse_chained_fixups(self, base, size):
        d = self.data
        (ver, starts_off, imports_off, symbols_off, imports_count,
         imports_format, symbols_format) = struct.unpack_from("<7I", d, base)
        symblob = d[base + symbols_off:]

        def symname(idx):
            e = symblob.find(b"\x00", idx)
            return symblob[idx:e].decode("utf8", "replace")

        imports = []
        for i in range(imports_count):
            if imports_format in (1, 3):   # DYLD_CHAINED_IMPORT / _ADDEND
                v, = struct.unpack_from("<I", d, base + imports_off + 4 * i)
                ordinal = v & 0xFF
                weak = (v >> 8) & 1
                name = symname(v >> 9)
            else:                          # DYLD_CHAINED_IMPORT_ADDEND64 (2)
                v, addend = struct.unpack_from("<QI", d, base + imports_off + 8 * i)
                ordinal = v & 0xFFFF
                weak = (v >> 16) & 1
                name = symname(v >> 32)
            imports.append((ordinal, weak, name))
        self.imports = imports

        seg_count, = struct.unpack_from("<I", d, base + starts_off)
        seg_vmaddrs = [s[0] for s in self.segments.values()]
        seg_names = list(self.segments.keys())
        for i in range(seg_count):
            so, = struct.unpack_from("<I", d, base + starts_off + 4 + 4 * i)
            if so == 0:
                continue
            sbase = base + starts_off + so
            seg_size, page_size, pfmt = struct.unpack_from("<IHH", d, sbase)
            seg_off, max_valid = struct.unpack_from("<QQ", d, sbase + 8)
            page_count, = struct.unpack_from("<H", d, sbase + 20)
            pages = [struct.unpack_from("<H", d, sbase + 22 + 2 * k)[0] for k in range(page_count)]
            seg_vmaddr = seg_vmaddrs[i] if i < len(seg_vmaddrs) else 0
            for pi, ps in enumerate(pages):
                if ps == 0xFFFF:
                    continue
                off = seg_off + pi * page_size + ps
                loc = seg_vmaddr + pi * page_size + ps
                while off + 8 <= len(d):
                    v, = struct.unpack_from("<Q", d, off)
                    if v == 0:
                        break
                    if pfmt in (2, 6):       # PTR_64 / PTR_64_OFFSET
                        is_bind = (v >> 63) & 1
                        nxt = (v >> 51) & 0xFFF
                        if is_bind:
                            ordinal = v & 0xFFFFFF
                            addend = (v >> 24) & 0xFF
                            if ordinal < len(imports):
                                self.binds[loc] = imports[ordinal][2]
                        else:
                            target = v & 0xFFFFFFFFF
                            high8 = (v >> 36) & 0xFF
                            if pfmt == 6:        # offset form
                                target += self.base_address
                            if high8:
                                target |= high8 << 56
                            self.rebases[loc] = target
                    else:                    # arm64e 系
                        is_bind = (v >> 62) & 1
                        nxt = (v >> 52) & 0xFF
                        if is_bind:
                            ordinal = v & 0xFFFF if pfmt != 12 else v & 0xFFFFFF
                            if ordinal < len(imports):
                                self.binds[loc] = imports[ordinal][2]
                        else:
                            target = v & 0x7FFFFFFFFFF
                            self.rebases[loc] = target
                    if nxt == 0:
                        break
                    off += nxt * 4
                    loc += nxt * 4

    # ------------------------------------------------------------- helpers
    @property
    def base_address(self):
        return self.segments.get("__TEXT", (0,))[0]

    def va_to_off(self, va):
        for (vmaddr, vmsize, fileoff, filesize, _a, _b) in self.segments.values():
            if vmaddr <= va < vmaddr + vmsize:
                rel = va - vmaddr
                if rel < filesize:
                    return fileoff + rel
                return None
        return None

    def off_to_va(self, off):
        for (vmaddr, vmsize, fileoff, filesize, _a, _b) in self.segments.values():
            if fileoff <= off < fileoff + filesize:
                return vmaddr + (off - fileoff)
        return None

    def sect(self, name, seg=None):
        for s in self.sections:
            if s.sectname == name and (seg is None or s.segname == seg):
                return s
        return None

    def sect_data(self, name, seg=None):
        s = self.sect(name, seg)
        if s is None:
            return b""
        return self.data[s.offset:s.offset + s.size]

    def rd(self, va, n):
        off = self.va_to_off(va)
        if off is None:
            return None
        return self.data[off:off + n]

    def rd_u32(self, va):
        b = self.rd(va, 4)
        return struct.unpack("<I", b)[0] if b and len(b) == 4 else None

    def rd_i32(self, va):
        b = self.rd(va, 4)
        return struct.unpack("<i", b)[0] if b and len(b) == 4 else None

    def rd_u64_raw(self, va):
        b = self.rd(va, 8)
        return struct.unpack("<Q", b)[0] if b and len(b) == 8 else None

    def rd_ptr(self, va):
        """读取一个指针槽：优先返回 fixup 解码结果。"""
        if va in self.rebases:
            return self.rebases[va]
        if va in self.binds:
            return None            # 外部符号，无地址
        v = self.rd_u64_raw(va)
        return v

    def sym_at(self, va):
        """该槽位绑定的导入符号名。"""
        return self.binds.get(va)

    def cstr(self, va, maxlen=512):
        off = self.va_to_off(va)
        if off is None:
            return None
        e = self.data.find(b"\x00", off)
        if e < 0:
            return None
        s = self.data[off:min(e, off + maxlen)]
        try:
            return s.decode("utf8")
        except UnicodeDecodeError:
            return None

    def func_containing(self, va):
        if not self.function_starts:
            return None
        i = bisect.bisect_right(self.function_starts, va) - 1
        return self.function_starts[i] if i >= 0 else None

    def func_end(self, va):
        i = bisect.bisect_right(self.function_starts, va) - 1
        if i < 0:
            return None
        if i + 1 < len(self.function_starts):
            return self.function_starts[i + 1]
        return self.sect("__text").addr + self.sect("__text").size

    def is_code(self, va):
        t = self.sect("__text")
        return t is not None and t.addr <= va < t.addr + t.size

    # ------------------------------------------------------------- ObjC
    def objc(self):
        out = {"classes": [], "selrefs": [], "classrefs": [], "cfstrings": [],
               "methnames": [], "classnames": [], "protocols": []}
        for s in self.sections:
            if s.sectname == "__objc_classlist":
                n = s.size // 8
                for i in range(n):
                    cls_va = self.rd_ptr(s.addr + i * 8)
                    if cls_va:
                        out["classes"].append(self._objc_class(cls_va))
            elif s.sectname == "__objc_classrefs":
                for i in range(s.size // 8):
                    v = self.rd_ptr(s.addr + i * 8)
                    out["classrefs"].append(v)
            elif s.sectname == "__objc_selrefs":
                for i in range(s.size // 8):
                    v = self.rd_ptr(s.addr + i * 8)
                    if v:
                        out["selrefs"].append({"slot": s.addr + i * 8, "sel": v,
                                               "name": self.cstr(v) or "?"})
            elif s.sectname == "__objc_methname":
                out["methnames"] = self._cstr_list(s)
            elif s.sectname == "__objc_classname":
                out["classnames"] = self._cstr_list(s)
            elif s.sectname == "__cfstring":
                for i in range(s.size // 32):
                    base = s.addr + i * 32
                    isa = self.rd_ptr(base)
                    flags = self.rd_u64_raw(base + 8)
                    chars = self.rd_ptr(base + 16)
                    ln = self.rd_u64_raw(base + 24)
                    val = None
                    if chars and ln and ln < 4096:
                        if (flags or 0) & 0x10 or (flags or 0) & 0x8:
                            raw = self.rd(chars, int(ln) * 2)
                            val = raw.decode("utf-16-le", "replace") if raw else None
                        else:
                            raw = self.rd(chars, int(ln))
                            val = raw.decode("utf8", "replace") if raw else None
                    out["cfstrings"].append({"va": base, "flags": flags, "chars": chars,
                                             "len": ln, "value": val})
        return out

    def _cstr_list(self, s):
        res = []
        off, end = s.offset, s.offset + s.size
        cur = off
        while cur < end:
            e = self.data.find(b"\x00", cur)
            if e < 0 or e >= end:
                break
            if e > cur:
                res.append((self.off_to_va(cur), self.data[cur:e].decode("utf8", "replace")))
            cur = e + 1
        return res

    def _objc_class(self, cls_va):
        meta = {
            "va": cls_va,
            "name": None, "super": None, "flags": None, "methods": [], "ivars": [],
            "props": [], "protocols": [], "isa": self.rd_ptr(cls_va),
        }
        data = self.rd_ptr(cls_va + 32)
        if not data:
            return meta
        ro = data & ~0x7
        meta["ro"] = ro
        flags = self.rd_u32(ro)
        meta["flags"] = flags
        meta["instanceStart"] = self.rd_u32(ro + 4)
        meta["instanceSize"] = self.rd_u32(ro + 8)
        name_ptr = self.rd_ptr(ro + 24)
        if name_ptr:
            meta["name"] = self.cstr(name_ptr)
        base_methods = self.rd_ptr(ro + 32)
        if base_methods:
            meta["methods"] = self._method_list(base_methods)
        base_protos = self.rd_ptr(ro + 40)
        if base_protos:
            n = self.rd_u64_raw(base_protos) or 0
            for i in range(min(int(n), 64)):
                p = self.rd_ptr(base_protos + 8 + i * 8)
                if p:
                    pname = self.cstr(self.rd_ptr(p + 8))
                    meta["protocols"].append(pname)
        ivars = self.rd_ptr(ro + 48)
        if ivars:
            entsize, count = self.rd_u32(ivars), self.rd_u32(ivars + 4)
            if count and count < 512 and entsize:
                p = ivars + 8
                for i in range(count):
                    e = p + i * entsize
                    offp = self.rd_ptr(e)
                    t = self.cstr(self.rd_ptr(e + 8)) if self.rd_ptr(e + 8) else None
                    nptr = self.rd_ptr(e + 16)
                    nm = self.cstr(nptr) if nptr else None
                    meta["ivars"].append({"name": nm, "type": t, "offptr": offp})
        props = self.rd_ptr(ro + 64)
        if props:
            entsize, count = self.rd_u32(props), self.rd_u32(props + 4)
            if count and count < 512 and entsize:
                for i in range(count):
                    e = props + 8 + i * entsize
                    nptr = self.rd_ptr(e)
                    aptr = self.rd_ptr(e + 8)
                    meta["props"].append({"name": self.cstr(nptr) if nptr else None,
                                          "attrs": self.cstr(aptr) if aptr else None})
        return meta

    def _method_list(self, ml):
        raw_entsize, count = self.rd_u32(ml), self.rd_u32(ml + 4)
        relative = bool(raw_entsize & 0x80000000)
        entsize = raw_entsize & 0xFFFF
        res = []
        if not entsize or count > 4096:
            return res
        for i in range(count):
            e = ml + 8 + i * entsize
            if relative:
                noff = self.rd_i32(e)
                toff = self.rd_i32(e + 4)
                impoff = self.rd_i32(e + 8)
                slot = e + noff                      # 指向 __objc_selrefs 槽
                target = self.rd_ptr(slot) or slot
                name = self.cstr(target)
                types = self.cstr(e + 4 + toff)
                imp = e + 8 + impoff if impoff else 0
            else:
                nptr = self.rd_ptr(e)
                tptr = self.rd_ptr(e + 8)
                imp = self.rd_ptr(e + 16)
                name = self.cstr(nptr) if nptr else None
                types = self.cstr(tptr) if tptr else None
            res.append({"name": name, "types": types, "imp": imp})
        return res

    # -------------------------------------------------- xref / strings scan
    def build_xrefs(self):
        """扫描 __text 里的 ADRP+ADD / ADRP+LDR，返回 {target_va: [insn_va...]}。"""
        text = self.sect("__text")
        if text is None:
            return {}
        n = text.size & ~3
        raw = self.data[text.offset:text.offset + n]
        w = np.frombuffer(raw, dtype="<u4")
        is_adrp = (w & 0x9F000000) == 0x90000000
        idx = np.nonzero(is_adrp)[0]
        out = {}
        if idx.size == 0:
            return out
        # 解码 adrp 立即数
        immhi = ((w[idx] >> 5) & 0x7FFFF).astype(np.int64)
        immlo = ((w[idx] >> 29) & 3).astype(np.int64)
        imm = (immhi << 2) | immlo
        imm = np.where(imm >= (1 << 20), imm - (1 << 21), imm)
        pc = text.addr + idx.astype(np.int64) * 4
        page = (pc & ~0xFFF) + (imm << 12)
        rd = (w[idx] & 0x1F).astype(np.int64)
        # 下一条指令
        nxt = idx + 1
        nxt = nxt[nxt < w.size]
        page = page[:nxt.size]
        rd = rd[:nxt.size]
        w2 = w[nxt].astype(np.int64)
        # ADD xD, xN, #imm  (64-bit, no shift)
        m_add = (w2 & 0xFF800000) == 0x91000000
        rn_add = (w2 >> 5) & 0x1F
        imm12_add = (w2 >> 10) & 0xFFF
        sh_add = (w2 >> 22) & 1
        ok_add = m_add & (rn_add == rd)
        # LDR xD, [xN, #imm*8]  (unsigned offset)
        m_ldr = (w2 & 0xFFC00000) == 0xF9400000
        rn_ldr = (w2 >> 5) & 0x1F
        imm12_ldr = (w2 >> 10) & 0xFFF
        ok_ldr = m_ldr & (rn_ldr == rd)
        for mask, scale, isldr in ((ok_add, None, False), (ok_ldr, 8, True)):
            sel = np.nonzero(mask)[0]
            for k in sel:
                tgt = int(page[k]) + (int(imm12_add[k]) << (12 if sh_add[k] else 0)) if not isldr \
                    else int(page[k]) + int(imm12_ldr[k]) * scale
                out.setdefault(tgt, []).append(int(pc[k]))
        return out

    def scan_data_strings(self, minlen=4):
        """把 __DATA/__DATA_CONST 里所有可打印 ASCII 串列出来（未解密的密文也会出现）。"""
        res = []
        for s in self.sections:
            if s.segname not in ("__DATA", "__DATA_CONST", "__TEXT"):
                continue
            if s.sectname in ("__objc_methname", "__objc_classname", "__cstring"):
                continue
            if s.flags & S_ZEROFILL:
                continue
            raw = self.data[s.offset:s.offset + s.size]
            base = s.addr
            i = 0
            n = len(raw)
            while i < n:
                if 0x20 <= raw[i] < 0x7F:
                    j = i
                    while j < n and (0x20 <= raw[j] < 0x7F or raw[j] in (9,)):
                        j += 1
                    if j - i >= minlen:
                        res.append((base + i, s.segname + "," + s.sectname,
                                    raw[i:j].decode("ascii", "replace")))
                    i = j
                else:
                    i += 1
        return res


# --------------------------------------------------------------- disassembly
def make_disassembler(m):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = False
    return md


def annotate(m, md, start, end, xrefs=None):
    """返回 [(addr, mnemonic, op_str, comment)]。"""
    text = m.sect("__text")
    lo = max(start, text.addr)
    hi = min(end, text.addr + text.size)
    off = m.va_to_off(lo)
    code = m.data[off:off + (hi - lo)]
    rows = []
    adrp = {}
    for ins in md.disasm(code, lo):
        a, mn, op = ins.address, ins.mnemonic, ins.op_str
        cmt = ""
        if mn == "adrp":
            try:
                reg, tgt = op.split(", ")
                tgt = int(tgt.replace("#", ""), 16)
                adrp[reg] = tgt
            except Exception:
                pass
        elif mn in ("add", "ldr", "str", "ldrb", "strb", "ldrsw", "ldur"):
            try:
                parts = [p.strip() for p in op.split(",")]
                base = None
                if len(parts) >= 2:
                    mem = parts[1]
                    if mem.startswith("["):
                        rg = mem.strip("[]").split(",")[0]
                        base = adrp.get(rg)
                        imm = 0
                        if "#" in mem and "]" not in mem.split("#")[0]:
                            pass
                        try:
                            immtxt = mem[mem.index("#"):].rstrip("]")
                            imm = int(immtxt.replace("#", ""), 0)
                        except Exception:
                            imm = 0
                        if base is not None:
                            tgt = base + (imm * 8 if mn in ("ldr", "str") else imm)
                            sym = m.sym_at(tgt)
                            if sym:
                                cmt = "imp:" + sym
                            elif tgt in (xrefs or {}):
                                cmt = "xref:" + ",".join(hex(x) for x in xrefs[tgt][:4])
                            else:
                                s = m.cstr(tgt)
                                if s and 2 <= len(s) <= 120 and s.isprintable():
                                    cmt = '"%s"' % s
                                elif tgt in m.rebases:
                                    tt = m.rebases[tgt]
                                    s2 = m.cstr(tt) if tt else None
                                    cmt = "rebase->%#x%s" % (tt, (' "%s"' % s2) if s2 else "")
                    elif len(parts) == 3:
                        rg = parts[1]
                        base = adrp.get(rg)
                        if base is not None:
                            try:
                                imm = int(parts[2].replace("#", ""), 0)
                            except Exception:
                                imm = 0
                            tgt = base + imm
                            s = m.cstr(tgt)
                            if s and 2 <= len(s) <= 120 and s.isprintable():
                                cmt = '"%s"' % s
                            elif tgt in m.rebases:
                                tt = m.rebases[tgt]
                                s2 = m.cstr(tt) if tt else None
                                cmt = "rebase->%#x%s" % (tt, (' "%s"' % s2) if s2 else "")
            except Exception:
                pass
        elif mn in ("bl", "b", "b.eq", "b.ne", "cbz", "cbnz", "tbz", "tbnz") and "#" in op:
            try:
                tgt = int(op.split("#")[-1], 16)
                sym = m.sym_at(tgt) if tgt in m.binds else None
                if sym:
                    cmt = "imp:" + sym
                elif m.is_code(tgt):
                    cmt = ("sub_%x" % tgt) + ("  <-- 外部入口" if m.func_containing(tgt) == tgt else "")
            except Exception:
                pass
        rows.append((a, mn, op, cmt))
    return rows


# ---------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--bin", default=DEFAULT_BIN)
    ap.add_argument("--out", default=None)
    ap.add_argument("--minlen", type=int, default=4)
    a = ap.parse_args()
    m = MachO(a.bin)

    if a.cmd == "info":
        print("file      :", m.path, os.path.getsize(m.path), "bytes")
        print("cputype   : %#x  filetype=%d  ncmds=%d  cryptid=%d"
              % (m.cputype, m.filetype, m.ncmds, m.cryptid))
        print("uuid      :", m.uuid)
        if m.build_version:
            print("build     : plat=%d minos=%#x sdk=%#x"
                  % (m.build_version[0], m.build_version[1], m.build_version[2]))
        print("segments  :")
        for name, (vmaddr, vmsize, fileoff, filesize, mp, ip) in m.segments.items():
            print("  %-14s vm=%#010x size=%#09x off=%#09x fsize=%#09x prot=%d/%d"
                  % (name, vmaddr, vmsize, fileoff, filesize, mp, ip))
        print("sections  : %d" % len(m.sections))
        for s in m.sections:
            if s.size:
                print("  %-14s %-20s %#010x %#09x off=%#09x flags=%#x"
                      % (s.segname, s.sectname, s.addr, s.size, s.offset, s.flags))
        print("symbols   :", len(m.symbols))
        print("funcstarts:", len(m.function_starts))
        print("imports   :", len(m.imports))
        print("binds     :", len(m.binds))
        print("rebases   :", len(m.rebases))
        print("dylibs    :")
        for x in m.dylibs:
            print("   ", x)
    elif a.cmd == "objc":
        o = m.objc()
        txt = json.dumps(o, indent=1, ensure_ascii=False, default=str)
        if a.out:
            open(a.out, "w", encoding="utf8").write(txt)
            print("classes:", len(o["classes"]), "selrefs:", len(o["selrefs"]),
                  "cfstrings:", len(o["cfstrings"]), "->", a.out)
        else:
            print(txt)
    elif a.cmd == "strings":
        rows = m.scan_data_strings(a.minlen)
        txt = "\n".join("%#x\t%s\t%s" % r for r in rows)
        if a.out:
            open(a.out, "w", encoding="utf8").write(txt)
            print(len(rows), "strings ->", a.out)
        else:
            print(txt)
    elif a.cmd == "xref":
        x = m.build_xrefs()
        if a.out:
            json.dump({hex(k): sorted(set(v)) for k, v in x.items()},
                      open(a.out, "w"), indent=0)
            print("targets:", len(x), "->", a.out)
        else:
            for k in sorted(x)[:200]:
                print(hex(k), [hex(y) for y in x[k][:3]])
    elif a.cmd == "dis":
        s = int(a.args[0], 16)
        e = int(a.args[1], 16) if len(a.args) > 1 else s + 0x400
        xr = m.build_xrefs() if a.cmd == "dis" else {}
        md = make_disassembler(m)
        for addr, mn, op, cmt in annotate(m, md, s, e, xr):
            print("%08x  %-8s %-40s %s" % (addr, mn, op, ("; " + cmt) if cmt else ""))
    elif a.cmd == "func":
        s = int(a.args[0], 16)
        f = m.func_containing(s) or s
        e = m.func_end(f)
        print("# func %#x .. %#x (%d bytes)" % (f, e, e - f))
        xr = m.build_xrefs()
        md = make_disassembler(m)
        for addr, mn, op, cmt in annotate(m, md, f, e, xr):
            print("%08x  %-8s %-40s %s" % (addr, mn, op, ("; " + cmt) if cmt else ""))
    elif a.cmd == "find":
        needle = a.args[0].encode()
        idx = 0
        xr = m.build_xrefs()
        while True:
            idx = m.data.find(needle, idx)
            if idx < 0:
                break
            va = m.off_to_va(idx)
            print("%#x (off %#x) refs=%s" % (va, idx,
                  [hex(x) for x in xr.get(va, [])][:8]))
            idx += 1
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
