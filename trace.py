#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""trace.py — 追踪式反编译：在 Unicorn 里跑目标函数，用最小 Foundation/objc
            shim 把控制流与消息发送还原成人能读的伪代码执行轨迹。

为什么需要它：AIShield 用 OLLVM（控制流平坦化 + MBA + 不透明谓词）把每个函数
搅成几千条整数运算，静态读不出业务逻辑；但它**运行时**要调用 objc_msgSend
和大量 C 函数，这些调用点就是语义锚点。把它们连同参数一起打印出来，配合
已解密的字符串，就能还原出等价源码。

用法：
  python trace.py 0xbf0c28 --bundle com.example.app [--max 200000]
  python trace.py 0xc2ad04 --sel pressed:
"""
import os
import sys
import argparse
import struct
import collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bb
import dec

BIN = r"D:\teng\BBTweak-2.2.1.dylib"
HERE = os.path.dirname(os.path.abspath(__file__))

OBJ_BASE = 0x91000000        # 假对象池
SCRATCH = 0x92000000        # 字符串 / 数据缓冲


class Shim:
    """把 objc 对象表示成 python 值，指针只是句柄。"""

    def __init__(self, mu):
        self.mu = mu
        self.objs = {}
        self.next_id = 1
        self.scratch = SCRATCH

    def new(self, kind, val):
        h = OBJ_BASE + self.next_id * 0x40
        self.next_id += 1
        self.objs[h] = (kind, val)
        try:
            self.mu.mem_write(h, b"\x00" * 0x40)
        except Exception:
            pass
        return h

    def get(self, h):
        return self.objs.get(h)

    def val(self, h):
        e = self.objs.get(h)
        return None if e is None else e[1]

    def put_bytes(self, data):
        p = self.scratch
        self.scratch += (len(data) + 16 + 0xF) & ~0xF
        if self.scratch > SCRATCH + 0x100000:
            self.scratch = SCRATCH
            p = SCRATCH
        self.mu.mem_write(p, data)
        return p


def render(mu, m, v, shim):
    """把寄存器值渲染成可读文本：字符串 / 假对象 / 符号 / 数值。"""
    o = shim.get(v)
    if o is not None:
        k, val = o
        if k == "str":
            return "@%r" % val
        if k == "data":
            try:
                return "@<NSData %d bytes %r>" % (len(val), val[:24])
            except Exception:
                return "@<NSData>"
        if k == "num":
            return "@%r" % (val,)
        return "@<%s>" % k
    try:
        s = m.cstr(v, 256)
    except Exception:
        s = None
    if s and len(s) >= 1 and all(32 <= ord(c) < 127 for c in s):
        if v < 0x2000000:                       # 落在文件镜像里
            return '"%s"' % s
    if v == 0:
        return "nil"
    if v < 0x1000000:
        return "%#x" % v
    if 0x7000000000 <= v < 0x70100000:
        return "sp%+#x" % (v - (dec.STACK_BASE + dec.STACK_SIZE - 0x1000))
    return "%#x" % v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("entry")
    ap.add_argument("--bin", default=BIN)
    ap.add_argument("--bundle", default="com.example.app")
    ap.add_argument("--max", type=int, default=400000)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    m = bb.MachO(a.bin)
    e = dec.Emu(m)
    mu = e.mu
    stubs = {v: k for k, v in e.codes.items()}     # addr -> symbol
    from unicorn import (UC_HOOK_CODE, UC_HOOK_MEM_WRITE)
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1,
                                     UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                     UC_ARM64_REG_X4, UC_ARM64_REG_SP,
                                     UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                     UC_ARM64_REG_FP)
    mu.mem_map(OBJ_BASE, 0x100000)
    mu.mem_map(SCRATCH, 0x100000)
    TLS_BASE = 0x93000000
    mu.mem_map(TLS_BASE, 0x10000)
    # __thread_vars 描述符需要运行时 patch：把 thunk 指向我们的假 thunk
    tlv_stub = dec.STUB_BASE + 0xF0000
    mu.mem_write(tlv_stub, struct.pack("<I", 0xD65F03C0))
    stubs[tlv_stub] = "__tlv_thunk"
    tv = m.sect("__thread_vars")
    if tv is not None:
        for i in range(tv.size // 24):
            mu.mem_write(tv.addr + i * 24, struct.pack("<QQQ", tlv_stub, 0, 0))
    shim = Shim(mu)
    trace = []
    depth = [0]

    bundle_h = shim.new("str", a.bundle)

    def sel_of(v):
        s = m.cstr(v, 128)
        return s or ("sel@%#x" % v)

    def msg_desc(recv, sel, args):
        r = render(mu, m, recv, shim)
        parts = [render(mu, m, x, shim) for x in args]
        return "[%s %s%s]" % (r, sel, (" " + " ".join(parts)) if parts else "")

    def handle_import(sym, x):
        """执行 C 函数 / objc_msgSend 的语义 shim，返回 x0。"""
        if sym == "_objc_msgSend":
            recv, selv = x[0], x[1]
            sel = sel_of(selv)
            args = x[2:5]
            desc = msg_desc(recv, sel, args)
            trace.append("  " + desc)
            r = do_msg(recv, sel, args)
            return r
        if sym == "_objc_msgSendSuper2":
            return 0
        if sym in ("_strlen",):
            p = x[0]
            out = bytearray()
            for i in range(4096):
                b = mu.mem_read(p + i, 1)[0]
                if b == 0:
                    break
                out.append(b)
            return len(out)
        if sym in ("_strcmp", "_strncmp"):
            return 0
        if sym in ("_memcpy", "_memmove"):
            try:
                data = bytes(mu.mem_read(x[1], min(x[2], 0x10000)))
                mu.mem_write(x[0], data)
            except Exception:
                pass
            return x[0]
        if sym in ("__NSGetExecutablePath",):
            p = shim.put_bytes(b"/var/containers/Bundle/Application/XXXX/Target.app/Target\x00")
            mu.mem_write(x[1], struct.pack("<I", 256))
            return p
        if sym == "__tlv_thunk":
            return TLS_BASE
        return 0

    def do_msg(recv, sel, args):
        v = shim.val(recv)
        if v is None and recv == 0:
            return 0
        if sel in ("description", "copy", "mutableCopy", "copyWithZone:", "self",
                   "autorelease", "retain", "init"):
            return recv
        if sel in ("stringWithUTF8String:", "stringWithCString:encoding:"):
            p = args[0]
            s = m.cstr(p, 4096) or ""
            return shim.new("str", s)
        if sel == "initWithBytes:length:encoding:":
            data = bytes(mu.mem_read(args[0], min(args[1], 0x10000)))
            return shim.new("str", data.decode("utf8", "replace"))
        if sel == "dataWithBytes:length:":
            data = bytes(mu.mem_read(args[0], min(args[1], 0x10000)))
            return shim.new("data", data)
        if sel == "dataUsingEncoding:":
            return shim.new("data", (v or "").encode())
        if sel == "stringByAppendingString:":
            return shim.new("str", (v or "") + (shim.val(args[0]) or ""))
        if sel == "stringByDeletingLastPathComponent":
            return shim.new("str", os.path.dirname(v or ""))
        if sel == "substringToIndex:":
            return shim.new("str", (v or "")[:args[0]])
        if sel in ("isEqualToString:", "isEqual:"):
            return int((v or "") == (shim.val(args[0]) or ""))
        if sel == "hasSuffix:":
            return int(bool(v) and v.endswith(shim.val(args[0]) or ""))
        if sel == "hasPrefix:":
            return int(bool(v) and v.startswith(shim.val(args[0]) or ""))
        if sel == "rangeOfString:":
            return 0 if (shim.val(args[0]) or "") not in (v or "") else 1
        if sel == "length":
            return len(v) if v is not None else 0
        if sel == "lengthOfBytesUsingEncoding:":
            return len((v or "").encode())
        if sel == "UTF8String":
            return shim.put_bytes((v or "").encode() + b"\x00")
        if sel == "bytes":
            return shim.put_bytes(v if isinstance(v, bytes) else (v or "").encode())
        if sel == "mainBundle":
            return shim.new("bundle", a.bundle)
        if sel == "bundleIdentifier":
            return shim.new("str", shim.val(recv) if shim.get(recv) and shim.get(recv)[0] == "bundle" else a.bundle)
        if sel in ("class", "superclass"):
            return 1
        if sel in ("isKindOfClass:", "respondsToSelector:", "conformsToProtocol:"):
            return 1
        if sel in ("count", "countByEnumeratingWithState:objects:count:"):
            return 0
        if sel == "numberWithBool:":
            return shim.new("num", bool(args[0]))
        if sel == "boolValue":
            return 1 if v else 0
        if sel == "integerValue":
            try:
                return int(v)
            except Exception:
                return 0
        return 0

    def hook_code(uc, address, size, ud):
        sym = stubs.get(address)
        if sym is not None:
            x = [uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1),
                 uc.reg_read(UC_ARM64_REG_X2), uc.reg_read(UC_ARM64_REG_X3),
                 uc.reg_read(UC_ARM64_REG_X4)]
            ret = handle_import(sym, x)
            uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
            return
        # 跳过「未安装的回调」：blr xN / bl 目标为 0 时直接跳过
        try:
            w = struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
        except Exception:
            return
        if (w & 0xFFFFFC1F) == 0xD63F0000:          # blr xN
            rn = (w >> 5) & 0x1F
            from unicorn.arm64_const import UC_ARM64_REG_X0 as _X0
            v = uc.reg_read(_X0 + rn)
            if v == 0 or v == 0xDEAD0000:
                trace.append("  ; skip blr x%d (回调未安装)" % rn)
                uc.reg_write(UC_ARM64_REG_PC, address + 4)
                return
        last.append(address)
        trace.append(("code", address))

    mu.hook_add(UC_HOOK_CODE, hook_code)

    entry = int(a.entry, 16)
    mu.reg_write(UC_ARM64_REG_SP, dec.STACK_BASE + dec.STACK_SIZE - 0x1000)
    mu.reg_write(UC_ARM64_REG_LR, 0xDEAD0000)
    mu.reg_write(UC_ARM64_REG_X0, bundle_h)     # 近似：x0 = self/bundle
    mu.reg_write(UC_ARM64_REG_X2, bundle_h)     # 2.0.7 里 x2 = bundleId
    from unicorn import UcError
    err = None
    last = collections.deque(maxlen=16)
    try:
        mu.emu_start(entry, 0xDEAD0000, count=a.max)
    except UcError as ex:
        err = str(ex)
        from unicorn.arm64_const import UC_ARM64_REG_PC as _PC
        err += "  pc=%#x  last=%s" % (mu.reg_read(_PC),
                                      [hex(x) for x in last])
    print("# trace %s  bundle=%s  err=%s" % (a.entry, a.bundle, err))
    for t in trace:
        if isinstance(t, tuple):
            continue
        print(t)
    if a.out:
        open(a.out, "w", encoding="utf8").write(
            "\n".join(t for t in trace if not isinstance(t, tuple)))


if __name__ == "__main__":
    main()
