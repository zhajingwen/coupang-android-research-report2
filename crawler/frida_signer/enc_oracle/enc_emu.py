#!/usr/bin/env python3
"""
enc_emu.py - Offline Unicorn emulator for Coupang libcdssdk.so `enc` byte-cipher.

This is a REVERSE-ENGINEERING ORACLE (not a deliverable). It loads the native .so,
maps PT_LOAD segments, applies R_AARCH64_RELATIVE relocations (needed so the tail's
relocated jump table at 0x363420 resolves), shims libc (malloc/free/memcpy/...),
and runs `enc` on an arbitrary 32-byte input fully offline & deterministically.

It records every byte write into the working buffer keyed by PC, which reproduces
the author's Frida cptc/idx tracers offline, for cracking enc's data-dependent tail
(passes 2-4). Run with -I (untrusted binary loaded as data, path passed as arg).
"""
import sys, struct

from unicorn import *
from unicorn.arm64_const import *

ENC_ENTRY = 0x15e830
# libc PLT stub addresses (from rizin `ii`)
PLT = {
    0x347fa0: "__stack_chk_fail",
    0x3480c0: "__strlen_chk",
    0x347fe0: "free",
    0x347fd0: "malloc",
    0x347ff0: "strlen",
    0x347fc0: "memcpy",
    0x347fb0: "memset",
    0x348020: "realloc",
    0x3482b0: "memmove",
    0x3483a0: "calloc",
}
# __memcpy_chk / __memmove_chk have no plt addr in ii (listed ----------); resolve dynamically if needed.

STACK_BASE = 0x70000000
STACK_SIZE = 0x200000
HEAP_BASE  = 0x80000000
HEAP_SIZE  = 0x800000
TLS_BASE   = 0x90000000
TLS_SIZE   = 0x10000
MAGIC_RET  = 0x1234000
IMPORT_STUB_BASE = 0x1300000  # synthetic stubs for imported symbols (caught by _hook_code)
CANARY     = 0x1122334455667788

R_AARCH64_RELATIVE = 1027
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT= 1026
R_AARCH64_ABS64    = 257

def page_down(x): return x & ~0xFFF
def page_up(x):   return (x + 0xFFF) & ~0xFFF

class ElfImg:
    def __init__(self, path):
        self.raw = open(path, "rb").read()
        self._parse()
    def _parse(self):
        d = self.raw
        assert d[:4] == b"\x7fELF"
        assert d[4] == 2  # 64-bit
        (self.e_phoff,) = struct.unpack_from("<Q", d, 0x20)
        self.e_phentsize, self.e_phnum = struct.unpack_from("<HH", d, 0x36)
        self.loads = []
        self.dyn_vaddr = None
        for i in range(self.e_phnum):
            off = self.e_phoff + i*self.e_phentsize
            p_type, p_flags = struct.unpack_from("<II", d, off)
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from("<QQQQQQ", d, off+8)
            if p_type == 1:  # PT_LOAD
                self.loads.append((p_offset, p_vaddr, p_filesz, p_memsz, p_flags))
            elif p_type == 2:  # PT_DYNAMIC
                self.dyn_vaddr = p_vaddr
                self.dyn_off = p_offset
                self.dyn_filesz = p_filesz
    def vaddr_to_fileoff(self, va):
        for p_offset, p_vaddr, p_filesz, p_memsz, fl in self.loads:
            if p_vaddr <= va < p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        return None
    def parse_dynamic(self):
        # returns dict of DT_* -> value(s)
        tags = {}
        off = self.dyn_off
        while True:
            d_tag, d_val = struct.unpack_from("<qQ", self.raw, off)
            off += 16
            if d_tag == 0:  # DT_NULL
                break
            tags.setdefault(d_tag, d_val)
        return tags

class EncEmu:
    def __init__(self, path, trace=False):
        self.img = ElfImg(path)
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.heap_ptr = HEAP_BASE
        self.trace = trace
        self.writes = []          # (pc, addr, size, val)
        self.buf_ptr = None       # working buffer (set per run)
        self.buf_lo = None
        self.buf_hi = None
        self._map_segments()
        self._build_import_stubs()
        self._apply_relocs()
        self._setup_aux()
        self._install_hooks()

    def _map_segments(self):
        uc = self.uc
        # one big span covering all loads, page aligned
        for p_offset, p_vaddr, p_filesz, p_memsz, fl in self.img.loads:
            start = page_down(p_vaddr)
            end = page_up(p_vaddr + p_memsz)
            # map if not already
            try:
                uc.mem_map(start, end - start, UC_PROT_ALL)
            except UcError:
                pass
            uc.mem_write(p_vaddr, self.img.raw[p_offset:p_offset+p_filesz])
        uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_ALL)
        uc.mem_map(TLS_BASE, TLS_SIZE, UC_PROT_ALL)

    def _dynsym_value(self, idx):
        # .dynsym at vaddr 0x2f8, entsize 24; st_value at offset 8
        foff = self.img.vaddr_to_fileoff(0x2f8) + idx*24
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", self.img.raw, foff)
        return st_value

    def _sym_name(self, idx):
        tags = self.img.parse_dynamic()
        SYMTAB = tags.get(6); STRTAB = tags.get(5)
        if SYMTAB is None or STRTAB is None: return None
        so = self.img.vaddr_to_fileoff(SYMTAB) + idx*24
        st_name, = struct.unpack_from("<I", self.img.raw, so)
        sf = self.img.vaddr_to_fileoff(STRTAB) + st_name
        end = self.img.raw.index(b"\x00", sf)
        return self.img.raw[sf:end].decode("latin1")

    def _build_import_stubs(self):
        # Map every imported (undefined) symbol name to a stub address that _hook_code catches.
        # Known libc shims reuse their real PLT stub; unknowns get a synthetic stub in IMPORT_STUB_BASE.
        self.name2stub = {}
        for stub, name in PLT.items():
            self.name2stub[name] = stub
        self.unknown_imports = {}
        self._next_stub = IMPORT_STUB_BASE
        try:
            self.uc.mem_map(IMPORT_STUB_BASE, 0x10000, UC_PROT_ALL)
        except UcError:
            pass

    def _import_stub(self, name):
        if name in self.name2stub:
            return self.name2stub[name]
        # synthetic stub for an unshimmed import
        addr = self._next_stub; self._next_stub += 4
        self.name2stub[name] = addr
        self.unknown_imports[addr] = name
        PLT[addr] = name  # so _hook_code catches it
        return addr

    def _apply_relocs(self):
        tags = self.img.parse_dynamic()
        DT_RELA, DT_RELASZ = 7, 8
        DT_JMPREL, DT_PLTRELSZ = 23, 2
        raw = self.img.raw
        self.abs64 = 0
        def apply_table(addr_va, size):
            foff = self.img.vaddr_to_fileoff(addr_va)
            n = size // 24
            cnt = 0
            for i in range(n):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, foff + i*24)
                rtype = r_info & 0xffffffff
                sym = r_info >> 32
                if rtype == R_AARCH64_RELATIVE:
                    self.uc.mem_write(r_offset, struct.pack("<Q", r_addend & 0xffffffffffffffff))
                    cnt += 1
                elif rtype in (R_AARCH64_ABS64, R_AARCH64_GLOB_DAT):
                    S = self._dynsym_value(sym) if sym else 0
                    if S == 0 and sym:
                        nm = self._sym_name(sym)
                        if nm:
                            S = self._import_stub(nm)
                    val = (S + r_addend) & 0xffffffffffffffff
                    self.uc.mem_write(r_offset, struct.pack("<Q", val))
                    self.abs64 += 1
            return cnt
        total = 0
        if DT_RELA in tags:
            total += apply_table(tags[DT_RELA], tags.get(DT_RELASZ, 0))
        if DT_JMPREL in tags:
            total += apply_table(tags[DT_JMPREL], tags.get(DT_PLTRELSZ, 0))
        self.reloc_count = total

    def _setup_aux(self):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS_BASE)
        uc.mem_write(TLS_BASE + 0x28, struct.pack("<Q", CANARY))
        # enable FP/SIMD (CPACR_EL1.FPEN = 0b11 at bits [21:20])
        try:
            uc.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)
        except Exception:
            pass

    def _heap_alloc(self, size, zero=False):
        size = (size + 15) & ~15
        p = self.heap_ptr
        self.heap_ptr += size + 16
        if zero:
            self.uc.mem_write(p, b"\x00" * size)
        return p

    def _install_hooks(self):
        self.uc.hook_add(UC_HOOK_CODE, self._hook_code)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._hook_write)
        self.fault = None
        def _fault(uc, access, address, size, value, user):
            pc = uc.reg_read(UC_ARM64_REG_PC)
            self.fault = (pc, address, access)
            return False
        self.uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, _fault)

    def _hook_code(self, uc, address, size, user):
        if address in PLT:
            self._do_plt(PLT[address])

    def _do_plt(self, name):
        uc = self.uc
        a0 = uc.reg_read(UC_ARM64_REG_X0)
        a1 = uc.reg_read(UC_ARM64_REG_X1)
        a2 = uc.reg_read(UC_ARM64_REG_X2)
        a3 = uc.reg_read(UC_ARM64_REG_X3)
        ret = 0
        if name == "malloc":
            ret = self._heap_alloc(a0)
        elif name == "calloc":
            ret = self._heap_alloc(a0 * a1, zero=True)
        elif name == "realloc":
            ret = self._heap_alloc(a1 if a1 else 16)
            if a0 and a1:
                uc.mem_write(ret, bytes(uc.mem_read(a0, min(a1, 0x1000))))
        elif name == "free":
            ret = 0
        elif name in ("memcpy", "memmove"):
            if a2:
                uc.mem_write(a0, bytes(uc.mem_read(a1, a2)))
            ret = a0
        elif name == "memset":
            if a2:
                uc.mem_write(a0, bytes([a1 & 0xff]) * a2)
            ret = a0
        elif name in ("strlen", "__strlen_chk"):
            n = 0
            try:
                while n < 0x10000 and uc.mem_read(a0 + n, 1)[0] != 0:
                    n += 1
            except UcError:
                pass
            ret = n
        elif name == "__stack_chk_fail":
            # Canary mismatch is spurious here: captured frames hold the device canary while our
            # TLS canary is synthetic. The check is irrelevant to the crypto output; continue.
            if not hasattr(self, "chk_fails"): self.chk_fails = 0
            self.chk_fails += 1
            ret = 0
        elif name == "__memcpy_chk":
            if a2:
                uc.mem_write(a0, bytes(uc.mem_read(a1, a2)))
            ret = a0
        elif name == "__memset_chk":
            if a2:
                uc.mem_write(a0, bytes([a1 & 0xff]) * a2)
            ret = a0
        elif name in ("strcpy", "__strcpy_chk", "stpcpy"):
            n = 0
            try:
                while n < 0x10000:
                    b = uc.mem_read(a1 + n, 1)[0]
                    uc.mem_write(a0 + n, bytes([b]))
                    if b == 0: break
                    n += 1
            except UcError:
                pass
            ret = (a0 + n) if name == "stpcpy" else a0
        elif name in ("strncpy", "__strncpy_chk"):
            n = 0
            try:
                while n < a2:
                    b = uc.mem_read(a1 + n, 1)[0]
                    uc.mem_write(a0 + n, bytes([b]))
                    n += 1
                    if b == 0: break
            except UcError:
                pass
            ret = a0
        elif name in ("strcat", "__strcat_chk"):
            dl = 0
            try:
                while uc.mem_read(a0 + dl, 1)[0] != 0: dl += 1
                k = 0
                while True:
                    b = uc.mem_read(a1 + k, 1)[0]
                    uc.mem_write(a0 + dl + k, bytes([b]))
                    if b == 0: break
                    k += 1
            except UcError:
                pass
            ret = a0
        else:
            # unknown import: record and return 0 (best-effort)
            if not hasattr(self, "unknown_calls"): self.unknown_calls = {}
            self.unknown_calls[name] = self.unknown_calls.get(name, 0) + 1
            ret = 0
        # return: x0 = ret, pc = lr
        uc.reg_write(UC_ARM64_REG_X0, ret)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    def _hook_write(self, uc, access, address, size, value, user):
        if self.buf_lo is not None and self.buf_lo <= address < self.buf_hi and size == 1:
            pc = uc.reg_read(UC_ARM64_REG_PC)
            self.writes.append((pc, address, value & 0xff))

    def run_enc(self, data32, arg_len=32, record=True, entry=ENC_ENTRY, maxins=5000000):
        assert len(data32) == 32
        uc = self.uc
        self.writes = []
        # fresh heap each run
        self.heap_ptr = HEAP_BASE
        # input buffer on heap
        inbuf = self._heap_alloc(64, zero=True)
        uc.mem_write(inbuf, data32)
        self.buf_ptr = inbuf
        # we don't yet know the working buffer; record ALL writes near heap/stack by
        # temporarily widening: set buf_lo/hi to None and use a broad recorder.
        self.buf_lo = 0
        self.buf_hi = 0
        allw = []
        self.icount = 0
        def ic(uc, address, size, user):
            self.icount += 1
        hc = uc.hook_add(UC_HOOK_CODE, ic)
        def broad_all(uc, access, address, size, value, user):
            allw.append((uc.reg_read(UC_ARM64_REG_PC), address, size, value))
        hall = uc.hook_add(UC_HOOK_MEM_WRITE, broad_all)
        # regs
        sp = STACK_BASE + STACK_SIZE - 0x1000
        uc.reg_write(UC_ARM64_REG_SP, sp)
        uc.reg_write(UC_ARM64_REG_X0, inbuf)
        uc.reg_write(UC_ARM64_REG_X1, arg_len)
        uc.reg_write(UC_ARM64_REG_X2, arg_len)
        uc.reg_write(UC_ARM64_REG_X3, 0)
        uc.reg_write(UC_ARM64_REG_LR, MAGIC_RET)
        try:
            uc.emu_start(entry, MAGIC_RET, timeout=0, count=maxins)
            ok = True
            err = None
        except UcError as e:
            ok = False
            err = str(e)
        uc.hook_del(hall); uc.hook_del(hc)
        out = bytes(uc.mem_read(inbuf, 32))
        self.all_writes_sized = allw
        self.all_writes = [(pc, a, v) for (pc, a, s, v) in allw]
        return {"ok": ok, "err": err, "out": out, "nwrites": len(allw), "icount": self.icount}

def main():
    path = sys.argv[1]
    emu = EncEmu(path)
    print(f"[+] loaded; reloc RELATIVE applied: {emu.reloc_count}")
    print(f"[+] loads: {len(emu.img.loads)} segments")
    # test input: use a fixed 32-byte pattern
    import hashlib
    test = hashlib.sha256(b"bringup").digest()
    entry = int(sys.argv[2], 0) if len(sys.argv) > 2 else ENC_ENTRY
    print(f"[+] entry = 0x{entry:x}  input = {test.hex()}")
    r = emu.run_enc(test, entry=entry)
    print(f"[+] enc run ok={r['ok']} err={r['err']} nwrites(b)={r['nwrites']} icount={r['icount']}")
    if emu.fault:
        pc, addr, acc = emu.fault
        print(f"[!] FAULT pc=0x{pc:x} -> addr=0x{addr:x} access={acc}")
    print(f"[+] enc out = {r['out'].hex()}")
    # write-size histogram + working buffer via ALL sizes
    from collections import Counter
    szc = Counter(s for (_pc,_a,s,_v) in emu.all_writes_sized)
    print(f"[+] write size histogram: {dict(szc)}")
    # find 32B window with most byte-equivalent writes (count each sized write at its base)
    aw = emu.all_writes_sized
    basec = Counter()
    for (_pc,a,s,_v) in aw:
        basec[a] += 1
    if basec:
        addrs = sorted(basec)
        best=None
        for b in addrs:
            s=sum(c for a,c in basec.items() if b<=a<b+32)
            if best is None or s>best[1]: best=(b,s)
        print(f"[+] working buf base=0x{best[0]:x} writes_in_window={best[1]}")
        base=best[0]
        # replay writes into a model of this window, snapshot distinct states
        win=bytearray(32)
        seen=[]
        for (pc,a,s,v) in aw:
            if base<=a<base+32:
                # write s bytes little-endian
                for k in range(s):
                    if base<=a+k<base+32:
                        win[a+k-base]=(v>>(8*k))&0xff
                seen.append((pc, bytes(win)))
        print(f"[+] {len(seen)} writes into window; first distinct states:")
        prev=None; shown=0
        for pc,st in seen:
            if st!=prev:
                print(f"    pc=0x{pc:x} {st.hex()}")
                prev=st; shown+=1
                if shown>=14: break
        print(f"[+] window final = {bytes(emu.uc.mem_read(base,32)).hex()}")
    # find working buffer: the 32-contiguous window with most writes
    from collections import Counter
    addrc = Counter(a for (_pc, a, _v) in emu.all_writes)
    if addrc:
        # candidate bases: for each written addr, count writes in [a, a+32)
        best = None
        addrs = sorted(addrc)
        import bisect
        for base in addrs:
            lo = base; hi = base+32
            # sum writes in window
            s = sum(c for a,c in addrc.items() if lo <= a < hi)
            if best is None or s > best[1]:
                best = (base, s)
        print(f"[+] likely working buffer base=0x{best[0]:x} writes_in_window={best[1]}")
        base = best[0]
        # reconstruct final state of that 32-byte window by replaying writes
        state = bytearray(emu.uc.mem_read(base, 32))
        print(f"[+] window final bytes = {bytes(state).hex()}")
    # prefix boundary check
    sys.path.insert(0, "/Users/test/Downloads/coupang-android-research-report-main/crawler/frida_signer/enc_oracle")
    import enc_prefix
    pref = enc_prefix.enc_prefix(test)
    print(f"[+] enc_prefix(test) = {pref.hex()}")

if __name__ == "__main__":
    main()
