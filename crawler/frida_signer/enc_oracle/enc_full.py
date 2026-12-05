#!/usr/bin/env python3
"""Device-free, deterministic `enc` oracle via full-signData Unicorn emulation.

Seeds the one-time, input-INDEPENDENT enc-entry snapshot (enc_entry ctx in snapenc.json)
and the runtime-decrypted data segment (dataseg.json, e.g. the round-schedule ASCII table
at vaddr 0x354918), rebases image pointers to base-0, then runs the flattened signData enc
micro-op dispatcher from FIRSTXF. The enc output is finalized at the stable PC 0x161df0
(verified across inputs), captured there and returned. No device call per input.

Usage: enc_full.EncOracle(SO, snapenc.json).enc(bytes32) -> bytes32
"""
import sys, os, json, struct
from unicorn import *
from unicorn.arm64_const import *

FIRSTXF = 0x15e834
CALLOFF = 0x127d28       # signData point where the device stops tracing the enc buffer
ENC_WIN = (0x15e000, 0x164000)   # enc micro-op code window
# Extraction differs by variant: enc_A's buffer is reused (seam/copy) later in the enc window,
# so it is taken at its clean finalize PC; enc_B's buffer is the last enc-window write before CALLOFF.
ENC_DONE_PC = 0x161df0   # enc_A finalize PC
ENC_DONE_IDX = 1         # enc_A output = 2nd BUF_LO write at ENC_DONE_PC (verified 23/23)

class EncOracle:
    def __init__(self, so, snap, variant="A", ecdir=None):
        self.variant = variant
        ecdir = ecdir or os.path.dirname(os.path.abspath(__file__))
        if ecdir not in sys.path[0:1]:
            sys.path.insert(0, ecdir)
        import enc_emu
        self._enc_emu = enc_emu
        self.so = so
        self.ctx = json.load(open(snap))[0]['enc_entry']
        self.dev_base = int(self.ctx['base'], 16)
        # build reloc-free data overlay runs from dataseg.json
        self.overlay = None
        dpath = os.path.join(os.path.dirname(os.path.abspath(snap)), "dataseg.json")
        if os.path.exists(dpath):
            dj = json.load(open(dpath)); dvlo = dj['vlo']; db = bytes.fromhex(dj['hex']); dl = len(db)
            img = enc_emu.EncEmu(so).img; tags = img.parse_dynamic()
            mask = bytearray(dl)
            for dyn_rel, dyn_sz in ((7, 8), (23, 2)):
                if dyn_rel in tags:
                    foff = img.vaddr_to_fileoff(tags[dyn_rel]); n = tags.get(dyn_sz, 0) // 24
                    for i in range(n):
                        r_off, = struct.unpack_from('<Q', img.raw, foff + i * 24)
                        if dvlo <= r_off < dvlo + dl:
                            s = r_off - dvlo
                            for k in range(s, min(s + 8, dl)): mask[k] = 1
            runs = []; j = 0
            while j < dl:
                if mask[j]: j += 1; continue
                k = j
                while k < dl and not mask[k]: k += 1
                runs.append((dvlo + j, db[j:k])); j = k
            self.overlay = runs

    def _mapat(self, uc, addr, size):
        a = addr & ~0xFFF; e = (addr + size + 0xFFF) & ~0xFFF
        for pg in range(a, e, 0x1000):
            try: uc.mem_map(pg, 0x1000, UC_PROT_ALL)
            except UcError: pass

    def _build(self):
        emu = self._enc_emu.EncEmu(self.so); uc = emu.uc; db = self.dev_base
        if self.overlay:
            for va, b in self.overlay:
                try: uc.mem_write(va, b)
                except UcError:
                    for o in range(len(b)):
                        try: uc.mem_write(va + o, b[o:o+1])
                        except UcError:
                            self._mapat(uc, va + o, 1)
                            try: uc.mem_write(va + o, b[o:o+1])
                            except UcError: pass
        ctx = self.ctx
        sp = int(ctx['sp'], 16); stk_lo = int(ctx['stack_lo'], 16); stk = bytearray(bytes.fromhex(ctx['stack']))
        self._mapat(uc, sp - 0x8000, 0x14000)
        for off in range(0, len(stk) - 8, 8):
            w, = struct.unpack_from('<Q', stk, off)
            if db <= w < db + 0x600000: struct.pack_into('<Q', stk, off, w - db)
        uc.mem_write(stk_lo, bytes(stk))
        buflo = int(ctx['buflo'], 16); self._mapat(uc, buflo - 0x40, 0x400)
        x21 = int(ctx['regs']['x21'], 16); JT = x21 - db
        emu_slots = uc.mem_read(JT, 0x600 * 8); self._mapat(uc, x21 - 0x40, 0x600 * 8 + 0x80); uc.mem_write(x21, bytes(emu_slots))
        for r in range(29):
            v = int(ctx['regs']['x%d' % r], 16)
            if r != 21 and db <= v < db + 0x600000: v -= db
            uc.reg_write(getattr(sys.modules['unicorn.arm64_const'], 'UC_ARM64_REG_X%d' % r), v)
        fp = int(ctx['regs']['fp'], 16)
        if db <= fp < db + 0x600000: fp -= db
        uc.reg_write(UC_ARM64_REG_FP, fp)
        lr = int(ctx['regs']['lr'], 16)
        if db <= lr < db + 0x600000: lr -= db
        uc.reg_write(UC_ARM64_REG_LR, lr); uc.reg_write(UC_ARM64_REG_SP, sp)
        return emu, uc, buflo

    def enc(self, input32, maxins=800000):
        assert len(input32) == 32
        emu, uc, buflo = self._build()
        uc.mem_write(buflo, bytes(input32))
        out = [None]; cnt = [0]
        if self.variant == "A":
            # enc_A: 2nd BUF_LO write at the clean finalize PC (before buffer reuse)
            def hw(uc, ac, ad, sz, v, u):
                if buflo <= ad < buflo + 32 and uc.reg_read(UC_ARM64_REG_PC) == ENC_DONE_PC:
                    if cnt[0] == ENC_DONE_IDX:
                        out[0] = bytes(uc.mem_read(buflo, 32)); uc.emu_stop()
                    cnt[0] += 1
            uc.hook_add(UC_HOOK_MEM_WRITE, hw)
        else:
            # enc_B: read the COMMITTED buffer at CALLOFF (where the device stops tracing it).
            # This must be read here at the code hook, NOT inside a UC_HOOK_MEM_WRITE handler:
            # Unicorn fires the write hook BEFORE the store commits, so snapshotting the buffer
            # in the write hook drops the final store's byte. That one missing byte was the
            # long-chased enc_B "off-by-1-byte" residual (~21% of signings — it only surfaced
            # when the last reversal store actually changed its target byte vs. a coincidental
            # no-op). The enc_B emulation itself was byte-exact all along; only the extraction
            # point was off by one store. Confirmed 20/20 vs device ground-truth encB.
            def hc(uc, a, s, u):
                if a == CALLOFF:
                    out[0] = bytes(uc.mem_read(buflo, 32)); uc.emu_stop()
            uc.hook_add(UC_HOOK_CODE, hc)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED,
                    lambda uc, ac, ad, s, v, u: (self._mapat(uc, ad, 0x1000), uc.mem_write(ad & ~0xFFF, b'\0' * 0x1000), True)[-1])
        try: uc.emu_start(FIRSTXF, 0x1234000, count=maxins)
        except UcError: pass
        return out[0]

if __name__ == "__main__":
    so, snap = sys.argv[1], sys.argv[2]
    variant = sys.argv[3] if len(sys.argv) > 3 else "A"
    orc = EncOracle(so, snap, variant=variant)
    runs = json.load(open(snap))
    ok = 0
    for i, r in enumerate(runs):
        o = orc.enc(bytes.fromhex(r['in']))
        match = o is not None and o.hex() == r['encout']
        ok += match
        print("run%d match=%s enc=%s" % (i, match, o.hex() if o else None))
    print("[+] %d/%d exact" % (ok, len(runs)))
