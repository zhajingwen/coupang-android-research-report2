#!/usr/bin/env python3
"""Device-free full-enc emulation: seed the (input-independent) enc-entry context once,
swap in any 32-byte input, run from FIRSTXF, and watch BUF_LO reproduce enc_prefix then tail."""
import sys, os, json, struct
sys.path.insert(0, "/Users/test/Downloads/coupang-android-research-report-main/crawler/frida_signer/enc_oracle")
import enc_emu, enc_prefix
from unicorn import *
from unicorn.arm64_const import *

SO=sys.argv[1]; SNAP=sys.argv[2]
FIRSTXF=0x15e834
runs=json.load(open(SNAP)); ctx=runs[0]['enc_entry']
dev_base=int(ctx['base'],16)

# --- Runtime-decrypted data-segment overlay -------------------------------
# Some .data is placeholder/encrypted on disk and decrypted at startup (e.g. the
# round-schedule ASCII table at vaddr 0x354918). Overlay the device's runtime data
# bytes onto the emulated image, but SKIP every 8-byte slot that carries a
# relocation so enc_emu's base-0 relocated pointers (GOT/dispatch) are preserved.
_DSEG=os.path.join(os.path.dirname(SNAP),"dataseg.json")
_data_overlay=None  # list of (vaddr, bytes) contiguous reloc-free runs
if os.path.exists(_DSEG):
    dj=json.load(open(_DSEG)); dvlo=dj['vlo']; dbytes=bytes.fromhex(dj['hex']); dlen=len(dbytes)
    import enc_emu as _ee
    _probe=_ee.EncEmu(SO); _img=_probe.img; _tags=_img.parse_dynamic()
    mask=bytearray(dlen)
    foff=_img.vaddr_to_fileoff(_tags[7]); n=_tags[8]//24
    for i in range(n):
        r_off,=struct.unpack_from('<Q',_img.raw,foff+i*24)
        if dvlo<=r_off<dvlo+dlen:
            s=r_off-dvlo
            for k in range(s,min(s+8,dlen)): mask[k]=1
    # also skip JMPREL
    if 23 in _tags:
        jf=_img.vaddr_to_fileoff(_tags[23]); jn=_tags.get(2,0)//24
        for i in range(jn):
            r_off,=struct.unpack_from('<Q',_img.raw,jf+i*24)
            if dvlo<=r_off<dvlo+dlen:
                s=r_off-dvlo
                for k in range(s,min(s+8,dlen)): mask[k]=1
    runs_overlay=[]; j=0
    while j<dlen:
        if mask[j]: j+=1; continue
        k=j
        while k<dlen and not mask[k]: k+=1
        runs_overlay.append((dvlo+j, dbytes[j:k])); j=k
    _data_overlay=runs_overlay
    del _probe

def build():
    emu=enc_emu.EncEmu(SO); uc=emu.uc
    if _data_overlay:
        def _ovl_mapat(addr,size):
            a=addr&~0xFFF; e=(addr+size+0xFFF)&~0xFFF
            for pg in range(a,e,0x1000):
                try: uc.mem_map(pg,0x1000,UC_PROT_ALL)
                except UcError: pass
        for va,b in _data_overlay:
            try:
                uc.mem_write(va,b)
            except UcError:
                # a long reloc-free run may cross an unmapped page: write page by page
                for o in range(0,len(b)):
                    try: uc.mem_write(va+o,b[o:o+1])
                    except UcError:
                        _ovl_mapat(va+o,1)
                        try: uc.mem_write(va+o,b[o:o+1])
                        except UcError: pass
    def mapat(addr,size):
        a=addr&~0xFFF; e=(addr+size+0xFFF)&~0xFFF
        for pg in range(a,e,0x1000):
            try: uc.mem_map(pg,0x1000,UC_PROT_ALL)
            except UcError: pass
    sp=int(ctx['sp'],16); stk_lo=int(ctx['stack_lo'],16); stk=bytes.fromhex(ctx['stack'])
    mapat(sp-0x8000,0x14000); uc.mem_write(stk_lo,stk)
    # rebase device code pointers saved on the captured stack to base-0
    import struct as _st
    sb=bytearray(stk)
    for off in range(0,len(sb)-8,8):
        w=_st.unpack_from('<Q',sb,off)[0]
        if dev_base<=w<dev_base+0x600000:
            _st.pack_into('<Q',sb,off,w-dev_base)
    uc.mem_write(stk_lo,bytes(sb))
    buflo=int(ctx['buflo'],16); mapat(buflo-0x40,0x400)
    # jump table copy at device addr filled with EMU base-0 relocated slots
    x21=int(ctx['regs']['x21'],16); JT_EMU=x21-dev_base
    emu_slots=uc.mem_read(JT_EMU,0x600*8); mapat(x21-0x40,0x600*8+0x80); uc.mem_write(x21,bytes(emu_slots))
    for r in range(0,29):
        v=int(ctx['regs']['x%d'%r],16)
        # Rebase registers that point INTO the .so image to base-0 (image is mapped at
        # base-0 + data overlay); x21 (jump-table base) keeps its special device-addr copy.
        if r!=21 and dev_base<=v<dev_base+0x600000: v-=dev_base
        uc.reg_write(getattr(sys.modules['unicorn.arm64_const'],'UC_ARM64_REG_X%d'%r), v)
    fp=int(ctx['regs']['fp'],16)
    if dev_base<=fp<dev_base+0x600000: fp-=dev_base
    uc.reg_write(UC_ARM64_REG_FP,fp)
    lr=int(ctx['regs']['lr'],16)
    if dev_base<=lr<dev_base+0x600000: lr=lr-dev_base   # rebase device code ptr to base-0
    uc.reg_write(UC_ARM64_REG_LR,lr)
    uc.reg_write(UC_ARM64_REG_SP,sp)
    return emu,uc,buflo,mapat

def run_input(inp32, expect_prefix, maxins=800000):
    emu,uc,buflo,mapat=build()
    uc.mem_write(buflo, inp32)
    states=[]; faults=[0]
    def hw(uc,acc,addr,size,val,u):
        if buflo<=addr<buflo+32:
            states.append(bytes(uc.mem_read(buflo,32)))
    def hf(uc,acc,addr,size,val,u):
        faults[0]+=1; a=addr&~0xFFF
        try: uc.mem_map(a,0x1000,UC_PROT_ALL); uc.mem_write(a,b'\x00'*0x1000)
        except UcError: pass
        return True
    ic=[0]; lastpc=[0]
    def hcode(uc,a,sz,u): ic[0]+=1; lastpc[0]=a
    uc.hook_add(UC_HOOK_CODE,hcode)
    uc.hook_add(UC_HOOK_MEM_WRITE,hw); uc.hook_add(UC_HOOK_MEM_UNMAPPED,hf)
    stop="ok"
    try: uc.emu_start(FIRSTXF, 0x1234000, count=maxins)
    except UcError as e: stop="ERR %s @pc=%#x"%(e,uc.reg_read(UC_ARM64_REG_PC))
    print("   [ninsns=%d laststop_pc=%#x stop=%s]"%(ic[0],lastpc[0],stop))
    # distinct states
    dist=[]; prev=None
    for s in states:
        if s!=prev: dist.append(s); prev=s
    hit_prefix = expect_prefix in dist
    idx = dist.index(expect_prefix) if hit_prefix else -1
    return dist, hit_prefix, idx, faults[0]

import json as _j
alldump={}
for i,r in enumerate(runs):
    inp=bytes.fromhex(r['in']); D=enc_prefix.enc_prefix(inp)
    dist,hit,idx,nf=run_input(inp, D)
    print("run%d in=%s"%(i,r['in']))
    print("   enc_prefix(D)=%s"%D.hex())
    print("   prefix reproduced in emulation: %s (at distinct idx %d / %d states, faults=%d)"%(hit,idx,len(dist),nf))
    if dist: print("   final emulated state: %s"%dist[-1].hex())
    print("   device enc-out(ref): %s"%r['encout'])
    enc_in_states = r['encout'] in [d.hex() for d in dist]
    D_idx = [d.hex() for d in dist].index(D.hex()) if D.hex() in [d.hex() for d in dist] else -1
    enc_idx = [d.hex() for d in dist].index(r['encout']) if enc_in_states else -1
    print("   >>> device encout found in emulated states: %s (at idx %d/%d)"%(enc_in_states, enc_idx, len(dist)))
    print("   >>> enc_prefix D found in states: %s (idx %d)"%(D.hex() in [d.hex() for d in dist], D_idx))
    alldump["run%d"%i]={"in":r['in'],"D":D.hex(),"encout":r['encout'],"states":[d.hex() for d in dist]}
_j.dump(alldump, open(os.path.join(os.path.dirname(SNAP),"enc_emu_states.json"),"w"))
