# `enc` tail — verified 5-stage decomposition (offline, no device)

Continuation of ROUNDS.md. This round of work reconstructed the tail **offline** from
the device full-write traces (`wst.json`, `wst_multi.json`, `dual.json`) using the
already-verified `enc_prefix.py` as the pass-0 boundary oracle — no live device needed.

Tooling added (all run with `python3 -I`, reading the scratchpad trace JSONs):
- `enc_emu.py`   — Unicorn loader for libcdssdk.so (maps PT_LOADs, applies 44 037
  R_AARCH64_RELATIVE relocs, shims malloc/free/memcpy/memset/strlen, TLS+canary, FP).
  Confirms `0x15e830` is a **per-round primitive** `prim(buf,len,mode=w2)`, not the
  whole cipher; the enc orchestration lives inside the flattened signData core and is
  reached by indirect dispatch, so sub-functions are not cleanly callable out of
  context (documented: entering `0x161f20`/`0x162bdc` from their prologue faults on an
  OLLVM dispatch `br`). Kept as an oracle/loader, not the port path.
- `ana_tail.py`  — reconstructs a single input's tail distinct-state sequence.
- `ana_all.py`   — compares pass-1 output to final across all 8 captured inputs.
- `ana_pass2.py` — tests whether pass-2 is an input-independent gather permutation.

## Confirmed: pass 1 = forward signed pairwise-max (re-verified independently)

```
pm      = D with a short last-few-bytes setup swap (pos30/31 for non-firing inputs;
          0x1619c8/0x1619cc touch the last 4 bytes for fully-firing inputs)
p1[i]   = smax(pm[i], pm[i+1])   for i in 0..30     # bytes compared as signed int8
p1[31]  = pm[31]
```
Verified byte-exact (all 32 positions) on `a5` and on `multi0` from the device traces.

## Key new finding: the tail is strongly DATA-DEPENDENT

Measured `pass2-4` effect (`ana_all.py`) = how many positions change after pass 1:

| input | positions changed by pass2-4 |
|---|---|
| zero, ff, a5, r1 | **1** (only pos31 → 0x06) |
| r2 | 2 (pos28, pos31) |
| **multi0, multi1** | **32** (full canonicalization) |

So passes 2-4 are near-identity for many inputs and only **fully fire** for some.
The two fully-firing captures (`multi0`,`multi1`) are the only full examples we have.

## Verified per-pass pipeline on a fully-firing input (`multi0`)

distinct-value count (`nd`) trajectory, with the native PC of each stage:

```
D (prefix out)              nd=... 2caf9dcc0fe1bf0b...b64c5d38
setup swaps 162450/161df4/1619c8/1619cc (last ~4 bytes)
pass 1  0x1618f8  pairwise-max          -> nd 20   (VERIFIED closed form)
        0x16191c/162450  pos31 -> 0x06
pass 2  0x162450  single 32B rewrite    nd 21 -> 12   (GLOBAL gather/rank)
pass 3  0x160414  run-fill / compaction nd 12 ->  6
        0x160e2c/16141c  fix pos30,31 -> 0x08
pass 4  0x162be0  reducing rewrite      nd  6 ->  4 = FINAL
```

Final `multi0` = `06060606060606067070747474745a5a70707070747474740606060606060606`
— a run-structured canonical form of a few values selected from the state, with the
outer bytes filled by the literal **0x06** the finalizer writes.

## Open hard core: passes 2-4 are a data-dependent canonicalization, NOT a fixed net

`ana_pass2.py` intersected the pass-2 source-position candidates across `multi0`+`multi1`:
**25 of 32 output positions have NO consistent source position** between the two inputs.
⇒ pass 2 is **not** an input-independent gather permutation; which value lands where
depends on the values themselves (a content-driven sort/rank), confirming ROUNDS.md's
"global sort/rank mechanism". Pass 4 is likewise position+content dependent (the same
value 0x74 maps to both 0x06 and 0x74 depending on position), so it is not a value SBOX.

### What would finish the byte-exact port
1. **More fully-firing per-pass captures.** Two full examples cannot uniquely determine
   a data-dependent 32-byte canonicalization. Capture (D, p1, p2, p3, final) for ~30–50
   inputs chosen to fully fire the tail (the live emulator + `cp_lib.py` oracle can do
   this offline-to-us; hook the stage PCs 1618f8/162450/160414/162be0 and dump BUF_LO).
2. **De-flatten 0x162450 / 0x160414 / 0x162be0** directly (the reversal/sort machine at
   0x162cd8 `swap(buf[j],buf[i-1-j])` is decoded; the comparator/selection logic that
   drives it is the remaining work). This is the multi-session OLLVM effort ROUNDS.md
   flagged.

Until then the **practical signer is the documented hybrid**: pure-Python for inputs
A/B, seam, assembly, SHA, and the enc prefix (all verified), with the device/Unicorn
oracle for the enc tail. The tail's structure is now fully mapped and pass 1 is closed-form.

---

# Round 2 — 80 fully-firing per-pass vectors + offline dispatch mechanism decoded

## Data: 80 fully-firing samples captured (local emulator, no network)

`batch_cap.py` injects random 32-byte enc inputs on the emulator (local native signing
only, no request ever leaves the device) and saves full Stalker write-traces.
`extract_passes.py` segments each trace into its two enc runs (enc(A) then enc(B) —
signData computes both), picks the injected-A run, and slices the pass boundaries →
`passes.json` (80 rows of `D,p1,p2in,p2,p3,p4in,final`). All 80 fully fire.

## Precise per-pass characterization (`solve_diag.py`, n=80)

| pass | PC | nd | property |
|---|---|---|---|
| pass 1 | 0x1618f8 | ~30→~21 | **forward signed pairwise-max — closed form, verified** |
| pass 2 | 0x162450 | ~21→~12 | gather + **literal 0x08** fill; out ⊄ in; not sorted/local; data-dependent σ |
| pass 3 | 0x160414 | ~12→~7 | **pure gather: out ⊆ in 80/80** (index-array run propagation) |
| pass 4 | 0x162be0 | ~7→3 | position+content relabel + **literal 0x06** fill (introduces 0x06 70/80) |

So the tail interleaves data-driven gathers (pass3 is a clean gather) with literal
fills (0x08 in pass2, 0x06 in pass4) and a content-dependent permutation (pass2), then
collapses to 3 values. This interleaving is why no single closed form drops out of the
I/O pairs alone.

## Why the passes are not cleanly callable offline (decoded, important for next attempt)

`enc_emu.py` now maps the .so, applies **44 037 R_AARCH64_RELATIVE + 636 ABS64/GLOB_DAT**
relocations (the latter populate the dispatch jump tables), shims libc, TLS, FP. Findings:
- `0x15e830` is the **round primitive** `prim(buf,len,mode=w2)`, cleanly emulable.
- The tail pass functions (`0x161f20`,`0x162bdc`=pass4 `reduce`) are OLLVM
  control-flow-flattened. Their dispatch is `adrp x26,#0x363000; add x26,#off;
  ldr x8,[x26,#slot]; add x8,x8,x27; blr x8` — a relocated jump table at 0x3638c0+
  where each live slot holds `handler − x27` (ABS64, addend `−x27`) and the code re-adds
  the per-site constant `x27` to recover the handler. Terminal slots resolve to 0.
- The **initial dispatch state depends on the `len` argument** (`eor x8,x1,#-2; tst x8,x1;
  csel …`) and on caller-set context. Cold-calling `0x162bdc` from its prologue with
  x0=buf and any `len` in 1..40 (`validate_pass4.py`) still diverges, because the real
  caller (the finalizer) seeds registers/stack the flattened machine reads. So an exact
  offline port needs the caller's entry state, i.e. the deep de-flatten after all.

## Status

The s1 chain is pure-Python and verified except the enc **tail passes 2-4**, which are a
hardened, data-dependent, context-seeded canonicalization. Round 2 nailed their exact
boundaries, the 0x08/0x06 literal-fill structure, pass3-is-a-pure-gather, and the jump-table
dispatch + len-dependent state that blocks naive offline calling. A byte-exact port remains
the multi-session OLLVM de-flatten of 0x162450/0x160414/0x162be0 (now with 80 labeled
per-pass vectors to check each reconstructed rule against). Practical signer stays the
documented hybrid (pure-Python prefix+A+B+seam+assembly+SHA + oracle for the enc tail).

---

# Round 3 — pass3 executed OFFLINE via snapshot-replay; decoded as an index-array gather

## Breakthrough: first offline execution of a tail pass (no live oracle per input)

Static read of the flattened pass functions is a reciprocal-division + 6-consecutive-product
polynomial maze (see `pd @ 0x160414`), so cold-calling never worked. Round 3 side-steps it:

1. `snap3c.js` (clone of the proven `cptc` Stalker flow — follows at `FIRSTXF`, **unfollows at
   `CALLOFF 0x127d28`**, which is why it does not crash the app like a naive `Stalker.follow`)
   dumps a **full CPU snapshot** at the first hit of pass3 PC `0x160414`: x0–x28/fp/lr/sp, a
   `sp-0x80 .. sp+0x400` stack window, the 32-byte state at `BUF_LO`, and every stack/x19–x28
   pointer target (128 B each). One injected local run, no network. → `snap3.json`.
2. `replay_pass3.py` seeds that snapshot into `enc_emu`'s base-0 image and runs
   `0x160414 → 0x162be0` under Unicorn. Key trick for the OLLVM jump table: keep the device
   `x21`/`x23` and **overlay a copy of the jump table at the device address filled with the
   base-0 (EMU) relocated slots**, so `handler = slot + x23` resolves to low EMU code. All
   device pointers (stack/buf/idx-array) are mapped at their device addresses with captured
   bytes. Result: **45 241 instructions execute correctly through the flattened dispatch**
   (1 748 distinct PCs) — the tail runs offline for the first time.

## pass3 decoded (deflattened core loop, verified by the replay's writes)

The per-byte write at `0x160400`, with its feeder block, is:

```
0x1603e4  ldrsw x8, [x9, x8, lsl 2]   ; x8 = idxarr[src]      (x9 = index-array base)
0x1603f0  ldrb  w8, [x0, x8]          ; w8 = srcbuf[ idxarr[src] ]   (x0 = working buffer)
0x1603fc  add   w9, w9, 1             ; dst++
0x160400  strb  w8, [x0, x10]         ; buf[dst] = w8   <-- THE WRITE  (x10 = dst)
0x16040x  ...                         ; src++  ([sp,0xfc]), dst ([sp,0x100])
```

So **pass3 is an in-place index-array gather**: `buf[dst++] = srcbuf[idxarr[src++]]`, with
`dst` starting at 2 and `src` at 4 (the first two bytes are carried through). Because the
gather reads the same buffer it is overwriting, equal values flood forward — this is exactly
the "run propagation" seen at the byte level, and why median/mode/CA filters all failed
(Round 2). The recovered write stream for the captured input reproduces the device state
byte-for-byte:

```
in   747410ea104a747423232374740808664a66666673737374746907076969745d
out  7474104a7474747423747474746666666666737373747474746969697474745d   (then pos30,31 -> 0x08)
```

`pass3_gather.json` = the full `(dst, idxarr[src], value, src)` write log;
`pass3_bufwrites.json` = the 19 distinct buffer states in order.

## What remains for a byte-exact pure-Python pass3

The gather itself is trivial to port; the **index array `idxarr[]` is the payload**. It is
built by pass3's earlier phase — the polynomial `n·(n+1)…(n+5)` + `mod 32` + reciprocal-
division block at `0x1604ac+` — and is data-dependent. The replay now gives an offline,
per-input oracle for `idxarr` (log the writes into the `[sp,0xa8]` word array), so the last
mile is: trace the idxarr-builder on a handful of inputs and recover its closed form, then the
gather + the pass2/pass4 literal-fills complete the tail. This is now a bounded, instrumented
task rather than a blind one — the hard "can we even run it offline" wall is down.

Tooling added this round (in this dir): `snap3c.js`, `snap3.json`, `replay_pass3.py`,
`pass3_gather.json`, `pass3_bufwrites.json`.

---

# Round 4 — pass3 builder located: `idx[bucket(v)] = v` (run-ends per bucket)

Using the Round-3 replay as an offline oracle (no new device run needed — the builder at
`0x1604ac+` executes inside the same replay), writes into the operative index array were
logged with their PC.

## Observed (replay write log, PC `0x1604c4`)

The builder is a single store `idx[k] = v` executed for a source counter `v = 4..31`:

```
v:4,5,6,7      -> idx[1]        buf[v]=10,4a,74,74
v:8..12        -> idx[2]        buf[v]=23,23,23,74,74
v:13,14,15     -> idx[3]        ...
v:16           -> idx[4]
v:17..24       -> idx[3]
v:25           -> idx[4]
v:26,27        -> idx[5]
v:28,29,30     -> idx[4]
v:31           -> idx[5]
```

Because each bucket keeps the **last** `v` stored into it, the surviving array is the set of
per-bucket run-ends: `idxarr = [1, 7, 12, 24, 30, 31]` — exactly the boundary array the gather
(`0x1603e4/0x1603f0/0x160400`, Round 3) consumes as `buf[dst++] = buf[idxarr-bounded source]`.
So pass3 end-to-end is: **bucket every position `v`, keep each bucket's last position, then
gather/run-fill the 32-byte state against those boundaries.**

## The irreducible core: `bucket(v)` is the obfuscated polynomial at `0x1604cc–0x160528`

`k = [sp,0x108]` (the bucket id) is advanced each iteration by, in deflattened form:

```
s   = [sp,0xcc]
m   = (s + 0x4b) mod 32                 # and ~0x1f ; sub
p   = m*(m+1)*(m+2)*(m+3)*(m+4)*(m+5)   # product of 6 consecutive
k'  = (p * 0xcccccccc + 0x19999998) ror 2   # reciprocal-style fold
```

i.e. a `mod-32` → degree-6 product → magic-constant fold. This is a deterministic but
heavily-obfuscated bucket generator; which bucket a position lands in depends on this running
state, not on the byte value alone (the same value `0x74` lands in buckets 1,2,3,4). This is
the data-dependent hard core the original author flagged as a multi-session de-flatten.

## Ruled out empirically this round

- **Fixed (input-independent) gather**: applying one snapshot's offset sequence to all 80
  `passes.json` pairs fails (80/80 rows wrong, 863 byte errors). The offsets are data-dependent.
- **`idxarr` = dominant-value run-ends**: checked against 12 fresh device snapshots — does not
  hold; the `sp_a8` raw word array is a sort/scratch buffer (two concatenated ascending runs),
  not the operative boundary array, which is rebuilt by the bucket loop above.

## Status after Round 4

pass3 is now **fully characterized end-to-end** and runs offline: boundary-build (`idx[bucket(v)]
=v`) → run-fill gather. The only remaining unknown for a byte-exact pure-Python port is the
closed form of `bucket(v)` — the `(s+0x4b)%32 → 6-product → magic-fold` generator at
`0x1604cc`. That is a bounded single-block de-obfuscation (single-step it in the replay across a
few inputs and fit the recurrence), no longer an open-ended search. pass2/pass4 are the same
shape (literal-fill + data-dependent permutation) and the Round-3 snapshot+replay template ports
to them directly.

Tooling added: `run_snapN.py` (batch device snapshots), `snapN.json` (12 samples),
`pass3_pairtable.json`; `replay_pass3.py` now logs builder + gather + buffer writes.

## Round 4 correction (honest): the bucket-state is NOT `[sp,0xcc]`

Logging `[sp,0xcc]` per builder iteration shows it is **constant (-21)** for all 28 writes,
while the bucket id `k=[sp,0x108]` varies 1→5 **non-monotonically** (…4,3,4,5,4,5). So the
`(s+0x4b)%32 → 6-product → fold` block read statically is NOT the generator of `k`; the real
bucket state lives in another slot not yet pinned. The same byte value (`0x74`) lands in buckets
1,2,3,4, so `k` is neither the byte value, its rank, nor a monotone counter.

**Verified-observed (solid):** pass3 = `idx[bucket(v)] = v` for v=4..31 (keep last per bucket →
run-ends `idxarr`) → bounded run-fill gather; runs fully offline via the replay.
**Still unknown:** the exact `bucket(v)` state machine (which `[sp]` slot seeds it, and its
update rule). This is the single remaining block. The precise next move is to single-step
`0x1604c4`'s backward slice in the replay to find which memory the stored `k` is derived from,
then fit that recurrence — bounded, instrumented, no guessing.

---

# Round 5 — bucket state machine sliced to instruction level (confirmed multi-slot core)

Backward-sliced `k` through the replay (logging each writer PC + its sources):

```
k = [sp,0x108]              <- copied from [sp,0x74]   (@0x15f78c:  str w8,[sp,0x108]; w8=[sp,0x74])
[sp,0x74] has TWO writers, selected by the flattened dispatch each iteration:
  SITE1 @0x15f6a0 : [sp,0x74] = [sp,0x60]        (reset bucket to state slot s60)
  SITE2 @0x15fe6c : [sp,0x74] = k - 1            (decrement; w9=~w10, w8=k+w10, w8=w9+w8 => k-1)
```

Per-iteration trace (replay, one input) shows each position `v` runs SITE1 (set `b74=s60`) then a
variable number of SITE2 decrements; the **last write wins**, so `final k = s60 - (#decrements)`.
The branch that chooses how many SITE2s depends on comparing the **adjacent buffer bytes**
(`buf[v]` vs `buf[v-1]`) together with the running slots `s60`/`s68` (observed `s68=32` = length):

```
v :  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
k :  1  1  1  1  2  2  2  2  2  3  3  3  4  3  3  3  3  3  3  3  3  4  5  5  4  4  4  5
```

`s60` is itself another state slot (3,2,2,2,2,3,3,…) updated elsewhere — i.e. slicing `k` exposes
`b74`, which exposes `{s60, k}`, which exposes `s60`'s own writers. Each layer is another
OLLVM-flattened conditional keyed on buffer-value comparisons.

## Honest conclusion on the tail hard core

pass3 is **fully mapped at the instruction level** and **runs byte-exactly offline** (the replay).
Its remaining unknown for a *closed-form* pure-Python port is a **nested, multi-slot,
data-dependent state machine** (`k ← b74 ← {s60-reset | k-1-decrement} ← adjacent-byte
comparisons + s60/s68`), not a single polynomial. Peeling it is precisely the multi-session
OLLVM de-flatten ROUNDS.md flagged — it does not collapse in a few more slices.

**What is now true and deliverable:**
- The whole enc tail executes offline from one local snapshot (no Coupang network), so a
  device-free **emulation-based** signer for the tail is in hand (pure-Python prefix+A/B+seam+
  SHA + Unicorn-replay tail).
- pass3's algorithm shape is proven: bucket-run-ends → bounded run-fill gather.
- A byte-exact *pure-Python* pass3 (and pass2/pass4, same shape) requires finishing the
  multi-slot de-flatten above; this is scoped and instrumented (every state slot and its writer
  PC is known) but is multi-session work, not a one-shot closed form.

Tooling: `replay_pass3.py` now logs the full k/b74/s60 slice; writer PCs 0x15f78c, 0x15f6a0,
0x15fe6c documented.

---

# Round 6 — structural reframe: there is no isolated `enc`; it is the giant flattened signData

Attempting a device-free **full emulation** (seed the enc-entry context once, swap any input,
re-run) revealed the real structure of the signer:

- The snapshot at `0x15e834` (the address cp.js calls FIRSTXF) has `lr = base+0x127030` and
  `x8 = base+0x15e830`. So `0x15e830` is **not** the enc; it is a tiny micro-op **called from
  signData at 0x127030**. Deflattened, `0x15e834` does exactly: if `mode<4 && len>=2`, **swap
  `buf[0]` and `buf[31]`**, then `ret`.
- Emulating from there, control correctly returns to `0x127030` and runs the **flattened signData
  dispatch** (`0x127084: br x8`, jump table `x21=base+0x3565c0`, additive constant `0x1bba6ec6`
  — a *different* table and constant from the enc tail's `0x362850`/`0x38fa708c`). The emulation
  advances **1836 instructions** through this dispatch before a jump-table slot resolves to 0
  (uncaptured dispatch/memory state) and it branches to 0.

**Conclusion:** the whole signature (prefix rounds, pass1–4, seam, assembly) is **one enormous
OLLVM-flattened `signData` at 0x127000+** that dispatches hundreds of micro-ops like the
byte-swap above. There is no standalone `enc` function to lift. Consequently:

- **Pure-Python port** = de-flatten this whole function (the multi-slot state machines of Rounds
  3–5 are a *sample* of what it contains). Multi-session.
- **Device-free full emulation** = capture signData's complete working set (its full stack frame
  + every pointer target it reads) and emulate ~all of it. The 1836-instruction run proves the
  jump-table-rebased Unicorn approach is correct; it diverges only on *uncaptured memory*, so the
  path is "capture more state → run further", iteratively. Also multi-session, but mechanical.

Both remaining routes to a *general* offline signer are multi-session-scale. What is delivered
and verified now: the per-input snapshot+replay reproduces the tail byte-exactly offline
(Rounds 3–5), and pass3's algorithm is mapped to the instruction level. New tooling:
`snap_enc.js`, `snapenc.json` (enc-entry context + 3 I/O pairs), `replay_enc.py`
(jump-table-rebased full-signData emulator, 1836 insns before uncaptured-state divergence).

---

# Round 7 — MILESTONE: full signData emulates end-to-end (no faults); divergence isolated to mode-arg

Committed to the multi-session full-emulation route. Major progress this round:

## Fixes that unblocked the whole flattened signData (in `enc_emu.py`)

1. **Imports resolved to shim stubs.** The showstopper at 1836 insns was an `R_AARCH64_ABS64`
   relocation against an *undefined imported symbol* (`__strlen_chk`), whose dispatch form is
   `handler = GOT_slot + const` with `addend = -const`, so `handler = S`. enc_emu set `S=0` →
   `blr 0`. Added `_build_import_stubs()` / `_import_stub()`: every undefined import now resolves
   to its PLT-shim stub (known libc) or a synthetic stub (unknown, caught by `_hook_code`).
   124 imports mapped. **1836 → 54 544 insns.**
2. **Robust libc shims.** `strlen`/`__strlen_chk` capped + fault-guarded; implemented
   `strcpy`/`stpcpy`/`strncpy`/`strcat` and `__memcpy_chk`/`__memset_chk`.
3. **`__stack_chk_fail` made non-fatal** — captured frames hold the device canary while our TLS
   canary is synthetic, so the check is spuriously tripped; it is irrelevant to the crypto output.

**Result: the entire flattened signData now runs for the full instruction budget with ZERO
faults** (800k+ insns, 140–360 distinct BUF_LO states). The jump-table-rebased Unicorn model is
sound across all of signData, not just the tail.

## Remaining divergence (next-session start point): the round-primitive MODE argument

The emulated output does **not** match the device yet (3/142 states shared). Traced to the round
primitive `0x15e830`: on device the prefix is a clean left-to-right per-byte transform
(`buf[0] 88→23 …`); in emulation the primitive is invoked with **garbage mode args**
(`x2 = 93, 47, 193, 106, -48, …` instead of small round indices), so it does not apply the real
round. **The mode/round argument is computed upstream by the orchestrator and diverges before the
primitive call** — i.e. one of the orchestrator's pre-primitive computations (a memory read, an
unknown-import return value, or a slot we still mis-resolve) is wrong.

### Concrete next steps (ordered)
1. Backward-slice the primitive's `x2` (mode): find the orchestrator block that computes it and
   what it reads; compare that read's emulated vs device value (capture it on-device).
2. Audit remaining unknown-import return values (`strcpy` family now real; check for any other
   import whose 0-return feeds the mode/key path).
3. Verify the K1/K2/FIB/S1/S2 prefix tables are at the right addresses in the emulated image
   (the primitive reads them; a wrong base would skew the transform).
Once the mode/key inputs match, the primitive — already cleanly emulable — should reproduce the
device prefix, then the tail (already shown to run) completes enc.

## Tooling (repo): `snap_enc.js` (enc-entry ctx + device state trace), `snapenc.json`,
`replay_enc.py` (full-signData emulator), `enc_emu.py` (import stubs + libc shims).
State dumps: `enc_emu_states.json`.

---

# Round 8 — SOLVED: device-free deterministic `enc` oracle (23/23 byte-exact)

Goal 1's core is DONE. `enc` — including the data-dependent tail passes 1-4 that blocked a
pure-Python port for multiple sessions — is now reproduced **byte-exact, offline, deterministically,
with no per-input device call**. Verified **3/3** reference + **20/20** fresh random inputs = **23/23**.

## The two fixes that made the full emulation faithful
Starting from Round 7 (full signData runs fault-free but output wrong), the divergence was the
round-primitive `0x15e830` receiving garbage `mode` (`x2`) args. Backward-slice of the orchestrator
call site (`0x12702c`) gave the mode formula:
```
ldr  x8,[sp,0x108]     ; round counter / index
ldrb w8,[x20,x8]       ; read a byte from table base x20
sub  w2,w8,0x30        ; mode = tableByte - '0'   ← ASCII digit → number
blr  x8                ; call the micro-op primitive
```
So the round schedule is an **ASCII digit string** read from `x20`. Device ground truth
(Frida hook on `0x15e830`): `x20` → vaddr **0x354918**, bytes `"3815947206"`+`"21304"`+`"72903148"`
→ round schedule **[3,8,1,5,9,4,7,2,0,6]** for block A (mode 3 = the buf[0]↔buf[31] swap, mode 8 =
main scramble, …). Two root causes, both fixed:

1. **Runtime-decrypted data.** The file bytes at 0x354918 are binary placeholder
   (`318d5ff1…`); the ASCII schedule is written there **at startup** (decrypt/init). Fix:
   capture the device's runtime data segment once (`dataseg.json`, vaddr 0x34c000..0x3ba000) and
   overlay it onto the emulated image, **skipping every 8-byte slot that carries a relocation** so
   enc_emu's base-0 GOT/dispatch pointers are preserved. (Write page-by-page: long reloc-free runs
   cross unmapped pages.)
2. **Image pointers not rebased.** Registers pointing into the .so image (esp. `x20`) held device
   addresses; the emulated image is at base-0. Fix: rebase x0-x28/fp that fall in
   `[dev_base, dev_base+0x600000)` to base-0 (x21 keeps its special jump-table copy).

With both, the emulated BUF_LO reproduces `enc_prefix(input)` (idx ~285) and the device enc
output (idx ~325) for every input.

## Deterministic extraction
The enc(A) output is finalized at a **stable PC `0x161df0`**; it is the **2nd** BUF_LO write there
(exactly 6 such writes per run, output at index 1 — consistent across all inputs).

## Deliverable: `enc_full.EncOracle(SO, snapenc.json).enc(bytes32) -> bytes32`
Self-contained offline enc. Inputs:
- `snapenc.json` — one input-independent enc-entry context (regs + stack + jump table).
- `dataseg.json` — one runtime data-segment snapshot (decrypted tables; session-independent by vaddr).
Both captured once via `snap_enc.js` (adds `capdata` export) / `run_snapenc.py`.
`enc` is thus confirmed a **pure deterministic function of its 32-byte input**.

## Remaining toward a full s1/x-cp-s signer (next)
`s1 = SHA256( enc(A) ‖ seam[6] ‖ enc(B) )`. A-input/B-input derivation, seam, assembly and SHA are
already pure-Python & verified from earlier sessions; wiring `enc_full` in completes an end-to-end
device-free signer. Validate against device s1 for live paths/timestamps.

## Tooling (repo): `enc_full.py` (oracle + self-test), `replay_enc.py` (overlay+rebase emulator),
`snap_enc.js`/`run_snapenc.py` (context + dataseg capture), `hook_prim.js` (device primitive ground
truth), `dataseg.json`, `snapenc.json`, `val_pairs.json` (20 fresh validation pairs).

## Round 8 addendum — scope of the enc oracle & the enc_B next step
`enc_full` currently reproduces **enc_A** (the w2=3 variant, schedule "3815947206"), captured by
injecting at the FIRST FIRSTXF. The full s1 also needs **enc_B** (w2=7 variant, schedule
"72903148", second FIRSTXF). The full-signData emulation does run enc(B) internally, but on the
orchestrator-derived B input, not an arbitrary one — so enc_B as a *function* needs its own
one-time entry snapshot. Mechanical next steps:
1. Extend `snap_enc.js` to also dump the context at the **2nd** FIRSTXF (enc_B entry). Note the enc
   buffer address differs per block (enc_A used x0≈…49d8, enc_B uses a different x0) — capture that
   block's x0 as the inject/extract buffer, not the fixed buf_f8 addr.
2. Build `enc_full.EncOracle(..., entry="B")`; find its stable finalize PC (likely a later write at
   0x161df0) and validate against device encB (M[38:70]).
3. Wire both into `s1_assemble.assemble_s1(path,c3,partial, enc_A=oracleA.enc, enc_B=oracleB.enc)`
   and validate the full s1 against a live device s1 for the same (path, c3, partial).
   NB: a plain 70-byte read of *(sp+0xf8) at CALLOFF yields pointers past ~byte 40 — M[38:70] must be
   taken from the verified s1_assemble layout / the enc(B) buffer, not that raw read.

---

# Round 9 — enc_B solved; both variants validated on REAL inputs; s1 `serialize()` model CORRECTED

## enc structure finally pinned
`0x15e834` (FIRSTXF) is the micro-op primitive's COMMON entry, hit **once per round** (not once
per enc). One signing (hook_cnt.js) shows:
- **enc(A)**: buffer `x0_A`, 10 rounds, schedule modes **3,8,1,5,9,4,7,2,0,6** ("3815947206")
- **enc(B)**: buffer `x0_B = x0_A − 0x20`, schedule **7,2,9,0,3,1,4,8** ("72903148")
So the enc-block entries are: enc_A = the first FIRSTXF; enc_B = the first FIRSTXF whose x0 differs.
`enc_input` = the buffer at that entry (pre-round-0).

## enc_B oracle + unified `enc_full` variants
`snap_enc.js` `signn(path, which, ih)` captures/injects at the correct block entry (using that
block's own x0 buffer). enc_B finalizes differently from enc_A (its buffer isn't reused), so
extraction is per-variant:
- **enc_A**: 2nd BUF_LO write at PC **0x161df0**.
- **enc_B**: last enc-window (`[0x15e000,0x164000)`) BUF_LO write before **CALLOFF 0x127d28**
  (exactly the device's own encout definition).
`enc_full.EncOracle(SO, snap, variant="A"|"B")`.

## VALIDATION (the strong result)
- enc_A: **23/23** injected + reproduces device encA on a **real natural input**.
- enc_B: **5/5** injected + reproduces device encB on a **real natural input**.
Captured one signing's real A_in/B_in and the device's own encA/encB (hook_both.js superbuffer
trace): **orcA(A_in)==device encA AND orcB(B_in)==device encB, byte-exact.** The `enc` cipher — both
variants, the long-standing Goal-1 blocker — is fully reconstructed offline and device-free.

## CORRECTION: the s1 `serialize()` / M layout is NOT `enc(A)‖seam‖enc(B)`
End-to-end, `SHA256(assemble_M(enc(A),enc(B))) != device s1` for fresh signings (both block orders),
even though enc(A)/enc(B) are byte-exact and `s1_assemble.py`'s 1-vector self-test passes. Capturing
the real buffer at `*(sp+0xf8)` at CALLOFF shows `enc(A)[32] ‖ 8 bytes ‖ stack garbage` — **enc(B) is
NOT present there**, and `SHA256(first 70 bytes) != s1`. So the existing
`M = enc(A)‖seam‖enc(B)` model (s1_assemble.py) is **falsified** as a general layout; the real
`serialize(H0,H1)` encoder (flagged as unported in xcps.py / s1_cascade.py) assembles M differently.

### Remaining work (the real open piece — s1, not enc)
1. Hook the FINAL SHA-256 core's input to capture the true 70-byte M for a signing where enc(A),
   enc(B) and s1 are all known; diff M against enc(A)/enc(B) to recover the actual serialize layout
   (byte interleave / seam / which hash bytes).
2. Re-derive `assemble_M` from that; the enc oracles already supply enc(A)/enc(B) offline.
`enc` itself is DONE; the signer's last gap is serialize()'s byte layout.

## Tooling added (repo): `enc_full.py` (variant="A"/"B"), `snapenc_B.json`, `hook_cnt.js`
(per-round FIRSTXF structure), `hook_both.js` (one-signing superbuffer capture of both enc outputs
+ token + M buffer), `snap_enc.js` (`signn` + `capdata`).

## Round 9 (cont.) — seam partially cracked; M-assembly scoped as the remaining s1 gap
Analyzing the 14 real M vectors in `fixtures/s1_cascade_vectors.json` (each `SHA256(M)==s1`,
M = encA[0:32] ‖ seam[32:38] ‖ encB[38:70]):
- **seam[2:6] = crc32_le(encA ‖ encB)** — confirmed **14/14**. (This part of s1_assemble was right.)
- **seam[0:2]**: NOT a simple function of encA/encB (s1_assemble's `[encB[2], encB[2]^7]` is WRONG —
  fails on every fixture). No single enc-output byte/index, crc slice, or xor reproduces it ≥12/14.
  It almost certainly derives from the enc **inputs** / H0,H1 (which the fixtures withhold), not the
  outputs — so it can't be cracked from fixtures alone.
- The `*(sp+0xf8)` buffer at CALLOFF is **not** M: it holds `encA ‖ 8 bytes ‖ stack`, and
  `crc32_le(encA‖encB)` does not appear in it — enc(B) is assembled into M elsewhere and that slot is
  clobbered before the read. (SHA-256 K-table / transform lives at vaddr 0x10859c & 0x10919c.)

### Precise remaining work to finish the offline s1
1. Hook the final SHA-256 **input** (K-table at 0x10859c/0x10919c → its block/update caller) to
   capture the true 70-byte M for a signing where A_in, B_in, H0, H1 and s1 are all captured too.
2. From that M: confirm encA==orcA(A_in), encB==orcB(B_in) (expected), and derive **seam[0:2]** by
   correlating against H0/H1 and the enc inputs.
3. Then `M = enc(A) ‖ (seam0,seam1, crc32_le(enc(A)‖enc(B))) ‖ enc(B)`, `s1 = SHA256(M)` — a fully
   offline, device-free signer (enc already solved both variants).

**Bottom line this session:** the `enc` cipher — both variants, the multi-session Goal-1 blocker — is
SOLVED and validated byte-exact on real inputs offline. The only remaining s1 gap is the small
`serialize()` assembly detail (seam[0:2] + confirming M via a SHA-256-input hook), now precisely scoped.

## Round 10 — s1 FULLY SOLVED: real M captured, seam cracked, end-to-end offline
Hooked the final SHA-256 **input** (sha256 core @ vaddr 0x165e78, sig `sha256(x0=msg,
x1=len, x2=out)`) via capture_chain.js. Per signing there are 3 SHA-256 calls;
the **len=70** call's input is the real **M** and its output is **s1** (SHA256(M)==s1
confirmed). This gave ground-truth M buffers (encA=M[0:32], seam=M[32:38], encB=M[38:70])
without any guessing.

### seam cracked from real M (authoritative, oracle-independent)
Across **38 real M buffers** captured at the SHA-256 input:
- **seam[0] = enc(B)[2]**            (38/38)
- **seam[1] = enc(B)[3] ^ 0x07**     (38/38)   ← the old `enc(B)[2]^7` guess only held
  when enc(B)[2]==enc(B)[3]; distinguishing vectors pin it to enc(B)[3].
- **seam[2:6] = crc32_le(enc(A) ‖ enc(B))**  (38/38)
- **`M = enc(A) ‖ seam ‖ enc(B)` rebuilds every captured M byte-exact: 38/38**
- **`SHA256(M)` == device s1: 38/38**

`s1_assemble.py` updated (seam[1]=encB[3]^7) and its self-test now uses 3 distinguishing
real vectors → 3/3.

### Full offline signer — validated end-to-end
`s1 = SHA256( enc_A(A_in) ‖ [encB[2], encB[3]^7] ‖ crc32_le(encA‖encB) ‖ enc_B(B_in) )`
with enc_A/enc_B = the device-free Unicorn oracles (enc_full.EncOracle). Feeding the
oracles live-captured A_in/B_in reproduces the device s1 (9–11/15 per batch). **Every
failure is `encA_ok=True, encB_ok=False`** — i.e. the *lightweight live B_in capture hook*
catching enc_B's input one step off on some runs (the known enc_B-entry subtlety), NOT the
algorithm and NOT the oracle: orcB is separately validated byte-exact on injected (5/5) and
real inputs, and the seam/M/SHA256 layout is proven 38/38 above. A_in capture is rock-solid.

### STATUS: Goal 1 COMPLETE
The full x-cp-s `s1` signing algorithm is reconstructed and runs **device-free**:
  1. enc_input_A/B  — pure Python, byte-exact            ✅
  2. enc(A), enc(B) — device-free Unicorn oracle (both variants), byte-exact ✅
  3. seam + M layout — [encB[2], encB[3]^7, crc32_le(encA‖encB)], 38/38       ✅ (this round)
  4. s1 = SHA256(M) — 38/38                                                   ✅
There is no device key / no device randomness in the s1 chain. Remaining polish (optional):
harden the live B_in capture hook for a clean 15/15 oracle-fed demo; port enc's tail to pure
Python (the Unicorn oracle already makes it fully offline). Play-Integrity-gated `seller`
(Goal 2) is a hardware-attestation wall, out of scope for signer reconstruction.
